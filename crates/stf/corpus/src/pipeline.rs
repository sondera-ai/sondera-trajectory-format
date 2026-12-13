//! Normalization on many threads, handed to one writer in input order.

use crate::error::Result;
use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::{JoinError, JoinHandle};

/// Blocking normalizations a run allows at once, shared by every store it
/// builds.
#[derive(Clone)]
pub(crate) struct Pool {
    permits: Arc<Semaphore>,
    workers: NonZeroUsize,
}

impl Pool {
    /// `workers` at once, or the machine's parallelism when `None`.
    pub(crate) fn new(workers: Option<NonZeroUsize>) -> Self {
        let workers = workers
            .unwrap_or_else(|| std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN));
        Self {
            permits: Arc::new(Semaphore::new(workers.get())),
            workers,
        }
    }

    /// A window for one writer, drawing on this pool.
    pub(crate) fn window<T: Send + 'static>(&self) -> Ordered<T> {
        Ordered {
            slots: VecDeque::new(),
            capacity: self.workers.get().saturating_mul(2),
            permits: Arc::clone(&self.permits),
        }
    }
}

enum Slot<T> {
    Ready(T),
    Running(JoinHandle<std::result::Result<T, JoinError>>),
}

/// Work admitted in input order, run on the blocking pool once a permit is
/// free, and handed back in input order. Admission stops once twice the
/// pool's worth of results wait, so memory stays bounded however slow the
/// writer is. Dropping the window cancels work still waiting for a permit;
/// work already started runs to its end.
pub(crate) struct Ordered<T> {
    slots: VecDeque<Slot<T>>,
    capacity: usize,
    permits: Arc<Semaphore>,
}

impl<T: Send + 'static> Ordered<T> {
    pub(crate) fn is_full(&self) -> bool {
        self.slots.len() >= self.capacity
    }

    /// Queue a result that needs no work.
    pub(crate) fn ready(&mut self, value: T) {
        self.slots.push_back(Slot::Ready(value));
    }

    /// Queue `work`, started once a permit is free.
    pub(crate) fn spawn(&mut self, work: impl FnOnce() -> T + Send + 'static) {
        let permits = Arc::clone(&self.permits);
        #[allow(
            clippy::disallowed_methods,
            reason = "the corpus crate ships in the public STF export, which leaves the observability crate out"
        )]
        let running = tokio::spawn(async move {
            let permit = permits
                .acquire_owned()
                .await
                .expect("normalization permits are never closed");
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                work()
            })
            .await
        });
        self.slots.push_back(Slot::Running(running));
    }

    /// The earliest admitted result; `None` when nothing waits.
    pub(crate) async fn next(&mut self) -> Option<Result<T>> {
        Some(match self.slots.pop_front()? {
            Slot::Ready(value) => Ok(value),
            Slot::Running(handle) => match handle.await {
                Ok(Ok(value)) => Ok(value),
                Ok(Err(error)) | Err(error) => Err(error.into()),
            },
        })
    }
}

impl<T> Drop for Ordered<T> {
    fn drop(&mut self) {
        for slot in &self.slots {
            if let Slot::Running(handle) = slot {
                handle.abort();
            }
        }
    }
}
