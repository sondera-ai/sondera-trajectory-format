//! A store driven from one dedicated OS thread.

use std::path::Path;
use std::sync::mpsc;

use futures::channel::oneshot;
use futures::executor::block_on;
use futures::future::LocalBoxFuture;

use crate::error::{Result, StoreError};
use crate::store::TursoStore;

type Job = Box<dyn for<'a> FnOnce(&'a TursoStore) -> LocalBoxFuture<'a, ()> + Send>;

/// A [`TursoStore`] that lives on one OS thread of its own, which runs every
/// call sent to it to completion, one at a time, in the order sent.
///
/// turso 0.7.2 does not zero the pages it writes: free space in a page
/// keeps whatever its buffer last held, and temporary buffers are recycled
/// per thread, across every database on it (`TEMP_BUFFER_CACHE` in
/// `turso_core`'s `io/mod.rs`). A store whose calls hop between async
/// worker threads therefore writes bytes that depend on scheduling. On a
/// thread of its own the file is a function of the calls alone.
pub struct StoreThread {
    jobs: mpsc::Sender<Job>,
    closed: oneshot::Receiver<()>,
}

impl std::fmt::Debug for StoreThread {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreThread").finish_non_exhaustive()
    }
}

impl StoreThread {
    /// Start the thread and open the store on it with `open`.
    ///
    /// # Errors
    /// What `open` returns, and [`StoreError::Io`] when no thread can be
    /// started.
    pub async fn spawn<F>(open: F) -> Result<Self>
    where
        F: FnOnce() -> LocalBoxFuture<'static, Result<TursoStore>> + Send + 'static,
    {
        let (jobs, inbox) = mpsc::channel::<Job>();
        let (opened_tx, opened) = oneshot::channel::<Result<()>>();
        let (closed_tx, closed) = oneshot::channel::<()>();
        std::thread::Builder::new()
            .name("turso-store".to_owned())
            .spawn(move || {
                let store = match block_on(open()) {
                    Ok(store) => store,
                    Err(error) => {
                        let _ = opened_tx.send(Err(error));
                        return;
                    }
                };
                let _ = opened_tx.send(Ok(()));
                while let Ok(job) = inbox.recv() {
                    block_on(job(&store));
                }
                drop(store);
                let _ = closed_tx.send(());
            })
            .map_err(|source| StoreError::Io {
                context: "start store thread",
                source,
            })?;
        opened.await.map_err(|_| StoreError::ThreadStopped)??;
        Ok(Self { jobs, closed })
    }

    /// [`TursoStore::open_existing`] on a thread of its own.
    ///
    /// # Errors
    /// As [`StoreThread::spawn`].
    pub async fn open_existing(dir: &Path, organization: &str) -> Result<Self> {
        let (dir, organization) = (dir.to_path_buf(), organization.to_owned());
        Self::spawn(move || {
            Box::pin(async move { TursoStore::open_existing(&dir, &organization).await })
        })
        .await
    }

    /// Run `work` on the store's thread after every call sent before it.
    ///
    /// # Errors
    /// [`StoreError::ThreadStopped`] when the thread stopped.
    pub async fn run<R, F>(&self, work: F) -> Result<R>
    where
        R: Send + 'static,
        F: for<'a> FnOnce(&'a TursoStore) -> LocalBoxFuture<'a, R> + Send + 'static,
    {
        let (reply, answer) = oneshot::channel();
        let job: Job = Box::new(move |store: &TursoStore| -> LocalBoxFuture<'_, ()> {
            Box::pin(async move {
                let _ = reply.send(work(store).await);
            })
        });
        self.jobs.send(job).map_err(|_| StoreError::ThreadStopped)?;
        answer.await.map_err(|_| StoreError::ThreadStopped)
    }

    /// Finish every call sent, drop the store on its thread and wait until
    /// it is closed, so its file is complete on disk.
    ///
    /// # Errors
    /// [`StoreError::ThreadStopped`] when the thread stopped before closing
    /// it.
    pub async fn close(self) -> Result<()> {
        drop(self.jobs);
        self.closed.await.map_err(|_| StoreError::ThreadStopped)
    }
}
