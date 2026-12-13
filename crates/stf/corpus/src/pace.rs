//! Progress lines for an operator watching a long load: one while a source
//! loads, at most once per interval, and one when it finishes.

use std::time::{Duration, Instant};

pub(crate) struct Pace {
    every: Duration,
    started: Instant,
    source_started: Instant,
    last_line: Instant,
}

impl Pace {
    pub(crate) fn new(now: Instant, every: Duration) -> Self {
        Self {
            every,
            started: now,
            source_started: now,
            last_line: now,
        }
    }

    pub(crate) fn start_source(&mut self, now: Instant) {
        self.source_started = now;
        self.last_line = now;
    }

    /// A line for `loaded` trajectories so far, once `every` has passed
    /// since the source started or the last line. `selected` is `None` while
    /// a source streaming in one pass has not yet been counted.
    pub(crate) fn tick(
        &mut self,
        source: &str,
        loaded: usize,
        selected: Option<usize>,
        now: Instant,
    ) -> Option<String> {
        if now.saturating_duration_since(self.last_line) < self.every {
            return None;
        }
        self.last_line = now;
        let elapsed = now.saturating_duration_since(self.source_started);
        let rate = per_second(loaded, elapsed);
        Some(format!(
            "benchmark-load: {source} {} trajectories, {}, {rate:.1}/s",
            of(loaded, selected),
            clock(elapsed),
        ))
    }

    /// The line for a finished source.
    pub(crate) fn finish(
        &self,
        source: &str,
        loaded: usize,
        selected: usize,
        loaded_before: usize,
        now: Instant,
    ) -> String {
        let before = if loaded_before > 0 {
            format!(" (+{loaded_before} loaded before)")
        } else {
            String::new()
        };
        format!(
            "benchmark-load: {source} done, {} trajectories{before}, {}, {} total",
            of(loaded, Some(selected)),
            clock(now.saturating_duration_since(self.source_started)),
            clock(now.saturating_duration_since(self.started)),
        )
    }
}

fn of(loaded: usize, selected: Option<usize>) -> String {
    selected.map_or_else(|| loaded.to_string(), |n| format!("{loaded}/{n}"))
}

fn per_second(n: usize, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64();
    if secs > 0.0 { n as f64 / secs } else { 0.0 }
}

/// `42s`, `18m12s`, `3h04m00s`.
fn clock(elapsed: Duration) -> String {
    let secs = elapsed.as_secs();
    let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    if h > 0 {
        format!("{h}h{m:02}m{s:02}s")
    } else if m > 0 {
        format!("{m}m{s:02}s")
    } else {
        format!("{s}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn ticks_at_most_once_per_interval() {
        let t0 = Instant::now();
        let mut pace = Pace::new(t0, MINUTE);
        pace.start_source(t0);

        assert!(pace.tick("s", 1, Some(10), t0).is_none());
        assert!(pace.tick("s", 2, Some(10), t0 + MINUTE / 2).is_none());
        assert!(pace.tick("s", 3, Some(10), t0 + MINUTE).is_some());
        assert!(pace.tick("s", 4, Some(10), t0 + MINUTE * 3 / 2).is_none());
        assert!(pace.tick("s", 5, None, t0 + MINUTE * 2).is_some());
    }

    #[test]
    fn a_new_source_restarts_the_interval() {
        let t0 = Instant::now();
        let mut pace = Pace::new(t0, MINUTE);
        pace.start_source(t0 + MINUTE * 5);

        assert!(pace.tick("s", 1, None, t0 + MINUTE * 5).is_none());
        assert!(pace.tick("s", 2, None, t0 + MINUTE * 6).is_some());
    }
}
