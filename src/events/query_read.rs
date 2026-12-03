use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT};
use windows_sys::Win32::System::EventLog::EVT_HANDLE;

use super::{describe, Handle};

#[derive(Debug, PartialEq)]
pub(super) enum ReadOutcome {
    Complete,
    Count,
    Time,
    Cancelled,
    Unavailable(String),
}

pub(super) struct Finished<T> {
    pub(super) value: T,
    pub(super) outcome: ReadOutcome,
}

pub(super) struct QueryStop<'a> {
    deadline: Instant,
    cancelled: &'a AtomicBool,
    // An empty slot represents a running read. The first successful set wins.
    outcome: OnceLock<ReadOutcome>,
}

impl QueryStop<'_> {
    fn requested_outcome(&self) -> Option<ReadOutcome> {
        if self.cancelled.load(Ordering::Relaxed) {
            Some(ReadOutcome::Cancelled)
        } else if Instant::now() >= self.deadline {
            Some(ReadOutcome::Time)
        } else {
            None
        }
    }

    fn complete<T: Default>(&self, result: Result<T, String>) -> T {
        match result {
            Ok(value) => {
                let _ = self.outcome.set(ReadOutcome::Complete);
                value
            }
            Err(error) => {
                let _ = self.outcome.set(ReadOutcome::Unavailable(error));
                T::default()
            }
        }
    }
}

pub(super) fn with_canceller<T: Default>(
    deadline: Instant,
    cancelled: &AtomicBool,
    open: impl FnOnce() -> Result<Handle, String>,
    cancel: impl Fn(EVT_HANDLE) + Send,
    read: impl FnOnce(&Handle, &QueryStop<'_>) -> Result<T, String>,
) -> Finished<T> {
    let stop = QueryStop {
        deadline,
        cancelled,
        outcome: OnceLock::new(),
    };
    let value = if let Some(outcome) = stop.requested_outcome() {
        let _ = stop.outcome.set(outcome);
        T::default()
    } else {
        open()
            .and_then(|results| {
                let raw = results.0;
                let stop = &stop;
                thread::scope(|scope| {
                    let (done, finished) = mpsc::channel::<()>();
                    thread::Builder::new()
                        .spawn_scoped(scope, move || watch(stop, finished, || cancel(raw)))
                        .map_err(|error| {
                            format!("the event log cancellation watcher could not start: {error}")
                        })?;
                    let value = stop.complete(read(&results, stop));
                    // The scoped join also runs on unwind, after the sender disconnects.
                    drop(done);
                    Ok(value)
                })
            })
            .unwrap_or_else(|error| stop.complete(Err(error)))
    };
    Finished {
        value,
        outcome: stop.outcome.into_inner().expect("the read set its outcome"),
    }
}

fn watch(stop: &QueryStop<'_>, finished: mpsc::Receiver<()>, cancel: impl FnOnce()) {
    const POLL: Duration = Duration::from_millis(10);
    let mut wait = Duration::ZERO;
    while let Err(mpsc::RecvTimeoutError::Timeout) = finished.recv_timeout(wait) {
        if let Some(outcome) = stop.requested_outcome() {
            if stop.outcome.set(outcome).is_ok() {
                cancel();
            }
            break;
        }
        wait = POLL.min(stop.deadline.saturating_duration_since(Instant::now()));
    }
}

const EVT_NEXT_SLICE_MS: u32 = 100;

/// The next batch of event handles, empty when the read is finished.
pub(super) fn next(
    results: &Handle,
    want: usize,
    stop: &QueryStop<'_>,
    mut call: impl FnMut(&Handle, usize, u32) -> Result<Vec<Handle>, u32>,
) -> Result<Vec<Handle>, String> {
    // The watcher sets the outcome before EvtCancel. Later calls returned ERROR_CANCELLED
    // immediately in the build 26300 probe. The read is bounded by the deadline plus one
    // wait slice and the time to render one fixed-size batch.
    while stop.outcome.get().is_none() {
        // The watcher polls, so a late one must not buy another slice after the deadline.
        if let Some(outcome) = stop.requested_outcome() {
            let _ = stop.outcome.set(outcome);
            break;
        }
        if want == 0 {
            let _ = stop.outcome.set(ReadOutcome::Count);
            break;
        }
        match call(results, want, EVT_NEXT_SLICE_MS) {
            Ok(batch) => return Ok(batch),
            Err(ERROR_NO_MORE_ITEMS) => {
                let _ = stop.outcome.set(ReadOutcome::Complete);
                break;
            }
            Err(ERROR_TIMEOUT) => continue,
            Err(code) => return Err(describe(code)),
        }
    }
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No watcher runs here, so only the reader's own deadline check can end the read.
    #[test]
    fn a_read_that_crosses_the_deadline_stops_without_the_watcher() {
        let cancelled = AtomicBool::new(false);
        let deadline = Instant::now() + Duration::from_millis(50);
        let stop = QueryStop {
            deadline,
            cancelled: &cancelled,
            outcome: OnceLock::new(),
        };
        let mut calls = 0;
        let batch = next(&Handle(0), 8, &stop, |_, _, _| {
            calls += 1;
            assert!(
                calls == 1,
                "EvtNext was called again after the deadline passed"
            );
            thread::sleep(deadline.saturating_duration_since(Instant::now()));
            Err(ERROR_TIMEOUT)
        });
        assert!(batch.is_ok_and(|batch| batch.is_empty()));
        assert_eq!(stop.outcome.get(), Some(&ReadOutcome::Time));
    }
}
