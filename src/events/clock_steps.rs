//! Reads the complete clock step history for the running Windows boot.
use std::mem::size_of;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::ERROR_NO_MORE_ITEMS;
use windows_sys::Win32::System::EventLog::{EvtVarTypeFileTime, EvtVarTypeUInt16, EVT_VARIANT};

use super::{describe, evt_next, open, render_values, value_context, wide, Handle};

const FILTER: &str =
    "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and (EventID=1 or EventID=12)]]";

pub(crate) enum ClockEvent {
    Boot { start: u64, recorded: u64 },
    Step { old: u64, new: u64 },
}

pub(crate) fn read(boot_stamp: u64) -> Result<u64, String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let results = open("System", FILTER)?;
    let context = value_context(
        [
            "Event/System/EventID",
            "Event/System/TimeCreated/@SystemTime",
            "Event/EventData/Data[@Name='StartTime']",
            "Event/EventData/Data[@Name='OldTime']",
            "Event/EventData/Data[@Name='NewTime']",
        ]
        .into_iter()
        .map(wide)
        .collect(),
    )
    .map_err(|_| "the System log clock event fields could not be opened")?;
    let mut buffer = Vec::new();
    let mut batch = Vec::new().into_iter();
    let events = std::iter::from_fn(|| {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Some(Err("the System log clock event query timed out".into()));
        }
        if batch.len() == 0 {
            match evt_next(&results, 16, left.as_millis().max(1) as u32) {
                Ok(events) => batch = events.into_iter(),
                Err(ERROR_NO_MORE_ITEMS) => return None,
                Err(error) => return Some(Err(describe(error))),
            }
        }
        Some(
            batch
                .next()
                .and_then(|event| render_event(&context, &event, &mut buffer))
                .ok_or_else(|| "a System log clock event could not be read".into()),
        )
    });
    sum_since_boot(boot_stamp, events)
}

fn render_event(context: &Handle, event: &Handle, buffer: &mut Vec<u64>) -> Option<ClockEvent> {
    let count = render_values(context, event, buffer)?;
    if count != 5 || buffer.len() * size_of::<u64>() < count * size_of::<EVT_VARIANT>() {
        return None;
    }
    // SAFETY: EvtRender populated five variants in this aligned buffer.
    let [id, recorded, start, old, new] = unsafe { &*buffer.as_ptr().cast::<[EVT_VARIANT; 5]>() };
    if id.Type != EvtVarTypeUInt16 as u32 {
        return None;
    }
    // SAFETY: the type selects the UInt16 union member.
    match unsafe { id.Anonymous.UInt16Val } {
        1 => Some(ClockEvent::Step {
            old: filetime(old)?,
            new: filetime(new)?,
        }),
        12 => Some(ClockEvent::Boot {
            start: filetime(start)?,
            recorded: filetime(recorded)?,
        }),
        _ => None,
    }
}

fn filetime(value: &EVT_VARIANT) -> Option<u64> {
    if value.Type != EvtVarTypeFileTime as u32 {
        return None;
    }
    // SAFETY: the type selects the FileTime union member.
    let stamp = unsafe { value.Anonymous.FileTimeVal };
    (stamp != 0).then_some(stamp)
}

/// How far before this boot's start a step's old or new time may lie and still be counted as
/// possibly this boot's, in FILETIME units (100 ns): the same 120 s the seal check allows.
const BOUNDARY_SLACK: u64 = 120 * 10_000_000;

/// Sums every clock step that may belong to the boot that wrote `boot_stamp`. Record order
/// between the kernel's step records and its boot marker is not proven, so after the matching
/// marker the older records up to the previous boot's marker are read too, and a step there
/// counts unless both its times lie more than `BOUNDARY_SLACK` before this boot's start.
pub(crate) fn sum_since_boot(
    boot_stamp: u64,
    newest_first: impl Iterator<Item = Result<ClockEvent, String>>,
) -> Result<u64, String> {
    let mut total = 0u64;
    let mut this_boot: Option<u64> = None;
    for event in newest_first {
        match (event?, this_boot) {
            (ClockEvent::Step { old, new }, None) => total = add_step(total, old, new)?,
            (ClockEvent::Step { old, new }, Some(start)) => {
                if old.max(new).saturating_add(BOUNDARY_SLACK) >= start {
                    total = add_step(total, old, new)?;
                }
            }
            // Record order retains a backward step even when it is dated before boot.
            (ClockEvent::Boot { start, recorded }, None)
                if (start..=recorded).contains(&boot_stamp) =>
            {
                this_boot = Some(start);
            }
            (ClockEvent::Boot { .. }, None) => break,
            // The previous boot's marker closes the records that could be this boot's.
            (ClockEvent::Boot { .. }, Some(_)) => return Ok(total),
        }
    }
    match this_boot {
        Some(_) => Ok(total),
        None => {
            Err("the System log does not contain the boot that wrote HARDWARE\\DESCRIPTION".into())
        }
    }
}

fn add_step(total: u64, old: u64, new: u64) -> Result<u64, String> {
    total
        .checked_add(old.abs_diff(new))
        .ok_or_else(|| "the System log clock step total overflowed".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_log_requires_the_matching_boot() {
        let step = || ClockEvent::Step { old: 5, new: 10 };
        assert!(
            sum_since_boot(50, [Ok(step())].into_iter()).is_err(),
            "a clock log with no boot marker was accepted"
        );
        assert!(
            sum_since_boot(
                50,
                [
                    Ok(step()),
                    Ok(ClockEvent::Boot {
                        start: 10,
                        recorded: 20
                    })
                ]
                .into_iter()
            )
            .is_err(),
            "the clock log's boot marker belonged to a different boot"
        );
    }

    #[test]
    fn clock_log_step_total_cannot_overflow() {
        let records = [
            ClockEvent::Step {
                old: 1,
                new: u64::MAX,
            },
            ClockEvent::Step { old: 2, new: 4 },
            ClockEvent::Boot {
                start: 50,
                recorded: 50,
            },
        ];
        assert!(
            sum_since_boot(50, records.into_iter().map(Ok)).is_err(),
            "the clock log's cumulative step magnitude overflowed"
        );
    }

    #[test]
    fn a_step_logged_before_the_boot_marker_still_counts() {
        let start = 1_000 * BOUNDARY_SLACK;
        // This boot's step, recorded on the older side of its own marker.
        let records = [
            ClockEvent::Step { old: 10, new: 20 },
            ClockEvent::Boot {
                start,
                recorded: start + 50,
            },
            ClockEvent::Step {
                old: start + 5,
                new: start + 900_000_000,
            },
            // The previous boot's own step, long before this boot started.
            ClockEvent::Step {
                old: start - 3 * BOUNDARY_SLACK,
                new: start - 2 * BOUNDARY_SLACK,
            },
            ClockEvent::Boot {
                start: start - 9 * BOUNDARY_SLACK,
                recorded: start - 9 * BOUNDARY_SLACK,
            },
            ClockEvent::Step {
                old: 0,
                new: u64::MAX,
            },
        ];
        assert_eq!(
            sum_since_boot(start + 10, records.into_iter().map(Ok)),
            Ok(10 + 900_000_000 - 5),
            "a step of this boot behind its marker was left out, or the previous boot's was counted"
        );
    }

    #[test]
    fn a_step_near_the_boundary_counts_and_the_log_end_closes_it() {
        let start = 1_000 * BOUNDARY_SLACK;
        let records = [
            ClockEvent::Boot {
                start,
                recorded: start,
            },
            // Ambiguous: its newer time lies within the slack before this boot's start.
            ClockEvent::Step {
                old: start - 2 * BOUNDARY_SLACK,
                new: start - BOUNDARY_SLACK / 2,
            },
        ];
        assert_eq!(
            sum_since_boot(start, records.into_iter().map(Ok)),
            Ok(BOUNDARY_SLACK * 3 / 2),
            "an ambiguous boundary step was not counted"
        );
        assert!(
            sum_since_boot(
                start,
                [
                    Ok(ClockEvent::Boot {
                        start,
                        recorded: start
                    }),
                    Err("read".into())
                ]
                .into_iter()
            )
            .is_err(),
            "a read failure past the marker was ignored"
        );
    }
}
