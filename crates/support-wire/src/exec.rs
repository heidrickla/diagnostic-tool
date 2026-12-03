//! Execution ids: every command that changes something carries one, so a resend after a
//! dropped link is answered with the command's state instead of running it twice.
use serde::{Deserialize, Serialize};

use crate::ids::ExecId;
use crate::text::Filtered;

/// A command's state as the relay's and the app's execution tables hold it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ExecState {
    /// The relay recorded it before writing it to the app's link.
    Sent,
    /// The app recorded it as it accepted the frame, before any queue.
    Received,
    Running,
    Done,
    Failed {
        reason: Filtered,
    },
    Refused {
        reason: Filtered,
    },
    Expired {
        reason: Filtered,
    },
    Cancelled,
    TimedOut,
    /// The app never received it.
    Unknown,
}

impl ExecState {
    /// Whether the command has its final answer.
    pub fn is_final(&self) -> bool {
        matches!(
            self,
            ExecState::Done
                | ExecState::Failed { .. }
                | ExecState::Refused { .. }
                | ExecState::Expired { .. }
                | ExecState::Cancelled
                | ExecState::TimedOut
        )
    }

    /// The refusal when an execution table is full and nothing in it can be removed.
    pub fn table_full() -> ExecState {
        ExecState::Refused {
            reason: "execution table full".into(),
        }
    }

    /// The answer to a cancel or interrupt whose target has already ended.
    pub fn target_ended() -> ExecState {
        ExecState::Expired {
            reason: "target ended".into(),
        }
    }
}

/// One command's state, as `exec_state` answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecAnswer {
    pub exec_id: ExecId,
    #[serde(flatten)]
    pub state: ExecState,
}

/// How long the relay may resend a command the app never received.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resend {
    Within(u64),
    /// A keep awake setting: always, the newest wins.
    Always,
    /// Bound to a target that must still be live (cancel, console signal), or not resent.
    Never,
}

/// The resend rule for a command id: a replica click for 10 s, a toolkit command or script
/// run for 60 s, keep awake always; an older one is refused as expired.
pub fn resend(command: &str) -> Resend {
    if command.starts_with("ui.") {
        Resend::Within(10)
    } else if command.starts_with(crate::catalog::TOOLKIT_PREFIX)
        || crate::catalog::FIXED_COMMANDS.contains(&command)
        || command == "script.run"
    {
        Resend::Within(60)
    } else if command == "session.keep_awake" {
        Resend::Always
    } else {
        Resend::Never
    }
}

/// A replica click older than this is refused as expired.
pub const CLICK_MAX_AGE_MS: u64 = 10_000;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resend_windows_follow_the_command() {
        assert_eq!(resend("ui.main.pause"), Resend::Within(10));
        assert_eq!(resend("toolkit.events"), Resend::Within(60));
        assert_eq!(resend("os.version"), Resend::Within(60));
        assert_eq!(resend("script.run"), Resend::Within(60));
        assert_eq!(resend("session.keep_awake"), Resend::Always);
        assert_eq!(resend("console.signal"), Resend::Never);
        assert!(ExecState::table_full().is_final());
        assert!(!ExecState::Received.is_final());
        let answer = ExecAnswer {
            exec_id: ExecId([9; 16]),
            state: ExecState::Refused {
                reason: "stale view".into(),
            },
        };
        let json = serde_json::to_value(&answer).unwrap();
        assert_eq!(json["state"], "refused");
        assert_eq!(json["reason"], "stale view");
    }
}
