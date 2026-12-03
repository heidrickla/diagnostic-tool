//! Action records: one row per thing the app, the friend, the technician or the agent did, as the
//! journal, the relay's log and the dashboard's action stream hold them.
use serde::{Deserialize, Serialize};

use crate::envelope::WireError;
use crate::ids::{ActionId, ExecId, Millis};
use crate::limits;
use crate::text::{EachText, Filtered, FilteredMap, TypedText};

/// Who started an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Actor {
    Agent,
    Operator,
    Friend,
    App,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    Check,
    Toolkit,
    Ui,
    Console,
    Script,
    /// Phase 2: the recovery engines.
    Engine,
    Session,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionState {
    Queued,
    Running,
    Done,
    Failed,
    Refused,
    TimedOut,
    Cancelled,
    Expired,
}

impl ActionState {
    pub fn is_final(self) -> bool {
        !matches!(self, ActionState::Queued | ActionState::Running)
    }

    /// Whether the row carries the red failure marker. Cancelled is grey.
    pub fn is_failure(self) -> bool {
        matches!(
            self,
            ActionState::Failed
                | ActionState::Refused
                | ActionState::TimedOut
                | ActionState::Expired
        )
    }
}

/// One typed argument of an action. A secret one is recorded only as its length, a recovery
/// key only as withheld.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ArgValue {
    Text {
        value: Filtered,
    },
    Number {
        value: i64,
    },
    Flag {
        value: bool,
    },
    /// A toolkit command's argument list.
    Tokens {
        value: Vec<Filtered>,
    },
    Withheld {
        chars: u32,
    },
    RecoveryKeyWithheld,
}

impl ArgValue {
    /// A secret argument, as its length only.
    pub fn withheld(secret: &str) -> ArgValue {
        ArgValue::Withheld {
            chars: u32::try_from(secret.chars().count()).unwrap_or(u32::MAX),
        }
    }

    /// The argument as the action row shows it. Tokens are joined and filtered again.
    pub fn display(&self) -> Filtered {
        match self {
            ArgValue::Text { value } => value.clone(),
            ArgValue::Number { value } => Filtered::new(&value.to_string()),
            ArgValue::Flag { value } => Filtered::new(&value.to_string()),
            ArgValue::Tokens { value } => Filtered::join(value, " "),
            ArgValue::Withheld { chars } => {
                Filtered::new(&format!("[withheld, {chars} characters]"))
            }
            ArgValue::RecoveryKeyWithheld => Filtered::new(crate::filter::WITHHELD),
        }
    }
}

/// How far a running action has got: the newest progress event.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Progress {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<Filtered>,
    pub done: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<Filtered>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActionRecord {
    pub action_id: ActionId,
    /// The command's execution id, when a client issued it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_id: Option<ExecId>,
    pub actor: Actor,
    pub kind: ActionKind,
    /// For example `toolkit.events`, `ui.main.pause`, `console.line`, `script.run`.
    pub command: Filtered,
    #[serde(default, skip_serializing_if = "FilteredMap::is_empty")]
    pub args: FilteredMap<ArgValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_ms: Option<Millis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_ms: Option<Millis>,
    pub state: ActionState,
    /// The check's result, the exit code, the refusal reason; at most
    /// `limits::TOOLKIT_RESULT_MAX` bytes, the largest result, a toolkit command's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Filtered>,
    /// At most `limits::ACTION_ERROR_MAX` bytes, for failed and timed-out actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Filtered>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<Progress>,
}

impl ActionRecord {
    /// Sets the error text, recovery keys withheld before it is cut to its limit.
    pub fn set_error(&mut self, text: &str) {
        self.error = Some(Filtered::cut(text, limits::ACTION_ERROR_MAX));
    }

    /// Sets the outcome, recovery keys withheld before it is cut to its limit.
    pub fn set_outcome(&mut self, text: &str) {
        self.outcome = Some(Filtered::cut(text, limits::TOOLKIT_RESULT_MAX));
    }

    /// The record's own limits, checked where a frame is encoded and decoded.
    pub(crate) fn check(&self) -> Result<(), WireError> {
        let error = self.error.as_ref().map_or(0, |e| e.len());
        WireError::at_most("action error", error, limits::ACTION_ERROR_MAX)?;
        let outcome = self.outcome.as_ref().map_or(0, |o| o.len());
        WireError::at_most("action outcome", outcome, limits::TOOLKIT_RESULT_MAX)
    }
}

impl TypedText for ActionRecord {
    fn each_text(&mut self, each: &mut EachText<'_>) -> Result<(), serde_json::Error> {
        // Named in full, so a new field is placed here before it compiles.
        let ActionRecord {
            action_id: _,
            exec_id: _,
            actor: _,
            kind: _,
            command,
            args,
            started_ms: _,
            ended_ms: _,
            state: _,
            outcome,
            error,
            progress,
        } = self;
        command.each_text(each)?;
        args.each_text(each)?;
        outcome.each_text(each)?;
        error.each_text(each)?;
        progress.each_text(each)
    }
}

impl TypedText for ArgValue {
    fn each_text(&mut self, each: &mut EachText<'_>) -> Result<(), serde_json::Error> {
        match self {
            ArgValue::Text { value } => value.each_text(each),
            ArgValue::Tokens { value } => value.each_text(each),
            ArgValue::Number { .. }
            | ArgValue::Flag { .. }
            | ArgValue::Withheld { .. }
            | ArgValue::RecoveryKeyWithheld => Ok(()),
        }
    }
}

impl TypedText for Progress {
    fn each_text(&mut self, each: &mut EachText<'_>) -> Result<(), serde_json::Error> {
        let Progress {
            phase,
            done: _,
            total: _,
            item,
        } = self;
        phase.each_text(each)?;
        item.each_text(each)
    }
}

/// One change to an action in the app's journal, with its rising journal index.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub index: u64,
    pub at_ms: Millis,
    pub record: ActionRecord,
}

/// Actions of one kind and final state, counted in a range nobody holds.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GapCount {
    pub kind: ActionKind,
    pub state: ActionState,
    pub count: u64,
}

/// A range of journal entries neither the app nor the relay holds: what is known of it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JournalGap {
    /// Journal indexes, inclusive.
    pub from: u64,
    pub to: u64,
    pub first_ms: Millis,
    pub last_ms: Millis,
    pub counts: Vec<GapCount>,
}

/// A row of the relay's action log: an action, or a gap row, with its log index.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LogEntry {
    pub log_index: u64,
    pub row: LogRow,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "row", rename_all = "snake_case")]
pub enum LogRow {
    Action(ActionRecord),
    Gap(JournalGap),
}

impl LogRow {
    pub(crate) fn check(&self) -> Result<(), WireError> {
        match self {
            LogRow::Action(record) => record.check(),
            LogRow::Gap(_) => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_text_is_filtered_before_it_is_cut() {
        let key = crate::key::tests::KEY;
        let mut record = ActionRecord {
            action_id: ActionId([1; 16]),
            exec_id: None,
            actor: Actor::Operator,
            kind: ActionKind::Console,
            command: "console.line".into(),
            args: FilteredMap::default(),
            started_ms: None,
            ended_ms: None,
            state: ActionState::Failed,
            outcome: None,
            error: None,
            progress: None,
        };
        // The key straddles the limit: cutting first would leave part of it.
        let text = format!("{}{key}{}", "x".repeat(2000), "y".repeat(500));
        record.set_error(&text);
        let error = record.error.as_deref().unwrap();
        assert!(
            error.len() <= crate::limits::ACTION_ERROR_MAX,
            "{}",
            error.len()
        );
        let (kept, mark) = error.rsplit_once(" [cut: ").unwrap();
        assert!(!kept.contains(|c: char| c.is_ascii_digit()), "{kept}");
        assert!(kept.starts_with(&"x".repeat(2000)));
        assert!(mark.ends_with(" bytes not shown]"), "{mark}");
        record.set_outcome(&format!("{}{key}", "y".repeat(4090)));
        assert!(record.check().is_ok());
        assert!(!record.outcome.as_deref().unwrap().contains("123453"));
    }

    #[test]
    fn tokens_are_filtered_again_when_joined() {
        let key = crate::key::tests::KEY;
        let (left, right) = key.split_at(27);
        let tokens = ArgValue::Tokens {
            value: vec![left.into(), right.trim_start_matches('-').into()],
        };
        assert_eq!(tokens.display(), "[recovery key withheld]");
    }

    #[test]
    fn withheld_arguments_show_only_their_length() {
        assert_eq!(
            ArgValue::withheld("hunter2").display(),
            "[withheld, 7 characters]"
        );
        assert_eq!(
            ArgValue::RecoveryKeyWithheld.display(),
            "[recovery key withheld]"
        );
        assert!(ActionState::Expired.is_failure());
        assert!(!ActionState::Cancelled.is_failure());
        assert!(ActionState::Cancelled.is_final());
        assert!(!ActionState::Running.is_final());
    }
}
