//! The administrator console's streams. Output offsets count filtered bytes, so the app, the
//! relay and every dashboard count the same bytes; input carries an epoch and an offset the
//! relay assigns, and an interrupt fences an epoch.
use serde::{Deserialize, Serialize};

use crate::ids::{ActionId, ConsoleId, SessionId};
use crate::text::{Filtered, StreamText};

/// Filtered console output from `offset`, at most `limits::CONSOLE_OUTPUT_FRAME` bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleOutput {
    pub offset: u64,
    pub data: StreamText,
}

/// Console output as the relay streams it to a dashboard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionConsoleOutput {
    pub session_id: SessionId,
    pub offset: u64,
    pub data: StreamText,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ConsoleStatus {
    Open,
    /// PowerShell exited; Open console starts a new one in the same helper and job.
    Closed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
    },
    /// The helper was declined, or its link refused.
    Unavailable {
        reason: Filtered,
    },
}

/// The console's state: which PowerShell process it is, its input epoch, the running
/// `console.line` action, and the characters the key filter is holding back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleState {
    /// The PowerShell process this state is about; absent before the first one started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_id: Option<ConsoleId>,
    pub epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running_action_id: Option<ActionId>,
    #[serde(flatten)]
    pub status: ConsoleStatus,
    #[serde(default)]
    pub held_back: u32,
}

/// The highest input offset the app has written in an epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleWritten {
    pub epoch: u64,
    pub offset: u64,
}

/// Who skipped a range of input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkippedBy {
    Relay,
    Helper,
}

/// Input offsets `from..to` of an epoch that were not sent, because of an interrupt or
/// because they waited too long.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputSkipped {
    pub epoch: u64,
    pub from: u64,
    pub to: u64,
    pub by: SkippedBy,
}

/// Input from a dashboard or the agent, tagged with the epoch its client last saw, at most
/// `limits::CONSOLE_INPUT_FRAME` bytes. The relay assigns the offset. Input is filtered too:
/// a key the technician sends goes sealed, in `unlock_key`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleType {
    pub session_id: SessionId,
    pub epoch: u64,
    pub data: Filtered,
}

/// Input as the relay forwards it to the app, at the offset it assigned.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleInput {
    pub epoch: u64,
    pub offset: u64,
    pub data: Filtered,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleResize {
    pub cols: u16,
    pub rows: u16,
}

/// The relay stores console output up to `offset`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleAck {
    pub offset: u64,
}
