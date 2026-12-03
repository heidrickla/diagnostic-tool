//! Requests a dashboard or the agent makes of the relay itself (the connection list, scripts,
//! pairing), each answered by a `reply` with its request id, and script runs.
use serde::{Deserialize, Serialize};

use crate::ids::{
    ConnectionId, ConsoleId, ExecId, Fingerprint, GrantId, Millis, ScriptId, SessionId,
};
use crate::text::{Filtered, FilteredJson, FilteredMap};

/// A script parameter's kind. A secret one is withheld from the action row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ParamKind {
    Text,
    Number,
    Choice { options: Vec<Filtered> },
    Secret,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptParam {
    pub name: Filtered,
    #[serde(flatten)]
    pub kind: ParamKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<Filtered>,
}

/// A saved script. The body is PowerShell, at most `limits::SCRIPT_TEXT_MAX` bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Script {
    pub id: ScriptId,
    pub name: Filtered,
    pub description: Filtered,
    pub body: Filtered,
    pub parameters: Vec<ScriptParam>,
    pub created_ms: Millis,
    pub updated_ms: Millis,
    /// Rises with each edit.
    pub version: u64,
}

/// A script as the editor saves it: a new one has no id; an edit names the version it
/// changes, so a stale edit is refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptDraft {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ScriptId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u64>,
    pub name: Filtered,
    pub description: Filtered,
    pub body: Filtered,
    pub parameters: Vec<ScriptParam>,
}

/// A request to the relay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RequestOp {
    AddConnection {
        name: Filtered,
        notes: Filtered,
    },
    RenameConnection {
        connection_id: ConnectionId,
        name: Filtered,
    },
    SetConnection {
        connection_id: ConnectionId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        notes: Option<Filtered>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auto_connect: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keep_awake: Option<bool>,
    },
    LabelMachine {
        connection_id: ConnectionId,
        fingerprint: Fingerprint,
        label: Filtered,
    },
    /// The five words a friend read out, expected for 15 minutes under this connection.
    ExpectWords {
        connection_id: ConnectionId,
        words: Vec<Filtered>,
    },
    /// Pair the unpaired machine showing `code` to a connection.
    Pair {
        code: Filtered,
        connection_id: ConnectionId,
    },
    /// Connect to a waiting known machine.
    Connect {
        session_id: SessionId,
    },
    /// Wait 10 minutes longer for a reconnecting app.
    KeepWaiting {
        session_id: SessionId,
    },
    ListScripts {},
    SaveScript {
        script: ScriptDraft,
    },
    DuplicateScript {
        script_id: ScriptId,
    },
    DeleteScript {
        script_id: ScriptId,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub request_id: u64,
    #[serde(flatten)]
    pub op: RequestOp,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ReplyOutcome {
    Ok {
        #[serde(default)]
        value: FilteredJson,
    },
    Refused {
        reason: Filtered,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Reply {
    pub request_id: u64,
    #[serde(flatten)]
    pub outcome: ReplyOutcome,
}

/// The console a run was chosen for: the PowerShell process and its input epoch, as the
/// issuer saw them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptConsole {
    pub id: ConsoleId,
    pub epoch: u64,
}

/// A script run, all fixed when the button was pressed; the execution id is the run id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptRun {
    pub exec_id: ExecId,
    pub session_id: SessionId,
    pub machine: Fingerprint,
    pub script_id: ScriptId,
    pub version: u64,
    pub console: ScriptConsole,
    /// The issuer's clock when the run stops being valid; the relay refuses it after that.
    pub expires_ms: Millis,
    #[serde(default)]
    pub params: FilteredMap<Filtered>,
}

/// A saved script's newest version, or `u64::MAX` once deleted: runs of older versions
/// that have not started are revoked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptSuperseded {
    pub script_id: ScriptId,
    pub version: u64,
}

/// A script run as the relay sends it to the app: the same binding, with the body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppScriptRun {
    pub exec_id: ExecId,
    pub grant_id: GrantId,
    pub actor: crate::session::ClientActor,
    pub session_id: SessionId,
    pub machine: Fingerprint,
    /// The console the issuer chose, which the relay checked.
    pub console: ScriptConsole,
    pub script_id: ScriptId,
    pub version: u64,
    pub name: Filtered,
    /// At most `limits::SCRIPT_TEXT_MAX` bytes.
    pub body: Filtered,
    #[serde(default)]
    pub params: FilteredMap<Filtered>,
    /// The parameters whose kind is secret, withheld from the action row.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_params: Vec<Filtered>,
    /// Milliseconds of the issuer's `expires_ms` left when the relay wrote this frame, at most
    /// `limits::SCRIPT_RUN_VALID_MS`; the app and its helper refuse to start the run once that
    /// long has passed on their own monotonic clock since sending the matching Ready.
    pub valid_for_ms: u64,
}
