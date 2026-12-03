//! The locally consented support console and its elevated helper.
mod engine;
mod link;
mod native;
mod run;
mod token;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use support_wire::{
    console::{ConsoleInput, ConsoleResize, ConsoleState, ConsoleWritten, InputSkipped},
    exec::ExecState,
    ids::{ActionId, ExecId},
    session::ConsoleSignal,
};

use crate::support_client::RunAuthorization;
#[cfg(all(test, debug_assertions))]
pub(crate) use link::HelperFixture;
pub(crate) use link::Session;
pub use link::{run_helper, LaunchArgs};
pub(crate) use run::RunPermit;
#[cfg(all(test, debug_assertions))]
pub(crate) use run::{PermitId, RunGate};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Request {
    /// Opens PowerShell unless the run clock has reached the deadline set when the click or
    /// command arrived.
    Open(ExecId, crate::support_client::Deadline),
    Input(ConsoleInput),
    Resize(ConsoleResize),
    Interrupt(ConsoleSignal),
    Run(ScriptBlock, run::PermitId),
    RevokeRun(ExecId),
    Stop,
}

/// A block and its binding, delivered through the shell's run pipe.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScriptBlock {
    pub authorization: RunAuthorization,
    pub body: String,
    pub params: BTreeMap<String, String>,
}

/// The console id the engine and run fixtures share in tests.
#[cfg(test)]
const FIXTURE_CONSOLE: support_wire::ids::ConsoleId = support_wire::ids::ConsoleId([9; 16]);

#[cfg(test)]
fn fixture_block(exec: u8, console_epoch: u64, version: u64, body: &str) -> ScriptBlock {
    use support_wire::ids::{Fingerprint, ScriptId, SessionId};

    ScriptBlock {
        authorization: RunAuthorization {
            exec_id: ExecId([exec; 16]),
            session_id: SessionId([1; 16]),
            machine: Fingerprint([2; 32]),
            console: support_wire::request::ScriptConsole {
                id: FIXTURE_CONSOLE,
                epoch: console_epoch,
            },
            script_id: ScriptId([3; 16]),
            version,
            deadline_ms: crate::support_client::run_clock_ms()
                + support_wire::limits::SCRIPT_RUN_VALID_MS,
        },
        body: body.into(),
        params: Default::default(),
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Event {
    State(ConsoleState),
    Output(Vec<u8>),
    Written(ConsoleWritten),
    Skipped(InputSkipped),
    LineStarted {
        action_id: ActionId,
        text: Option<String>,
    },
    ScriptStarted {
        exec_id: ExecId,
    },
    RunRevoked {
        exec_id: ExecId,
        started: bool,
    },
    LineFinished {
        action_id: ActionId,
        failure: Option<String>,
    },
    Reply {
        exec_id: ExecId,
        state: ExecState,
    },
    Teardown {
        active_processes: u32,
    },
    Stopped {
        active_processes: u32,
    },
}
