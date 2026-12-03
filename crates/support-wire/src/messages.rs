//! Every message, by the direction it travels. Each direction is one enum tagged by `type`,
//! bound to its link. The relay reads a frame by the link it arrived on, which it knows from
//! the endpoint (`decode_inbound`): a friend link's frames as `AppToRelay`, an operator
//! link's as `OperatorToRelay`, so a friend link that sends an operator type is refused
//! (4003). Each direction has its own type names, so a frame is valid on one link only;
//! the one name both inbound directions use, `hello`, has a different shape on each, and the
//! link decides which is read (`SHARED_INBOUND`).
use serde::{Deserialize, Serialize};

use crate::action::{JournalEntry, JournalGap, LogEntry};
use crate::console::{
    ConsoleAck, ConsoleInput, ConsoleOutput, ConsoleResize, ConsoleState, ConsoleType,
    ConsoleWritten, InputSkipped, SessionConsoleOutput,
};
use crate::envelope::{decode, Body, Channel, Envelope, WireError};
use crate::exec::ExecAnswer;
use crate::ids::{ExecId, GrantId, SessionId};
use crate::limits;
use crate::request::{AppScriptRun, Reply, Request, ScriptRun, ScriptSuperseded};
use crate::seal::UnlockKey;
use crate::session::{
    ActionUpdate, AppEnd, AppHello, AppInvoke, Bye, Cancel, Challenge, ConsoleSignal, Invoke,
    KeepAwake, KeepAwakeState, LifecycleEvent, MonitorSample, OperatorHello, PairCode, Paired,
    Ping, Proof, SessionState, State, Subscribe, UnlockAck, UnlockReconcile, UnlockState, Welcome,
};
use crate::text::StreamText;
use crate::view::{ViewInvalidated, ViewSnapshot};

/// A body for one session, as a dashboard-side message names it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Scoped<T> {
    pub session_id: SessionId,
    #[serde(flatten)]
    pub body: T,
}

/// Commands' states, answering `exec_query` or reporting a change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecStates {
    pub answers: Vec<ExecAnswer>,
}

/// Execution ids: those the relay holds without a final answer (`exec_query`), or final
/// answers it has stored (`exec_final_ack`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecIds {
    pub ids: Vec<ExecId>,
}

/// Ask the app to anchor a command's lifetime before its authorized body is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPrepare {
    pub exec_id: ExecId,
}

/// A nonce bound to an app-monotonic anchor, made before this reply is written. Repeated
/// prepares on the same link return the same nonce and never renew that anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionReady {
    pub exec_id: ExecId,
    pub grant_id: GrantId,
}

/// A page of the app's journal from `from`, at most `limits::CATCHUP_PAGE_MAX` encoded.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JournalEntries {
    pub from: u64,
    pub entries: Vec<JournalEntry>,
}

/// The relay stored the journal through `through`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalAck {
    pub through: u64,
}

/// End a session, from a dashboard or the agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct End {
    pub exec_id: ExecId,
}

/// One page of a stream a dashboard catches up on, naming the range it covers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "stream", rename_all = "snake_case")]
pub enum CatchupPage {
    /// Action log entries `from..=to` by log index.
    Actions {
        session_id: SessionId,
        from: u64,
        to: u64,
        entries: Vec<LogEntry>,
    },
    /// Console scrollback at offsets `from..to`; `earlier_not_shown` bytes before `from`
    /// are no longer kept.
    Console {
        session_id: SessionId,
        from: u64,
        to: u64,
        data: StreamText,
        earlier_not_shown: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stream {
    Actions,
    Console,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatchupAck {
    pub session_id: SessionId,
    pub stream: Stream,
    pub through: u64,
}

macro_rules! direction {
    (
        $(#[$meta:meta])*
        $name:ident on $link:ident, to_relay $to_relay:literal {
            $( $kind:literal => $variant:ident($ty:ty) on |$b:pat_param| $ch:expr ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Serialize, Deserialize)]
        #[serde(tag = "type")]
        pub enum $name {
            $( #[serde(rename = $kind)] $variant($ty), )*
        }

        impl Body for $name {
            const KINDS: &'static [&'static str] = &[$($kind),*];
            const LINK: Link = Link::$link;
            const TO_RELAY: bool = $to_relay;

            fn kind(&self) -> &'static str {
                match self {
                    $( $name::$variant(_) => $kind, )*
                }
            }

            fn channel(&self) -> Channel {
                match self {
                    $( $name::$variant($b) => $ch, )*
                }
            }

            fn check(&self) -> Result<(), WireError> {
                self.fields()
            }
        }
    };
}

direction! {
    /// From the app on a friend's PC to the relay.
    AppToRelay on Friend, to_relay true {
        "hello" => Hello(AppHello) on |_| Channel::Control,
        "proof" => Proof(Proof) on |_| Channel::Control,
        "bye" => Bye(Bye) on |_| Channel::Control,
        "journal_entries" => JournalEntries(JournalEntries) on |_| Channel::Action,
        "journal_gap" => JournalGap(JournalGap) on |_| Channel::Action,
        "view_snapshot" => ViewSnapshot(ViewSnapshot) on |_| Channel::View,
        "console_output" => ConsoleOutput(ConsoleOutput) on |_| Channel::Console,
        "console_state" => ConsoleState(ConsoleState) on |_| Channel::Console,
        "console_written" => ConsoleWritten(ConsoleWritten) on |_| Channel::Console,
        "input_skipped" => InputSkipped(InputSkipped) on |_| Channel::Console,
        "exec_state" => ExecState(ExecStates) on |_| Channel::Control,
        "execution_ready" => ExecutionReady(ExecutionReady) on |_| Channel::Control,
        "unlock_ack" => UnlockAck(UnlockAck) on |_| Channel::Control,
        "monitor_sample" => MonitorSample(MonitorSample) on |_| Channel::Monitor,
        "keep_awake_state" => KeepAwakeState(KeepAwakeState) on |_| Channel::Control,
        "pong" => Pong(Ping) on |_| Channel::Control,
    }
}

direction! {
    /// From the relay to the app.
    RelayToApp on Friend, to_relay false {
        "welcome" => Welcome(Welcome) on |_| Channel::Control,
        "challenge" => Challenge(Challenge) on |_| Channel::Control,
        "pair_code" => PairCode(PairCode) on |_| Channel::Control,
        "paired" => Paired(Paired) on |_| Channel::Control,
        "execution_prepare" => ExecutionPrepare(ExecutionPrepare) on |_| Channel::Control,
        "invoke" => Invoke(AppInvoke) on |_| Channel::Control,
        "script_run" => ScriptRun(AppScriptRun) on |_| Channel::Console,
        "script_superseded" => ScriptSuperseded(ScriptSuperseded) on |_| Channel::Console,
        "cancel" => Cancel(Cancel) on |_| Channel::Control,
        "console_input" => ConsoleInput(ConsoleInput) on |_| Channel::Console,
        "console_signal" => ConsoleSignal(ConsoleSignal) on |_| Channel::Control,
        "console_resize" => ConsoleResize(ConsoleResize) on |_| Channel::Console,
        "keep_awake" => KeepAwake(KeepAwake) on |_| Channel::Control,
        "unlock_key" => UnlockKey(UnlockKey) on |_| Channel::Secret,
        "exec_query" => ExecQuery(ExecIds) on |_| Channel::Control,
        "exec_final_ack" => ExecFinalAck(ExecIds) on |_| Channel::Control,
        "journal_ack" => JournalAck(JournalAck) on |_| Channel::Action,
        "end" => End(AppEnd) on |_| Channel::Control,
        "ping" => Ping(Ping) on |_| Channel::Control,
        "console_ack" => ConsoleAck(ConsoleAck) on |_| Channel::Console,
    }
}

direction! {
    /// From a dashboard or the agent to the relay.
    OperatorToRelay on Operator, to_relay true {
        "hello" => Hello(OperatorHello) on |_| Channel::Control,
        "subscribe" => Subscribe(Subscribe) on |_| Channel::Control,
        "catchup_ack" => CatchupAck(CatchupAck) on |_| Channel::Control,
        "invoke" => Invoke(Invoke) on |_| Channel::Control,
        "script_run" => ScriptRun(ScriptRun) on |_| Channel::Console,
        "keep_awake" => KeepAwake(Scoped<KeepAwake>) on |_| Channel::Control,
        "cancel" => Cancel(Scoped<Cancel>) on |_| Channel::Control,
        "console_signal" => ConsoleSignal(Scoped<ConsoleSignal>) on |_| Channel::Control,
        "end" => End(Scoped<End>) on |_| Channel::Control,
        "unlock_key" => UnlockKey(UnlockKey) on |_| Channel::Secret,
        "unlock_reconcile" => UnlockReconcile(Scoped<UnlockReconcile>) on |_| Channel::Control,
        "console_input" => ConsoleInput(ConsoleType) on |_| Channel::Console,
        "console_resize" => ConsoleResize(Scoped<ConsoleResize>) on |_| Channel::Console,
        "request" => Request(Request) on |_| Channel::Control,
        "operator_pong" => Pong(Ping) on |_| Channel::Control,
    }
}

direction! {
    /// From the relay to a dashboard or the agent.
    RelayToOperator on Operator, to_relay false {
        "state" => State(State) on |_| Channel::Control,
        "session_state" => SessionState(SessionState) on |_| Channel::Control,
        "action" => Action(ActionUpdate) on |_| Channel::Action,
        "view_snapshot" => ViewSnapshot(Scoped<ViewSnapshot>) on |_| Channel::View,
        "view_invalidated" => ViewInvalidated(Scoped<ViewInvalidated>) on |_| Channel::View,
        "console_output" => ConsoleOutput(SessionConsoleOutput) on |_| Channel::Console,
        "console_state" => ConsoleState(Scoped<ConsoleState>) on |_| Channel::Console,
        "monitor_sample" => MonitorSample(Scoped<MonitorSample>) on |_| Channel::Monitor,
        "lifecycle" => Lifecycle(LifecycleEvent) on |_| Channel::Control,
        "exec_state" => ExecState(Scoped<ExecStates>) on |_| Channel::Control,
        "unlock_state" => UnlockState(UnlockState) on |_| Channel::Control,
        "catchup_page" => CatchupPage(CatchupPage) on |page| match page {
            CatchupPage::Actions { .. } => Channel::Action,
            CatchupPage::Console { .. } => Channel::Console,
        },
        "reply" => Reply(Reply) on |_| Channel::Control,
        "operator_ping" => Ping(Ping) on |_| Channel::Control,
    }
}

fn console_output(data: &str) -> Result<(), WireError> {
    WireError::at_most(
        "console_output data",
        data.len(),
        limits::CONSOLE_OUTPUT_FRAME,
    )
}

fn console_input(data: &str) -> Result<(), WireError> {
    WireError::at_most(
        "console_input data",
        data.len(),
        limits::CONSOLE_INPUT_FRAME,
    )
}

fn script_text(body: &str) -> Result<(), WireError> {
    WireError::at_most("script text", body.len(), limits::SCRIPT_TEXT_MAX)
}

impl AppToRelay {
    fn fields(&self) -> Result<(), WireError> {
        match self {
            AppToRelay::JournalEntries(page) => {
                page.entries.iter().try_for_each(|e| e.record.check())
            }
            AppToRelay::ConsoleOutput(output) => console_output(&output.data),
            _ => Ok(()),
        }
    }
}

impl RelayToApp {
    fn fields(&self) -> Result<(), WireError> {
        match self {
            RelayToApp::ScriptRun(run) => script_text(&run.body),
            RelayToApp::ConsoleInput(input) => console_input(&input.data),
            _ => Ok(()),
        }
    }
}

impl OperatorToRelay {
    fn fields(&self) -> Result<(), WireError> {
        match self {
            OperatorToRelay::ConsoleInput(input) => console_input(&input.data),
            OperatorToRelay::Request(Request {
                op: crate::request::RequestOp::SaveScript { script },
                ..
            }) => script_text(&script.body),
            OperatorToRelay::UnlockReconcile(reconcile) => WireError::at_most(
                "unlock_reconcile exec_ids",
                reconcile.body.exec_ids.len(),
                limits::UNLOCK_RECONCILE_MAX,
            ),
            _ => Ok(()),
        }
    }
}

impl RelayToOperator {
    fn fields(&self) -> Result<(), WireError> {
        match self {
            RelayToOperator::Action(update) => update.entry.row.check(),
            RelayToOperator::ConsoleOutput(output) => console_output(&output.data),
            RelayToOperator::CatchupPage(CatchupPage::Actions { entries, .. }) => {
                entries.iter().try_for_each(|e| e.row.check())
            }
            _ => Ok(()),
        }
    }
}

/// The type names both inbound directions carry. The link a frame arrived on decides which
/// is read, and each has a shape the other link's reader refuses.
pub const SHARED_INBOUND: &[&str] = &["hello"];

/// The two kinds of link the relay serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    /// `/friend/ws`: an app.
    Friend,
    /// `/operator/ws`: a dashboard or the agent.
    Operator,
}

impl Link {
    /// The types the relay accepts arriving on this link.
    pub fn inbound(self) -> &'static [&'static str] {
        match self {
            Link::Friend => AppToRelay::KINDS,
            Link::Operator => OperatorToRelay::KINDS,
        }
    }

    /// The types the relay sends on this link.
    pub fn outbound(self) -> &'static [&'static str] {
        match self {
            Link::Friend => RelayToApp::KINDS,
            Link::Operator => RelayToOperator::KINDS,
        }
    }
}

/// A frame the relay received, read as the link it arrived on carries.
#[derive(Debug)]
pub enum Inbound {
    Friend(Envelope<AppToRelay>),
    Operator(Envelope<OperatorToRelay>),
}

/// Decodes a frame the relay received on `link`, the link of the endpoint it arrived at.
pub fn decode_inbound(link: Link, text: &str) -> Result<Inbound, WireError> {
    match link {
        Link::Friend => decode(link, text).map(Inbound::Friend),
        Link::Operator => decode(link, text).map(Inbound::Operator),
    }
}
