//! A session's life: hellos, admission, cursors, lifecycle states, the connection list, the
//! monitor graph and keep awake.
use serde::{Deserialize, Serialize};

use crate::envelope::WireVersion;
use crate::ids::{
    ActionId, ConnectionId, ExecId, Fingerprint, GrantId, InstanceId, MachineKey, Millis, Nonce,
    ResumeToken, SessionId, Signature,
};
use crate::seal::SealingKey;
use crate::text::Filtered;
use crate::view::ViewRef;

/// The app's hello: who it is, and whether it resumes a session.
#[derive(Debug, Serialize, Deserialize)]
pub struct AppHello {
    pub wire: WireVersion,
    pub app_version: Filtered,
    pub machine_key: MachineKey,
    pub instance_id: InstanceId,
    /// When Windows last started, so a PC restart is told from an app restart.
    pub boot_ms: Millis,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume: Option<ResumeToken>,
    /// This session's public sealing key, for a recovery key the technician sends.
    pub sealing_key: SealingKey,
}

/// The relay's challenge, which the app signs with its machine key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Challenge {
    pub nonce: Nonce,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proof {
    pub signature: Signature,
}

/// Why the app is ending the link, sent before it closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ByeReason {
    /// The friend pressed Disconnect (Stop in a remote session).
    FriendDisconnect,
    /// The friend closed the window.
    FriendClosed,
    /// WM_ENDSESSION with ENDSESSION_LOGOFF.
    Logoff,
    /// WM_ENDSESSION, TRUE, with no logoff flag.
    SystemShutdown,
    /// WM_ENDSESSION with ENDSESSION_CLOSEAPP.
    ClosedByWindows,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bye {
    pub reason: ByeReason,
}

/// The limits the relay states for a session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLimits {
    pub session_seconds: u64,
    pub warning_seconds: u64,
    pub grace_seconds: u64,
}

/// What the relay already holds of the app's streams, so the app sends only what follows.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayCursors {
    /// The last journal index the relay acknowledged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal_index: Option<u64>,
    /// The filtered console output offset the relay holds up to.
    pub console_offset: u64,
    /// The newest monitor sample the relay holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitor_ms: Option<Millis>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Welcome {
    pub session_id: SessionId,
    /// A new token; the old one no longer resumes.
    pub resume: ResumeToken,
    pub limits: SessionLimits,
    pub cursors: RelayCursors,
}

/// A display code for an unpaired machine, valid until `expires_ms`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairCode {
    pub code: Filtered,
    pub expires_ms: Millis,
}

/// The relay paired the app to a connection-list entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Paired {
    pub connection_id: ConnectionId,
    /// The technician's verified name, which the friend's window shows.
    pub operator: Filtered,
}

/// Why the relay ended a session, sent to the app.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    EndedByOperator,
    Expired,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppEnd {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_id: Option<ExecId>,
    pub reason: EndReason,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ping {
    pub at_ms: Millis,
}

/// A session's state as the dashboard shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Lifecycle {
    /// A known machine proved its key; the technician has not connected.
    Waiting,
    /// An unknown machine has a display code, or read its words.
    Pairing,
    Live,
    /// The app link dropped with no bye, inside the grace period.
    Reconnecting {
        grace_left_seconds: u64,
        attempts: u32,
    },
    DisconnectedByFriend,
    ClosedByFriend,
    LoggedOff,
    PcShuttingDown,
    ClosedByWindows,
    /// The same key came back with a new instance id and the same boot time.
    AppRestarted,
    /// The same key came back with a later boot time.
    PcRestarted,
    /// The grace period passed with no contact and no final signal.
    Lost {
        since_ms: Millis,
    },
    Expired,
    EndedByOperator,
}

impl Lifecycle {
    /// The state a bye reason ends a session in.
    pub fn after_bye(reason: ByeReason) -> Lifecycle {
        match reason {
            ByeReason::FriendDisconnect => Lifecycle::DisconnectedByFriend,
            ByeReason::FriendClosed => Lifecycle::ClosedByFriend,
            ByeReason::Logoff => Lifecycle::LoggedOff,
            ByeReason::SystemShutdown => Lifecycle::PcShuttingDown,
            ByeReason::ClosedByWindows => Lifecycle::ClosedByWindows,
        }
    }

    /// Whether the session has ended: its resume token is revoked.
    pub fn is_ended(&self) -> bool {
        !matches!(
            self,
            Lifecycle::Waiting
                | Lifecycle::Pairing
                | Lifecycle::Live
                | Lifecycle::Reconnecting { .. }
        )
    }
}

/// A machine in a connection-list entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Machine {
    pub fingerprint: Fingerprint,
    pub public_key: MachineKey,
    pub label: Filtered,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_version: Option<Filtered>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<Filtered>,
    pub first_contact_ms: Millis,
    pub last_contact_ms: Millis,
    /// When the retention sweep removes it unless it returns.
    pub removal_ms: Millis,
}

/// One person the technician supports.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    pub id: ConnectionId,
    pub name: Filtered,
    pub notes: Filtered,
    pub auto_connect: bool,
    pub keep_awake: bool,
    pub created_ms: Millis,
    pub machines: Vec<Machine>,
}

/// The survey's progress: checks done of total, the running one and its phase.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurveyProgress {
    pub done: u32,
    pub total: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<Filtered>,
    pub phase: Filtered,
}

/// The link figures the relay measures.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkStats {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    pub up_bytes_per_s: u64,
    pub down_bytes_per_s: u64,
    pub reconnects: u32,
}

/// Keep awake as the app reports it from the thread that holds it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepAwakeState {
    pub held: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ms: Option<Millis>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<ConnectionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<Fingerprint>,
    pub lifecycle: Lifecycle,
    pub started_ms: Millis,
    pub expires_ms: Millis,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<SurveyProgress>,
    pub link: LinkStats,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_awake: Option<KeepAwakeState>,
    pub console_open: bool,
    /// The display code, while pairing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_code: Option<Filtered>,
}

/// Unpaired slots, so the dashboard can say "Unpaired slots full".
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnpairedSlots {
    pub held: u32,
    pub total: u32,
    pub addresses: u32,
}

/// The connection list and every session, for a dashboard or the agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub connections: Vec<Connection>,
    pub sessions: Vec<SessionSummary>,
    pub unpaired: UnpairedSlots,
}

/// What a dashboard or the agent already holds of a session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardCursors {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_index: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitor_ms: Option<Millis>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subscribe {
    pub session_id: SessionId,
    pub cursors: DashboardCursors,
}

/// A session's summary and the heads of its streams, after a subscribe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionState {
    pub session: SessionSummary,
    pub heads: DashboardCursors,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleEvent {
    pub session_id: SessionId,
    pub at_ms: Millis,
    pub lifecycle: Lifecycle,
}

/// Who a dashboard-side client is. Both carry the technician's identity; the actor is a label.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientActor {
    Operator,
    Agent,
}

impl From<ClientActor> for crate::action::Actor {
    fn from(actor: ClientActor) -> Self {
        match actor {
            ClientActor::Operator => crate::action::Actor::Operator,
            ClientActor::Agent => crate::action::Actor::Agent,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorHello {
    pub wire: WireVersion,
    pub actor: ClientActor,
    /// The client's name and version, for the log.
    pub client: Filtered,
}

/// One second of the PC's figures, from the app's sampler. A figure Windows did not give is
/// absent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MonitorSample {
    pub at_ms: Millis,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_percent: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_active_percent: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_bytes_per_s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_bytes_per_s: Option<u64>,
}

/// Keep awake on or off, as the relay sends it to the app.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepAwake {
    pub exec_id: ExecId,
    pub on: bool,
}

/// Cancel a queued or running command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cancel {
    pub exec_id: ExecId,
    pub target_exec_id: ExecId,
}

/// The answer to an `unlock_key`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum UnlockResult {
    Accepted,
    Refused { reason: Filtered },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockAck {
    pub exec_id: ExecId,
    #[serde(flatten)]
    pub result: UnlockResult,
}

/// A sealed key's delivery, as the relay reports it to the dashboard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "delivery", rename_all = "snake_case")]
pub enum UnlockDelivery {
    /// The relay wrote it to the app's link.
    Forwarded,
    Accepted,
    Refused {
        reason: Filtered,
    },
    /// The link dropped before the app answered.
    NotConfirmed,
    /// The app reported it never received it: one resend of the same frame is accepted.
    RetryAllowed,
    /// The relay holds no claim for it from this operator: it never decoded the frame, so
    /// a send of the same frame is a first send.
    Unknown,
}

/// The unlocks a dashboard still holds a sealed frame for, after its socket reconnects;
/// the relay answers each with an `unlock_state`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockReconcile {
    pub exec_ids: Vec<ExecId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockState {
    pub session_id: SessionId,
    pub exec_id: ExecId,
    #[serde(flatten)]
    pub delivery: UnlockDelivery,
}

/// An action as the relay streams it live to a dashboard.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActionUpdate {
    pub session_id: SessionId,
    pub entry: crate::action::LogEntry,
}

/// The phase 1 commands a replica, the toolkit and the agent issue through `invoke`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invoke {
    pub exec_id: ExecId,
    pub session_id: SessionId,
    /// A replica control (`ui.main.pause`) or a catalogued command (`toolkit.events`).
    pub command: Filtered,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<Filtered>,
    /// The view the click was made on, for a replica control.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<ViewRef>,
    /// For a replica control, the issuer's clock at the click plus `exec::CLICK_MAX_AGE_MS`;
    /// the relay refuses a replica click without one, already past, or further ahead than
    /// that age plus `limits::CLICK_CLOCK_SLACK_MS`, and it never changes on a resend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_ms: Option<Millis>,
}

/// An `invoke` as the relay forwards it to the app: the same command, with who issued it and
/// how much of the issuer's validity was left when the relay wrote the frame, so the app
/// refuses a click that outlived its issuer's deadline on its own monotonic clock.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppInvoke {
    pub exec_id: ExecId,
    /// The app's Ready anchor. Bounded commands require a matching outstanding nonce.
    pub grant_id: GrantId,
    pub actor: ClientActor,
    pub command: Filtered,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<Filtered>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<ViewRef>,
    /// Milliseconds of validity left when the relay wrote the frame: for a replica control the
    /// rest of the issuer's `expires_ms`, for another command with an `exec::resend` window the
    /// rest of that window from the relay's acceptance, and 0 for a command without one, which
    /// the app does not read. The app adds this to its matching Ready anchor, never receipt.
    pub valid_for_ms: u64,
}

/// The `console.line` action a signal targets, with the console's input epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleSignal {
    pub exec_id: ExecId,
    pub target_action_id: ActionId,
    pub epoch: u64,
    pub signal: Signal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signal {
    Interrupt,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bye_reasons_end_in_their_own_states() {
        assert_eq!(
            Lifecycle::after_bye(ByeReason::FriendClosed),
            Lifecycle::ClosedByFriend
        );
        assert_eq!(
            Lifecycle::after_bye(ByeReason::FriendDisconnect),
            Lifecycle::DisconnectedByFriend
        );
        assert!(Lifecycle::Lost { since_ms: 1 }.is_ended());
        assert!(!Lifecycle::Reconnecting {
            grace_left_seconds: 5,
            attempts: 1
        }
        .is_ended());
    }
}
