//! Every size, count and time limit the app, the relay and the dashboard share. The limits
//! one frame must meet are in `frame`, each checked by both `envelope::encode` and
//! `envelope::decode`; the rest bound queues, tables and times their owners keep.

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;

pub use frame::*;

/// The limits of one frame and its fields.
pub mod frame {
    use super::KIB;

    /// Any WebSocket message, encoded. The sender measures and refuses; the receiver closes
    /// with 1009 as the backstop.
    pub const MESSAGE_MAX: usize = 256 * KIB;
    /// One catch-up page (`catchup_page`, `journal_entries`), encoded: half the message cap.
    pub const CATCHUP_PAGE_MAX: usize = 128 * KIB;
    /// One view snapshot, encoded; longer lists are paged.
    pub const VIEW_SNAPSHOT_MAX: usize = 64 * KIB;
    /// An encoded `script_run` envelope with its parameters.
    pub const SCRIPT_RUN_MAX: usize = 192 * KIB;
    /// Console output data per frame, coalesced every `CONSOLE_COALESCE_MS`.
    pub const CONSOLE_OUTPUT_FRAME: usize = 16 * KIB;
    /// Console input data per frame.
    pub const CONSOLE_INPUT_FRAME: usize = 16 * KIB;
    /// A script's text.
    pub const SCRIPT_TEXT_MAX: usize = 64 * KIB;
    /// An action's error text, cut with a stated mark.
    pub const ACTION_ERROR_MAX: usize = 2 * KIB;
    /// An action's outcome; the largest, a toolkit result.
    pub const TOOLKIT_RESULT_MAX: usize = 4 * KIB;
}

/// Catch-up pages sent and not yet acknowledged.
pub const CATCHUP_UNACKED_PAGES: usize = 2;
/// Console output is coalesced into frames this often.
pub const CONSOLE_COALESCE_MS: u64 = 30;
/// Console input waiting on the relay; more is refused.
pub const CONSOLE_INPUT_WAITING: usize = 64 * KIB;
/// Console input that has waited this long undelivered is dropped, not typed late.
pub const CONSOLE_INPUT_MAX_WAIT_SECONDS: u64 = 60;
/// Bytes the helper writes to the console at once, one write outstanding.
pub const CONSOLE_INPUT_WRITE: usize = 256;
/// Filtered console output the app keeps until the relay acknowledges it.
pub const CONSOLE_UNACKED: usize = 4 * MIB;
/// Console output the relay keeps per session for dashboards' scrollback.
pub const CONSOLE_SCROLLBACK: usize = MIB;
/// An interrupt counts as fenced when the prompt returns within this time.
pub const INTERRUPT_FENCE_MS: u64 = 2000;
/// A dashboard's send queue on the relay, then closed with 4008 and resynced.
pub const DASHBOARD_QUEUE_MAX: usize = 4 * MIB;
/// A link's live send queue.
pub const LIVE_QUEUE_MAX: usize = 4 * MIB;
/// Monitor samples a link keeps unsent; older ones are dropped.
pub const MONITOR_SLOT_SAMPLES: usize = 60;
/// The app publishes a window's snapshot at most this often.
pub const VIEW_PUBLISH_MS: u64 = 250;

/// Entries in an execution table.
pub const EXEC_TABLE_ENTRIES: usize = 100_000;
/// Entries the app's action journal keeps.
pub const JOURNAL_ENTRIES: usize = 10_000;

/// The relay pings each link this often; a link with no frame for `LINK_DEAD_SECONDS` is dead.
pub const PING_SECONDS: u64 = 15;
pub const LINK_DEAD_SECONDS: u64 = 45;
/// How long a dropped app link is waited for; Keep waiting adds `KEEP_WAITING_SECONDS`.
pub const GRACE_SECONDS: u64 = 600;
pub const KEEP_WAITING_SECONDS: u64 = 600;
/// The app's reconnect delays; the last repeats for the rest of the grace period.
pub const RECONNECT_DELAYS_SECONDS: &[u64] = &[1, 2, 4, 8, 15, 30];
/// A session's default limit (an add-on option), and the warning before it.
pub const SESSION_SECONDS: u64 = 8 * 3600;
pub const SESSION_WARNING_SECONDS: u64 = 300;
/// A display code's life, and how often the app asks for a new one before "Try again".
pub const PAIR_CODE_SECONDS: u64 = 120;
pub const PAIR_CODE_RENEWALS: u32 = 5;
/// Unpaired connections: at once and new per window per client address, and in total.
pub const UNPAIRED_PER_ADDRESS: usize = 2;
pub const UNPAIRED_NEW_PER_ADDRESS: usize = 10;
pub const UNPAIRED_WINDOW_SECONDS: u64 = 600;
pub const UNPAIRED_TOTAL: usize = 32;
/// How long a fingerprint the technician typed is expected.
pub const EXPECTED_SECONDS: u64 = 900;
/// Days the relay keeps action records and connection-list machines after last contact.
pub const RETENTION_DAYS: u64 = 30;
/// Seconds of PC monitor samples the app keeps to fill a gap after a reconnect.
pub const MONITOR_HISTORY_SECONDS: u64 = 600;
/// A WM_ENDSESSION reason gets this long to leave.
pub const BYE_SEND_MS: u64 = 1000;

/// How long a script run stays valid after its issuer chose it.
pub const SCRIPT_RUN_VALID_MS: u64 = 60_000;
/// How far ahead of the relay's clock a run's `expires_ms` may be beyond its validity.
pub const SCRIPT_RUN_CLOCK_SLACK_MS: u64 = 5_000;
/// How far ahead of the relay's clock a replica click's `expires_ms` may be beyond
/// `exec::CLICK_MAX_AGE_MS`.
pub const CLICK_CLOCK_SLACK_MS: u64 = 5_000;
/// Most unlocks one `unlock_reconcile` may name.
pub const UNLOCK_RECONCILE_MAX: usize = 16;
/// How long a dashboard holds a sealed frame for Send again.
pub const UNLOCK_FRAME_HOLD_SECONDS: u64 = 120;
