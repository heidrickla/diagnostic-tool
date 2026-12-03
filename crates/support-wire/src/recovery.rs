//! Commands and snapshots of the local recovery command channel.
//! Free-form text is filtered before it can reach a snapshot or request.
use serde::{Deserialize, Serialize};

use crate::text::Filtered;

macro_rules! commands {
    ($($variant:ident => $verb:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        pub enum RecoveryCommand {
            $(#[serde(rename = $verb)] $variant),+
        }

        impl RecoveryCommand {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub fn parse(verb: &str) -> Option<Self> {
                match verb {
                    $($verb => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

commands! {
    Status => "status",
    Watch => "watch",
    OpenRescueImage => "open-tool rescue-image",
    OpenRescueCopy => "open-tool rescue-copy",
    OpenRecoverFiles => "open-tool recover-files",
    OpenFindByType => "open-tool find-by-type",
    OpenImageAsDrive => "open-tool image-as-drive",
    OpenUnlockBitlocker => "open-tool unlock-bitlocker",
    OpenMigrateFiles => "open-tool migrate-files",
    OpenCheckFiles => "open-tool check-files",
    OpenWriteImage => "open-tool write-image",
    Start => "start",
    Stop => "stop",
    Resume => "resume",
    StartFillGaps => "fill-gaps start",
    StopFillGaps => "fill-gaps stop",
    OpenInspector => "inspector open",
    CloseInspector => "inspector close",
    CyclePort => "cycle-port",
    Close => "close",
}

/// The pipe echoes a scalar id with each response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RecoveryRequestId {
    Number(serde_json::Number),
    Text(Filtered),
    Boolean(bool),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryRequest {
    pub v: u32,
    pub id: RecoveryRequestId,
    pub verb: RecoveryCommand,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<Filtered>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryRunState {
    #[default]
    Unknown,
    Busy,
    Ready,
    Opening,
    Running,
    Paused,
    Stopping,
    Stopped,
    Finished,
    Failed,
    CheckingEdges,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySource {
    pub disk_number: Option<u32>,
    pub serial: Option<Filtered>,
    pub image_path: Option<Filtered>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortCycleRequestState {
    #[default]
    None,
    Pending,
    Sent,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortCycleProgress {
    pub available: bool,
    pub unavailable_reason: Option<Filtered>,
    pub request_state: PortCycleRequestState,
    pub result: Option<Filtered>,
    pub abandoned_calls: Vec<Filtered>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryProgress {
    pub run_state: RecoveryRunState,
    pub phase: Option<Filtered>,
    pub position: Option<u64>,
    pub rescued_bytes: Option<u64>,
    pub bad_bytes: Option<u64>,
    pub non_trimmed_bytes: Option<u64>,
    pub non_scraped_bytes: Option<u64>,
    pub untried_bytes: Option<u64>,
    pub pause_reasons: Vec<Filtered>,
    pub waiting_for_drive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_cycle: Option<PortCycleProgress>,
    pub destination_folder: Option<Filtered>,
    pub events_log: Option<Filtered>,
    pub recent_commands: Vec<Filtered>,
}

impl Default for RecoveryProgress {
    fn default() -> Self {
        Self {
            run_state: RecoveryRunState::Unknown,
            phase: None,
            position: Some(0),
            rescued_bytes: Some(0),
            bad_bytes: Some(0),
            non_trimmed_bytes: Some(0),
            non_scraped_bytes: Some(0),
            untried_bytes: Some(0),
            pause_reasons: Vec::new(),
            waiting_for_drive: false,
            port_cycle: None,
            destination_folder: None,
            events_log: None,
            recent_commands: Vec::new(),
        }
    }
}

impl RecoveryProgress {
    /// A window on the GUI thread was handling a command when status was requested.
    pub fn busy() -> Self {
        Self {
            run_state: RecoveryRunState::Busy,
            position: None,
            rescued_bytes: None,
            bad_bytes: None,
            non_trimmed_bytes: None,
            non_scraped_bytes: None,
            untried_bytes: None,
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryWindow {
    pub id: u64,
    pub kind: Filtered,
    pub commandable: bool,
    pub source: RecoverySource,
    #[serde(flatten)]
    pub progress: RecoveryProgress,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryStatus {
    pub windows: Vec<RecoveryWindow>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryWatchEvent {
    Status,
    Heartbeat,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryWatchResult {
    Done,
}

/// One snapshot successfully delivered to a watcher.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryWatch {
    pub v: u32,
    pub id: RecoveryRequestId,
    pub result: RecoveryWatchResult,
    pub event: RecoveryWatchEvent,
    pub status: RecoveryStatus,
}
