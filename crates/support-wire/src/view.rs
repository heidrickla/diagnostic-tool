//! View models: what a replicated window shows, as plain data. The Win32 window and the
//! dashboard's replica both draw from the same model, so the replica cannot drift from the
//! window. Phase 1 replicates the main window and the hardware view.
use serde::{Deserialize, Serialize};

use crate::{ids::ViewGeneration, text::Filtered};

/// The app's palette tones (`ui::Tone`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tone {
    Neutral,
    Waiting,
    Running,
    Ok,
    Flag,
    Unavailable,
    NotRun,
    Yes,
    No,
    Warn,
    Serious,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Badge {
    pub tone: Tone,
    pub text: Filtered,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressBar {
    pub done: u32,
    pub total: u32,
    /// The labels under the bar's two ends.
    pub left: Filtered,
    pub right: Filtered,
}

/// One check's row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    pub id: Filtered,
    pub label: Filtered,
    pub result: Filtered,
    pub tone: Tone,
    /// The tool the row opens when clicked, if it opens one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opens_tool: Option<Filtered>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub tone: Tone,
    pub text: Filtered,
}

/// A button. `action` is the command a click sends, such as `ui.main.pause`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Button {
    pub action: Filtered,
    pub caption: Filtered,
    pub enabled: bool,
}

/// The app's connection to the technician as the window shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkStatus {
    Off,
    Starting,
    Code,
    Paired,
    Retrying,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteStatus {
    pub link: LinkStatus,
    /// The technician's verified name, once paired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<Filtered>,
    pub keep_awake: bool,
    pub console_open: bool,
}

/// One page of a long list: where it starts and how many the whole list holds. Paging is
/// a command.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page {
    pub offset: u32,
    pub total: u32,
}

/// The main window: the status window during and after the survey.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MainView {
    pub title: Filtered,
    pub badge: Badge,
    pub subtitle: Filtered,
    pub progress: ProgressBar,
    pub rows: Vec<Row>,
    pub rows_page: Page,
    pub message: Message,
    pub buttons: Vec<Button>,
    pub remote: RemoteStatus,
}

/// A hardware view entry: a labelled value, or a paragraph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "item", rename_all = "snake_case")]
pub enum Item {
    Pair { label: Filtered, value: Filtered },
    Para { text: Filtered },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Section {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heading: Option<Filtered>,
    pub items: Vec<Item>,
}

/// The hardware view ("Hardware at a glance").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareView {
    pub title: Filtered,
    pub heading: Filtered,
    pub intro: Filtered,
    pub sections: Vec<Section>,
    pub sections_page: Page,
    pub buttons: Vec<Button>,
}

/// A replicated window's model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "window", rename_all = "snake_case")]
pub enum View {
    Main(MainView),
    Hardware(HardwareView),
}

/// A replicated window, by name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewWindow {
    Main,
    Hardware,
}

/// The relay holds no usable view of `window` in `generation` any more: a dashboard clears that
/// window's controls and drops its pending clicks until a later snapshot arrives. It travels in
/// order with the window's snapshots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewInvalidated {
    pub window: ViewWindow,
    pub generation: ViewGeneration,
}

/// The identity of one snapshot of a replicated window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewRef {
    pub generation: ViewGeneration,
    pub version: u64,
}

/// A window's whole model at one version. A newer snapshot replaces an unsent older one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewSnapshot {
    pub generation: ViewGeneration,
    /// Rises within this generation.
    pub version: u64,
    pub view: View,
}

impl View {
    /// Whether the window shows `action` as an enabled button now: a click is accepted only
    /// then.
    pub fn enabled(&self, action: &str) -> bool {
        let buttons = match self {
            View::Main(main) => &main.buttons,
            View::Hardware(hardware) => &hardware.buttons,
        };
        buttons
            .iter()
            .any(|b| b.action.as_str() == action && b.enabled)
    }
}
