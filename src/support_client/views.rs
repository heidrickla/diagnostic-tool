//! A window's current model and the snapshots a click can name.
use std::collections::VecDeque;
use std::time::{Duration, Instant};

use support_wire::{
    exec,
    ids::ViewGeneration,
    view::{Button, View, ViewRef, ViewSnapshot},
};

use super::{Streams, UiClick};

/// Longer than a click lives, so a click still in time finds the version it named.
const KEEP: Duration = Duration::from_millis(2 * exec::CLICK_MAX_AGE_MS);
const KEEP_MAX: usize = 256;

pub struct ViewSlot {
    generation: ViewGeneration,
    shown: Option<View>,
    /// Oldest first, each with the moment it was published.
    history: VecDeque<(ViewSnapshot, Instant)>,
}

/// The two views a click is judged on: the one it named and the one showing now.
#[derive(Debug, Default)]
pub struct ClickViews {
    named: Option<ViewSnapshot>,
    shown: Option<View>,
}

impl Default for ViewSlot {
    fn default() -> Self {
        Self {
            generation: ViewGeneration(rand::random()),
            shown: None,
            history: VecDeque::new(),
        }
    }
}

impl ViewSlot {
    pub fn open(&mut self, view: View) {
        *self = Self::default();
        self.update(view);
    }

    pub fn update(&mut self, view: View) {
        self.shown = Some(view);
    }

    pub(super) fn snapshot_at(&mut self, now: Instant, refresh: bool) -> Option<ViewSnapshot> {
        let view = self.shown.as_ref()?;
        let latest = self.history.back().map(|(snapshot, _)| snapshot);
        if !refresh && latest.is_some_and(|current| &current.view == view) {
            return None;
        }
        let snapshot = ViewSnapshot {
            generation: self.generation,
            version: latest.map_or(1, |current| {
                current
                    .version
                    .checked_add(1)
                    .expect("view version exhausted")
            }),
            view: view.clone(),
        };
        self.history.push_back((snapshot.clone(), now));
        while self.history.len() > KEEP_MAX
            || self
                .history
                .get(1)
                .is_some_and(|(_, next)| now.saturating_duration_since(*next) > KEEP)
        {
            self.history.pop_front();
        }
        Some(snapshot)
    }

    pub fn publish(&mut self, streams: &mut Streams) {
        let refresh = self
            .shown
            .as_ref()
            .is_some_and(|view| !streams.has_view(view));
        if let Some(snapshot) = self.snapshot_at(Instant::now(), refresh) {
            streams.view(snapshot);
        }
    }

    pub(super) fn named(&self, reference: ViewRef) -> Option<&ViewSnapshot> {
        self.history
            .iter()
            .rev()
            .map(|(snapshot, _)| snapshot)
            .find(|snapshot| {
                snapshot.generation == reference.generation && snapshot.version == reference.version
            })
    }

    pub fn for_click(&self, click: &UiClick) -> ClickViews {
        ClickViews {
            named: click
                .view
                .and_then(|reference| self.named(reference))
                .cloned(),
            shown: self.shown.clone(),
        }
    }
}

impl ClickViews {
    pub(super) fn named(&self) -> Option<&ViewSnapshot> {
        self.named.as_ref()
    }

    pub(super) fn shown(&self) -> Option<&View> {
        self.shown.as_ref()
    }
}

/// The control a window shows for `command`.
pub(super) fn control<'a>(view: &'a View, command: &str) -> Option<&'a Button> {
    let buttons = match view {
        View::Main(view) => &view.buttons,
        View::Hardware(view) => &view.buttons,
    };
    buttons.iter().find(|button| button.action == command)
}
