use std::collections::{BTreeMap, HashMap, VecDeque};

use support_wire::{
    action::{ActionRecord, ActionState},
    console::ConsoleOutput,
    exec::ExecState,
    filter::{StreamFilter, HOLD_MAX},
    ids::ExecId,
    limits,
    messages::AppToRelay,
    session::{MonitorSample, RelayCursors},
    text::StreamText,
    view::{View, ViewRef, ViewSnapshot},
};

pub(super) struct ExecutionTable {
    entries: HashMap<ExecId, Execution>,
    acknowledged: BTreeMap<u64, ExecId>,
    next: u64,
    capacity: usize,
}

struct Execution {
    order: u64,
    state: ExecState,
}

impl ExecutionTable {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            acknowledged: BTreeMap::new(),
            next: 0,
            capacity,
        }
    }

    pub(super) fn state(&self, id: ExecId) -> ExecState {
        self.entries
            .get(&id)
            .map_or(ExecState::Unknown, |entry| entry.state.clone())
    }

    pub(super) fn accept(&mut self, id: ExecId) -> Result<(), ExecState> {
        if let Some(entry) = self.entries.get(&id) {
            return Err(entry.state.clone());
        }
        if self.entries.len() == self.capacity {
            let Some((_, oldest)) = self.acknowledged.pop_first() else {
                return Err(ExecState::table_full());
            };
            self.entries.remove(&oldest);
        }
        self.entries.insert(
            id,
            Execution {
                order: self.next,
                state: ExecState::Received,
            },
        );
        self.next += 1;
        Ok(())
    }

    pub(super) fn set(&mut self, id: ExecId, state: ExecState) {
        if let Some(entry) = self
            .entries
            .get_mut(&id)
            .filter(|entry| !entry.state.is_final())
        {
            entry.state = state;
        }
    }

    pub(super) fn acknowledge(&mut self, id: ExecId) {
        if let Some(entry) = self.entries.get(&id).filter(|entry| entry.state.is_final()) {
            self.acknowledged.insert(entry.order, id);
        }
    }
}

/// State supplied by the app's stream producers, retained across link replacement.
#[derive(Default)]
pub struct Streams {
    views: BTreeMap<&'static str, ViewSnapshot>,
    friend_clicks: VecDeque<ActionRecord>,
    console_access: ConsoleAccess,
    monitor: VecDeque<MonitorSample>,
    console: VecDeque<ConsoleOutput>,
    filter: StreamFilter,
    console_end: u64,
    console_ack: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConsoleAccess {
    #[default]
    Unavailable,
    Closed,
    Open,
}

#[cfg(windows)]
pub(super) struct PcMonitor(std::sync::Arc<std::sync::atomic::AtomicBool>);

#[cfg(windows)]
pub(super) type SamplePc = fn(&mut dyn FnMut(MonitorSample), &std::sync::atomic::AtomicBool);

#[cfg(windows)]
impl PcMonitor {
    pub(super) fn start(
        streams: std::sync::Arc<std::sync::Mutex<Streams>>,
        read: SamplePc,
    ) -> std::io::Result<Self> {
        use std::sync::atomic::Ordering;
        use windows_sys::Win32::System::Threading::{
            GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN,
        };

        let lease = Self(Default::default());
        let cancel = lease.0.clone();
        std::thread::Builder::new()
            .name("support monitor".into())
            .spawn(move || {
                // SAFETY: this changes only the current thread's priority.
                unsafe { SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) };
                read(
                    &mut |sample| {
                        let mut streams = streams.lock().unwrap();
                        if !cancel.load(Ordering::Acquire) {
                            streams.monitor(sample);
                        }
                    },
                    &cancel,
                );
            })?;
        Ok(lease)
    }
}

#[cfg(windows)]
impl Drop for PcMonitor {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}

impl Streams {
    pub fn console_access(&self) -> ConsoleAccess {
        self.console_access
    }

    #[cfg(windows)]
    pub(super) fn set_console_access(&mut self, access: ConsoleAccess) {
        self.console_access = access;
    }

    pub fn friend_click(&mut self, command: &str) {
        let mut record = super::command_record(
            ExecId(rand::random()),
            support_wire::action::Actor::Friend,
            support_wire::action::ActionKind::Ui,
            command.into(),
        );
        record.exec_id = None;
        let now = super::now_ms();
        record.started_ms = Some(now);
        record.ended_ms = Some(now);
        record.state = ActionState::Done;
        self.friend_clicks.push_back(record);
    }

    pub(super) fn take_friend_clicks(&mut self) -> VecDeque<ActionRecord> {
        std::mem::take(&mut self.friend_clicks)
    }

    pub fn view(&mut self, snapshot: ViewSnapshot) {
        self.views.insert(view_window(&snapshot.view), snapshot);
    }

    pub(super) fn has_view(&self, view: &View) -> bool {
        self.views.contains_key(view_window(view))
    }

    pub(super) fn refresh_views(&mut self) {
        self.views.clear();
    }

    pub fn monitor(&mut self, sample: MonitorSample) {
        let cutoff = sample
            .at_ms
            .saturating_sub(limits::MONITOR_HISTORY_SECONDS * 1000);
        while self
            .monitor
            .front()
            .is_some_and(|first| first.at_ms <= cutoff)
            || self.monitor.len() >= limits::MONITOR_HISTORY_SECONDS as usize
        {
            self.monitor.pop_front();
        }
        self.monitor.push_back(sample);
    }

    /// Consume a small read only when there is room for every byte after filtering.
    pub fn console_bytes(&mut self, bytes: &[u8]) -> bool {
        let reserved = HOLD_MAX + 3 * bytes.len().min(limits::CONSOLE_OUTPUT_FRAME);
        if bytes.len() > 4096
            || self.console_end - self.console_ack + reserved as u64
                > limits::CONSOLE_UNACKED as u64
        {
            return false;
        }
        let text = self.filter.push(bytes);
        self.emit_console(&text);
        true
    }

    pub fn finish_console(&mut self) {
        let text = self.filter.finish();
        self.emit_console(&text);
    }

    pub fn held_console_chars(&self) -> usize {
        self.filter.held_chars()
    }

    fn emit_console(&mut self, mut text: &str) {
        while !text.is_empty() {
            let mut end = text.len().min(limits::CONSOLE_OUTPUT_FRAME);
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            let (piece, rest) = text.split_at(end);
            let raw = serde::de::value::StrDeserializer::<serde::de::value::Error>::new(piece);
            let data: StreamText =
                serde::Deserialize::deserialize(raw).expect("filtered console text");
            self.console.push_back(ConsoleOutput {
                offset: self.console_end,
                data,
            });
            self.console_end += self.console.back().expect("just appended").data.len() as u64;
            text = rest;
        }
    }

    pub(super) fn acknowledge_console(&mut self, offset: u64) -> bool {
        if offset < self.console_ack || offset > self.console_end {
            return false;
        }
        if offset != self.console_ack
            && !self
                .console
                .iter()
                .any(|chunk| chunk.offset + chunk.data.len() as u64 == offset)
        {
            return false;
        }
        self.console_ack = offset;
        while self
            .console
            .front()
            .is_some_and(|chunk| chunk.offset < offset)
        {
            self.console.pop_front();
        }
        true
    }

    pub(super) fn after(
        &self,
        cursors: &RelayCursors,
        console_sent: u64,
        sent_views: &mut BTreeMap<&'static str, ViewRef>,
    ) -> Vec<AppToRelay> {
        let mut messages = Vec::new();
        if let Some(chunk) = self
            .console
            .iter()
            .find(|chunk| chunk.offset == console_sent)
        {
            messages.push(AppToRelay::ConsoleOutput(chunk.clone()));
        }
        for (window, snapshot) in &self.views {
            let reference = ViewRef {
                generation: snapshot.generation,
                version: snapshot.version,
            };
            if sent_views.get(window) != Some(&reference) {
                messages.push(AppToRelay::ViewSnapshot(snapshot.clone()));
                sent_views.insert(window, reference);
            }
        }
        messages.extend(
            self.monitor
                .iter()
                .filter(|sample| cursors.monitor_ms.is_none_or(|ms| sample.at_ms > ms))
                .take(limits::MONITOR_SLOT_SAMPLES)
                .cloned()
                .map(AppToRelay::MonitorSample),
        );
        messages
    }
}

fn view_window(view: &View) -> &'static str {
    match view {
        View::Main(_) => "main",
        View::Hardware(_) => "hardware",
    }
}

pub(super) fn activity(record: &ActionRecord) -> String {
    let description = record.error.as_ref().or_else(|| {
        record
            .outcome
            .as_ref()
            .filter(|_| record.state != ActionState::Done)
    });
    if let Some(description) = description {
        support_wire::filter::withhold(&format!("{}: {description}", record.command))
    } else {
        format!("{}: {:?}", record.command, record.state)
    }
}
