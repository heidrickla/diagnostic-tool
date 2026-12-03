//! The support socket owns relay messages, journal rows and filtered stream offsets.
use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use support_wire::{
    action::{ActionKind, ActionRecord, ActionState, Actor, ArgValue},
    console::{
        ConsoleInput, ConsoleResize, ConsoleState, ConsoleStatus, ConsoleWritten, InputSkipped,
    },
    exec::ExecState,
    filter::StreamFilter,
    ids::{ActionId, ExecId},
    limits,
    messages::AppToRelay,
    request::AppScriptRun,
    session::{AppInvoke, ConsoleSignal, Signal},
    text::Filtered,
};
use tokio::time::{sleep, timeout};

use super::{
    expired, now_ms, refused, run_clock_ms, CommandEffect, ConsoleAccess, Event, LinkError,
    LiveLink, LocalSession, PendingRecord, RunAuthorization, SessionState, SCRIPT_EXPIRED,
};
use crate::console::{Event as HelperEvent, Request, RunPermit, ScriptBlock, Session};
use crate::support_client::Deadline;

const SCRIPT_QUEUE: usize = 16;

struct ScriptWork {
    block: ScriptBlock,
    record: ActionRecord,
}

struct ActiveScript {
    authorization: RunAuthorization,
    _permit: RunPermit,
}

const REVOCATION_UNCONFIRMED: &str =
    "the helper closed before it confirmed whether the script started";

struct Revocation {
    answer: ExecState,
    outcome: Option<(ActionRecord, ExecState)>,
}

enum InputUpdate {
    Written(ConsoleWritten),
    Skipped(InputSkipped),
}

impl InputUpdate {
    fn message(&self) -> AppToRelay {
        match self {
            Self::Written(written) => AppToRelay::ConsoleWritten(written.clone()),
            Self::Skipped(skipped) => AppToRelay::InputSkipped(skipped.clone()),
        }
    }
}

pub(super) struct Console {
    session: Session,
    state: Option<ConsoleState>,
    pending: BTreeMap<ExecId, ActionRecord>,
    updates: VecDeque<InputUpdate>,
    running: Option<ActionRecord>,
    error_tail: String,
    error_filter: StreamFilter,
    stopped_processes: Option<u32>,
    scripts: VecDeque<ScriptWork>,
    /// The run handed to the helper, from delivery until its final state.
    script: Option<ActiveScript>,
    revoking: BTreeMap<ExecId, Revocation>,
    script_cancelled: bool,
}

impl Console {
    pub(super) fn launch() -> Self {
        Self::with_session(Session::launch())
    }

    pub(super) fn with_session(session: Session) -> Self {
        Self {
            session,
            state: None,
            pending: BTreeMap::new(),
            updates: VecDeque::new(),
            running: None,
            error_tail: String::new(),
            error_filter: StreamFilter::new(),
            stopped_processes: None,
            scripts: VecDeque::new(),
            script: None,
            revoking: BTreeMap::new(),
            script_cancelled: false,
        }
    }

    /// The helper link authenticated for this session is up and its console is open.
    fn open(&self) -> bool {
        self.ready()
            && self
                .state
                .as_ref()
                .is_some_and(|state| state.status == ConsoleStatus::Open)
    }

    fn script_refusal(&self, run: &RunAuthorization) -> Option<&'static str> {
        let state = self.state.as_ref();
        if !self.open() {
            Some("the administrator console is not open")
        } else if state.and_then(|state| state.console_id) != Some(run.console.id) {
            Some("the script's console was replaced")
        } else if state.map(|state| state.epoch) != Some(run.console.epoch) {
            Some("the script's console epoch changed")
        } else {
            None
        }
    }

    fn revoke_scripts(&mut self, answer: &ExecState, matches: &impl Fn(&RunAuthorization) -> bool) {
        if let Some(active) = &self.script {
            let id = active.authorization.exec_id;
            if self.pending.contains_key(&id) && matches(&active.authorization) {
                self.revoke(id, answer.clone());
            }
        }
        for _ in 0..self.scripts.len() {
            let work = self.scripts.pop_front().expect("queued script");
            if matches(&work.block.authorization) {
                self.revoke_unsent(work.record, answer.clone());
            } else {
                self.scripts.push_back(work);
            }
        }
    }

    fn revoke_unsent(&mut self, record: ActionRecord, answer: ExecState) {
        let id = record.exec_id.expect("script has an execution id");
        self.pending.insert(id, record);
        self.revoke(id, answer);
    }

    fn revoke(&mut self, id: ExecId, answer: ExecState) {
        self.revoking.entry(id).or_insert_with(|| {
            if !self.session.request(Request::RevokeRun(id)) {
                self.session.stop();
            }
            Revocation {
                answer,
                outcome: None,
            }
        });
    }

    pub(super) fn queue_script(
        &mut self,
        run: AppScriptRun,
        authorization: RunAuthorization,
        record: &ActionRecord,
    ) -> ExecState {
        if let Some(reason) = self.script_refusal(&authorization) {
            return refused(reason);
        }
        if self.scripts.len() >= SCRIPT_QUEUE {
            return refused("the script queue is full");
        }
        self.scripts.push_back(ScriptWork {
            block: ScriptBlock {
                authorization,
                body: run.body.to_string(),
                params: run
                    .params
                    .iter()
                    .map(|(name, value)| (name.clone(), value.to_string()))
                    .collect(),
            },
            record: record.clone(),
        });
        ExecState::Received
    }

    fn script_id(&self) -> Option<ExecId> {
        self.script
            .as_ref()
            .map(|active| active.authorization.exec_id)
    }

    fn stop(&self) {
        self.session.stop();
    }

    fn start_script(&mut self, id: ExecId) -> Option<ActionRecord> {
        if self.script_id() != Some(id) {
            return None;
        }
        let mut record = self.pending.remove(&id)?;
        record.state = ActionState::Running;
        record.started_ms = Some(now_ms());
        Some(record)
    }

    fn ready(&self) -> bool {
        !self.session.is_finished()
            && self
                .state
                .as_ref()
                .is_some_and(|state| !matches!(state.status, ConsoleStatus::Unavailable { .. }))
    }

    fn submit(&mut self, id: ExecId, request: Request, record: &ActionRecord) -> ExecState {
        if !self.ready() {
            return refused("administrator console unavailable");
        }
        if !self.session.request(request) {
            return refused("administrator console request queue full");
        }
        self.pending.insert(id, record.clone());
        ExecState::Received
    }

    pub(super) fn signal(&mut self, signal: ConsoleSignal, record: &ActionRecord) -> ExecState {
        self.submit(signal.exec_id, Request::Interrupt(signal), record)
    }

    pub(super) fn input(&mut self, input: ConsoleInput) {
        if self.ready() && !self.session.request(Request::Input(input)) {
            // Continuing would leave an unaccounted gap in the input stream.
            self.stop();
        }
    }

    pub(super) fn resize(&self, resize: ConsoleResize) {
        if self.ready() {
            let _ = self.session.request(Request::Resize(resize));
        }
    }

    fn keep_error_tail(&mut self, text: &str) {
        self.error_tail.push_str(text);
        let excess = self
            .error_tail
            .len()
            .saturating_sub(limits::ACTION_ERROR_MAX);
        let boundary = self.error_tail.ceil_char_boundary(excess);
        self.error_tail.drain(..boundary);
    }

    fn finish_line(&mut self, id: ActionId, failure: Option<&str>) -> Option<ActionRecord> {
        if self.running.as_ref()?.action_id != id {
            return None;
        }
        let mut record = self.running.take()?;
        record.ended_ms = Some(now_ms());
        if let Some(failure) = failure {
            let tail = self.error_filter.finish();
            self.keep_error_tail(tail.as_str());
            record.state = ActionState::Failed;
            record.set_outcome(failure);
            if self.error_tail.is_empty() {
                record.set_error(failure);
            } else {
                record.set_error(&self.error_tail);
            }
        } else {
            record.state = ActionState::Done;
        }
        self.error_filter = StreamFilter::new();
        self.error_tail.clear();
        Some(record)
    }

    fn lost(&mut self) {
        let epoch = self.state.as_ref().map_or(0, |state| state.epoch);
        if self
            .state
            .as_ref()
            .is_some_and(|state| matches!(state.status, ConsoleStatus::Unavailable { .. }))
        {
            return;
        }
        self.state = Some(ConsoleState {
            console_id: None,
            epoch,
            running_action_id: None,
            status: ConsoleStatus::Unavailable {
                reason: "Console unavailable: helper link closed".into(),
            },
            held_back: 0,
        });
    }
}

impl SessionState {
    pub(super) fn revoke_scripts(
        &mut self,
        answer: ExecState,
        matches: impl Fn(&RunAuthorization) -> bool,
    ) {
        if let Some(console) = &mut self.console {
            console.revoke_scripts(&answer, &matches);
        }
        for _ in 0..self.deferred.len() {
            let command = self.deferred.pop_front().expect("deferred command");
            if matches!(&command.effect, CommandEffect::Script(_, run) if matches(run)) {
                self.submit(command.record, |state, record| {
                    let Some(console) = &mut state.console else {
                        return answer.clone();
                    };
                    console.revoke_unsent(record.clone(), answer.clone());
                    ExecState::Received
                });
            } else {
                self.deferred.push_back(command);
            }
        }
    }

    pub(super) fn open_console(
        &mut self,
        invoke: AppInvoke,
        deadline: Deadline,
        record: &ActionRecord,
    ) -> ExecState {
        if !invoke.args.is_empty() || invoke.view.is_some() {
            return refused("console open takes no arguments");
        }
        self.open_console_request(invoke.exec_id, deadline, record)
    }

    pub(super) fn open_console_control(
        &mut self,
        id: ExecId,
        deadline: Deadline,
        record: &ActionRecord,
    ) -> ExecState {
        if !self
            .console
            .as_ref()
            .and_then(|console| console.state.as_ref())
            .is_some_and(|state| matches!(state.status, ConsoleStatus::Closed { .. }))
        {
            return refused("the administrator console cannot be opened now");
        }
        self.open_console_request(id, deadline, record)
    }

    fn open_console_request(
        &mut self,
        id: ExecId,
        deadline: Deadline,
        record: &ActionRecord,
    ) -> ExecState {
        self.console.as_mut().map_or_else(
            || refused("administrator console unavailable"),
            |console| console.submit(id, Request::Open(id, deadline), record),
        )
    }

    /// Hands the next queued run to the helper after checking again, immediately before,
    /// that the session is live and unchanged and its helper link is still the one open.
    pub(super) fn deliver_script(&mut self, live: bool) {
        if !live {
            self.revoke_scripts(refused("the session is no longer live"), |_| true);
            return;
        }
        let now = run_clock_ms();
        self.revoke_scripts(expired(SCRIPT_EXPIRED), |run| now >= run.deadline_ms);
        let Some(work) = self
            .console
            .as_mut()
            .filter(|console| console.script.is_none())
            .and_then(|console| console.scripts.pop_front())
        else {
            return;
        };
        let console = self.console.as_ref().expect("the run has a console");
        let authorization = work.block.authorization;
        let refusal = self
            .binding_refusal(&authorization)
            .or_else(|| console.script_refusal(&authorization));
        if let Some(reason) = refusal {
            self.console
                .as_mut()
                .expect("the run has a console")
                .revoke_unsent(work.record, refused(reason));
            return;
        }
        let console = self.console.as_mut().expect("an open console");
        let Ok(permit) = RunPermit::new(&authorization) else {
            self.finish(
                work.record,
                refused("the script authorization could not be created"),
            );
            return;
        };
        match console.submit(
            authorization.exec_id,
            Request::Run(work.block, permit.id()),
            &work.record,
        ) {
            ExecState::Received => {
                console.script = Some(ActiveScript {
                    authorization,
                    _permit: permit,
                })
            }
            answer => self.finish(work.record, answer),
        }
    }

    /// Cancels a queued run, or interrupts the delivered run once its line is running.
    pub(super) fn cancel_script(
        &mut self,
        target: ExecId,
        record: &ActionRecord,
    ) -> Option<ExecState> {
        let console = self.console.as_mut()?;
        if let Some(index) = console
            .scripts
            .iter()
            .position(|work| work.block.authorization.exec_id == target)
        {
            let work = console.scripts.remove(index).expect("queued run");
            self.finish(work.record, ExecState::Cancelled);
            return Some(ExecState::Done);
        }
        if console.script_id() != Some(target) {
            return None;
        }
        if console.pending.contains_key(&target) {
            return Some(refused("the script has not started yet"));
        }
        let signal = ConsoleSignal {
            exec_id: record.exec_id.expect("a cancel has an execution id"),
            target_action_id: ActionId(target.0),
            epoch: console.state.as_ref().map_or(0, |state| state.epoch),
            signal: Signal::Interrupt,
        };
        let answer = console.signal(signal, record);
        console.script_cancelled = answer == ExecState::Received;
        Some(answer)
    }

    pub(super) fn stop_console(&mut self) {
        if let Some(console) = &mut self.console {
            console.revoke_scripts(&refused("the session is no longer live"), &|_| true);
            console.stop();
        }
    }

    pub(super) async fn finish_console(&mut self, local: &LocalSession, events: &impl Fn(Event)) {
        let Some(mut console) = self.console.take() else {
            return;
        };
        let was_available = console
            .state
            .as_ref()
            .is_some_and(|state| !matches!(state.status, ConsoleStatus::Unavailable { .. }));
        let _ = timeout(Duration::from_secs(3), async {
            loop {
                if self.drain_console(&mut console, local) {
                    return;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        self.console_lost(&mut console, local);
        self.flush_records(false, events);
        if let Some(count) = console.stopped_processes {
            events(Event::Activity(format!(
                "Administrator console stopped with {count} active processes"
            )));
        } else if was_available {
            events(Event::Activity(
                "The administrator console's final process count was unavailable".into(),
            ));
        }
    }

    pub(super) fn collect_console(&mut self, local: &LocalSession) {
        if let Some(mut console) = self.console.take() {
            if self.drain_console(&mut console, local) {
                self.console_lost(&mut console, local);
            }
            self.console = Some(console);
        }
        if let Some(state) = self
            .console
            .as_ref()
            .and_then(|console| console.state.clone())
        {
            self.revoke_scripts(refused("the script's console was replaced"), |run| {
                state.console_id != Some(run.console.id)
            });
            self.revoke_scripts(refused("the script's console epoch changed"), |run| {
                state.console_id == Some(run.console.id) && state.epoch != run.console.epoch
            });
        }
    }

    fn queue_console_line(&mut self, mut record: ActionRecord, console: &mut Console) {
        if !self.journal.lock().unwrap().has_room() {
            // Keep the line for the local report and prevent further unjournaled work.
            console.stop();
        }
        // Only a script's line carries an execution id; its final row answers the run.
        if let Some(id) = record.exec_id.filter(|_| record.state.is_final()) {
            if std::mem::take(&mut console.script_cancelled) && record.state != ActionState::Done {
                record.state = ActionState::Cancelled;
            }
            let state = line_answer(&record);
            self.finish_helper_run(console, id, record, state);
            return;
        }
        self.pending_records.push_back(PendingRecord {
            record,
            answer: None,
        });
    }

    fn finish_helper_run(
        &mut self,
        console: &mut Console,
        id: ExecId,
        record: ActionRecord,
        state: ExecState,
    ) {
        if let Some(revocation) = console.revoking.get_mut(&id) {
            revocation.outcome = Some((record, state));
            return;
        }
        if console.script_id() == Some(id) {
            console.script = None;
        }
        self.finish(record, state);
    }

    fn drain_console(&mut self, console: &mut Console, local: &LocalSession) -> bool {
        for _ in 0..128 {
            let finished = console.session.is_finished();
            let Some(event) = console.session.next_event() else {
                return finished || console.stopped_processes.is_some();
            };
            match event {
                HelperEvent::State(mut state) => {
                    let access = match state.status {
                        ConsoleStatus::Open => ConsoleAccess::Open,
                        ConsoleStatus::Closed { .. } => ConsoleAccess::Closed,
                        ConsoleStatus::Unavailable { .. } => ConsoleAccess::Unavailable,
                    };
                    let mut streams = local.streams.lock().unwrap();
                    streams.set_console_access(access);
                    if access != ConsoleAccess::Open {
                        streams.finish_console();
                    }
                    if matches!(state.status, ConsoleStatus::Unavailable { .. }) {
                        state.epoch = console.state.as_ref().map_or(0, |state| state.epoch);
                        state.console_id = None;
                    }
                    console.state = Some(state);
                }
                HelperEvent::Output(bytes) => {
                    let mut streams = local.streams.lock().unwrap();
                    if !bytes.chunks(4096).all(|chunk| streams.console_bytes(chunk)) {
                        console.stop();
                    }
                    if console.running.is_some() {
                        let text = console.error_filter.push(&bytes);
                        console.keep_error_tail(text.as_str());
                    }
                }
                HelperEvent::Written(written) => {
                    console.updates.push_back(InputUpdate::Written(written));
                }
                HelperEvent::Skipped(skipped) => {
                    console.updates.push_back(InputUpdate::Skipped(skipped));
                }
                HelperEvent::LineStarted { action_id, text } => {
                    let record = ActionRecord {
                        action_id,
                        exec_id: None,
                        actor: Actor::App,
                        kind: ActionKind::Console,
                        command: "console.line".into(),
                        args: [(
                            "text",
                            ArgValue::Text {
                                value: Filtered::cut(
                                    text.as_deref().unwrap_or("command (text not known)"),
                                    limits::TOOLKIT_RESULT_MAX,
                                ),
                            },
                        )]
                        .into_iter()
                        .collect(),
                        started_ms: Some(now_ms()),
                        ended_ms: None,
                        state: ActionState::Running,
                        outcome: None,
                        error: None,
                        progress: None,
                    };
                    self.queue_console_line(record.clone(), console);
                    console.running = Some(record);
                }
                HelperEvent::ScriptStarted { exec_id } => {
                    if let Some(record) = console.start_script(exec_id) {
                        self.set_state(exec_id, ExecState::Running);
                        self.queue_console_line(record.clone(), console);
                        console.running = Some(record);
                    }
                }
                HelperEvent::RunRevoked { exec_id, started } => {
                    if let Some(revocation) = console.revoking.remove(&exec_id) {
                        if started {
                            if let Some((record, state)) = revocation.outcome {
                                self.finish_helper_run(console, exec_id, record, state);
                            }
                        } else {
                            let record = console
                                .pending
                                .remove(&exec_id)
                                .or_else(|| revocation.outcome.map(|(record, _)| record));
                            if let Some(record) = record {
                                self.finish_helper_run(console, exec_id, record, revocation.answer);
                            }
                        }
                    }
                }
                HelperEvent::LineFinished { action_id, failure } => {
                    if let Some(record) = console.finish_line(action_id, failure.as_deref()) {
                        self.queue_console_line(record, console);
                    }
                }
                HelperEvent::Reply { exec_id, state } => {
                    if let Some(record) = console.pending.remove(&exec_id) {
                        self.finish_helper_run(console, exec_id, record, state);
                    }
                }
                HelperEvent::Teardown { .. } => {}
                HelperEvent::Stopped { active_processes } => {
                    console.stopped_processes = Some(active_processes)
                }
            }
        }
        false
    }

    fn console_lost(&mut self, console: &mut Console, local: &LocalSession) {
        {
            let mut streams = local.streams.lock().unwrap();
            streams.set_console_access(ConsoleAccess::Unavailable);
            streams.finish_console();
        }
        console.lost();
        console.script = None;
        let mut pending = std::mem::take(&mut console.pending);
        // A revocation the helper never answered ends here: a result the run already gave
        // stands, and otherwise nobody can say whether it started.
        for (id, revocation) in std::mem::take(&mut console.revoking) {
            let record = pending.remove(&id);
            match (revocation.outcome, record) {
                (Some((record, state)), _) => self.finish(record, state),
                (None, Some(record)) => self.finish(
                    record,
                    ExecState::Failed {
                        reason: REVOCATION_UNCONFIRMED.into(),
                    },
                ),
                (None, None) => {}
            }
        }
        let queued = std::mem::take(&mut console.scripts).into_iter();
        for record in queued.map(|work| work.record).chain(pending.into_values()) {
            self.finish(
                record,
                ExecState::Failed {
                    reason: "helper link closed".into(),
                },
            );
        }
        if let Some(id) = console.running.as_ref().map(|record| record.action_id) {
            if let Some(record) = console.finish_line(id, Some("helper link closed")) {
                self.queue_console_line(record, console);
            }
        }
    }
}

fn line_answer(record: &ActionRecord) -> ExecState {
    match record.state {
        ActionState::Done => ExecState::Done,
        ActionState::Cancelled => ExecState::Cancelled,
        _ => ExecState::Failed {
            reason: record
                .outcome
                .clone()
                .unwrap_or_else(|| "the script failed".into()),
        },
    }
}

impl LiveLink<'_> {
    pub(super) async fn send_console(
        &mut self,
        console: &mut Console,
        local: &LocalSession,
    ) -> Result<(), LinkError> {
        while let Some(message) = console.updates.front() {
            self.writer.send(message.message()).await?;
            console.updates.pop_front();
        }
        if let Some(mut state) = console.state.clone() {
            state.held_back = local.streams.lock().unwrap().held_console_chars() as u32;
            if self.sent_console_state.as_ref() != Some(&state) {
                self.writer
                    .send(AppToRelay::ConsoleState(state.clone()))
                    .await?;
                self.sent_console_state = Some(state);
            }
        }
        Ok(())
    }
}
