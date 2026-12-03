//! What the adapter knows of the relay, built only from the frames the relay sent it, and the
//! frames its commands become. Nothing here touches the socket: the link feeds frames in and
//! sends the frames that come out.
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use support_wire::{
    action::{ActionRecord, LogEntry, LogRow},
    console::{ConsoleState, ConsoleStatus, ConsoleType},
    envelope::{self, Channel, Envelope, WIRE_VERSION},
    exec::{resend, ExecState, Resend},
    ids::{ActionId, ExecId, Fingerprint, SessionId},
    limits,
    messages::{CatchupAck, CatchupPage, Link, OperatorToRelay, RelayToOperator, Scoped, Stream},
    request::{ReplyOutcome, Request, RequestOp, Script, ScriptConsole, ScriptRun},
    session::{
        ClientActor, ConsoleSignal, DashboardCursors, Invoke, KeepAwake, OperatorHello,
        SessionSummary, Signal, State, Subscribe,
    },
    text::Filtered,
    view::{View, ViewRef, ViewSnapshot, ViewWindow},
};

/// The client name the hello carries, for the relay's log.
pub const CLIENT: &str = concat!("operator_mcp ", env!("CARGO_PKG_VERSION"));
/// The relay's own cap on a session's log.
const LOG_KEPT: usize = 50_000;
/// Commands the adapter can keep waiting for a final answer.
const PENDING_KEPT: usize = 1024;
const ANSWERS_KEPT: usize = 10_000;
const READ_VIEWS_KEPT: usize = 64;

/// A replicated window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Window {
    Main,
    Hardware,
}

impl Window {
    pub fn parse(text: &str) -> Option<Window> {
        match text {
            "main" => Some(Window::Main),
            "hardware" => Some(Window::Hardware),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Window::Main => "main",
            Window::Hardware => "hardware",
        }
    }

    fn of(view: &View) -> Window {
        match view {
            View::Main(_) => Window::Main,
            View::Hardware(_) => Window::Hardware,
        }
    }

    fn for_control(command: &str) -> Option<Window> {
        let (window, _) = command.strip_prefix("ui.")?.split_once('.')?;
        Self::parse(window)
    }
}

/// Console output the adapter holds: the bytes from `start` on, at most the relay's scrollback.
#[derive(Default)]
struct Output {
    start: u64,
    text: String,
    earlier_not_shown: u64,
}

impl Output {
    fn end(&self) -> u64 {
        self.start + self.text.len() as u64
    }

    /// Adds `data` at `offset`. Bytes already held are dropped; a jump forward starts afresh.
    fn add(&mut self, offset: u64, data: &str) {
        let end = self.end();
        if offset > end || (self.text.is_empty() && offset != self.start) {
            self.earlier_not_shown += offset.saturating_sub(end);
            self.start = offset;
            self.text.clear();
            self.text.push_str(data);
        } else if offset + data.len() as u64 > end {
            let skip = (end - offset) as usize;
            if let Some(rest) = data.get(skip..) {
                self.text.push_str(rest);
            }
        }
        let over = self.text.len().saturating_sub(limits::CONSOLE_SCROLLBACK);
        if over > 0 {
            let cut = self.text.ceil_char_boundary(over);
            self.text.drain(..cut);
            self.start += cut as u64;
            self.earlier_not_shown += cut as u64;
        }
    }
}

/// Console output from an offset, as `console_read` answers.
#[derive(Debug, Serialize)]
pub struct ConsoleRead {
    pub from: u64,
    pub next_offset: u64,
    /// Bytes asked for before `from` that the adapter no longer holds.
    pub earlier_not_shown: u64,
    pub text: String,
}

/// One session the adapter follows on the current link.
#[derive(Default)]
struct Followed {
    /// The relay answered this link's subscribe.
    ready: bool,
    heads: DashboardCursors,
    log: Vec<LogEntry>,
    main: Option<ViewSnapshot>,
    hardware: Option<ViewSnapshot>,
    read_views: [VecDeque<ViewRef>; 2],
    console: Option<ConsoleState>,
    output: Output,
}

impl Followed {
    fn log_head(&self) -> u64 {
        self.log.last().map_or(0, |entry| entry.log_index)
    }

    /// Keeps entries after the newest held; the relay's catch-up may repeat one.
    fn add_entries(&mut self, entries: Vec<LogEntry>) {
        for entry in entries {
            if entry.log_index > self.log_head() {
                self.log.push(entry);
            }
        }
        let over = self.log.len().saturating_sub(LOG_KEPT);
        self.log.drain(..over);
    }
}

/// The relay's operator extension that acknowledges a retained reply; support-wire does not
/// carry it, since only dashboards and the agent send it.
#[derive(Serialize)]
#[serde(tag = "type", rename = "reply_ack")]
struct ReplyAck {
    session_id: SessionId,
    reply_id: ActionId,
}

/// The one field of a relay `exec_state` beyond support-wire's: the retained reply it carries.
#[derive(Deserialize)]
struct Retained {
    body: RetainedBody,
}

#[derive(Deserialize)]
struct RetainedBody {
    #[serde(default)]
    reply_id: Option<ActionId>,
}

fn encode(body: &OperatorToRelay) -> Result<String, String> {
    envelope::encode(body)
        .map(|frame| frame.as_str().to_owned())
        .map_err(|error| format!("frame refused before sending: {error}"))
}

fn fresh_exec_id() -> ExecId {
    ExecId(rand::random())
}

#[derive(Clone, Copy)]
pub(super) struct ScriptTarget {
    session: SessionId,
    machine: Fingerprint,
    console: ScriptConsole,
}

enum Command {
    Invoke(Invoke),
    KeepAwake(Scoped<KeepAwake>),
    ScriptRun(ScriptRun),
    Signal(Scoped<ConsoleSignal>),
}

impl Command {
    fn prepare(self, now: Instant) -> Result<Pending, String> {
        let (session, exec, policy, target, body) = match self {
            Self::Invoke(invoke) => (
                invoke.session_id,
                invoke.exec_id,
                resend(&invoke.command),
                Target::Session,
                OperatorToRelay::Invoke(invoke),
            ),
            Self::KeepAwake(awake) => (
                awake.session_id,
                awake.body.exec_id,
                Resend::Always,
                Target::Session,
                OperatorToRelay::KeepAwake(awake),
            ),
            Self::ScriptRun(run) => (
                run.session_id,
                run.exec_id,
                resend("script.run"),
                Target::Script {
                    machine: run.machine,
                    console: run.console,
                },
                OperatorToRelay::ScriptRun(run),
            ),
            Self::Signal(signal) => (
                signal.session_id,
                signal.body.exec_id,
                Resend::Never,
                Target::Line {
                    epoch: signal.body.epoch,
                    action: signal.body.target_action_id,
                },
                OperatorToRelay::ConsoleSignal(signal),
            ),
        };
        let delivery = match policy {
            Resend::Within(seconds) => Delivery::Until(now + Duration::from_secs(seconds)),
            Resend::Always => Delivery::Latest,
            Resend::Never => Delivery::Once,
        };
        Ok(Pending {
            session,
            exec,
            target,
            delivery,
            frame: encode(&body)?,
            sent_on_link: false,
        })
    }
}

enum Target {
    Session,
    Script {
        machine: Fingerprint,
        console: ScriptConsole,
    },
    Line {
        epoch: u64,
        action: ActionId,
    },
}

enum Delivery {
    Until(Instant),
    Latest,
    Once,
}

struct Pending {
    session: SessionId,
    exec: ExecId,
    target: Target,
    delivery: Delivery,
    frame: String,
    sent_on_link: bool,
}

impl Pending {
    fn deadline(&self) -> Option<Instant> {
        match self.delivery {
            Delivery::Until(deadline) if !self.sent_on_link => Some(deadline),
            _ => None,
        }
    }

    fn expired(&self, now: Instant) -> bool {
        self.deadline().is_some_and(|deadline| now >= deadline)
    }

    /// `None` waits for the replacement link's target state.
    fn check_target(
        &self,
        sessions: &BTreeMap<SessionId, SessionSummary>,
        followed: &BTreeMap<SessionId, Followed>,
    ) -> Option<Result<(), &'static str>> {
        let followed = followed.get(&self.session).filter(|state| state.ready)?;
        let Some(session) = sessions
            .get(&self.session)
            .filter(|s| !s.lifecycle.is_ended())
        else {
            return Some(Err("target session ended"));
        };
        match self.target {
            Target::Script {
                machine,
                console: run,
            } => {
                if session.machine != Some(machine) {
                    return Some(Err("script target machine changed"));
                }
                let console = followed.console.as_ref()?;
                Some(
                    if console.console_id == Some(run.id)
                        && console.epoch == run.epoch
                        && console.status == ConsoleStatus::Open
                    {
                        Ok(())
                    } else {
                        Err("script target console changed")
                    },
                )
            }
            Target::Line { epoch, action } => {
                let console = followed.console.as_ref()?;
                Some(
                    if console.epoch == epoch
                        && console.status == ConsoleStatus::Open
                        && console.running_action_id == Some(action)
                    {
                        Ok(())
                    } else {
                        Err("target line ended")
                    },
                )
            }
            Target::Session => Some(Ok(())),
        }
    }
}

fn delivery_expired(reason: &str) -> ExecState {
    ExecState::Expired {
        reason: format!("delivery unconfirmed: {reason}").as_str().into(),
    }
}

#[derive(Default)]
pub struct Mirror {
    state: Option<State>,
    sessions: BTreeMap<SessionId, SessionSummary>,
    followed: BTreeMap<SessionId, Followed>,
    answers: HashMap<ExecId, ExecState>,
    /// Executions a caller is waiting on, with how many callers: their answers outlive pruning
    /// until the last caller has read them or given up.
    awaited: HashMap<ExecId, usize>,
    pending: Vec<Pending>,
    replies: HashMap<u64, ReplyOutcome>,
    next_request: u64,
}

impl Mirror {
    pub fn new() -> Mirror {
        Mirror::default()
    }

    /// The hello every link opens with: actor `agent`, so the relay records the agent's commands
    /// as the agent's.
    pub fn hello() -> String {
        encode(&OperatorToRelay::Hello(OperatorHello {
            wire: WIRE_VERSION,
            actor: ClientActor::Agent,
            client: CLIENT.into(),
        }))
        .expect("the hello encodes")
    }

    pub(super) fn reset_link(&mut self) {
        for followed in self.followed.values_mut() {
            followed.ready = false;
            followed.console = None;
            followed.main = None;
            followed.hardware = None;
        }
        self.pending.retain_mut(|job| {
            if matches!(job.delivery, Delivery::Once) {
                self.answers
                    .insert(job.exec, delivery_expired("the command's link closed"));
                return false;
            }
            job.sent_on_link = false;
            true
        });
    }

    /// A new link subscribes from the held cursors before admitting any command.
    pub(super) fn resume(&mut self) -> Vec<String> {
        self.reset_link();
        self.followed
            .iter()
            .filter_map(|(session, followed)| {
                let end = followed.output.end();
                let cursors = DashboardCursors {
                    log_index: (!followed.log.is_empty()).then(|| followed.log_head()),
                    console_offset: (end > 0).then_some(end),
                    monitor_ms: None,
                };
                encode(&OperatorToRelay::Subscribe(Subscribe {
                    session_id: *session,
                    cursors,
                }))
                .ok()
            })
            .collect()
    }

    /// Takes in one frame the relay sent; returns the frames it calls for (pong, catch-up
    /// acknowledgements, retained-reply acknowledgements).
    pub fn apply(&mut self, text: &str) -> Result<Vec<String>, String> {
        let body = envelope::decode::<RelayToOperator>(Link::Operator, text)
            .map_err(|error| format!("unreadable relay frame: {error}"))?
            .body;
        let mut out = Vec::new();
        match body {
            RelayToOperator::State(state) => {
                self.sessions = state
                    .sessions
                    .iter()
                    .map(|session| (session.session_id, session.clone()))
                    .collect();
                self.state = Some(state);
            }
            RelayToOperator::SessionState(state) => {
                let id = state.session.session_id;
                let followed = self.followed.entry(id).or_default();
                followed.ready = true;
                followed.heads = state.heads;
                self.sessions.insert(id, state.session);
            }
            RelayToOperator::Lifecycle(event) => {
                if let Some(session) = self.sessions.get_mut(&event.session_id) {
                    session.lifecycle = event.lifecycle;
                }
            }
            RelayToOperator::Action(update) => self
                .followed
                .entry(update.session_id)
                .or_default()
                .add_entries(vec![update.entry]),
            RelayToOperator::ViewSnapshot(Scoped { session_id, body }) => {
                let followed = self.followed.entry(session_id).or_default();
                let slot = match Window::of(&body.view) {
                    Window::Main => &mut followed.main,
                    Window::Hardware => &mut followed.hardware,
                };
                if slot.as_ref().is_none_or(|held| {
                    held.generation != body.generation || held.version <= body.version
                }) {
                    *slot = Some(body);
                }
            }
            RelayToOperator::ViewInvalidated(Scoped { session_id, body }) => {
                if let Some(followed) = self.followed.get_mut(&session_id) {
                    let window = match body.window {
                        ViewWindow::Main => Window::Main,
                        ViewWindow::Hardware => Window::Hardware,
                    };
                    let slot = match window {
                        Window::Main => &mut followed.main,
                        Window::Hardware => &mut followed.hardware,
                    };
                    if slot
                        .as_ref()
                        .is_some_and(|held| held.generation == body.generation)
                    {
                        *slot = None;
                    }
                    followed.read_views[window as usize]
                        .retain(|reference| reference.generation != body.generation);
                }
            }
            RelayToOperator::ConsoleOutput(output) => self
                .followed
                .entry(output.session_id)
                .or_default()
                .output
                .add(output.offset, &output.data),
            RelayToOperator::ConsoleState(Scoped { session_id, body }) => {
                if let Some(followed) = self.followed.get_mut(&session_id).filter(|f| f.ready) {
                    followed.console = Some(body);
                }
            }
            RelayToOperator::ExecState(Scoped { session_id, body }) => {
                for answer in body.answers {
                    if answer.state.is_final() {
                        self.pending.retain(|job| job.exec != answer.exec_id);
                    }
                    self.answers.insert(answer.exec_id, answer.state);
                }
                self.prune_answers();
                let retained = serde_json::from_str::<Retained>(text)
                    .ok()
                    .and_then(|frame| frame.body.reply_id);
                if let Some(reply_id) = retained {
                    let ack = Envelope {
                        v: WIRE_VERSION,
                        ch: Channel::Control,
                        body: ReplyAck {
                            session_id,
                            reply_id,
                        },
                    };
                    out.push(serde_json::to_string(&ack).map_err(|error| error.to_string())?);
                }
            }
            RelayToOperator::CatchupPage(page) => {
                let (session_id, stream, through) = match page {
                    CatchupPage::Actions {
                        session_id,
                        to,
                        entries,
                        ..
                    } => {
                        self.followed
                            .entry(session_id)
                            .or_default()
                            .add_entries(entries);
                        (session_id, Stream::Actions, to)
                    }
                    CatchupPage::Console {
                        session_id,
                        from,
                        to,
                        data,
                        earlier_not_shown,
                    } => {
                        let output = &mut self.followed.entry(session_id).or_default().output;
                        output.add(from, &data);
                        output.earlier_not_shown = output.earlier_not_shown.max(earlier_not_shown);
                        (session_id, Stream::Console, to)
                    }
                };
                out.push(encode(&OperatorToRelay::CatchupAck(CatchupAck {
                    session_id,
                    stream,
                    through,
                }))?);
            }
            RelayToOperator::Reply(reply) => {
                self.replies.insert(reply.request_id, reply.outcome);
            }
            RelayToOperator::Ping(ping) => out.push(encode(&OperatorToRelay::Pong(ping))?),
            RelayToOperator::MonitorSample(_) | RelayToOperator::UnlockState(_) => {}
        }
        Ok(out)
    }

    /// The subscribe for `session`, the first time the adapter follows it.
    pub fn follow(&mut self, session: SessionId) -> Option<String> {
        if self.followed.contains_key(&session) {
            return None;
        }
        self.followed.insert(session, Followed::default());
        encode(&OperatorToRelay::Subscribe(Subscribe {
            session_id: session,
            cursors: DashboardCursors::default(),
        }))
        .ok()
    }

    /// Whether the relay answered this link's subscribe for `session`.
    pub fn ready(&self, session: SessionId) -> bool {
        self.followed.get(&session).is_some_and(|f| f.ready)
    }

    /// Whether the adapter holds the session's log and console output up to the heads the relay
    /// stated when it answered the subscribe.
    pub fn caught_up(&self, session: SessionId) -> bool {
        self.followed.get(&session).is_some_and(|f| {
            f.ready
                && f.log_head() >= f.heads.log_index.unwrap_or(0)
                && f.output.end() >= f.heads.console_offset.unwrap_or(0)
        })
    }

    /// A request to the relay itself, under the next request id.
    pub fn request(&mut self, op: RequestOp) -> Result<(u64, String), String> {
        self.next_request += 1;
        let request_id = self.next_request;
        let frame = encode(&OperatorToRelay::Request(Request { request_id, op }))?;
        Ok((request_id, frame))
    }

    pub fn take_reply(&mut self, request_id: u64) -> Option<ReplyOutcome> {
        self.replies.remove(&request_id)
    }

    fn command(&mut self, command: Command) -> Result<ExecId, String> {
        let now = Instant::now();
        let pending = command.prepare(now)?;
        self.expire_unsent(now);
        if matches!(pending.delivery, Delivery::Latest) {
            self.pending.retain(|job| {
                if job.session == pending.session && matches!(job.delivery, Delivery::Latest) {
                    self.answers
                        .insert(job.exec, delivery_expired("a newer setting replaced it"));
                    return false;
                }
                true
            });
        }
        if self.pending.len() >= PENDING_KEPT {
            return Err("the command queue is full".into());
        }
        let exec = pending.exec;
        self.pending.push(pending);
        Ok(exec)
    }

    pub(super) fn delivery_deadline(&self) -> Option<Instant> {
        self.pending.iter().filter_map(Pending::deadline).min()
    }

    pub(super) fn expire_unsent(&mut self, now: Instant) -> bool {
        let before = self.pending.len();
        self.pending.retain(|job| {
            if job.expired(now) {
                self.answers
                    .insert(job.exec, delivery_expired("delivery deadline elapsed"));
                return false;
            }
            true
        });
        self.pending.len() != before
    }

    /// The socket takes one command at a time, with the same admission for a first send and a retry.
    pub(super) fn next_command(&mut self, now: impl Fn() -> Instant) -> (Option<String>, bool) {
        let before = self.pending.len();
        self.expire_unsent(now());
        let mut frame = None;
        self.pending.retain_mut(|job| {
            if job.sent_on_link || frame.is_some() {
                return true;
            }
            let Some(target) = job.check_target(&self.sessions, &self.followed) else {
                return true;
            };
            let reason = match target {
                Err(reason) => reason,
                Ok(()) => {
                    let outbound = job.frame.clone();
                    if !job.expired(now()) {
                        frame = Some(outbound);
                        job.sent_on_link = true;
                        return true;
                    }
                    "delivery deadline elapsed"
                }
            };
            self.answers.insert(job.exec, delivery_expired(reason));
            false
        });
        (frame, self.pending.len() != before)
    }

    /// A replica click must name a view read through this adapter for its window.
    pub fn invoke(
        &mut self,
        session: SessionId,
        command: &str,
        args: &[String],
        view: Option<ViewRef>,
    ) -> Result<ExecId, String> {
        if command.starts_with("ui.") {
            let read = Window::for_control(command)
                .zip(view)
                .zip(self.followed.get(&session))
                .is_some_and(|((window, reference), followed)| {
                    followed.read_views[window as usize].contains(&reference)
                });
            if !read {
                return Err(super::READ_VIEW_FIRST.into());
            }
        } else if view.is_some() {
            return Err("a view reference is allowed only for replica controls".into());
        }
        self.queue_invoke(session, command, args, view)
    }

    pub(super) fn open_console(
        &mut self,
        session: SessionId,
        reference: ViewRef,
    ) -> Result<ExecId, String> {
        let control = super::CONSOLE_OPEN_CONTROL;
        if !self
            .observe_view(session, Window::Main)
            .is_some_and(|(snapshot, current)| {
                current == reference && snapshot.view.enabled(control)
            })
        {
            return Err("the console button changed before the click".into());
        }
        self.queue_invoke(session, control, &[], Some(reference))
    }

    fn queue_invoke(
        &mut self,
        session: SessionId,
        command: &str,
        args: &[String],
        view: Option<ViewRef>,
    ) -> Result<ExecId, String> {
        let exec = fresh_exec_id();
        // A replica click's deadline is fixed here, so a resend carries the same one.
        let expires_ms = command.starts_with("ui.").then(|| {
            crate::action_journal::now_ms().saturating_add(support_wire::exec::CLICK_MAX_AGE_MS)
        });
        self.command(Command::Invoke(Invoke {
            exec_id: exec,
            session_id: session,
            command: command.into(),
            args: args.iter().map(|arg| arg.as_str().into()).collect(),
            view,
            expires_ms,
        }))
    }

    pub fn keep_awake(&mut self, session: SessionId, on: bool) -> Result<ExecId, String> {
        let exec = fresh_exec_id();
        self.command(Command::KeepAwake(Scoped {
            session_id: session,
            body: KeepAwake { exec_id: exec, on },
        }))
    }

    pub(super) fn script_target(&self, session: SessionId) -> Result<ScriptTarget, String> {
        let machine = self
            .sessions
            .get(&session)
            .and_then(|summary| summary.machine)
            .ok_or("the session has no machine yet")?;
        let console = self
            .console(session)
            .filter(|console| console.status == ConsoleStatus::Open)
            .ok_or("the console is not open; open it with console_open first")?;
        let id = console
            .console_id
            .ok_or("the console has no identity; the app on that PC is too old for scripts")?;
        Ok(ScriptTarget {
            session,
            machine,
            console: ScriptConsole {
                id,
                epoch: console.epoch,
            },
        })
    }

    pub(super) fn script_run(
        &mut self,
        target: ScriptTarget,
        script: &Script,
        params: &BTreeMap<String, String>,
    ) -> Result<ExecId, String> {
        self.command(Command::ScriptRun(ScriptRun {
            exec_id: fresh_exec_id(),
            session_id: target.session,
            machine: target.machine,
            script_id: script.id,
            version: script.version,
            console: target.console,
            expires_ms: crate::action_journal::now_ms() + limits::SCRIPT_RUN_VALID_MS,
            params: params
                .iter()
                .map(|(name, value)| (name.as_str(), Filtered::from(value.as_str())))
                .collect(),
        }))
    }

    /// An interrupt of the console line running now, in the console's epoch.
    pub fn interrupt(&mut self, session: SessionId) -> Result<ExecId, String> {
        let console = self.console(session).ok_or("no line is running")?;
        let (target, epoch) = (
            console.running_action_id.ok_or("no line is running")?,
            console.epoch,
        );
        let exec = fresh_exec_id();
        self.command(Command::Signal(Scoped {
            session_id: session,
            body: ConsoleSignal {
                exec_id: exec,
                target_action_id: target,
                epoch,
                signal: Signal::Interrupt,
            },
        }))
    }

    /// One line typed into the open console with its Enter key, at the epoch last seen. Input
    /// is a stream with relay-assigned offsets, so it carries no exec_id and is never resent.
    pub fn console_line(&self, session: SessionId, line: &str) -> Result<(u64, String), String> {
        let console = self
            .console(session)
            .filter(|console| console.status == ConsoleStatus::Open)
            .ok_or("the console is not open; open it with console_open first")?;
        if line.contains(['\r', '\n']) {
            return Err("a line holds no line break; send one line at a time".into());
        }
        let data = format!("{line}\r");
        if data.len() > limits::CONSOLE_INPUT_FRAME {
            return Err(format!(
                "the line and its Enter key exceed the {}-byte input frame",
                limits::CONSOLE_INPUT_FRAME
            ));
        }
        let frame = encode(&OperatorToRelay::ConsoleInput(ConsoleType {
            session_id: session,
            epoch: console.epoch,
            data: data.as_str().into(),
        }))?;
        Ok((console.epoch, frame))
    }

    pub fn state(&self) -> Option<&State> {
        self.state.as_ref()
    }

    pub fn sessions(&self) -> Vec<&SessionSummary> {
        self.sessions.values().collect()
    }

    pub(super) fn observe_view(
        &self,
        session: SessionId,
        window: Window,
    ) -> Option<(&ViewSnapshot, ViewRef)> {
        let followed = self.followed.get(&session)?;
        let snapshot = match window {
            Window::Main => followed.main.as_ref(),
            Window::Hardware => followed.hardware.as_ref(),
        }?;
        let reference = ViewRef {
            generation: snapshot.generation,
            version: snapshot.version,
        };
        Some((snapshot, reference))
    }

    pub(super) fn record_view_read(
        &mut self,
        session: SessionId,
        window: Window,
        reference: ViewRef,
    ) {
        let reads = &mut self
            .followed
            .get_mut(&session)
            .expect("view was observed")
            .read_views[window as usize];
        if !reads.contains(&reference) {
            if reads.len() == READ_VIEWS_KEPT {
                reads.pop_front();
            }
            reads.push_back(reference);
        }
    }

    pub fn console(&self, session: SessionId) -> Option<&ConsoleState> {
        self.followed.get(&session)?.console.as_ref()
    }

    /// Log entries after `after`, at most `max`, and the newest log index held.
    pub fn actions(&self, session: SessionId, after: u64, max: usize) -> (Vec<LogEntry>, u64) {
        let Some(followed) = self.followed.get(&session) else {
            return (Vec::new(), 0);
        };
        let entries = followed
            .log
            .iter()
            .filter(|entry| entry.log_index > after)
            .take(max)
            .cloned()
            .collect();
        (entries, followed.log_head())
    }

    /// Console output from `from` (the oldest held when `None`), at most `max` bytes.
    pub fn output(&self, session: SessionId, from: Option<u64>, max: usize) -> ConsoleRead {
        let empty = Output::default();
        let output = self
            .followed
            .get(&session)
            .map_or(&empty, |followed| &followed.output);
        let earlier_not_shown = from.map_or(output.earlier_not_shown, |from| {
            output.start.saturating_sub(from)
        });
        let from = from
            .unwrap_or(output.start)
            .clamp(output.start, output.end());
        let at = output
            .text
            .floor_char_boundary((from - output.start) as usize);
        let until = output.text.floor_char_boundary(at.saturating_add(max));
        ConsoleRead {
            from: output.start + at as u64,
            next_offset: output.start + until as u64,
            earlier_not_shown,
            text: output.text[at..until].to_owned(),
        }
    }

    /// Marks `exec` as awaited by one more caller; `release_execution` undoes it.
    pub(super) fn await_execution(&mut self, exec: ExecId) {
        *self.awaited.entry(exec).or_default() += 1;
    }

    pub(super) fn release_execution(&mut self, exec: ExecId) {
        if let Some(count) = self.awaited.get_mut(&exec) {
            *count -= 1;
            if *count == 0 {
                self.awaited.remove(&exec);
            }
        }
    }

    /// Past the history bound, keeps only answers someone still needs: a command still being
    /// delivered, or one a caller is waiting on.
    fn prune_answers(&mut self) {
        if self.answers.len() > ANSWERS_KEPT {
            let (pending, awaited) = (&self.pending, &self.awaited);
            self.answers.retain(|id, _| {
                awaited.contains_key(id) || pending.iter().any(|job| job.exec == *id)
            });
        }
    }

    pub fn answer(&self, exec: ExecId) -> Option<&ExecState> {
        self.answers.get(&exec)
    }

    /// The newest version of the action row a command made.
    pub fn row(&self, session: SessionId, exec: ExecId) -> Option<&ActionRecord> {
        self.followed
            .get(&session)?
            .log
            .iter()
            .rev()
            .find_map(|entry| match &entry.row {
                LogRow::Action(row) if row.exec_id == Some(exec) => Some(row),
                _ => None,
            })
    }
}

#[cfg(test)]
mod answer_tests {
    use super::*;

    fn filled(awaited: Option<ExecId>, last: ExecId) -> Mirror {
        let mut mirror = Mirror::new();
        if let Some(exec) = awaited {
            mirror.await_execution(exec);
        }
        for n in 0..ANSWERS_KEPT as u32 {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&n.to_le_bytes());
            id[15] = 1;
            mirror.answers.insert(ExecId(id), ExecState::Done);
        }
        // The awaited command completes as the cache crosses its bound.
        mirror.answers.insert(last, ExecState::Done);
        mirror.prune_answers();
        mirror
    }

    #[test]
    fn an_awaited_final_answer_survives_the_history_bound() {
        let last = ExecId([0xee; 16]);
        let kept = filled(Some(last), last);
        assert_eq!(
            kept.answer(last),
            Some(&ExecState::Done),
            "a caller's final answer was pruned before it read it"
        );
        let mut released = kept;
        released.release_execution(last);
        assert!(released.awaited.is_empty());
        // Control: with no caller waiting, history past the bound is pruned.
        assert_eq!(filled(None, last).answer(last), None);
    }
}
