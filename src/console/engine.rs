//! The session's input and action state, driven independently of the ConPTY writer.
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::time::{Duration, Instant};

use support_wire::console::{
    ConsoleInput, ConsoleResize, ConsoleState, ConsoleStatus, ConsoleWritten, InputSkipped,
    SkippedBy,
};
use support_wire::exec::ExecState;
use support_wire::ids::{ActionId, ConsoleId, ExecId};
use support_wire::limits::{
    CONSOLE_INPUT_FRAME, CONSOLE_INPUT_MAX_WAIT_SECONDS, CONSOLE_INPUT_WAITING,
    CONSOLE_INPUT_WRITE, INTERRUPT_FENCE_MS,
};
use support_wire::session::ConsoleSignal;
use support_wire::text::Filtered;

use super::{
    native::{Job, Terminal},
    run::{Offered, PermitId, RunChannel, RunGate},
    Event, Request, ScriptBlock,
};
use crate::support_client::{run_clock_ms, RunAuthorization, SCRIPT_EXPIRED};

const OSC: &[u8] = b"\x1b]633;";
const MARK_MAX: usize = 16 * 1024 + 64;
const INTERRUPT_TIMEOUT: Duration = Duration::from_millis(INTERRUPT_FENCE_MS);
const SCRIPT_HANDOFF_MS: u64 = 10_000;
const SCRIPT_RECOVERY: Duration = Duration::from_secs(5);
const HANDOFF_TIMEOUT: &str = "the console did not take the script in time";
const START_UNCONFIRMED: &str = "the console did not confirm the script started";
const OUTPUT_CHUNKS_PER_TICK: usize = 32;
const RESTARTED: &str = "Console restarted: input sent before the interrupt could not be withdrawn";

struct InputChunk {
    from: u64,
    data: VecDeque<u8>,
    at: Instant,
    paste: bool,
}

impl InputChunk {
    fn to(&self) -> u64 {
        self.from + self.data.len() as u64
    }
}

#[derive(Default)]
struct Input {
    epoch: u64,
    accepted_through: u64,
    needs_origin: bool,
    chunks: VecDeque<InputChunk>,
    queued: usize,
    flight: Option<usize>,
}

impl Input {
    fn accept(&mut self, input: ConsoleInput, now: Instant, events: &mut Vec<Event>) -> bool {
        if input.data.is_empty() {
            return true;
        }
        let Some(to) = input.offset.checked_add(input.data.len() as u64) else {
            return false;
        };
        if to <= self.accepted_through {
            return true;
        }
        let from = input.offset.max(self.accepted_through);
        if input.epoch != self.epoch {
            // An interrupt overtakes queued input, so input the relay sent before it can arrive
            // after the fence; it is reported, never written.
            self.skip_in(input.epoch, from, to, events);
            return true;
        }
        let data = &input.data.as_bytes()[(from - input.offset) as usize..];
        let gap = !self.needs_origin && input.offset > self.accepted_through;
        // Ctrl+C is a separate request bound to an action and epoch.
        if gap
            || data.contains(&3)
            || data.len() > CONSOLE_INPUT_FRAME
            || self.queued + data.len() > CONSOLE_INPUT_WAITING
            || !input.data.is_char_boundary((from - input.offset) as usize)
        {
            self.skip(from, to, events);
            return false;
        }
        self.accepted_through = to;
        self.needs_origin = false;
        let paste = data.len() > CONSOLE_INPUT_WRITE
            || data
                .iter()
                .position(|byte| matches!(byte, b'\r' | b'\n'))
                .is_some_and(|newline| newline + 1 < data.len());
        self.queued += data.len();
        self.chunks.push_back(InputChunk {
            from,
            data: data.to_vec().into(),
            at: now,
            paste,
        });
        true
    }

    fn next(&mut self, at_prompt: bool) -> Option<Vec<u8>> {
        if self.flight.is_some() {
            return None;
        }
        let chunk = self.chunks.front_mut()?;
        let bytes = chunk.data.make_contiguous();
        let len = write_len(bytes, at_prompt, CONSOLE_INPUT_WRITE);
        Some(bytes[..len].to_vec())
    }

    fn written(&mut self, result: io::Result<usize>, events: &mut Vec<Event>) -> io::Result<()> {
        let Some(len) = self.flight.take() else {
            return result.map(|_| ());
        };
        let written = result?;
        if written == 0 || written > len {
            return Err(io::Error::other("invalid ConPTY write count"));
        }
        let chunk = self
            .chunks
            .front_mut()
            .expect("write owns the front of the queue");
        chunk.data.drain(..written);
        chunk.from += written as u64;
        self.queued -= written;
        events.push(Event::Written(ConsoleWritten {
            epoch: self.epoch,
            offset: chunk.from,
        }));
        if chunk.data.is_empty() {
            self.chunks.pop_front();
        }
        if written != len {
            return Err(io::Error::other("incomplete ConPTY input write"));
        }
        Ok(())
    }

    fn expired(&self, now: Instant) -> bool {
        self.flight.is_none()
            && self.chunks.front().is_some_and(|chunk| {
                now.duration_since(chunk.at) >= Duration::from_secs(CONSOLE_INPUT_MAX_WAIT_SECONDS)
            })
    }

    fn skip(&self, from: u64, to: u64, events: &mut Vec<Event>) {
        self.skip_in(self.epoch, from, to, events);
    }

    fn skip_in(&self, epoch: u64, from: u64, to: u64, events: &mut Vec<Event>) {
        events.push(Event::Skipped(InputSkipped {
            epoch,
            from,
            to,
            by: SkippedBy::Helper,
        }));
    }

    fn fence(&mut self, events: &mut Vec<Event>) {
        while let Some(chunk) = self.chunks.pop_front() {
            self.skip(chunk.from, chunk.to(), events);
        }
        self.queued = 0;
        self.flight = None;
        self.epoch += 1;
        // The relay's offsets continue across epochs, including bytes it skipped itself.
        self.needs_origin = true;
    }
}

fn write_len(bytes: &[u8], at_prompt: bool, limit: usize) -> usize {
    let bytes = &bytes[..bytes.len().min(limit)];
    if at_prompt {
        if let Some(newline) = bytes.iter().position(|b| matches!(b, b'\r' | b'\n')) {
            return newline + 1;
        }
    }
    bytes.len()
}

enum Mark {
    Prompt,
    Continuation,
    Accepted(String),
    Started,
    ScriptStarted(ExecId),
    ScriptRefused(ExecId),
    RunsUnavailable,
    Finished { ok: bool, code: i64 },
    BeginPrompt,
}

enum ShellItem {
    Bytes(Vec<u8>),
    Mark(Mark),
}

#[derive(Default)]
struct ShellMarks {
    tag: String,
    bytes: Vec<u8>,
    discarding: bool,
}

impl ShellMarks {
    fn parse(&self, payload: &[u8]) -> Option<Mark> {
        let payload = std::str::from_utf8(payload).ok()?;
        let (kind, rest) = payload.split_once(';')?;
        let (tag, extra) = rest
            .split_once(';')
            .map_or((rest, None), |(tag, extra)| (tag, Some(extra)));
        if tag != self.tag {
            return None;
        }
        Some(match (kind, extra) {
            ("A", None) => Mark::BeginPrompt,
            ("B", None) => Mark::Prompt,
            ("P", None) => Mark::Continuation,
            ("C", None) => Mark::Started,
            ("S", Some(exec_id)) => Mark::ScriptStarted(ExecId::parse(exec_id)?),
            ("R", Some(exec_id)) => Mark::ScriptRefused(ExecId::parse(exec_id)?),
            ("N", None) => Mark::RunsUnavailable,
            ("E", Some(text)) if !text.chars().any(char::is_control) => Mark::Accepted(text.into()),
            ("D", Some(status)) => {
                let (ok, code) = status.split_once(';')?;
                Mark::Finished {
                    ok: ok == "1",
                    code: code.parse().ok()?,
                }
            }
            _ => return None,
        })
    }

    fn push(&mut self, chunk: &[u8]) -> Vec<ShellItem> {
        self.bytes.extend_from_slice(chunk);
        let mut items = Vec::new();
        let mut cursor = 0;
        loop {
            let prefix = if self.discarding {
                0
            } else {
                let remaining = &self.bytes[cursor..];
                let Some(start) = remaining.windows(OSC.len()).position(|part| part == OSC) else {
                    let end = remaining.len() - partial_osc(remaining);
                    if end != 0 {
                        items.push(ShellItem::Bytes(remaining[..end].to_vec()));
                    }
                    cursor += end;
                    break;
                };
                if start != 0 {
                    items.push(ShellItem::Bytes(remaining[..start].to_vec()));
                    cursor += start;
                }
                OSC.len()
            };
            let payload = &self.bytes[cursor + prefix..];
            let ending = payload.iter().enumerate().find_map(|(i, byte)| match byte {
                7 => Some((i, 1)),
                27 if payload.get(i + 1) == Some(&b'\\') => Some((i, 2)),
                _ => None,
            });
            let before_ending = ending.map_or(payload.len(), |(index, _)| index);
            if let Some(nested) = payload[..before_ending]
                .windows(OSC.len())
                .position(|part| part == OSC)
            {
                cursor += prefix + nested;
                self.discarding = false;
                continue;
            }
            if let Some((index, ending_len)) = ending {
                if !self.discarding && index <= MARK_MAX {
                    if let Some(mark) = self.parse(&payload[..index]) {
                        items.push(ShellItem::Mark(mark));
                    }
                }
                cursor += prefix + index + ending_len;
                self.discarding = false;
            } else {
                let keep = partial_osc(payload);
                if self.discarding || payload.len() - keep > MARK_MAX {
                    // Keep only a possible split terminator or restart of the marker.
                    self.discarding = true;
                    cursor += prefix + payload.len() - keep;
                }
                break;
            }
        }
        self.bytes.drain(..cursor);
        items
    }
}

fn partial_osc(bytes: &[u8]) -> usize {
    (1..OSC.len())
        .rev()
        .find(|len| bytes.ends_with(&OSC[..*len]))
        .unwrap_or(0)
}

#[derive(Clone, Copy, Default)]
enum Phase {
    #[default]
    Starting,
    Prompt,
    Continuation,
    Submitted,
    Running {
        paste_waits: bool,
    },
    Between,
}

struct Interrupt {
    id: Option<ExecId>,
    deadline: Instant,
}

struct Script {
    authorization: RunAuthorization,
    gate: RunGate,
    stage: Stage,
    handoff_until: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Waiting,
    Granted,
    Started,
}

trait HandoffChannel {
    fn offer(&mut self, block: &ScriptBlock) -> io::Result<()>;
    fn advance(&mut self, job: Option<&Job>, terminal: Option<&Terminal>) -> io::Result<Offered>;
    fn owns_editor(&self) -> bool;
    fn answer_go(&mut self) -> io::Result<bool>;
    fn withdraw(&mut self) -> io::Result<()>;
}

impl HandoffChannel for RunChannel {
    fn offer(&mut self, block: &ScriptBlock) -> io::Result<()> {
        self.offer(block)
    }

    fn advance(&mut self, job: Option<&Job>, terminal: Option<&Terminal>) -> io::Result<Offered> {
        let (Some(job), Some(terminal)) = (job, terminal) else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        self.poll(job, terminal.pid()?)
    }

    fn owns_editor(&self) -> bool {
        self.owns_editor()
    }

    fn answer_go(&mut self) -> io::Result<bool> {
        self.answer_go()
    }

    fn withdraw(&mut self) -> io::Result<()> {
        self.withdraw()
    }
}

/// The shell's integration script. `run_server` is the process that serves the shell's run
/// channel, when it has one; the shell takes run data from no other server.
fn integration_script(tag: &str, run_server: Option<u32>) -> String {
    let channel = match run_server {
        Some(_) => format!("DiagnosticTool.Run.{tag}"),
        None => String::new(),
    };
    include_str!("integration.ps1")
        .replace("__DT_SHELL_TAG__", tag)
        .replace("__DT_RUN_CHANNEL__", &channel)
        .replace("__DT_HELPER_PID__", &run_server.unwrap_or(0).to_string())
}

pub(super) struct Engine {
    terminal: Option<Terminal>,
    job: Option<Job>,
    input: Input,
    marks: ShellMarks,
    phase: Phase,
    command: Option<String>,
    running: Option<ActionId>,
    pasted_at_prompt: bool,
    wrote_native_input: bool,
    interrupt: Option<Interrupt>,
    size: Option<ConsoleResize>,
    script: Option<Script>,
    // A revocation can arrive before its offer or after its last marker.
    runs: BTreeMap<ExecId, bool>,
    scripts_unavailable: bool,
    /// The running PowerShell process's id, made when it starts.
    console_id: Option<ConsoleId>,
    /// Created before PowerShell starts and dropped after it ends.
    channel: Option<Box<dyn HandoffChannel>>,
}

impl Engine {
    pub(super) fn new() -> Self {
        Self {
            terminal: None,
            job: None,
            input: Input::default(),
            marks: ShellMarks::default(),
            phase: Phase::Starting,
            command: None,
            running: None,
            pasted_at_prompt: false,
            wrote_native_input: false,
            interrupt: None,
            size: None,
            script: None,
            runs: BTreeMap::new(),
            scripts_unavailable: false,
            console_id: None,
            channel: None,
        }
    }

    pub(super) fn request(
        &mut self,
        request: Request,
        events: &mut Vec<Event>,
    ) -> io::Result<bool> {
        match request {
            Request::Open(exec_id, deadline) if deadline.passed() => {
                let reason = "the console open expired before PowerShell started".into();
                events.push(Event::Reply {
                    exec_id,
                    state: ExecState::Expired { reason },
                });
            }
            Request::Open(exec_id, _) => {
                if let Some(terminal) = &self.terminal {
                    if let Some(code) = terminal.exit_code()? {
                        self.close(Some(code), events)?;
                    }
                }
                let opened = if self.terminal.is_some() {
                    self.state(ConsoleStatus::Open, events);
                    true
                } else {
                    self.open(events)
                };
                let state = if opened {
                    ExecState::Done
                } else {
                    ExecState::Failed {
                        reason: "PowerShell could not start".into(),
                    }
                };
                events.push(Event::Reply { exec_id, state });
            }
            Request::Input(input) => {
                let contiguous = self.input.accept(input, Instant::now(), events);
                if self.terminal.is_some() {
                    if !contiguous {
                        self.restart("Console restarted after an input gap", events)?;
                    }
                } else if !contiguous || self.input.queued != 0 {
                    self.input.fence(events);
                    self.state(ConsoleStatus::Closed { exit_code: None }, events);
                }
            }
            Request::Resize(size) => {
                if (1..=i16::MAX as u16).contains(&size.cols)
                    && (1..=i16::MAX as u16).contains(&size.rows)
                {
                    if let Some(terminal) = &self.terminal {
                        terminal.resize(size.cols, size.rows)?;
                    }
                    self.size = Some(size);
                }
            }
            Request::Interrupt(signal) => self.interrupt(signal, events)?,
            Request::Run(block, permit) => self.run(block, permit, events)?,
            Request::RevokeRun(id) => self.revoke_run(id, events)?,
            Request::Stop => {
                let active_processes = if let Some(terminal) = &self.terminal {
                    let exit = terminal.exit_code()?;
                    self.close(exit, events)?
                } else {
                    0
                };
                events.push(Event::Stopped { active_processes });
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn poll(&mut self, events: &mut Vec<Event>) -> io::Result<()> {
        let Some(terminal) = &self.terminal else {
            return Ok(());
        };
        if let Some(code) = terminal.exit_code()? {
            return self.close(Some(code), events).map(|_| ());
        }

        let now = Instant::now();
        if self
            .interrupt
            .as_ref()
            .is_some_and(|interrupt| interrupt.id.is_none() && now >= interrupt.deadline)
        {
            self.poll_interrupt(now, events)?;
            return Ok(());
        }
        self.recover_grant(now, events)?;
        self.drain_output(events)?;
        let Some(terminal) = self.terminal.as_mut() else {
            return Ok(());
        };
        let discarded = terminal.take_discarded();
        if discarded != 0 {
            discard_mark(discarded, events);
            // A lost prompt marker would make both the execution state and pacing unknowable.
            return self.restart(
                "Console restarted after its output queue overflowed",
                events,
            );
        }
        if let Some(result) = terminal.written() {
            if self.input.written(result, events).is_err() {
                let reason = if self.interrupt.is_some() {
                    RESTARTED
                } else {
                    "Console restarted after its input pipe closed"
                };
                return self.restart(reason, events);
            }
        }
        let now = Instant::now();
        if self.poll_interrupt(now, events)? {
            return Ok(());
        }
        if self.input.expired(now) {
            return self.restart("Console restarted after queued input expired", events);
        }
        if self.dispatch_script(Instant::now, run_clock_ms, events)? {
            return Ok(());
        }
        let Some(terminal) = self.terminal.as_mut() else {
            return Ok(());
        };
        let at_prompt = match self.phase {
            Phase::Prompt | Phase::Continuation => true,
            Phase::Running { paste_waits: false } => false,
            _ => return Ok(()),
        };
        if let Some(mut data) = self.input.next(at_prompt) {
            let len = data.len();
            if at_prompt {
                // A later frame of a paste can arrive after the shell starts this line.
                self.pasted_at_prompt |= self.input.chunks.front().is_some_and(|chunk| chunk.paste);
            }
            let newline = at_prompt && matches!(data.last(), Some(b'\r' | b'\n'));
            if newline {
                // A VT keyboard sends Enter as CR. Treat a bare LF as the same key.
                data[len - 1] = b'\r';
            }
            terminal.write(data)?;
            self.input.flight = Some(len);
            if newline {
                self.phase = Phase::Submitted;
            } else if !at_prompt {
                self.wrote_native_input = true;
            }
        }
        Ok(())
    }

    fn open(&mut self, events: &mut Vec<Event>) -> bool {
        self.open_with(events, |tag| {
            RunChannel::create(tag)
                .ok()
                .map(|channel| Box::new(channel) as Box<dyn HandoffChannel>)
        })
    }

    fn open_with(
        &mut self,
        events: &mut Vec<Event>,
        channel_for: impl FnOnce(&str) -> Option<Box<dyn HandoffChannel>>,
    ) -> bool {
        self.command = None;
        self.pasted_at_prompt = false;
        let tag = ActionId(rand::random()).to_hex();
        let channel = channel_for(&tag);
        let script = integration_script(&tag, channel.is_some().then(std::process::id));
        let started = (|| -> io::Result<Terminal> {
            if self.job.is_none() {
                self.job = Some(Job::new()?);
            }
            let terminal = Terminal::start(&script, self.job.as_ref().expect("session job"))?;
            if let Some(size) = &self.size {
                terminal.resize(size.cols, size.rows)?;
            }
            Ok(terminal)
        })();
        match started {
            Ok(terminal) => {
                self.terminal = Some(terminal);
                self.marks = ShellMarks {
                    tag,
                    ..ShellMarks::default()
                };
                self.phase = Phase::Starting;
                self.scripts_unavailable = channel.is_none();
                self.channel = channel;
                self.console_id = Some(ConsoleId(rand::random()));
                self.state(ConsoleStatus::Open, events);
                true
            }
            Err(error) => {
                self.state(
                    ConsoleStatus::Unavailable {
                        reason: Filtered::new(&format!("PowerShell could not start: {error}")),
                    },
                    events,
                );
                false
            }
        }
    }

    fn run(
        &mut self,
        block: ScriptBlock,
        permit: PermitId,
        events: &mut Vec<Event>,
    ) -> io::Result<()> {
        let authorization = block.authorization;
        if self.runs.contains_key(&authorization.exec_id) {
            return Ok(());
        }
        self.runs.insert(authorization.exec_id, false);
        let refusal = if self.terminal.is_none() {
            "the administrator console is closed"
        } else if self.scripts_unavailable {
            "the shell cannot verify an idle primary prompt"
        } else if self.console_id != Some(authorization.console.id) {
            "the script's console was replaced"
        } else if self.input.epoch != authorization.console.epoch || self.interrupt.is_some() {
            "the script's console epoch changed"
        } else if self.script.is_some() {
            "another script is still running"
        } else {
            match (RunGate::open(permit, &authorization), self.channel.as_mut()) {
                (Err(_), _) => "the script authorization is unavailable",
                (Ok(_), None) => "the run channel is unavailable",
                (Ok(gate), Some(channel)) => match channel.offer(&block) {
                    Err(_) => {
                        self.withdraw_offer(events)?;
                        "the run channel could not offer the script"
                    }
                    Ok(()) => {
                        self.script = Some(Script {
                            authorization,
                            gate,
                            stage: Stage::Waiting,
                            handoff_until: Instant::now()
                                + Duration::from_millis(SCRIPT_HANDOFF_MS),
                        });
                        return Ok(());
                    }
                },
            }
        };
        refuse_run(authorization.exec_id, refusal, events);
        Ok(())
    }

    fn revoke_run(&mut self, id: ExecId, events: &mut Vec<Event>) -> io::Result<()> {
        let started = *self.runs.entry(id).or_insert(false);
        if !started
            && self
                .script
                .as_ref()
                .is_some_and(|run| run.authorization.exec_id == id)
        {
            self.script = None;
            self.withdraw_offer(events)?;
        }
        events.push(Event::RunRevoked {
            exec_id: id,
            started,
        });
        Ok(())
    }

    fn dispatch_script(
        &mut self,
        now: impl Fn() -> Instant,
        tick_ms: impl Fn() -> u64,
        events: &mut Vec<Event>,
    ) -> io::Result<bool> {
        let Some(script) = &self.script else {
            return Ok(false);
        };
        match script.stage {
            Stage::Started => return Ok(false),
            Stage::Granted => {
                self.recover_grant(now(), events)?;
                return Ok(true);
            }
            Stage::Waiting => {}
        }
        if let Some(state) = self.start_refusal(now(), &tick_ms) {
            self.finish_pending_script(state, events)?;
            return Ok(false);
        }
        if !matches!(self.phase, Phase::Prompt)
            || self.running.is_some()
            || self.input.flight.is_some()
        {
            return Ok(false);
        }
        let Some(channel) = &mut self.channel else {
            return Ok(false);
        };
        match channel.advance(self.job.as_ref(), self.terminal.as_ref()) {
            Ok(Offered::Waiting) => Ok(channel.owns_editor()),
            Ok(Offered::StartRequested) => {
                if let Some(state) = self.start_refusal(now(), &tick_ms) {
                    self.finish_pending_script(state, events)?;
                    return Ok(false);
                }
                let channel = self
                    .channel
                    .as_mut()
                    .expect("the shell asked on the channel");
                match channel.answer_go() {
                    Ok(true) => {
                        let script = self.script.as_mut().expect("an offered script");
                        script.stage = Stage::Granted;
                        script.handoff_until = now() + Duration::from_millis(SCRIPT_HANDOFF_MS);
                        self.runs.insert(script.authorization.exec_id, true);
                        Ok(true)
                    }
                    Ok(false) => Ok(true),
                    Err(_) => {
                        self.abandon_script(
                            "the shell did not accept the script authorization",
                            events,
                        )?;
                        Ok(false)
                    }
                }
            }
            Err(_) => {
                self.abandon_script("the shell could not read the run channel", events)?;
                Ok(false)
            }
        }
    }

    fn recover_grant(&mut self, now: Instant, events: &mut Vec<Event>) -> io::Result<()> {
        if self
            .script
            .as_ref()
            .is_some_and(|script| script.stage == Stage::Granted && now >= script.handoff_until)
        {
            self.abandon_script(START_UNCONFIRMED, events)?;
            if self.terminal.is_some() {
                self.begin_interrupt(None, now + SCRIPT_RECOVERY, events)?;
            }
        }
        Ok(())
    }

    fn start_refusal(&self, now: Instant, tick_ms: &impl Fn() -> u64) -> Option<ExecState> {
        let script = self.script.as_ref()?;
        let reason = if self.console_id != Some(script.authorization.console.id) {
            "the script's console was replaced"
        } else if self.input.epoch != script.authorization.console.epoch || self.interrupt.is_some()
        {
            "the script's console epoch changed"
        } else if !script.gate.current() {
            "the script authorization is no longer current"
        } else if tick_ms() >= script.authorization.deadline_ms {
            return Some(ExecState::Expired {
                reason: SCRIPT_EXPIRED.into(),
            });
        } else if now >= script.handoff_until {
            HANDOFF_TIMEOUT
        } else {
            return None;
        };
        Some(ExecState::Refused {
            reason: reason.into(),
        })
    }

    fn abandon_script(&mut self, reason: &str, events: &mut Vec<Event>) -> io::Result<()> {
        let state = if self
            .script
            .as_ref()
            .is_some_and(|script| script.stage != Stage::Waiting)
        {
            ExecState::Failed {
                reason: START_UNCONFIRMED.into(),
            }
        } else {
            ExecState::Refused {
                reason: reason.into(),
            }
        };
        self.finish_pending_script(state, events)
    }

    fn finish_pending_script(
        &mut self,
        state: ExecState,
        events: &mut Vec<Event>,
    ) -> io::Result<()> {
        if let Some(script) = self.script.take() {
            events.push(Event::Reply {
                exec_id: script.authorization.exec_id,
                state,
            });
            self.withdraw_offer(events)?;
        }
        Ok(())
    }

    fn withdraw_offer(&mut self, events: &mut Vec<Event>) -> io::Result<()> {
        if self
            .channel
            .as_mut()
            .is_some_and(|channel| channel.withdraw().is_err())
        {
            self.close(None, events)?;
        }
        Ok(())
    }

    fn state(&self, status: ConsoleStatus, events: &mut Vec<Event>) {
        events.push(Event::State(ConsoleState {
            console_id: self.console_id,
            epoch: self.input.epoch,
            running_action_id: self.running,
            status,
            held_back: 0,
        }));
    }

    fn finish_line(&mut self, failure: Option<String>, events: &mut Vec<Event>) {
        if let Some(action_id) = self.running.take() {
            if self.script.as_ref().is_some_and(|script| {
                script.stage == Stage::Started
                    && ActionId(script.authorization.exec_id.0) == action_id
            }) {
                self.script = None;
            }
            events.push(Event::LineFinished { action_id, failure });
        }
    }

    fn mark(&mut self, mark: Mark, events: &mut Vec<Event>) -> io::Result<()> {
        match mark {
            Mark::BeginPrompt => {}
            Mark::Continuation => {
                if matches!(self.phase, Phase::Submitted) {
                    self.phase = Phase::Continuation;
                }
            }
            Mark::Prompt => {
                if self
                    .script
                    .as_ref()
                    .is_some_and(|script| script.stage == Stage::Granted)
                {
                    self.abandon_script(START_UNCONFIRMED, events)?;
                }
                self.phase = Phase::Prompt;
                self.pasted_at_prompt = false;
                self.wrote_native_input = false;
                if let Some(interrupt) = self.interrupt.take() {
                    self.input.fence(events);
                    if let Some(exec_id) = interrupt.id {
                        events.push(Event::Reply {
                            exec_id,
                            state: ExecState::Done,
                        });
                    }
                    self.state(ConsoleStatus::Open, events);
                }
            }
            Mark::Accepted(text) => self.command = Some(text),
            Mark::Started => self.start_line(None, events),
            Mark::ScriptStarted(exec_id) => {
                if let Some(script) = &mut self.script {
                    if script.stage == Stage::Granted
                        && script.authorization.exec_id == exec_id
                        && matches!(self.phase, Phase::Prompt)
                    {
                        script.stage = Stage::Started;
                        self.start_line(Some(exec_id), events);
                        self.withdraw_offer(events)?;
                    }
                }
            }
            Mark::ScriptRefused(exec_id) => {
                if self.script.as_ref().is_some_and(|script| {
                    script.stage == Stage::Granted && script.authorization.exec_id == exec_id
                }) {
                    self.abandon_script(START_UNCONFIRMED, events)?;
                }
            }
            Mark::RunsUnavailable => {
                self.scripts_unavailable = true;
                if !self
                    .script
                    .as_ref()
                    .is_some_and(|script| script.stage == Stage::Started)
                {
                    self.abandon_script("the shell cannot verify an idle primary prompt", events)?;
                }
            }
            Mark::Finished { ok, code } => {
                let failure = if code != 0 {
                    Some(format!("PowerShell command exited with code {code}"))
                } else {
                    (!ok).then(|| "PowerShell command failed".to_string())
                };
                self.finish_line(failure, events);
                self.phase = Phase::Between;
                self.state(ConsoleStatus::Open, events);
            }
        }
        Ok(())
    }

    fn start_line(&mut self, script: Option<ExecId>, events: &mut Vec<Event>) {
        let action_id = script.map_or_else(|| ActionId(rand::random()), |id| ActionId(id.0));
        let text = self.command.take();
        self.running = Some(action_id);
        self.phase = Phase::Running {
            paste_waits: self.pasted_at_prompt
                || self.input.queued > self.input.flight.unwrap_or(0),
        };
        events.push(match script {
            Some(exec_id) => Event::ScriptStarted { exec_id },
            None => Event::LineStarted { action_id, text },
        });
        self.state(ConsoleStatus::Open, events);
    }

    fn drain_output(&mut self, events: &mut Vec<Event>) -> io::Result<()> {
        for _ in 0..OUTPUT_CHUNKS_PER_TICK {
            let Some(bytes) = self.terminal.as_ref().and_then(Terminal::output) else {
                break;
            };
            self.consume_output(&bytes, events, None)?;
        }
        Ok(())
    }

    fn consume_output(
        &mut self,
        bytes: &[u8],
        events: &mut Vec<Event>,
        mut discarded: Option<&mut usize>,
    ) -> io::Result<()> {
        for item in self.marks.push(bytes) {
            match item {
                ShellItem::Bytes(bytes) => match &mut discarded {
                    Some(count) => **count += bytes.len(),
                    None => events.push(Event::Output(bytes)),
                },
                ShellItem::Mark(mark) => self.mark(mark, events)?,
            }
        }
        Ok(())
    }

    fn interrupt(&mut self, signal: ConsoleSignal, events: &mut Vec<Event>) -> io::Result<()> {
        if self.targets(&signal) {
            // A completion already in the output queue wins over the late signal.
            self.drain_output(events)?;
        }
        if !self.targets(&signal) {
            events.push(Event::Reply {
                exec_id: signal.exec_id,
                state: ExecState::target_ended(),
            });
            return Ok(());
        }
        let terminal = self
            .terminal
            .as_mut()
            .ok_or_else(|| io::Error::other("no console"))?;
        if terminal.exit_code()?.is_some() {
            events.push(Event::Reply {
                exec_id: signal.exec_id,
                state: ExecState::target_ended(),
            });
            return Ok(());
        }
        if self
            .script
            .as_ref()
            .is_some_and(|script| script.stage == Stage::Waiting)
        {
            self.abandon_script("the script's console epoch changed", events)?;
        }
        if self.terminal.is_none() {
            events.push(Event::Reply {
                exec_id: signal.exec_id,
                state: ExecState::target_ended(),
            });
            return Ok(());
        }
        self.begin_interrupt(
            Some(signal.exec_id),
            Instant::now() + INTERRUPT_TIMEOUT,
            events,
        )
    }

    fn begin_interrupt(
        &mut self,
        id: Option<ExecId>,
        deadline: Instant,
        events: &mut Vec<Event>,
    ) -> io::Result<()> {
        let terminal = self
            .terminal
            .as_mut()
            .expect("the interrupt has a terminal");
        self.interrupt = Some(Interrupt { id, deadline });
        if self.input.flight.is_some()
            || self.wrote_native_input
            || terminal.overflowed()
            || terminal.write(vec![3]).is_err()
        {
            terminal.cancel_write();
            if id.is_some() {
                return self.restart(RESTARTED, events);
            }
        }
        Ok(())
    }

    fn poll_interrupt(&mut self, now: Instant, events: &mut Vec<Event>) -> io::Result<bool> {
        let Some(interrupt) = &self.interrupt else {
            return Ok(false);
        };
        if now >= interrupt.deadline {
            if interrupt.id.is_some() {
                self.restart(RESTARTED, events)?;
            } else {
                self.interrupt = None;
                self.close(None, events)?;
            }
        }
        Ok(true)
    }

    fn targets(&self, signal: &ConsoleSignal) -> bool {
        self.interrupt.is_none()
            && self.running == Some(signal.target_action_id)
            && self.input.epoch == signal.epoch
    }

    fn close(&mut self, exit: Option<u32>, events: &mut Vec<Event>) -> io::Result<u32> {
        let active_processes = self.end_terminal(true, events)?;
        self.finish_exit(exit, events)?;
        events.push(Event::Teardown { active_processes });
        Ok(active_processes)
    }

    fn finish_exit(&mut self, exit: Option<u32>, events: &mut Vec<Event>) -> io::Result<()> {
        let failure = match exit {
            Some(0) => None,
            Some(code) => Some(format!("PowerShell exited with code {}", code as i32)),
            None => Some("Console disconnected".into()),
        };
        self.finish_line(failure, events);
        self.abandon_script("the console closed before the script started", events)?;
        self.input.fence(events);
        self.state(
            ConsoleStatus::Closed {
                exit_code: exit.map(|code| code as i32),
            },
            events,
        );
        if let Some(exec_id) = self.interrupt.take().and_then(|interrupt| interrupt.id) {
            events.push(Event::Reply {
                exec_id,
                state: ExecState::Done,
            });
        }
        self.console_id = None;
        Ok(())
    }

    fn end_terminal(&mut self, keep_output: bool, events: &mut Vec<Event>) -> io::Result<u32> {
        let mut terminal = self.terminal.take().expect("console is open");
        let active_processes = terminal.teardown()?;
        // The shell is gone, so its channel's name may go too.
        self.channel = None;
        if let Some(result) = terminal.written() {
            // A cancelled write does not acknowledge the queued bytes.
            let _ = self.input.written(result, events);
        }
        let mut discarded = terminal.take_discarded();
        let mut output_chunks = 0;
        while let Some(bytes) = terminal.output() {
            if keep_output {
                let discard = (output_chunks >= OUTPUT_CHUNKS_PER_TICK).then_some(&mut discarded);
                self.consume_output(&bytes, events, discard)?;
                output_chunks += 1;
            } else {
                discarded += bytes.len();
            }
        }
        discarded += self.marks.bytes.len();
        self.marks.bytes.clear();
        if discarded != 0 {
            discard_mark(discarded, events);
        }
        Ok(active_processes)
    }

    fn restart(&mut self, reason: &str, events: &mut Vec<Event>) -> io::Result<()> {
        if self
            .interrupt
            .as_ref()
            .is_some_and(|interrupt| interrupt.id.is_none())
        {
            return self.close(None, events).map(|_| ());
        }
        let active_processes = self.end_terminal(false, events)?;
        events.push(Event::Teardown { active_processes });
        self.finish_line(Some(reason.into()), events);
        self.abandon_script("the script's console epoch changed", events)?;
        self.input.fence(events);
        self.wrote_native_input = false;
        self.command = None;
        events.push(Event::Output(format!("\r\n{reason}\r\n").into_bytes()));
        let opened = self.open(events);
        if let Some(exec_id) = self.interrupt.take().and_then(|interrupt| interrupt.id) {
            let state = if opened {
                ExecState::Done
            } else {
                ExecState::Failed {
                    reason: "The console could not restart".into(),
                }
            };
            events.push(Event::Reply { exec_id, state });
        }
        Ok(())
    }
}

fn refuse_run(exec_id: ExecId, reason: &str, events: &mut Vec<Event>) {
    events.push(Event::Reply {
        exec_id,
        state: ExecState::Refused {
            reason: Filtered::new(reason),
        },
    });
}

fn discard_mark(bytes: usize, events: &mut Vec<Event>) {
    events.push(Event::Output(
        format!("\r\n[console output discarded: {bytes} bytes]\r\n").into_bytes(),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::console::{fixture_block, RunPermit};
    use std::cell::{Cell, RefCell};
    use std::os::windows::io::{AsRawHandle, OwnedHandle};
    use std::rc::Rc;
    use support_wire::session::Signal;
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    #[derive(Clone, Copy)]
    enum PipeStep {
        PayloadPartial,
        StartPartial,
        GoBlocked,
        Ready,
    }

    struct FakePipe {
        step: Cell<PipeStep>,
        go_writes: Cell<usize>,
        offers: Cell<usize>,
        withdrawals: Cell<usize>,
        fail_withdraw: Cell<bool>,
        drop_saw_exit: Cell<bool>,
        shell: RefCell<Option<OwnedHandle>>,
        advance_tick: Cell<Option<u64>>,
        tick: Cell<u64>,
    }

    impl FakePipe {
        fn new() -> Rc<Self> {
            Rc::new(Self {
                step: Cell::new(PipeStep::Ready),
                go_writes: Cell::default(),
                offers: Cell::default(),
                withdrawals: Cell::default(),
                fail_withdraw: Cell::default(),
                drop_saw_exit: Cell::default(),
                shell: RefCell::default(),
                advance_tick: Cell::default(),
                tick: Cell::new(run_clock_ms()),
            })
        }
    }

    struct FakeChannel(Rc<FakePipe>);

    impl Drop for FakeChannel {
        fn drop(&mut self) {
            if let Some(shell) = self.0.shell.borrow().as_ref() {
                self.0
                    .drop_saw_exit
                    .set(unsafe { WaitForSingleObject(shell.as_raw_handle(), 0) == WAIT_OBJECT_0 });
            }
        }
    }

    impl HandoffChannel for FakeChannel {
        fn offer(&mut self, _block: &ScriptBlock) -> io::Result<()> {
            self.0.offers.set(self.0.offers.get() + 1);
            Ok(())
        }

        fn advance(
            &mut self,
            _job: Option<&Job>,
            _terminal: Option<&Terminal>,
        ) -> io::Result<Offered> {
            if let Some(tick) = self.0.advance_tick.get() {
                self.0.tick.set(tick);
            }
            Ok(match self.0.step.get() {
                PipeStep::PayloadPartial | PipeStep::StartPartial => Offered::Waiting,
                PipeStep::GoBlocked | PipeStep::Ready => Offered::StartRequested,
            })
        }

        fn owns_editor(&self) -> bool {
            true
        }

        fn answer_go(&mut self) -> io::Result<bool> {
            if matches!(self.0.step.get(), PipeStep::GoBlocked) {
                return Ok(false);
            }
            self.0.go_writes.set(self.0.go_writes.get() + 1);
            Ok(true)
        }

        fn withdraw(&mut self) -> io::Result<()> {
            self.0.withdrawals.set(self.0.withdrawals.get() + 1);
            if self.0.fail_withdraw.get() {
                return Err(io::Error::other("fixture withdrawal failed"));
            }
            Ok(())
        }
    }

    fn fake_console(pipe: &Rc<FakePipe>) -> Engine {
        let mut engine = Engine::new();
        assert!(engine.open_with(&mut Vec::new(), |_| None));
        engine.channel = Some(Box::new(FakeChannel(pipe.clone())));
        engine.scripts_unavailable = false;
        engine.phase = Phase::Prompt;
        engine
    }

    fn offer(engine: &mut Engine, id: u8, deadline_ms: u64, events: &mut Vec<Event>) -> RunPermit {
        let mut block = fixture_block(id, engine.input.epoch, 1, "Write-Output fixture");
        block.authorization.console.id = engine.console_id.unwrap();
        block.authorization.deadline_ms = deadline_ms;
        let permit = RunPermit::new(&block.authorization).unwrap();
        engine
            .request(Request::Run(block, permit.id()), events)
            .unwrap();
        permit
    }

    #[test]
    fn helper_revocation_and_go_are_ordered_once_even_after_last_marker() {
        let pipe = FakePipe::new();
        let mut engine = fake_console(&pipe);
        let mut events = Vec::new();
        let now = Instant::now();
        let deadline = pipe.tick.get() + 60_000;
        let before = ExecId([1; 16]);
        engine
            .request(Request::RevokeRun(before), &mut events)
            .unwrap();
        let _permit = offer(&mut engine, 1, deadline, &mut events);
        engine
            .dispatch_script(|| now, || pipe.tick.get(), &mut events)
            .unwrap();
        assert_eq!(
            pipe.go_writes.get(),
            0,
            "a revoke processed before its offer must prevent GO"
        );
        assert!(
            matches!(events.pop(), Some(Event::RunRevoked { exec_id, started: false }) if exec_id == before)
        );

        let waiting = ExecId([2; 16]);
        let _permit = offer(&mut engine, 2, deadline, &mut events);
        engine
            .request(Request::RevokeRun(waiting), &mut events)
            .unwrap();
        engine
            .dispatch_script(|| now, || pipe.tick.get(), &mut events)
            .unwrap();
        assert_eq!(
            pipe.go_writes.get(),
            0,
            "withdrawal before GO must prevent the offered script starting"
        );
        assert_eq!(pipe.withdrawals.get(), 1);
        assert!(
            matches!(events.pop(), Some(Event::RunRevoked { exec_id, started: false }) if exec_id == waiting)
        );

        let started = ExecId([3; 16]);
        let _permit = offer(&mut engine, 3, deadline, &mut events);
        engine
            .dispatch_script(|| now, || pipe.tick.get(), &mut events)
            .unwrap();
        engine
            .request(Request::RevokeRun(started), &mut events)
            .unwrap();
        assert_eq!(
            pipe.withdrawals.get(),
            1,
            "a later revocation must leave the granted run alone"
        );
        assert!(
            matches!(events.pop(), Some(Event::RunRevoked { exec_id, started: true }) if exec_id == started)
        );
        engine
            .mark(Mark::ScriptStarted(started), &mut events)
            .unwrap();
        engine
            .mark(Mark::Finished { ok: true, code: 0 }, &mut events)
            .unwrap();
        engine.mark(Mark::Prompt, &mut events).unwrap();
        engine
            .request(Request::RevokeRun(started), &mut events)
            .unwrap();
        assert!(
            matches!(events.pop(), Some(Event::RunRevoked { exec_id, started: true }) if exec_id == started)
        );
        let _duplicate = offer(&mut engine, 3, deadline, &mut events);
        engine
            .dispatch_script(|| now, || pipe.tick.get(), &mut events)
            .unwrap();
        assert_eq!(
            pipe.go_writes.get(),
            1,
            "an execution id must never receive GO twice"
        );
    }

    #[test]
    fn helper_rechecks_the_deadline_at_start_after_channel_progress() {
        let pipe = FakePipe::new();
        let mut engine = fake_console(&pipe);
        let mut events = Vec::new();
        let deadline = pipe.tick.get() + 1;
        let _permit = offer(&mut engine, 1, deadline, &mut events);
        pipe.advance_tick.set(Some(deadline));
        engine
            .dispatch_script(Instant::now, || pipe.tick.get(), &mut events)
            .unwrap();
        assert_eq!(
            pipe.go_writes.get(),
            0,
            "a START that reaches its deadline before GO must expire"
        );
        assert!(matches!(
            events.last(),
            Some(Event::Reply { state: ExecState::Expired { reason }, .. }) if reason.as_str() == SCRIPT_EXPIRED
        ));
        assert_eq!(pipe.withdrawals.get(), 1);
    }

    #[test]
    fn partial_handoffs_release_the_editor_and_allow_the_next_offer() {
        for step in [
            PipeStep::PayloadPartial,
            PipeStep::StartPartial,
            PipeStep::GoBlocked,
        ] {
            let pipe = FakePipe::new();
            let mut engine = fake_console(&pipe);
            let mut events = Vec::new();
            let deadline = pipe.tick.get() + 60_000;
            pipe.step.set(step);
            let _first = offer(&mut engine, 1, deadline, &mut events);
            let until = engine.script.as_ref().unwrap().handoff_until;
            assert!(engine
                .dispatch_script(
                    || until - Duration::from_millis(1),
                    || pipe.tick.get(),
                    &mut events
                )
                .unwrap());
            assert!(
                !engine
                    .dispatch_script(|| until, || pipe.tick.get(), &mut events)
                    .unwrap(),
                "a stalled pre-GO handoff must release the editor at its lease deadline"
            );
            assert_eq!(pipe.go_writes.get(), 0);
            assert_eq!(pipe.withdrawals.get(), 1);
            assert!(matches!(
                events.last(),
                Some(Event::Reply { state: ExecState::Refused { reason }, .. }) if reason.as_str() == HANDOFF_TIMEOUT
            ));
            pipe.step.set(PipeStep::Ready);
            let _second = offer(&mut engine, 2, deadline, &mut events);
            assert!(engine
                .dispatch_script(Instant::now, || pipe.tick.get(), &mut events)
                .unwrap());
            assert_eq!(
                pipe.go_writes.get(),
                1,
                "the next offer must be able to start"
            );
        }
    }

    #[test]
    fn a_missing_start_marker_interrupts_then_closes_an_unresponsive_console() {
        let pipe = FakePipe::new();
        let mut engine = fake_console(&pipe);
        let mut events = Vec::new();
        let _permit = offer(&mut engine, 1, pipe.tick.get() + 60_000, &mut events);
        engine
            .dispatch_script(Instant::now, || pipe.tick.get(), &mut events)
            .unwrap();
        let until = engine.script.as_ref().unwrap().handoff_until;
        assert!(engine
            .dispatch_script(
                || until - Duration::from_millis(1),
                || pipe.tick.get(),
                &mut events
            )
            .unwrap());
        engine
            .dispatch_script(|| until, || pipe.tick.get(), &mut events)
            .unwrap();
        assert!(
            matches!(
                events.last(),
                Some(Event::Reply { state: ExecState::Failed { reason }, .. }) if reason.as_str() == START_UNCONFIRMED
            ),
            "an alive shell that never marks must fail the granted handoff"
        );
        let recovery = engine
            .interrupt
            .as_ref()
            .expect("the engine interrupted the shell")
            .deadline;
        assert_eq!(recovery, until + SCRIPT_RECOVERY);
        engine
            .poll_interrupt(recovery - Duration::from_millis(1), &mut events)
            .unwrap();
        assert!(engine.terminal.is_some());
        engine.poll_interrupt(recovery, &mut events).unwrap();
        assert!(
            engine.terminal.is_none(),
            "a missing recovery prompt must close the console"
        );
        assert!(events
            .iter()
            .any(|event| matches!(event, Event::State(state)
            if matches!(state.status, ConsoleStatus::Closed { .. }) && state.epoch > 0)));
    }

    #[test]
    fn a_failed_withdrawal_ends_the_shell_before_releasing_the_channel() {
        let pipe = FakePipe::new();
        let mut engine = fake_console(&pipe);
        let pid = engine.terminal.as_ref().unwrap().pid().unwrap();
        pipe.shell.replace(Some(
            crate::pipe_security::open_process(pid, super::super::link::SYNCHRONIZE).unwrap(),
        ));
        pipe.fail_withdraw.set(true);
        let mut events = Vec::new();
        let _permit = offer(&mut engine, 1, pipe.tick.get() + 60_000, &mut events);
        engine
            .request(Request::RevokeRun(ExecId([1; 16])), &mut events)
            .unwrap();
        assert!(
            pipe.drop_saw_exit.get(),
            "a failed withdrawal must keep the channel until the shell has exited"
        );
        assert!(events
            .iter()
            .any(|event| matches!(event, Event::State(state)
            if matches!(state.status, ConsoleStatus::Closed { .. }) && state.epoch > 0)));
    }

    #[test]
    fn channel_creation_failure_leaves_no_receiver_in_powershell() {
        let mut engine = Engine::new();
        let mut events = Vec::new();
        assert!(engine.open_with(&mut events, |_| None));
        engine
            .request(
                Request::Input(input(
                    0,
                    0,
                    concat!(
                        "if (Get-Command __dt_receive -ErrorAction SilentlyContinue) ",
                        "{ 'connector-' + 'present' } else { 'connector-' + 'absent' }\r"
                    ),
                )),
                &mut events,
            )
            .unwrap();
        poll_until(&mut engine, &mut events, |events| {
            events
                .iter()
                .any(|event| matches!(event, Event::LineFinished { .. }))
        });
        let output: Vec<u8> = events
            .iter()
            .filter_map(|event| match event {
                Event::Output(bytes) => Some(bytes.iter().copied()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            String::from_utf8_lossy(&output).contains("connector-absent"),
            "PowerShell must define no receiver without an owned channel"
        );
        let _permit = offer(&mut engine, 1, run_clock_ms() + 60_000, &mut events);
        assert!(matches!(
            events.last(),
            Some(Event::Reply {
                state: ExecState::Refused { .. },
                ..
            })
        ));
    }

    #[test]
    fn regression_ordinary_command_cannot_acknowledge_a_queued_script() {
        let exec_id = ExecId([42; 16]);
        let mut engine = Engine::new();
        let _permit = queued_script(&mut engine, 42, Stage::Granted);
        let mut events = Vec::new();
        engine.phase = Phase::Prompt;
        engine
            .mark(Mark::ScriptStarted(ExecId([41; 16])), &mut events)
            .unwrap();
        assert!(
            events.is_empty(),
            "a different execution id must never acknowledge the queued script"
        );
        engine
            .mark(
                Mark::Accepted("Write-Output interactive-fixture".into()),
                &mut events,
            )
            .unwrap();
        engine.mark(Mark::Started, &mut events).unwrap();
        assert_ne!(
            engine.running,
            Some(ActionId(exec_id.0)),
            "an ordinary command start must never acknowledge the queued script"
        );
        assert!(
            engine.script.is_some(),
            "an ordinary command must leave the script queued"
        );
    }

    #[test]
    fn a_script_for_a_closed_console_is_refused() {
        let block = fixture_block(2, 0, 1, "Write-Output fixture");
        let permit = RunPermit::new(&block.authorization).unwrap();
        let request = Request::Run(block, permit.id());
        let mut engine = Engine::new();
        let mut events = Vec::new();
        engine.request(request, &mut events).unwrap();
        assert!(
            matches!(events.as_slice(), [Event::Reply {
                exec_id,
                state: ExecState::Refused { .. },
            }] if *exec_id == ExecId([2; 16])),
            "{events:?}"
        );
    }

    fn queued_script(engine: &mut Engine, exec: u8, stage: Stage) -> RunPermit {
        let authorization = fixture_block(exec, 0, 1, "Write-Output fixture").authorization;
        let permit = RunPermit::new(&authorization).unwrap();
        engine.console_id = Some(authorization.console.id);
        engine
            .runs
            .insert(authorization.exec_id, stage != Stage::Waiting);
        engine.script = Some(Script {
            authorization,
            gate: RunGate::open(permit.id(), &authorization).unwrap(),
            stage,
            handoff_until: Instant::now() + Duration::from_millis(SCRIPT_HANDOFF_MS),
        });
        permit
    }

    #[test]
    fn dropping_the_app_permit_prevents_the_helper_start() {
        let mut engine = Engine::new();
        let permit = queued_script(&mut engine, 43, Stage::Waiting);
        drop(permit);
        let mut events = Vec::new();
        engine
            .dispatch_script(Instant::now, run_clock_ms, &mut events)
            .unwrap();
        assert!(
            matches!(events.as_slice(), [Event::Reply { exec_id, state: ExecState::Refused { .. } }]
                if *exec_id == ExecId([43; 16])),
            "an orphaned script waiting in the helper must receive a final refusal under its execution id: {events:?}"
        );
    }

    #[test]
    fn regression_a_fenced_epoch_cannot_start_from_the_helper_queue() {
        let mut engine = Engine::new();
        let _permit = queued_script(&mut engine, 44, Stage::Waiting);
        let mut events = Vec::new();
        engine.input.fence(&mut events);
        engine
            .dispatch_script(Instant::now, run_clock_ms, &mut events)
            .unwrap();
        assert!(
            matches!(events.as_slice(), [Event::Reply { exec_id, state: ExecState::Refused { .. } }]
                if *exec_id == ExecId([44; 16])),
            "a script from a fenced console epoch must receive a final refusal under its execution id: {events:?}"
        );
    }

    #[test]
    fn a_paste_writes_only_one_prompt_line_in_256_byte_pieces() {
        assert_eq!(write_len(b"first\rsecond\r", true, 256), 6);
        let mut long = vec![b'a'; 300];
        long.extend_from_slice(b"\rsecond\r");
        assert_eq!(write_len(&long, true, 256), 256);
        assert_eq!(write_len(&long[256..], true, 256), 45);
        assert_eq!(write_len(&long, false, 256), 256);
        assert_eq!(write_len(b"first\rsecond\r", false, 256), 13);
    }

    fn input(epoch: u64, offset: u64, text: &str) -> ConsoleInput {
        ConsoleInput {
            epoch,
            offset,
            data: text.into(),
        }
    }

    #[test]
    fn input_of_a_fenced_epoch_is_reported_skipped() {
        let now = Instant::now();
        let mut queue = Input::default();
        let mut events = Vec::new();
        assert!(queue.accept(input(0, 0, "abc"), now, &mut events));
        queue.fence(&mut events);
        events.clear();
        // Sent by the relay before the interrupt, delivered after the helper fenced epoch 0.
        assert!(queue.accept(input(0, 3, "def"), now, &mut events));
        assert!(
            matches!(
                events.as_slice(),
                [Event::Skipped(InputSkipped {
                    epoch: 0,
                    from: 3,
                    to: 6,
                    by: SkippedBy::Helper
                })]
            ),
            "{events:?}"
        );
        assert!(queue.chunks.is_empty());
    }

    #[test]
    fn replayed_offsets_and_interrupts_never_cross_the_epoch_fence() {
        let now = Instant::now();
        let mut engine = Engine::new();
        let mut events = Vec::new();
        engine.input.accept(input(0, 0, "abc"), now, &mut events);
        engine.input.accept(input(0, 1, "bcdef"), now, &mut events);
        engine.input.accept(input(0, 2, "cd"), now, &mut events);
        let bytes = engine.input.next(true).unwrap();
        assert_eq!(bytes, b"abc");
        engine.input.flight = Some(bytes.len());
        assert!(engine.input.next(true).is_none());
        engine.input.written(Ok(3), &mut events).unwrap();
        assert_eq!(engine.input.next(true).unwrap(), b"def");
        assert!(engine.input.accept(input(0, 6, "gh"), now, &mut events));
        let action_id = ActionId([1; 16]);
        engine.running = Some(action_id);
        let signal = |epoch, target_action_id| ConsoleSignal {
            exec_id: ExecId([8; 16]),
            epoch,
            target_action_id,
            signal: Signal::Interrupt,
        };
        assert!(engine.targets(&signal(0, action_id)));
        assert!(!engine.targets(&signal(0, ActionId([2; 16]))));
        engine.input.fence(&mut events);
        assert!(!engine.targets(&signal(0, action_id)));
        let skipped = events
            .iter()
            .filter_map(|event| match event {
                Event::Skipped(range) => Some((range.epoch, range.from, range.to)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(skipped, [(0, 3, 6), (0, 6, 8)]);
        engine.input.accept(input(0, 11, "late"), now, &mut events);
        engine.input.accept(input(1, 12, "new"), now, &mut events);
        assert_eq!(engine.input.next(true).unwrap(), b"new");
    }

    #[test]
    fn marks_are_stripped_and_exit_three_finishes_the_same_line_at_every_split() {
        let stream = b"before\x1b]633;E;tag;echo 'a;b'; exit 3\x07\x1b]633;C;tag\x1b\\after";
        for split in 0..=stream.len() {
            let mut engine = Engine::new();
            engine.marks.tag = "tag".into();
            let mut events = Vec::new();
            engine
                .consume_output(&stream[..split], &mut events, None)
                .unwrap();
            engine
                .consume_output(&stream[split..], &mut events, None)
                .unwrap();
            let id = match events
                .iter()
                .find(|event| matches!(event, Event::LineStarted { .. }))
            {
                Some(Event::LineStarted { action_id, text }) => {
                    assert_eq!(text.as_deref(), Some("echo 'a;b'; exit 3"));
                    *action_id
                }
                _ => panic!("start mark lost at split {split}"),
            };
            engine.finish_exit(Some(3), &mut events).unwrap();
            assert!(events.iter().any(|event| matches!(event,
                Event::LineFinished { action_id, failure: Some(failure) }
                    if *action_id == id && failure == "PowerShell exited with code 3"
            )));
            assert!(matches!(
                events.last(),
                Some(Event::State(ConsoleState {
                    running_action_id: None,
                    status: ConsoleStatus::Closed { exit_code: Some(3) },
                    ..
                }))
            ));
            let output: Vec<u8> = events
                .into_iter()
                .filter_map(|event| match event {
                    Event::Output(bytes) => Some(bytes),
                    _ => None,
                })
                .flatten()
                .collect();
            assert_eq!(output, b"beforeafter", "split {split}");
        }
    }

    #[test]
    fn malformed_and_oversized_markers_do_not_reach_console_output() {
        let mut engine = Engine::new();
        engine.marks.tag = "tag".into();
        let mut events = Vec::new();
        engine
            .consume_output(
                b"before\x1b]633;E;tag;cut off\x1b]633;E;tag;\x03invalid\x07",
                &mut events,
                None,
            )
            .unwrap();
        let mut oversized = b"\x1b]633;E;tag;".to_vec();
        oversized.extend(std::iter::repeat_n(b'x', MARK_MAX));
        oversized.push(0x1b);
        engine
            .consume_output(&oversized, &mut events, None)
            .unwrap();
        engine
            .consume_output(b"\\after\x1b]633;C;tag\x07", &mut events, None)
            .unwrap();
        let output: Vec<u8> = events
            .iter()
            .filter_map(|event| match event {
                Event::Output(bytes) => Some(bytes.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect();
        assert_eq!(output, b"beforeafter");
        assert!(events
            .iter()
            .any(|event| matches!(event, Event::LineStarted { text: None, .. })));
    }

    fn poll_until(
        engine: &mut Engine,
        events: &mut Vec<Event>,
        condition: impl Fn(&[Event]) -> bool,
    ) {
        let until = Instant::now() + Duration::from_secs(15);
        while !condition(events) {
            engine.poll(events).unwrap();
            assert!(
                Instant::now() < until,
                "console did not reach the expected state: {events:?}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn an_open_that_waited_past_its_deadline_starts_no_powershell() {
        let mut engine = Engine::new();
        let mut events = Vec::new();
        let late = ExecId([1; 16]);
        let stopped = engine
            .request(
                Request::Open(late, crate::support_client::Deadline(0)),
                &mut events,
            )
            .unwrap();
        assert!(!stopped, "an expired open must not stop the helper");
        assert!(
            engine.terminal.is_none(),
            "an open past its deadline started PowerShell"
        );
        assert!(
            matches!(
                events.as_slice(),
                [Event::Reply { exec_id, state: ExecState::Expired { .. } }] if *exec_id == late
            ),
            "an expired open must answer Expired: {events:?}"
        );
    }

    #[test]
    fn a_gap_discards_a_partial_command_and_restarts_the_input_epoch() {
        let mut engine = Engine::new();
        let mut events = Vec::new();
        engine
            .request(
                Request::Open(ExecId([1; 16]), crate::support_client::Deadline(u64::MAX)),
                &mut events,
            )
            .unwrap();
        engine
            .request(Request::Input(input(0, 0, "Get-")), &mut events)
            .unwrap();
        poll_until(&mut engine, &mut events, |events| {
            events.iter().any(|event| {
                matches!(event,
                    Event::Written(written) if written.epoch == 0 && written.offset == 4
                )
            })
        });

        engine
            .request(Request::Input(input(0, 8, "Process\r")), &mut events)
            .unwrap();
        assert_eq!(
            engine.input.queued, 0,
            "input after a gap was queued behind Get-"
        );
        assert!(
            events.iter().any(|event| matches!(
                event,
                Event::State(ConsoleState {
                    epoch: 1,
                    status: ConsoleStatus::Open,
                    ..
                })
            )),
            "the app did not receive the restarted epoch"
        );
        assert!(events.iter().any(|event| matches!(
            event,
            Event::Teardown {
                active_processes: 0
            }
        )));
        engine
            .request(Request::Input(input(0, 4, "Item\r")), &mut events)
            .unwrap();
        engine
            .request(Request::Input(input(1, 24, "exit 0\r")), &mut events)
            .unwrap();
        poll_until(&mut engine, &mut events, |events| {
            events.iter().any(|event| {
                matches!(
                    event,
                    Event::State(ConsoleState {
                        epoch: 2,
                        status: ConsoleStatus::Closed { exit_code: Some(0) },
                        ..
                    })
                )
            })
        });
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, Event::LineStarted { .. }))
                .count(),
            1
        );
    }

    #[test]
    fn terminal_close_discards_a_truncated_shell_marker() {
        let mut engine = Engine::new();
        let mut events = Vec::new();
        engine
            .request(
                Request::Open(ExecId([1; 16]), crate::support_client::Deadline(u64::MAX)),
                &mut events,
            )
            .unwrap();
        let until = Instant::now() + Duration::from_secs(15);
        while !matches!(engine.phase, Phase::Prompt) {
            engine.poll(&mut events).unwrap();
            assert!(
                Instant::now() < until,
                "PowerShell did not reach its prompt"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let marker = format!("visible\x1b]633;E;{};R2V0LURhdGU=", engine.marks.tag);
        engine
            .consume_output(marker.as_bytes(), &mut events, None)
            .unwrap();
        engine.request(Request::Stop, &mut events).unwrap();
        let output: Vec<u8> = events
            .into_iter()
            .filter_map(|event| match event {
                Event::Output(bytes) => Some(bytes),
                _ => None,
            })
            .flatten()
            .collect();
        let output = String::from_utf8_lossy(&output);
        assert!(output.contains("visible"));
        assert!(
            !output.contains("R2V0LURhdGU="),
            "truncated marker reached console output"
        );
    }

    /// Runs `body` after the integration script in a console shell and returns its output.
    fn run_integration_fixture(script: String, body: &str) -> String {
        let script = format!("{script}\n{body}\nexit 0");
        let job = Job::new().unwrap();
        let mut terminal = Terminal::start(&script, &job).unwrap();
        let until = Instant::now() + Duration::from_secs(30);
        while terminal.exit_code().unwrap().is_none() {
            assert!(
                Instant::now() < until,
                "shell integration fixture did not exit"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(terminal.teardown().unwrap(), 0);
        let mut bytes = Vec::new();
        while let Some(chunk) = terminal.output() {
            bytes.extend(chunk);
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[test]
    fn the_shell_takes_run_data_only_from_the_server_it_was_given() {
        use crate::pipe_security::Descriptor;
        use windows_sys::Win32::System::Pipes::{PIPE_NOWAIT, PIPE_TYPE_BYTE};

        let here = std::process::id();
        for (server, admitted) in [(here, "True"), (here.wrapping_add(4), "False")] {
            let tag = ActionId(rand::random()).to_hex();
            let _instance = Descriptor::new("D:P(A;;GA;;;WD)")
                .unwrap()
                .pipe(
                    &format!(r"\\.\pipe\DiagnosticTool.Run.{tag}"),
                    true,
                    PIPE_TYPE_BYTE | PIPE_NOWAIT,
                    1,
                )
                .unwrap();
            let output = run_integration_fixture(
                integration_script(&tag, Some(server)),
                &format!(
                    "$pipe = [IO.Pipes.NamedPipeClientStream]::new('.', 'DiagnosticTool.Run.{tag}', 'InOut')\n\
                     $pipe.Connect(5000)\n\
                     Write-Output \"from-helper=$(__dt_from_helper $pipe)\""
                ),
            );
            assert!(
                output.contains(&format!("from-helper={admitted}")),
                "server {server} (test process {here}) should give {admitted}: {output}"
            );
        }
    }

    #[test]
    fn shell_integration_command_text_is_visible_to_the_outbound_filter() {
        use support_wire::{
            console::ConsoleOutput,
            filter::{OutboundFilter, StreamFilter},
            messages::AppToRelay,
            text::StreamText,
        };

        const KEY: &str = "000011-000022-000033-000044-000055-000066-000077-000088";
        let script = integration_script("filter-fixture", None);
        let output = run_integration_fixture(
            script,
            &format!(
                "$global:__dt_reader = {{ 'Write-Output {KEY}' }}\n$null = PSConsoleHostReadLine"
            ),
        );
        let (_, marker) = output
            .split_once("\x1b]633;E;filter-fixture;")
            .expect("command marker");
        let text = marker.split(['\x07', '\x1b']).next().unwrap();
        let cut = "Write-Output ".len() + 4 * 7;
        let (first, last) = text.split_at(cut);
        let frame = |offset, part: &str| {
            let mut stream = StreamFilter::new();
            let head = stream.push(part.as_bytes());
            let tail = stream.finish();
            let data = StreamText::joined([&head, &tail]);
            assert_eq!(
                data.as_str(),
                part,
                "each piece passes the stream filter alone"
            );
            AppToRelay::ConsoleOutput(ConsoleOutput { offset, data })
        };
        let mut outbound = OutboundFilter::new();
        let head = outbound.encode(&frame(0, first)).unwrap();
        let tail = outbound.encode(&frame(cut as u64, last)).unwrap();
        assert!(
            head.as_str()
                .contains(&format!("Write-Output {}", &KEY[..4 * 7]))
                && tail.as_str().contains(&"*".repeat(KEY.len() - 4 * 7)),
            "the outbound filter could not mask the shell marker's fixture key"
        );
    }

    #[test]
    fn powershell_marks_a_paste_as_two_actions_and_finalises_exit_three() {
        let mut engine = Engine::new();
        let mut events = Vec::new();
        engine
            .request(
                Request::Open(ExecId([1; 16]), crate::support_client::Deadline(u64::MAX)),
                &mut events,
            )
            .unwrap();
        assert!(
            events.iter().any(|event| matches!(
                event,
                Event::Reply {
                    state: ExecState::Done,
                    ..
                }
            )),
            "{events:?}"
        );
        engine
            .request(
                Request::Input(input(0, 0, "Get-Date\rexit 3\r")),
                &mut events,
            )
            .unwrap();
        poll_until(&mut engine, &mut events, |events| {
            events.iter().any(|event| {
                matches!(
                    event,
                    Event::Teardown {
                        active_processes: 0
                    }
                )
            })
        });
        let starts: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                Event::LineStarted { action_id, text } => Some((*action_id, text.as_deref())),
                _ => None,
            })
            .collect();
        assert_eq!(starts.len(), 2, "{events:?}");
        // The stock PSReadLine loads, so each line carries the text that was typed.
        assert_eq!(starts[0].1, Some("Get-Date"));
        assert_eq!(starts[1].1, Some("exit 3"));
        assert!(events.iter().any(|event| matches!(event,
            Event::LineFinished { action_id, failure: None } if *action_id == starts[0].0
        )));
        assert!(events.iter().any(|event| matches!(event,
            Event::LineFinished { action_id, failure: Some(failure) }
                if *action_id == starts[1].0 && failure == "PowerShell exited with code 3"
        )));
        assert!(events.iter().any(|event| matches!(
            event,
            Event::State(ConsoleState {
                status: ConsoleStatus::Closed { exit_code: Some(3) },
                ..
            })
        )));
    }

    #[test]
    fn interrupt_fences_a_running_paste_and_refuses_its_stale_target() {
        let mut engine = Engine::new();
        let mut events = Vec::new();
        let first = format!(
            "{}Start-Sleep -Seconds 30\r",
            " ".repeat(CONSOLE_INPUT_WRITE)
        );
        let remaining = "exit 91\r";
        let paste = format!("{first}{remaining}");
        engine
            .request(
                Request::Open(ExecId([1; 16]), crate::support_client::Deadline(u64::MAX)),
                &mut events,
            )
            .unwrap();
        assert!(
            events.iter().any(|event| matches!(
                event,
                Event::Reply {
                    state: ExecState::Done,
                    ..
                }
            )),
            "{events:?}"
        );
        engine
            .request(Request::Input(input(0, 0, &first)), &mut events)
            .unwrap();
        poll_until(&mut engine, &mut events, |events| {
            events
                .iter()
                .any(|event| matches!(event, Event::LineStarted { .. }))
                && events.iter().any(|event| {
                    matches!(
                        event, Event::Written(written) if written.offset == first.len() as u64
                    )
                })
        });
        let target = engine.running.unwrap();
        engine
            .request(
                Request::Input(input(0, first.len() as u64, remaining)),
                &mut events,
            )
            .unwrap();
        for _ in 0..4 {
            engine.poll(&mut events).unwrap();
            assert_eq!(engine.input.queued, remaining.len());
            assert!(
                engine.input.flight.is_none(),
                "a second paste fragment entered the running shell"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let signal = |id, epoch, target_action_id| {
            Request::Interrupt(ConsoleSignal {
                exec_id: ExecId([id; 16]),
                epoch,
                target_action_id,
                signal: Signal::Interrupt,
            })
        };
        engine
            .request(signal(2, 0, ActionId([0; 16])), &mut events)
            .unwrap();
        assert!(matches!(
            events.last(),
            Some(Event::Reply {
                state: ExecState::Expired { .. },
                ..
            })
        ));
        let _permit = queued_script(&mut engine, 45, Stage::Waiting);
        engine.request(signal(3, 0, target), &mut events).unwrap();
        poll_until(&mut engine, &mut events, |events| {
            events.iter().any(|event| {
                matches!(event,
                    Event::Reply { exec_id, state: ExecState::Done } if *exec_id == ExecId([3; 16])
                )
            })
        });
        assert_eq!(engine.input.epoch, 1);
        assert!(
            events.iter().any(|event| matches!(event, Event::Reply {
            exec_id, state: ExecState::Refused { reason }
        } if *exec_id == ExecId([45; 16]) && reason.as_str().contains("epoch"))),
            "an interrupt must refuse a script waiting in the fenced epoch under its execution id"
        );
        assert!(events.iter().any(|event| matches!(event,
            Event::Skipped(range) if range.epoch == 0 && range.from == first.len() as u64 && range.to == paste.len() as u64
        )));
        engine.request(signal(4, 0, target), &mut events).unwrap();
        assert!(matches!(
            events.last(),
            Some(Event::Reply {
                state: ExecState::Expired { .. },
                ..
            })
        ));
        engine
            .request(
                Request::Input(input(1, paste.len() as u64, "exit 0\r")),
                &mut events,
            )
            .unwrap();
        poll_until(&mut engine, &mut events, |events| {
            events.iter().any(|event| {
                matches!(
                    event,
                    Event::State(ConsoleState {
                        status: ConsoleStatus::Closed { exit_code: Some(0) },
                        ..
                    })
                )
            })
        });
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, Event::LineStarted { .. }))
                .count(),
            2
        );
    }
}
