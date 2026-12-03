//! The locally consented friend link to the support relay.
#[cfg(windows)]
#[path = "console/support.rs"]
mod console_hook;
#[cfg(feature = "e2e")]
pub(crate) mod e2e;
mod identity;
mod seal;
mod state;
#[cfg(test)]
mod tests;
mod views;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RunAuthorization {
    pub exec_id: ExecId,
    pub session_id: SessionId,
    pub machine: Fingerprint,
    pub console: support_wire::request::ScriptConsole,
    pub script_id: ScriptId,
    pub version: u64,
    pub deadline_ms: u64,
}

pub(crate) const SCRIPT_EXPIRED: &str = "the script run expired before it started";
#[cfg(windows)]
const SCRIPT_LINK_DROPPED: &str = "the link dropped before the script started";

/// One absolute deadline on the run clock, which the app and its helper share (GetTickCount64
/// on Windows). A bounded command gets it once, from its Ready anchor and the validity the
/// relay gave, capped by the command's own bound; every queue and the final action read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Deadline(pub u64);

impl Deadline {
    pub(crate) fn after(anchor_ms: u64, valid_for_ms: u64, bound_ms: u64) -> Self {
        Self(anchor_ms.saturating_add(valid_for_ms.min(bound_ms)))
    }

    pub(crate) fn passed(self) -> bool {
        run_clock_ms() >= self.0
    }

    pub(crate) fn left(self) -> Duration {
        Duration::from_millis(self.0.saturating_sub(run_clock_ms()))
    }
}

pub(crate) fn run_clock_ms() -> u64 {
    #[cfg(windows)]
    {
        unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() }
    }
    #[cfg(not(windows))]
    {
        static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_millis() as u64
    }
}

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{
    stream::{SplitSink, SplitStream},
    SinkExt, StreamExt,
};
use rustls::{ClientConfig, RootCertStore};
use support_wire::{
    action::{ActionKind, ActionRecord, ActionState, Actor, ArgValue, Progress},
    envelope::{self, close},
    exec::{self, ExecAnswer, ExecState, Resend},
    filter::OutboundFilter,
    ids::{ActionId, ExecId, Fingerprint, GrantId, ResumeToken, ScriptId, SessionId},
    limits,
    messages::{AppToRelay, ExecStates, ExecutionReady, Link, RelayToApp},
    request::AppScriptRun,
    seal::{SealingKey, UnlockKey},
    session::{
        AppInvoke, Bye, ByeReason, ConsoleSignal, EndReason, KeepAwakeState, RelayCursors,
        UnlockAck, UnlockResult, Welcome,
    },
    text::Filtered,
    view::ViewRef,
};
use tokio::{
    net::TcpStream,
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
    time::{sleep, sleep_until, timeout, Instant as TokioInstant},
};
use tokio_rustls::{client::TlsStream, TlsConnector};
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{protocol::WebSocketConfig, Message},
    WebSocketStream,
};

use crate::action_journal::{now_ms, ActionJournal};
use crate::remote_policy::RemotePolicy;
use crate::support_transport::{command_lifetime, execute_typed, Ran};
use identity::Identity;
use state::{activity, ExecutionTable};
pub use state::{ConsoleAccess, Streams};
pub use views::{ClickViews, ViewSlot};

const TRANSFER_TIMEOUT: Duration = Duration::from_secs(5);
const BYE_TIMEOUT: Duration = Duration::from_millis(limits::BYE_SEND_MS);
const POLL_INTERVAL: Duration = Duration::from_millis(limits::CONSOLE_COALESCE_MS);
const JOURNAL_ACK_TIMEOUT: Duration = TRANSFER_TIMEOUT;
const JOURNAL_BACKOFF: Duration = Duration::from_millis(100);
const JOURNAL_ATTEMPTS: u32 = 3;
const WORK_LIMIT: usize = 16;
// A script row is cut so one journal entry fits a catch-up page even when JSON escaping
// grows its text sixfold.
const ROW_BODY_MAX: usize = 12 * 1024;
const ROW_LINE_MAX: usize = 256;
const ROW_PARAMS: usize = 16;
pub const SESSION_LIFETIME: Duration = Duration::from_secs(60 * 60);
pub const CONSOLE_OPEN_CONTROL: &str = "ui.main.console_open";

#[derive(Debug)]
pub enum Event {
    Code(String),
    Waiting,
    Paired,
    Busy(String),
    Retrying,
    Click(UiClick),
    KeepAwake(KeepAwakeState),
    Expiring,
    Activity(String),
    Ended(&'static str),
}

/// A received replica click stays in the execution table while the GUI owns its reply.
#[derive(Debug)]
pub struct UiClick {
    pub command: Filtered,
    view: Option<ViewRef>,
    expires: Deadline,
    reply: oneshot::Sender<ExecState>,
}

impl UiClick {
    fn new(invoke: AppInvoke, expires: Deadline) -> (Self, oneshot::Receiver<ExecState>) {
        let (reply, result) = oneshot::channel();
        (
            Self {
                command: invoke.command,
                view: invoke.view,
                expires,
                reply,
            },
            result,
        )
    }

    pub fn dispatch<T>(self, views: &ClickViews, target: Option<T>, run: impl FnOnce(T)) {
        let result = self.check(views);
        let (answer, target) = match (result, target) {
            (Ok(()), Some(target)) => (ExecState::Done, Some(target)),
            (Ok(()), None) => (refused("the control is unavailable"), None),
            (Err(reason), _) => (reason, None),
        };
        if self.reply.send(answer).is_ok() {
            if let Some(target) = target {
                run(target);
            }
        }
    }

    fn check(&self, views: &ClickViews) -> Result<(), ExecState> {
        if self.expires.passed() {
            return Err(expired("the click expired"));
        }
        let (Some(named), Some(shown)) = (views.named(), views.shown()) else {
            return Err(refused("the view changed before the click arrived"));
        };
        let command = self.command.as_str();
        let Some(seen) = views::control(&named.view, command) else {
            return Err(refused("the control is unavailable"));
        };
        match views::control(shown, command) {
            None => Err(refused("the control is unavailable")),
            Some(now) if now.caption != seen.caption => {
                Err(refused("the control changed before the click arrived"))
            }
            Some(now) if !now.enabled => Err(refused("the control is disabled")),
            Some(_) => Ok(()),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Stop {
    pub reason: Option<ByeReason>,
    pub at: Instant,
}

pub struct LocalSession {
    pub stop: watch::Receiver<Option<Stop>>,
    pub pause: Arc<AtomicBool>,
    pub streams: Arc<Mutex<Streams>>,
    pub journal: Arc<Mutex<ActionJournal>>,
    pub started: Instant,
}

pub async fn run(endpoint: &str, local: LocalSession, events: impl Fn(Event)) {
    run_mode(endpoint, local, events, false).await;
}

#[cfg(windows)]
pub async fn run_with_console(endpoint: &str, local: LocalSession, events: impl Fn(Event)) {
    run_mode(endpoint, local, events, true).await;
}

async fn run_mode(endpoint: &str, local: LocalSession, events: impl Fn(Event), console: bool) {
    let result = match (
        Endpoint::for_run(endpoint),
        Identity::load(),
        seal::SessionSeal::generate(),
    ) {
        (Ok(endpoint), Ok(identity), Ok(seal)) => {
            run_session(endpoint, identity, seal, local, &events, console).await
        }
        _ => "Support connection unavailable",
    };
    events(Event::Ended(result));
}

struct Endpoint {
    url: String,
    host: String,
    tls: Arc<ClientConfig>,
    #[cfg(any(test, feature = "e2e"))]
    address: Option<std::net::SocketAddr>,
}

impl Endpoint {
    fn new(origin: &str) -> Result<Self, String> {
        crate::site_rules::check_support_endpoint(origin)?;
        let host = origin.strip_prefix("https://").ok_or("HTTPS required")?;
        Ok(Self {
            url: format!("wss://{host}/friend/ws"),
            host: host.to_owned(),
            tls: tls_config(RootCertStore::from_iter(
                webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
            )),
            #[cfg(any(test, feature = "e2e"))]
            address: None,
        })
    }

    fn for_run(origin: &str) -> Result<Self, String> {
        let endpoint = Self::new(origin)?;
        #[cfg(feature = "e2e")]
        let endpoint = endpoint.with_e2e(e2e::Overrides::from_env()?)?;
        Ok(endpoint)
    }

    // Both overrides name a local test front, so they apply to the localhost origin only.
    #[cfg(feature = "e2e")]
    fn with_e2e(mut self, overrides: e2e::Overrides) -> Result<Self, String> {
        if self.host != "localhost" && (overrides.root.is_some() || overrides.address.is_some()) {
            return Err("test overrides need the localhost origin".into());
        }
        if let Some(root) = overrides.root {
            self = self.with_test_root(root);
        }
        self.address = overrides.address;
        Ok(self)
    }

    #[cfg(any(all(test, debug_assertions), feature = "e2e"))]
    fn with_test_root(mut self, certificate: rustls::pki_types::CertificateDer<'static>) -> Self {
        assert_eq!(self.host, "localhost");
        let mut roots = RootCertStore::empty();
        roots.add(certificate).expect("fixture root");
        self.tls = tls_config(roots);
        self
    }

    async fn socket(&self) -> Result<Socket, LinkError> {
        #[cfg(any(test, feature = "e2e"))]
        let stream = if let Some(address) = self.address {
            TcpStream::connect(address).await
        } else {
            TcpStream::connect((self.host.as_str(), 443)).await
        };
        #[cfg(not(any(test, feature = "e2e")))]
        let stream = TcpStream::connect((self.host.as_str(), 443)).await;
        let stream = stream.map_err(|_| LinkError::Dropped)?;
        let host = rustls::pki_types::ServerName::try_from(self.host.clone())
            .map_err(|_| LinkError::Refused)?;
        let stream = TlsConnector::from(self.tls.clone())
            .connect(host, stream)
            .await
            .map_err(|_| LinkError::Dropped)?;
        let config = WebSocketConfig::default()
            .max_message_size(Some(limits::MESSAGE_MAX))
            .max_frame_size(Some(limits::MESSAGE_MAX));
        let (socket, _) = client_async_with_config(&self.url, stream, Some(config))
            .await
            .map_err(|_| LinkError::Dropped)?;
        Ok(socket)
    }
}

fn tls_config(roots: RootCertStore) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("ring TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

type Socket = WebSocketStream<TlsStream<TcpStream>>;
type Reader = SplitStream<Socket>;

#[derive(Debug, PartialEq, Eq)]
enum LinkError {
    Dropped,
    JournalStalled,
    Closed(u16, Filtered),
    Refused,
    Oversize,
}

struct WriteRequest {
    message: AppToRelay,
    result: oneshot::Sender<Result<Option<u64>, LinkError>>,
}

struct Writer {
    queue: mpsc::Sender<WriteRequest>,
    task: JoinHandle<()>,
}

impl Writer {
    fn start(sink: SplitSink<Socket, Message>, filter: Arc<Mutex<OutboundFilter>>) -> Self {
        let (queue, receiver) = mpsc::channel(1);
        Self {
            queue,
            task: tokio::spawn(write_frames(sink, receiver, filter)),
        }
    }

    async fn send(&self, message: AppToRelay) -> Result<Option<u64>, LinkError> {
        let (result, pending) = oneshot::channel();
        self.queue
            .send(WriteRequest { message, result })
            .await
            .map_err(|_| LinkError::Dropped)?;
        pending.await.map_err(|_| LinkError::Dropped)?
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn write_frames(
    mut sink: SplitSink<Socket, Message>,
    mut queue: mpsc::Receiver<WriteRequest>,
    filter: Arc<Mutex<OutboundFilter>>,
) {
    while let Some(WriteRequest {
        mut message,
        result,
    }) = queue.recv().await
    {
        let encoded = if matches!(message, AppToRelay::Hello(_)) {
            // Scan the generated version independently of the session's text carry.
            writer_frame(&mut message, &mut OutboundFilter::new())
        } else {
            writer_frame(&mut message, &mut filter.lock().unwrap())
        };
        let frame = match encoded {
            Ok(frame) => frame,
            Err(error) => {
                let _ = result.send(Err(error));
                continue;
            }
        };
        let through = match message {
            AppToRelay::JournalEntries(page) => page.entries.last().map(|last| last.index),
            AppToRelay::JournalGap(gap) => Some(gap.to),
            _ => None,
        };
        let wrote = timeout(
            TRANSFER_TIMEOUT,
            sink.send(Message::Text(frame.as_str().into())),
        )
        .await;
        let ok = matches!(wrote, Ok(Ok(())));
        let _ = result.send(if ok {
            Ok(through)
        } else {
            Err(LinkError::Dropped)
        });
        if !ok {
            return;
        }
    }
}

fn writer_frame(
    message: &mut AppToRelay,
    filter: &mut OutboundFilter,
) -> Result<envelope::Frame, LinkError> {
    loop {
        match filter.encode(message) {
            Ok(frame) => return Ok(frame),
            Err(envelope::WireError::TooLarge { .. }) => match message {
                AppToRelay::JournalEntries(page) if page.entries.len() > 1 => {
                    page.entries.truncate(page.entries.len() / 2)
                }
                _ => return Err(LinkError::Oversize),
            },
            Err(_) => return Err(LinkError::Refused),
        }
    }
}

/// The next frame from the relay, with the run clock read when it arrived, before decoding.
async fn receive(reader: &mut Reader) -> Result<(u64, RelayToApp), LinkError> {
    loop {
        match reader.next().await {
            Some(Ok(Message::Text(text))) => {
                let arrived_ms = run_clock_ms();
                return envelope::decode::<RelayToApp>(Link::Friend, text.as_str())
                    .map(|frame| (arrived_ms, frame.body))
                    .map_err(|_| LinkError::Refused);
            }
            Some(Ok(Message::Close(frame))) => {
                return Err(frame.map_or(LinkError::Dropped, |frame| {
                    LinkError::Closed(frame.code.into(), Filtered::cut(frame.reason.as_str(), 123))
                }))
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            Some(Ok(_)) => return Err(LinkError::Refused),
            _ => return Err(LinkError::Dropped),
        }
    }
}

async fn authenticate(
    endpoint: &Endpoint,
    identity: &Identity,
    sealing: SealingKey,
    token: Option<&ResumeToken>,
    filter: Arc<Mutex<OutboundFilter>>,
) -> Result<(Writer, Reader, Welcome), LinkError> {
    let (sink, mut reader) = endpoint.socket().await?.split();
    let writer = Writer::start(sink, filter);
    writer
        .send(AppToRelay::Hello(identity.hello(sealing, token)))
        .await?;
    let (_, RelayToApp::Challenge(challenge)) = receive(&mut reader).await? else {
        return Err(LinkError::Refused);
    };
    writer
        .send(AppToRelay::Proof(identity.proof(challenge.nonce)))
        .await?;
    let (_, RelayToApp::Welcome(welcome)) = receive(&mut reader).await? else {
        return Err(LinkError::Refused);
    };
    Ok((writer, reader, welcome))
}

struct SessionState {
    #[cfg(windows)]
    console: Option<console_hook::Console>,
    #[cfg(windows)]
    keep_awake: Option<crate::keep_awake::KeepAwake>,
    #[cfg(windows)]
    sample_pc: Option<state::SamplePc>,
    table: ExecutionTable,
    journal: Arc<Mutex<ActionJournal>>,
    pending_records: VecDeque<PendingRecord>,
    deferred: VecDeque<Command>,
    control: BTreeMap<ExecId, ExecState>,
    queue: VecDeque<Work>,
    clicks: Vec<PendingClick>,
    running: Option<Running>,
    paired: bool,
    session: Option<SessionId>,
    machine: Option<Fingerprint>,
    /// This session's sealing key pair; its public half is in every hello of the session.
    seal: Option<seal::SessionSeal>,
    /// The newest version of each script this session has accepted a run of.
    script_versions: BTreeMap<ScriptId, u64>,
}

struct Work {
    action: ActionRecord,
    args: Vec<String>,
    expires: Instant,
}

struct Running {
    id: ExecId,
    record: ActionRecord,
    cancel: Arc<AtomicBool>,
    task: JoinHandle<(Instant, Result<Ran, String>)>,
    deadline: Instant,
    progress: Arc<Mutex<Option<Progress>>>,
}

impl Running {
    fn take_progress(&mut self) -> Option<PendingRecord> {
        let latest = self.progress.lock().unwrap().take()?;
        let mut record = self.record.clone();
        record.progress = Some(latest);
        Some(PendingRecord {
            record,
            answer: None,
        })
    }
}

struct PendingRecord {
    record: ActionRecord,
    answer: Option<(ExecId, ExecState)>,
}

struct PendingClick {
    record: ActionRecord,
    reply: oneshot::Receiver<ExecState>,
    #[cfg(windows)]
    expires: Deadline,
}

struct Command {
    record: ActionRecord,
    effect: CommandEffect,
    /// Set from Ready for a bounded invoke; none for anything else.
    deadline: Option<Deadline>,
}

enum CommandEffect {
    Invoke(AppInvoke),
    Cancel(ExecId),
    ConsoleSignal(ConsoleSignal),
    KeepAwake(bool),
    Script(Box<AppScriptRun>, RunAuthorization),
}

fn command_record(id: ExecId, actor: Actor, kind: ActionKind, command: Filtered) -> ActionRecord {
    ActionRecord {
        action_id: ActionId(id.0),
        exec_id: Some(id),
        actor,
        kind,
        command,
        args: Default::default(),
        started_ms: None,
        ended_ms: None,
        state: ActionState::Queued,
        outcome: None,
        error: None,
        progress: None,
    }
}

/// The `bitlocker.unlock` row, built from the command: the volume, and the key withheld.
fn unlock_record(key: &UnlockKey) -> ActionRecord {
    let mut record = command_record(
        key.exec_id,
        Actor::App,
        ActionKind::Toolkit,
        "bitlocker.unlock".into(),
    );
    record.args = [
        (
            "volume",
            ArgValue::Text {
                value: key.volume.clone(),
            },
        ),
        ("key", ArgValue::RecoveryKeyWithheld),
    ]
    .into_iter()
    .collect();
    record
}

/// The `unlock_ack` for a final state; a key still being handled has none yet.
fn unlock_answer(exec_id: ExecId, state: &ExecState) -> Option<UnlockAck> {
    let result = match state {
        ExecState::Done => UnlockResult::Accepted,
        ExecState::Refused { reason }
        | ExecState::Failed { reason }
        | ExecState::Expired { reason } => UnlockResult::Refused {
            reason: reason.clone(),
        },
        ExecState::Cancelled => UnlockResult::Refused {
            reason: "cancelled".into(),
        },
        ExecState::TimedOut => UnlockResult::Refused {
            reason: "timed out".into(),
        },
        _ => return None,
    };
    Some(UnlockAck { exec_id, result })
}

fn invoke_record(invoke: &AppInvoke) -> ActionRecord {
    let kind = if matches!(
        invoke.command.as_str(),
        "console.open" | CONSOLE_OPEN_CONTROL
    ) {
        ActionKind::Console
    } else if invoke.command.starts_with("ui.") {
        ActionKind::Ui
    } else {
        ActionKind::Toolkit
    };
    let mut record = command_record(
        invoke.exec_id,
        invoke.actor.into(),
        kind,
        invoke.command.clone(),
    );
    if !invoke.args.is_empty() {
        record.args = [(
            "arguments",
            ArgValue::Tokens {
                value: invoke.args.clone(),
            },
        )]
        .into_iter()
        .collect();
    }
    record
}

/// The `script.run` row: name, version, first line, the body and parameters, secrets withheld.
fn script_record(run: &AppScriptRun) -> ActionRecord {
    let mut record = command_record(
        run.exec_id,
        run.actor.into(),
        ActionKind::Script,
        "script.run".into(),
    );
    let params = run
        .params
        .iter()
        .take(ROW_PARAMS)
        .map(|(name, value)| {
            let value = if run
                .secret_params
                .iter()
                .any(|secret| secret.as_str() == name)
            {
                ArgValue::withheld(value).display()
            } else {
                value.clone()
            };
            Filtered::cut(&format!("{name}={value}"), ROW_LINE_MAX)
        })
        .collect();
    let first_line = run.body.lines().next().unwrap_or_default();
    record.args = [
        (
            "name",
            ArgValue::Text {
                value: run.name.clone(),
            },
        ),
        (
            "version",
            ArgValue::Number {
                value: i64::try_from(run.version).unwrap_or(i64::MAX),
            },
        ),
        (
            "first_line",
            ArgValue::Text {
                value: Filtered::cut(first_line, ROW_LINE_MAX),
            },
        ),
        (
            "body",
            ArgValue::Text {
                value: Filtered::cut(&run.body, ROW_BODY_MAX),
            },
        ),
        ("params", ArgValue::Tokens { value: params }),
    ]
    .into_iter()
    .collect();
    record
}

impl Command {
    fn from_message(message: RelayToApp, anchor_ms: u64) -> Option<Self> {
        use CommandEffect::{Cancel, Invoke};
        let record = |id, kind, command| command_record(id, Actor::App, kind, command);
        let (record, effect) = match message {
            RelayToApp::Invoke(invoke) => (invoke_record(&invoke), Invoke(invoke)),
            RelayToApp::Cancel(cancel) => (
                record(cancel.exec_id, ActionKind::Session, "action.cancel".into()),
                Cancel(cancel.target_exec_id),
            ),
            RelayToApp::ScriptRun(run) => {
                let authorization = RunAuthorization {
                    exec_id: run.exec_id,
                    session_id: run.session_id,
                    machine: run.machine,
                    console: run.console,
                    script_id: run.script_id,
                    version: run.version,
                    deadline_ms: Deadline::after(
                        anchor_ms,
                        run.valid_for_ms,
                        limits::SCRIPT_RUN_VALID_MS,
                    )
                    .0,
                };
                (
                    script_record(&run),
                    CommandEffect::Script(Box::new(run), authorization),
                )
            }
            RelayToApp::ConsoleSignal(signal) => (
                record(
                    signal.exec_id,
                    ActionKind::Console,
                    "console.interrupt".into(),
                ),
                CommandEffect::ConsoleSignal(signal),
            ),
            RelayToApp::KeepAwake(awake) => (
                record(
                    awake.exec_id,
                    ActionKind::Session,
                    "session.keep_awake".into(),
                ),
                CommandEffect::KeepAwake(awake.on),
            ),
            _ => return None,
        };
        let deadline = match &effect {
            CommandEffect::Invoke(invoke) => invoke_bound_ms(invoke)
                .map(|bound| Deadline::after(anchor_ms, invoke.valid_for_ms, bound)),
            _ => None,
        };
        Some(Self {
            record,
            effect,
            deadline,
        })
    }

    fn expired(&self) -> bool {
        self.deadline.is_some_and(Deadline::passed)
    }
}

/// The longest an invoke may wait before it runs: a click's age limit for a replica click or
/// a console open, the resend window for a command that has one, none otherwise.
fn invoke_bound_ms(invoke: &AppInvoke) -> Option<u64> {
    if invoke.command.starts_with("ui.") || invoke.command.as_str() == "console.open" {
        return Some(exec::CLICK_MAX_AGE_MS);
    }
    match exec::resend(&invoke.command) {
        Resend::Within(seconds) => Some(seconds.saturating_mul(1000)),
        _ => None,
    }
}

impl Drop for SessionState {
    fn drop(&mut self) {
        self.stop_work();
    }
}

impl SessionState {
    fn stop_work(&self) {
        if let Some(running) = &self.running {
            running.cancel.store(true, Ordering::SeqCst);
        }
    }

    fn new(journal: Arc<Mutex<ActionJournal>>) -> Self {
        Self {
            #[cfg(windows)]
            console: None,
            #[cfg(windows)]
            keep_awake: None,
            #[cfg(windows)]
            sample_pc: None,
            table: ExecutionTable::new(limits::EXEC_TABLE_ENTRIES),
            journal,
            pending_records: VecDeque::new(),
            deferred: VecDeque::new(),
            control: BTreeMap::new(),
            queue: VecDeque::new(),
            clicks: Vec::new(),
            running: None,
            paired: false,
            session: None,
            machine: None,
            seal: None,
            script_versions: BTreeMap::new(),
        }
    }

    fn set_awake_active(&self, _active: bool) -> Option<KeepAwakeState> {
        #[cfg(windows)]
        if let Some(awake) = &self.keep_awake {
            return Some(awake.active(_active));
        }
        None
    }

    fn awake_state(&self) -> Option<KeepAwakeState> {
        #[cfg(windows)]
        if let Some(awake) = &self.keep_awake {
            return Some(awake.state());
        }
        None
    }

    fn apply_awake(&self, _on: bool) -> ExecState {
        #[cfg(windows)]
        if let Some(awake) = &self.keep_awake {
            return if awake.toggle(_on).held == _on {
                ExecState::Done
            } else {
                ExecState::Failed {
                    reason: "Windows could not change the keep-awake request".into(),
                }
            };
        }
        refused("keep awake is unavailable")
    }

    async fn dispatch_next(
        &mut self,
        paused: bool,
        events: &impl Fn(Event),
    ) -> Option<KeepAwakeState> {
        if self
            .deferred
            .front()
            .is_some_and(|command| matches!(command.effect, CommandEffect::Cancel(_)))
        {
            self.finish_ready().await;
            self.expire_commands(Instant::now());
        }
        let command = self.deferred.pop_front()?;
        let report_awake = matches!(command.effect, CommandEffect::KeepAwake(_));
        self.submit(command.record, |state, record| match command.effect {
            CommandEffect::Invoke(invoke) => {
                state.dispatch_invoke(invoke, command.deadline, record, paused, events)
            }
            CommandEffect::Cancel(_target) => {
                #[cfg(windows)]
                if let Some(answer) = state.cancel_script(_target, record) {
                    return answer;
                }
                state.cancel(_target)
            }
            CommandEffect::ConsoleSignal(_signal) => {
                #[cfg(windows)]
                if let Some(console) = &mut state.console {
                    return console.signal(_signal, record);
                }
                ExecState::target_ended()
            }
            CommandEffect::KeepAwake(on) => state.apply_awake(on),
            CommandEffect::Script(run, authorization) => {
                state.accept_script(*run, authorization, record)
            }
        });
        report_awake.then(|| self.awake_state()).flatten()
    }

    /// The one gate every invoke passes: unbounded commands are refused, a passed deadline
    /// expires it, and the rest go to the click queue or the work queue with that deadline.
    fn dispatch_invoke(
        &mut self,
        invoke: AppInvoke,
        deadline: Option<Deadline>,
        record: &ActionRecord,
        paused: bool,
        events: &impl Fn(Event),
    ) -> ExecState {
        match deadline {
            None => refused("command unavailable"),
            Some(deadline) if deadline.passed() => expired("command expired before delivery"),
            Some(deadline) if invoke.command.starts_with("ui.") => {
                self.queue_click(invoke, deadline, record, events)
            }
            Some(deadline) => self.invoke(invoke, deadline, record, paused),
        }
    }

    fn queue_click(
        &mut self,
        invoke: AppInvoke,
        deadline: Deadline,
        record: &ActionRecord,
        events: &impl Fn(Event),
    ) -> ExecState {
        if !invoke.args.is_empty() || self.clicks.len() >= WORK_LIMIT {
            return refused("the click could not be queued");
        }
        let (click, result) = UiClick::new(invoke, deadline);
        self.clicks.push(PendingClick {
            record: record.clone(),
            reply: result,
            #[cfg(windows)]
            expires: click.expires,
        });
        events(Event::Click(click));
        ExecState::Received
    }

    fn collect_clicks(&mut self, ending: bool) {
        let mut pending = Vec::new();
        for mut click in std::mem::take(&mut self.clicks) {
            if ending {
                click.reply.close();
            }
            match click.reply.try_recv() {
                Ok(answer) => self.finish_click(click, answer, ending),
                Err(oneshot::error::TryRecvError::Closed) => {
                    self.finish(click.record, refused("the support window is unavailable"));
                }
                Err(oneshot::error::TryRecvError::Empty) => pending.push(click),
            }
        }
        self.clicks = pending;
    }

    fn finish_click(&mut self, click: PendingClick, answer: ExecState, _ending: bool) {
        #[cfg(windows)]
        if answer == ExecState::Done && click.record.command == CONSOLE_OPEN_CONTROL {
            let id = click
                .record
                .exec_id
                .expect("replica click has an execution id");
            let answer = if _ending {
                refused("the support session ended before the console opened")
            } else if click.expires.passed() {
                expired("the click expired")
            } else {
                self.open_console_control(id, click.expires, &click.record)
            };
            if !answer.is_final() {
                self.set_state(id, answer);
                return;
            }
            self.finish(click.record, answer);
            return;
        }
        self.finish(click.record, answer);
    }

    fn collect_friend_clicks(&mut self, local: &LocalSession) {
        self.pending_records.extend(
            local
                .streams
                .lock()
                .unwrap()
                .take_friend_clicks()
                .into_iter()
                .map(|record| PendingRecord {
                    record,
                    answer: None,
                }),
        );
    }

    fn expire_commands(&mut self, now: Instant) {
        for _ in 0..self.queue.len() {
            let work = self.queue.pop_front().expect("queued command");
            if now >= work.expires {
                self.finish(work.action, expired("command expired before execution"));
            } else {
                self.queue.push_back(work);
            }
        }
        for _ in 0..self.deferred.len() {
            let command = self.deferred.pop_front().expect("deferred command");
            if command.expired() {
                self.submit(command.record, |_, _| {
                    expired("command expired before acceptance")
                });
            } else {
                self.deferred.push_back(command);
            }
        }
    }

    fn submit(
        &mut self,
        record: ActionRecord,
        accept: impl FnOnce(&mut Self, &ActionRecord) -> ExecState,
    ) {
        let id = record.exec_id.expect("command has an execution id");
        let state = match self.table.accept(id) {
            Ok(()) => accept(self, &record),
            Err(state) if self.table.state(id) != ExecState::Unknown => {
                self.control.insert(id, state);
                return;
            }
            Err(state) => state,
        };
        if state.is_final() {
            self.finish(record, state);
        } else {
            self.set_state(id, state);
        }
    }

    fn invoke(
        &mut self,
        invoke: AppInvoke,
        deadline: Deadline,
        record: &ActionRecord,
        paused: bool,
    ) -> ExecState {
        if invoke.view.is_some() {
            return refused("command or arguments unavailable");
        }
        #[cfg(windows)]
        if invoke.command.as_str() == "console.open" {
            return self.open_console(invoke, deadline, record);
        }
        if paused {
            return refused("checks are paused on this PC");
        }
        let args = invoke
            .args
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        if !support_wire::catalog::is_remote_command(&invoke.command)
            || crate::protocol::check_arguments(&invoke.command, &args).is_err()
        {
            return refused("command or arguments unavailable");
        }
        if self.queue.len() >= WORK_LIMIT {
            return refused("command queue full");
        }
        self.queue.push_back(Work {
            action: record.clone(),
            args,
            expires: Instant::now() + deadline.left(),
        });
        ExecState::Received
    }

    /// Handles a sealed recovery key. Its execution id is recorded as received before anything
    /// else, so a repeat is answered from the table without opening the key again.
    fn unlock(&mut self, mut key: UnlockKey) -> Option<UnlockAck> {
        let id = key.exec_id;
        let record = unlock_record(&key);
        match self.table.accept(id) {
            Ok(()) => {}
            Err(stored) if self.table.state(id) != ExecState::Unknown => {
                self.control.insert(id, stored.clone());
                return unlock_answer(id, &stored);
            }
            Err(full) => {
                self.finish(record, full.clone());
                return unlock_answer(id, &full);
            }
        }
        let state = refused(self.open_unlock(&mut key));
        drop(key);
        self.table.set(id, state.clone());
        self.finish(record, state.clone());
        unlock_answer(id, &state)
    }

    /// Opens and checks a sealed key for this session; the reason the app answers with.
    fn open_unlock(&self, key: &mut UnlockKey) -> &'static str {
        if self.session != Some(key.session_id) {
            return "the key is for another session";
        }
        if self.machine != Some(key.machine) {
            return "the key is for another machine";
        }
        let Some(seal) = &self.seal else {
            return "sealed recovery keys are unavailable";
        };
        match seal.open(key) {
            // Phase 1 has no engine to use the key: it was read and checked, and drops here.
            Ok(_checked) => "no unlock engine in this build",
            Err(error) => error.reason(),
        }
    }

    fn observe_version(&mut self, script_id: ScriptId, version: u64) {
        let newest = self.script_versions.entry(script_id).or_default();
        *newest = (*newest).max(version);
        #[cfg(windows)]
        {
            let newest = *newest;
            self.revoke_scripts(refused("the script version is stale"), |run| {
                run.script_id == script_id && run.version < newest
            });
        }
    }

    /// The check a run fails against this session and machine, or a newer accepted version.
    fn binding_refusal(&self, run: &RunAuthorization) -> Option<&'static str> {
        if self.session != Some(run.session_id) {
            Some("the run is for another session")
        } else if self.machine != Some(run.machine) {
            Some("the run is for another machine")
        } else if self
            .script_versions
            .get(&run.script_id)
            .is_some_and(|newest| run.version < *newest)
        {
            Some("the script version is stale")
        } else {
            None
        }
    }

    fn accept_script(
        &mut self,
        _run: AppScriptRun,
        authorization: RunAuthorization,
        _record: &ActionRecord,
    ) -> ExecState {
        if let Some(reason) = self.binding_refusal(&authorization) {
            return refused(reason);
        }
        #[cfg(windows)]
        if let Some(console) = &mut self.console {
            return console.queue_script(_run, authorization, _record);
        }
        if run_clock_ms() >= authorization.deadline_ms {
            return expired(SCRIPT_EXPIRED);
        }
        refused("administrator console unavailable")
    }

    fn cancel(&mut self, id: ExecId) -> ExecState {
        if let Some(running) = self.running.as_ref().filter(|running| running.id == id) {
            running.cancel.store(true, Ordering::SeqCst);
            return ExecState::Done;
        }
        if let Some(index) = self
            .queue
            .iter()
            .position(|work| work.action.exec_id == Some(id))
        {
            let work = self.queue.remove(index).expect("queued action");
            self.finish(work.action, ExecState::Cancelled);
            return ExecState::Done;
        }
        ExecState::target_ended()
    }

    fn set_state(&mut self, id: ExecId, state: ExecState) {
        self.table.set(id, state.clone());
        self.control.insert(id, state);
    }

    fn start_next(&mut self, deadline: Instant, events: &impl Fn(Event)) {
        if self.running.is_some() || !self.journal.lock().unwrap().has_room() {
            return;
        }
        let Some(work) = self.queue.pop_front() else {
            return;
        };
        let now = Instant::now();
        let mut record = work.action;
        let id = record.exec_id.expect("queued command has an execution id");
        if now >= deadline || now >= work.expires {
            self.finish(record, expired("command expired before execution"));
            return;
        }
        let command = record.command.clone();
        let args = work.args;
        record.started_ms = Some(now_ms());
        record.state = ActionState::Running;
        self.pending_records.push_back(PendingRecord {
            record: record.clone(),
            answer: None,
        });
        self.flush_records(true, events);
        let deadline = deadline.min(now + command_lifetime(&command, &args));
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        let progress = Arc::new(Mutex::new(None));
        let worker_progress = progress.clone();
        self.set_state(id, ExecState::Running);
        let task = tokio::task::spawn_blocking(move || {
            let result = execute_typed(&command, &args, true, worker_cancel, deadline, |latest| {
                *worker_progress.lock().unwrap() = Some(latest);
            });
            (Instant::now(), result)
        });
        self.running = Some(Running {
            id,
            record,
            cancel,
            task,
            deadline,
            progress,
        });
    }

    async fn finish_ready(&mut self) {
        let Some(running) = self.running.as_mut() else {
            return;
        };
        if !running.task.is_finished() {
            if self.pending_records.is_empty() && self.journal.lock().unwrap().has_room() {
                self.pending_records.extend(running.take_progress());
            }
            return;
        }
        let result = (&mut running.task).await;
        self.pending_records.extend(running.take_progress());
        let cancelled = running.cancel.load(Ordering::SeqCst);
        let passed = result
            .as_ref()
            .is_ok_and(|(finished, _)| *finished >= running.deadline);
        let result = result.map(|(_, ran)| ran);
        let mut record = running.record.clone();
        let state = match (cancelled, passed, result) {
            (true, _, _) | (_, _, Ok(Ok(Ran::Cancelled))) => ExecState::Cancelled,
            (_, true, _) | (_, _, Ok(Ok(Ran::DeadlinePassed))) => ExecState::TimedOut,
            (_, _, Ok(Ok(Ran::Output(output)))) => {
                record.set_outcome(&output);
                ExecState::Done
            }
            (_, _, Ok(Ok(Ran::Busy))) => refused("the previous tool is still finishing"),
            (_, _, Ok(Ok(Ran::Failed(error)) | Err(error))) => {
                record.set_error(&error);
                ExecState::Failed {
                    reason: "diagnostic could not run".into(),
                }
            }
            (_, _, Err(_)) => ExecState::Failed {
                reason: "diagnostic worker stopped unexpectedly".into(),
            },
        };
        self.finish(record, state);
        self.running = None;
    }

    fn finish(&mut self, mut record: ActionRecord, state: ExecState) {
        record.ended_ms = Some(now_ms());
        record.state = match &state {
            ExecState::Done => ActionState::Done,
            ExecState::Failed { reason } => {
                if record.error.is_none() {
                    record.set_error(reason);
                }
                ActionState::Failed
            }
            ExecState::Refused { reason } => {
                record.set_outcome(reason);
                ActionState::Refused
            }
            ExecState::Expired { reason } => {
                record.set_outcome(reason);
                ActionState::Expired
            }
            ExecState::Cancelled => ActionState::Cancelled,
            ExecState::TimedOut => ActionState::TimedOut,
            _ => unreachable!("finish requires a final execution state"),
        };
        let answer = record.exec_id.map(|id| (id, state));
        self.pending_records
            .push_back(PendingRecord { record, answer });
    }

    fn flush_records(&mut self, reachable: bool, events: &impl Fn(Event)) {
        while !self.pending_records.is_empty() {
            let (answer, words) = {
                let mut journal = self.journal.lock().unwrap();
                if reachable && !journal.has_room() {
                    // Commit the record and its answer when an ACK makes room, or after a cut.
                    return;
                }
                let pending = self.pending_records.pop_front().expect("pending record");
                let stored = journal
                    .append(pending.record, reachable)
                    .expect("room for record");
                (pending.answer, activity(stored))
            };
            if let Some((id, state)) = answer {
                self.set_state(id, state);
            }
            events(Event::Activity(words));
        }
    }

    async fn close(&mut self, events: &impl Fn(Event)) {
        self.finish_ready().await;
        self.collect_clicks(true);
        self.stop_work();
        if let Some(mut running) = self.running.take() {
            self.pending_records.extend(running.take_progress());
            self.finish(running.record, ExecState::Cancelled);
        }
        self.expire_commands(Instant::now());
        while let Some(work) = self.queue.pop_front() {
            self.finish(work.action, ExecState::Cancelled);
        }
        while let Some(command) = self.deferred.pop_front() {
            self.submit(command.record, |_, _| {
                refused("support session ended before acceptance")
            });
        }
        self.flush_records(false, events);
    }

    fn relay_refusal(&mut self, attempt: Option<&str>, error: &LinkError) {
        let (Some(command), LinkError::Closed(code, reason)) = (attempt, error) else {
            return;
        };
        if !matches!(
            *code,
            1008 | close::TOO_LARGE
                | close::MALFORMED
                | close::WRONG_LINK
                | close::BUSY
                | close::CODE_EXPIRED
                | close::VERSION
        ) {
            return;
        }
        let reason = if reason.is_empty() {
            format!("The support service refused the connection ({code})")
                .as_str()
                .into()
        } else {
            reason.clone()
        };
        self.record_relay_refusal(command, reason);
    }

    fn record_relay_refusal(&mut self, command: &str, reason: Filtered) {
        let id = identity::random().unwrap_or_else(|_| u128::from(now_ms()).to_le_bytes());
        let mut record =
            command_record(ExecId(id), Actor::App, ActionKind::Session, command.into());
        record.exec_id = None;
        self.finish(record, ExecState::Refused { reason });
    }
}

fn refused(reason: &'static str) -> ExecState {
    ExecState::Refused {
        reason: reason.into(),
    }
}

fn expired(reason: &'static str) -> ExecState {
    ExecState::Expired {
        reason: reason.into(),
    }
}

async fn stopped(stop: &mut watch::Receiver<Option<Stop>>) -> Option<Stop> {
    loop {
        if let Some(value) = *stop.borrow_and_update() {
            return Some(value);
        }
        if stop.changed().await.is_err() {
            return None;
        }
    }
}

async fn run_session(
    endpoint: Endpoint,
    identity: Identity,
    seal: seal::SessionSeal,
    local: LocalSession,
    events: &impl Fn(Event),
    _console: bool,
) -> &'static str {
    let mut state = SessionState::new(local.journal.clone());
    let sealing = seal.public();
    state.seal = Some(seal);
    #[cfg(windows)]
    if _console {
        state.console = Some(console_hook::Console::launch());
        state.keep_awake = crate::keep_awake::KeepAwake::spawn().ok();
        state.sample_pc = Some(|publish, cancel| {
            let _ = crate::tools::cpu_memory::monitor::run_support(publish, cancel);
        });
    }
    let result = connect_session(endpoint, identity, sealing, &local, &mut state, events).await;
    if let Some(awake) = state.set_awake_active(false) {
        events(Event::KeepAwake(awake));
    }
    state.collect_friend_clicks(&local);
    #[cfg(windows)]
    state.stop_console();
    state.close(events).await;
    #[cfg(windows)]
    state.finish_console(&local, events).await;
    result
}

async fn connect_session(
    endpoint: Endpoint,
    identity: Identity,
    sealing: SealingKey,
    local: &LocalSession,
    state: &mut SessionState,
    events: &impl Fn(Event),
) -> &'static str {
    let mut policy = RemotePolicy::new(local.started, SESSION_LIFETIME);
    let mut stop_signal = local.stop.clone();
    let mut resume = None;
    state.machine = Some(identity.fingerprint());
    let mut filter = Arc::new(Mutex::new(OutboundFilter::new()));
    let mut renewals = 0;
    let mut warned = false;
    let mut reconnecting = false;
    let mut awake_until = None;
    let mut grace = Duration::from_secs(limits::GRACE_SECONDS);
    loop {
        let deadline = policy.deadline();
        let result = tokio::select! {
            biased;
            _ = stopped(&mut stop_signal) => return "Support session stopped",
            _ = sleep_until(deadline.into()) => return "Session expired",
            result = retry_wait(
                timeout(TRANSFER_TIMEOUT, authenticate(&endpoint, &identity, sealing, resume.as_ref(), filter.clone())),
                &mut awake_until, state, events,
            ) => result.unwrap_or(Err(LinkError::Dropped)),
        };
        let refusal_attempt = match (&result, &resume) {
            (Ok(_), _) => Some("support connection"),
            (Err(_), Some(_)) => Some("support resume attempt"),
            _ => None,
        };
        let error = match result {
            Ok((writer, mut reader, welcome)) => {
                let resuming = resume.is_some();
                if state.session.is_some_and(|id| id != welcome.session_id) {
                    return "Support session identity changed";
                }
                state.session = Some(welcome.session_id);
                resume = Some(welcome.resume);
                policy.limit(
                    Instant::now()
                        + Duration::from_secs(
                            welcome
                                .limits
                                .session_seconds
                                .min(SESSION_LIFETIME.as_secs()),
                        ),
                );
                policy.success();
                grace =
                    Duration::from_secs(welcome.limits.grace_seconds.min(limits::GRACE_SECONDS));
                reconnecting = false;
                awake_until = None;
                if state.paired {
                    state.set_awake_active(true);
                    events(Event::Paired);
                } else {
                    events(Event::Waiting);
                }
                let deadline = policy.deadline();
                let result = {
                    let mut live = LiveLink::new(&writer, &mut reader, welcome.cursors);
                    if resuming {
                        // The relay may have received the last snapshot before the link dropped.
                        // Republishing the current model gives it a fresh version in either case.
                        local.streams.lock().unwrap().refresh_views();
                        live.resuming = true;
                        live.reconcile
                            .extend(state.queue.iter().filter_map(|work| work.action.exec_id));
                        #[cfg(windows)]
                        state.collect_console(local);
                    }
                    tokio::select! {
                    biased;
                    stop = stopped(&mut stop_signal) => Err(stop),
                    _ = sleep_until(deadline.into()) => return "Session expired",
                    outcome = live.drive(state, local, deadline, &mut warned, events) => Ok(outcome),
                    }
                };
                match result {
                    Err(stop) => {
                        if let Some(awake) = state.set_awake_active(false) {
                            events(Event::KeepAwake(awake));
                        }
                        #[cfg(windows)]
                        state.stop_console();
                        state.finish_ready().await;
                        state.stop_work();
                        if let Some(Stop {
                            reason: Some(reason),
                            at,
                        }) = stop
                        {
                            let left = BYE_TIMEOUT.saturating_sub(at.elapsed());
                            let _ =
                                timeout(left, writer.send(AppToRelay::Bye(Bye { reason }))).await;
                        }
                        return "Support session stopped";
                    }
                    Ok(Ok(EndReason::EndedByOperator)) => {
                        return "The technician ended the session"
                    }
                    Ok(Ok(EndReason::Expired)) => return "Session expired",
                    Ok(Err(error)) => {
                        #[cfg(windows)]
                        state.revoke_scripts(expired(SCRIPT_LINK_DROPPED), |_| true);
                        error
                    }
                }
            }
            Err(error) => error,
        };
        state.finish_ready().await;
        state.relay_refusal(refusal_attempt, &error);
        state.flush_records(false, events);
        match error {
            LinkError::Closed(close::CODE_EXPIRED, _)
                if renewals < limits::PAIR_CODE_RENEWALS && !state.paired =>
            {
                renewals += 1;
                resume = None;
                state.session = None;
                filter = Arc::default();
            }
            LinkError::Closed(close::BUSY, _) if !state.paired => {
                events(Event::Busy(identity.words()))
            }
            LinkError::Closed(close::SUPERSEDED, _) => return "Support connection was superseded",
            LinkError::Closed(1008, _) if !state.paired && resume.is_some() => {
                // The relay drops unpaired sessions as soon as their socket is gone.
                resume = None;
                state.session = None;
                filter = Arc::default();
            }
            LinkError::Closed(1008 | close::VERSION | close::CODE_EXPIRED, _)
            | LinkError::Refused
            | LinkError::Oversize => return "Support connection was refused",
            LinkError::JournalStalled => return "The support service could not store more actions",
            _ => events(Event::Retrying),
        }
        if state.paired && !reconnecting {
            reconnecting = true;
            awake_until = Some(Instant::now() + grace);
        }
        tokio::select! {
            biased;
            _ = stopped(&mut stop_signal) => return "Support session stopped",
            _ = sleep_until(policy.deadline().into()) => return "Session expired",
            _ = retry_wait(sleep(policy.failure()), &mut awake_until, state, events) => {}
        }
    }
}

async fn retry_wait<T>(
    work: impl Future<Output = T>,
    awake_until: &mut Option<Instant>,
    state: &SessionState,
    events: &impl Fn(Event),
) -> T {
    let Some(until) = *awake_until else {
        return work.await;
    };
    tokio::pin!(work);
    tokio::select! {
        biased;
        _ = sleep_until(until.into()) => {
            *awake_until = None;
            if let Some(awake) = state.set_awake_active(false) {
                events(Event::KeepAwake(awake));
            }
            work.await
        }
        result = &mut work => result,
    }
}

struct LiveLink<'a> {
    grants: support_wire::grant::GrantAnchors,
    writer: &'a Writer,
    reader: &'a mut Reader,
    cursors: RelayCursors,
    sent_console: u64,
    #[cfg(windows)]
    sent_console_state: Option<support_wire::console::ConsoleState>,
    #[cfg(windows)]
    pc_monitor: Option<state::PcMonitor>,
    journal_pending: Option<JournalUpload>,
    stale_journal_acks: u32,
    sent_views: BTreeMap<&'static str, ViewRef>,
    resuming: bool,
    reconcile: BTreeSet<ExecId>,
}

struct JournalUpload {
    through: u64,
    gap: bool,
    attempts: u32,
    unanswered: u32,
    inherited: bool,
    next: UploadStep,
}

enum UploadStep {
    AwaitAck(TokioInstant),
    RetryAt(TokioInstant),
}

impl JournalUpload {
    fn retry(&mut self) {
        self.next = UploadStep::RetryAt(
            TokioInstant::now() + JOURNAL_BACKOFF * 2_u32.pow(self.attempts - 1),
        );
    }
}

impl<'a> LiveLink<'a> {
    fn new(writer: &'a Writer, reader: &'a mut Reader, cursors: RelayCursors) -> Self {
        let sent_console = cursors.console_offset;
        Self {
            grants: Default::default(),
            writer,
            reader,
            cursors,
            sent_console,
            #[cfg(windows)]
            sent_console_state: None,
            #[cfg(windows)]
            pc_monitor: None,
            journal_pending: None,
            stale_journal_acks: 0,
            sent_views: BTreeMap::new(),
            resuming: false,
            reconcile: BTreeSet::new(),
        }
    }

    async fn drive(
        &mut self,
        state: &mut SessionState,
        local: &LocalSession,
        deadline: Instant,
        warned: &mut bool,
        events: &impl Fn(Event),
    ) -> Result<EndReason, LinkError> {
        {
            let mut journal = state.journal.lock().unwrap();
            let through = self.cursors.journal_index.unwrap_or(0);
            if journal.cursor_is_ambiguous(through) {
                return Err(LinkError::JournalStalled);
            }
            if !journal.resume_from(through) {
                return Err(LinkError::Refused);
            }
        }
        if !local
            .streams
            .lock()
            .unwrap()
            .acknowledge_console(self.sent_console)
        {
            return Err(LinkError::Refused);
        }
        if state.paired {
            self.start_monitor(state, local);
            self.report_awake(state.awake_state(), events).await?;
        }
        let mut tick = tokio::time::interval(POLL_INTERVAL);
        let mut seen = TokioInstant::now();
        loop {
            if state.pending_records.is_empty() && !state.deferred.is_empty() {
                let awake = state
                    .dispatch_next(local.pause.load(Ordering::SeqCst), events)
                    .await;
                self.report_awake(awake, events).await?;
                state.flush_records(true, events);
                continue;
            }
            let ack_deadline =
                self.journal_pending
                    .as_ref()
                    .and_then(|pending| match pending.next {
                        UploadStep::AwaitAck(deadline) => Some(deadline),
                        UploadStep::RetryAt(_) => None,
                    });
            tokio::select! {
                _ = sleep_until(seen + Duration::from_secs(limits::LINK_DEAD_SECONDS)) => return Err(LinkError::Dropped),
                _ = async {
                    match ack_deadline {
                        Some(deadline) => sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                } => self.journal_pending.as_mut().expect("active journal deadline").retry(),
                message = receive(self.reader) => {
                    seen = TokioInstant::now();
                    let (arrived_ms, message) = message?;
                    if let Some(reason) = self.handle(message, arrived_ms, state, local, events).await? {
                        return Ok(reason);
                    }
                }
                _ = tick.tick() => {
                    if !*warned && deadline.saturating_duration_since(Instant::now()) <= Duration::from_secs(limits::SESSION_WARNING_SECONDS) {
                        *warned = true;
                        events(Event::Expiring);
                    }
                    state.finish_ready().await;
                    state.collect_clicks(false);
                    state.collect_friend_clicks(local);
                    state.expire_commands(Instant::now());
                    #[cfg(windows)]
                    if state.paired {
                        state.collect_console(local);
                        state.deliver_script(local.stop.borrow().is_none());
                    }
                    state.flush_records(true, events);
                    if state.paired {
                        if local.pause.load(Ordering::SeqCst) {
                            state.stop_work();
                        } else if state.pending_records.is_empty() && self.reconcile.is_empty() && local.stop.borrow().is_none() {
                            state.start_next(deadline, events);
                        }
                        self.upload(state, local).await?;
                    }
                }
            }
        }
    }

    async fn handle(
        &mut self,
        message: RelayToApp,
        arrived_ms: u64,
        state: &mut SessionState,
        local: &LocalSession,
        events: &impl Fn(Event),
    ) -> Result<Option<EndReason>, LinkError> {
        if self.resuming
            && !state.paired
            && matches!(message, RelayToApp::ExecQuery(_) | RelayToApp::KeepAwake(_))
        {
            // Only the live relay sends these after it accepts the resume proof.
            self.pair(state, local, events).await?;
        }
        match message {
            RelayToApp::PairCode(code) if !state.paired => {
                events(Event::Code(code.code.to_string()))
            }
            RelayToApp::Paired(_) => {
                self.pair(state, local, events).await?;
            }
            RelayToApp::Ping(ping) => {
                self.writer.send(AppToRelay::Pong(ping)).await?;
            }
            RelayToApp::ExecutionPrepare(prepare) if state.paired => {
                let nonce = GrantId(identity::random().map_err(|_| LinkError::Refused)?);
                let grant_id = self
                    .grants
                    .prepare(prepare.exec_id, nonce, arrived_ms)
                    .ok_or(LinkError::JournalStalled)?;
                self.writer
                    .send(AppToRelay::ExecutionReady(ExecutionReady {
                        exec_id: prepare.exec_id,
                        grant_id,
                    }))
                    .await?;
            }
            RelayToApp::End(end) => {
                // Ending revokes unstarted runs first, before anything here waits on the relay.
                #[cfg(windows)]
                state.stop_console();
                #[cfg(windows)]
                drop(self.pc_monitor.take());
                if let Some(awake) = state.set_awake_active(false) {
                    events(Event::KeepAwake(awake));
                }
                if let Some(id) = end.exec_id {
                    state.submit(
                        command_record(
                            id,
                            Actor::Operator,
                            ActionKind::Session,
                            "session.end".into(),
                        ),
                        |_, _| ExecState::Done,
                    );
                }
                state.finish_ready().await;
                if end.exec_id.is_some() {
                    state.flush_records(true, events);
                    if state.pending_records.is_empty() {
                        let _ = self.send_states(state).await;
                    }
                }
                return Ok(Some(end.reason));
            }
            RelayToApp::ExecQuery(query) if state.paired => {
                #[cfg(windows)]
                state.collect_console(local);
                state.flush_records(true, events);
                for id in query.ids {
                    self.reconcile.remove(&id);
                    state.control.insert(id, state.table.state(id));
                }
                self.send_states(state).await?;
            }
            RelayToApp::ExecFinalAck(ack) if state.paired => {
                for id in ack.ids {
                    state.table.acknowledge(id);
                    self.grants.acknowledge(id);
                }
            }
            RelayToApp::JournalAck(ack) if state.paired => {
                self.journal_ack(ack.through, state)?;
            }
            RelayToApp::ConsoleAck(ack) if state.paired => {
                if ack.offset > self.sent_console
                    || !local
                        .streams
                        .lock()
                        .unwrap()
                        .acknowledge_console(ack.offset)
                {
                    return Err(LinkError::Refused);
                }
            }
            RelayToApp::ConsoleInput(_input) if state.paired => {
                #[cfg(windows)]
                if let Some(console) = &mut state.console {
                    console.input(_input);
                }
            }
            RelayToApp::UnlockKey(key) if state.paired => {
                if let Some(ack) = state.unlock(key) {
                    self.writer.send(AppToRelay::UnlockAck(ack)).await?;
                }
            }
            RelayToApp::ConsoleResize(_resize) if state.paired => {
                #[cfg(windows)]
                if let Some(console) = &mut state.console {
                    console.resize(_resize);
                }
            }
            RelayToApp::ScriptSuperseded(superseded) if state.paired => {
                state.observe_version(superseded.script_id, superseded.version);
            }
            message if state.paired => {
                let anchored = match &message {
                    RelayToApp::Invoke(invoke) if invoke_bound_ms(invoke).is_some() => {
                        self.grants.anchor(invoke.exec_id, invoke.grant_id)
                    }
                    RelayToApp::ScriptRun(run) => self.grants.anchor(run.exec_id, run.grant_id),
                    _ => Some(arrived_ms),
                };
                // A newer version revokes older runs on receipt, ahead of the deferred queue.
                if matches!(message, RelayToApp::KeepAwake(_)) {
                    self.reconcile.clear();
                }
                let command = Command::from_message(message, anchored.unwrap_or(0))
                    .ok_or(LinkError::Refused)?;
                if anchored.is_none() {
                    state.submit(command.record, |_, _| {
                        refused("command has no matching Ready anchor")
                    });
                    return Ok(None);
                }
                if let CommandEffect::Script(_, run) = &command.effect {
                    if state.session == Some(run.session_id) && state.machine == Some(run.machine) {
                        state.observe_version(run.script_id, run.version);
                    }
                }
                state.deferred.push_back(command);
                if state.deferred.len() > WORK_LIMIT {
                    return Err(LinkError::JournalStalled);
                }
                if state.pending_records.is_empty() {
                    let awake = state
                        .dispatch_next(local.pause.load(Ordering::SeqCst), events)
                        .await;
                    self.report_awake(awake, events).await?;
                }
            }
            _ => return Err(LinkError::Refused),
        }
        state.flush_records(true, events);
        Ok(None)
    }

    fn start_monitor(&mut self, _state: &SessionState, _local: &LocalSession) {
        #[cfg(windows)]
        if self.pc_monitor.is_none() && !crate::live::forbidden() {
            if let Some(read) = _state.sample_pc {
                self.pc_monitor = state::PcMonitor::start(_local.streams.clone(), read).ok();
            }
        }
    }

    async fn pair(
        &mut self,
        state: &mut SessionState,
        local: &LocalSession,
        events: &impl Fn(Event),
    ) -> Result<(), LinkError> {
        state.paired = true;
        self.start_monitor(state, local);
        let awake = state.set_awake_active(true);
        events(Event::Paired);
        self.report_awake(awake, events).await
    }

    async fn report_awake(
        &self,
        awake: Option<KeepAwakeState>,
        events: &impl Fn(Event),
    ) -> Result<(), LinkError> {
        if let Some(awake) = awake {
            events(Event::KeepAwake(awake.clone()));
            self.writer.send(AppToRelay::KeepAwakeState(awake)).await?;
        }
        Ok(())
    }

    async fn send_states(&self, state: &mut SessionState) -> Result<(), LinkError> {
        while !state.control.is_empty() {
            let answers = state
                .control
                .iter()
                .take(256)
                .map(|(&exec_id, state)| ExecAnswer {
                    exec_id,
                    state: state.clone(),
                })
                .collect::<Vec<_>>();
            for answer in &answers {
                state.control.remove(&answer.exec_id);
            }
            self.writer
                .send(AppToRelay::ExecState(ExecStates { answers }))
                .await?;
        }
        Ok(())
    }

    async fn upload(
        &mut self,
        state: &mut SessionState,
        local: &LocalSession,
    ) -> Result<(), LinkError> {
        #[cfg(windows)]
        if let Some(console) = &mut state.console {
            self.send_console(console, local).await?;
        }
        self.send_states(state).await?;
        self.upload_journal(state).await?;
        let updates = local.streams.lock().unwrap().after(
            &self.cursors,
            self.sent_console,
            &mut self.sent_views,
        );
        for message in updates {
            let output = match &message {
                AppToRelay::ConsoleOutput(output) => Some(output.offset + output.data.len() as u64),
                _ => None,
            };
            let monitor = match &message {
                AppToRelay::MonitorSample(sample) => Some(sample.at_ms),
                _ => None,
            };
            self.writer.send(message).await?;
            if let Some(offset) = output {
                self.sent_console = offset;
            }
            if monitor.is_some() {
                self.cursors.monitor_ms = monitor;
            }
        }
        Ok(())
    }

    fn journal_ack(&mut self, through: u64, state: &mut SessionState) -> Result<(), LinkError> {
        let durable = self.cursors.journal_index.unwrap_or(0);
        if through < durable {
            return Ok(());
        }
        if through == durable && self.stale_journal_acks > 0 {
            self.stale_journal_acks -= 1;
            return Ok(());
        }
        let Some(pending) = &mut self.journal_pending else {
            return if through == durable {
                Ok(())
            } else {
                Err(LinkError::Refused)
            };
        };
        if through == durable {
            pending.unanswered = pending.unanswered.saturating_sub(1);
            if pending.unanswered == 0 && matches!(pending.next, UploadStep::AwaitAck(_)) {
                pending.retry();
            }
            return Ok(());
        }
        if through > pending.through {
            return Err(LinkError::Refused);
        }
        let mut journal = state.journal.lock().unwrap();
        if journal.cursor_is_ambiguous(through) {
            return Err(LinkError::JournalStalled);
        }
        if !journal.acknowledge(through) {
            return Err(LinkError::Refused);
        }
        self.stale_journal_acks = pending.unanswered.saturating_sub(1);
        self.journal_pending = None;
        self.cursors.journal_index = Some(through);
        Ok(())
    }

    async fn upload_journal(&mut self, state: &mut SessionState) -> Result<(), LinkError> {
        let (mut attempts, mut unanswered, mut inherited) = match &self.journal_pending {
            None => (0, 0, false),
            Some(pending) => match pending.next {
                UploadStep::RetryAt(at) if TokioInstant::now() >= at => {
                    (pending.attempts, pending.unanswered, pending.inherited)
                }
                _ => return Ok(()),
            },
        };
        if attempts == JOURNAL_ATTEMPTS {
            if self.journal_pending.as_ref().expect("retry").gap {
                return Err(LinkError::JournalStalled);
            }
            let uncertain = unanswered > 0 || inherited || self.stale_journal_acks > 0;
            state.journal.lock().unwrap().offer_gap_instead(uncertain);
            if !uncertain {
                state.record_relay_refusal(
                    "journal.entries",
                    "The support service did not accept the action page".into(),
                );
            }
            attempts = 0;
            unanswered = 0;
        }
        let (page, new_offer) = {
            let mut journal = state.journal.lock().unwrap();
            let Some(page) = journal.page(self.cursors.journal_index.unwrap_or(0)) else {
                return Ok(());
            };
            let new_offer = match &page {
                AppToRelay::JournalEntries(entries) => {
                    journal.note_offer(entries.entries.last().expect("nonempty page").index)
                }
                _ => false,
            };
            (page, new_offer)
        };
        let gap = matches!(page, AppToRelay::JournalGap(_));
        if !gap && attempts == 0 {
            inherited = !new_offer;
        }
        let through = self.writer.send(page).await?.expect("journal range");
        if new_offer {
            state.journal.lock().unwrap().trim_offer(through);
        }
        // A delayed ACK can still cover a longer attempt of this same page.
        let through = self
            .journal_pending
            .as_ref()
            .map_or(through, |pending| through.max(pending.through));
        self.journal_pending = Some(JournalUpload {
            through,
            gap,
            attempts: attempts + 1,
            unanswered: unanswered + 1,
            inherited,
            next: UploadStep::AwaitAck(TokioInstant::now() + JOURNAL_ACK_TIMEOUT),
        });
        Ok(())
    }
}
