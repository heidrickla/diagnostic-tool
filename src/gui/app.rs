//! The status window: runs the consented session, shows each check, saves the report.
use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use diagnostics::checks::{self, Grade, Outcome};
use diagnostics::session::{CheckState, EndReason, Phase, Session};
use diagnostics::support_client::{
    ConsoleAccess, UiClick, ViewSlot, CONSOLE_OPEN_CONTROL, SESSION_LIFETIME,
};
use diagnostics::ui_layout::{self, grid, scale, MainLayout, Rect};
use diagnostics::{change_record, inventory_view, report, site, update};
use support_wire::view::{self, HardwareView, MainView, View};
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_CLASS_ALREADY_EXISTS, HWND, LPARAM, LRESULT, RECT, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    GetStockObject, InvalidateRect, SetBkColor, SetDCBrushColor, SetTextColor, DC_BRUSH, HDC,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::HiDpi::AdjustWindowRectExForDpi;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{IsWindowEnabled, SetFocus};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::dialog;
use crate::help_pane;
use crate::remote::{self, RemoteEvent, RemoteLink};
use crate::ui::{self, wide, Kind, Tone};

pub const CLASS: &str = "DiagnosticToolWindow";
const SESSION_TIME: Duration = Duration::from_secs(300);
const STYLE: u32 = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
const EX_STYLE: u32 = WS_EX_CONTROLPARENT;
const TICK: usize = 1;
/// Control ids of rows that open a tool: ROW_BASE plus the row's index.
const ROW_BASE: usize = 1024;
const SPIN: usize = 2;
pub(crate) const REPLICA_COMMAND: usize = 1 << 31;
const KEEP_AWAKE_STATUS: &str = "Keeping this PC awake while the technician is connected.";
const CONSOLE_STATUS: &str = "The technician has an administrator console open.";
const BUSY_BADGE: &str = "The technician's service is busy";

fn busy_subtitle(words: &str) -> String {
    format!("Read these five words to your technician.\n{words}")
}

fn support_indicators(remote: &view::RemoteStatus) -> String {
    [
        remote.console_open.then_some(CONSOLE_STATUS),
        remote.keep_awake.then_some(KEEP_AWAKE_STATUS),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join("\n")
}

fn display_operator() -> &'static str {
    if diagnostics::live::forbidden() {
        site::GENERIC_OPERATOR
    } else {
        site::operator()
    }
}

fn display_operator_first() -> &'static str {
    if diagnostics::live::forbidden() {
        site::GENERIC_OPERATOR_FIRST
    } else {
        site::operator_first()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Action {
    // Above IDOK and IDCANCEL, which IsDialogMessage sends for Enter and Escape.
    Pause = 256,
    Stop,
    Open,
    Folder,
    SaveAs,
    Hardware,
    Close,
    Update,
}

const ACTIONS: [Action; 8] = [
    Action::Pause,
    Action::Stop,
    Action::Open,
    Action::Folder,
    Action::SaveAs,
    Action::Hardware,
    Action::Close,
    Action::Update,
];

impl Action {
    fn command(self, paused: bool) -> &'static str {
        match self {
            Self::Pause if paused => "ui.main.resume",
            Self::Pause => "ui.main.pause",
            Self::Stop => "ui.main.stop",
            Self::Open => "ui.main.open_report",
            Self::Folder => "ui.main.report_folder",
            Self::SaveAs => "ui.main.save_as",
            Self::Hardware => "ui.main.hardware",
            Self::Close => "ui.main.close",
            Self::Update => "ui.main.update",
        }
    }
}

fn row_command(check: &str) -> String {
    format!("ui.main.tool.{check}")
}

struct Running {
    id: &'static str,
    cancel: Arc<AtomicBool>,
    result: mpsc::Receiver<Outcome>,
}

/// The self-update: a background check at start, then a download the user asks for.
enum Update {
    Off,
    Checking(mpsc::Receiver<Option<update::Release>>),
    Available(update::Release),
    Installing(mpsc::Receiver<Result<PathBuf, String>>),
}

enum Saved {
    NotStarted,
    Saving(mpsc::Receiver<Result<PathBuf, String>>),
    Done(PathBuf),
    Failed(String),
}

#[derive(Default)]
enum Link {
    #[default]
    Off,
    Starting,
    Waiting,
    Code(String),
    Busy(String),
    Paired,
    Retrying,
}

enum ClickTarget {
    Control(HWND, usize, HWND),
    Console,
}

struct Controls {
    title: HWND,
    badge: HWND,
    subtitle: HWND,
    progress_left: HWND,
    progress_right: HWND,
    progress: HWND,
    rows: Vec<HWND>,
    message: HWND,
    indicators: HWND,
    footer: HWND,
    buttons: Vec<(Action, HWND)>,
}

struct App {
    hwnd: HWND,
    session: Session,
    running: Option<Running>,
    saved: Saved,
    remote: Option<RemoteLink>,
    main_view: ViewSlot,
    hardware_view: ViewSlot,
    hardware_window: Option<HWND>,
    link: Link,
    keep_awake: bool,
    console_access: ConsoleAccess,
    shutdown_pending: bool,
    activity: String,
    /// Why Open report or Show in folder did not work, shown until the next try.
    notice: Option<String>,
    update: Update,
    controls: Controls,
    /// Visible buttons and captions last laid out, to relayout only on change.
    button_plan: Vec<(Action, String)>,
    /// The change record's size when the report was last saved; a larger record saves a
    /// new report, so every change made after the checks is in one.
    recorded: u64,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

/// Runs an action on the app unless a nested message loop already holds it.
fn with_app<T>(action: impl FnOnce(&mut App) -> T) -> Option<T> {
    APP.with(|cell| {
        let mut borrowed = cell.try_borrow_mut().ok()?;
        borrowed.as_mut().map(action)
    })
}

impl App {
    fn connection_text() -> String {
        match site::support_host() {
            Some(host) if remote::remote_enabled() => format!(
                "Support session through {host} with {}'s verified account.",
                site::operator()
            ),
            _ => "Local checks only. Nothing was uploaded or shared.".into(),
        }
    }

    fn start_check(&mut self, id: &'static str) {
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        let (sender, result) = mpsc::channel();
        thread::spawn(move || {
            let _ = sender.send(checks::run_check(id, worker_cancel));
        });
        self.activity = format!("Checking {}.", checks::label(id).to_lowercase());
        self.running = Some(Running { id, cancel, result });
    }

    fn cancel_running(&self) {
        if let Some(running) = &self.running {
            running.cancel.store(true, Ordering::SeqCst);
        }
    }

    fn end(&mut self, reason: EndReason) {
        if let Some(remote) = &self.remote {
            remote.end(&reason);
        }
        if self.session.end(reason) {
            self.cancel_running();
        }
    }

    fn save_report(&mut self, destination: Option<PathBuf>) {
        let session = self.session.clone();
        self.recorded = change_record::size();
        let repair = change_record::report_text(change_record::file());
        let actions = self.remote.as_ref().map(|remote| remote.journal.clone());
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let details = diagnostics::tools::cpu_memory::details(&Default::default());
            let connection = App::connection_text();
            let actions = actions
                .map(|journal| journal.lock().unwrap().snapshot())
                .unwrap_or_default();
            let report = report::Report {
                session: &session,
                version: env!("CARGO_PKG_VERSION"),
                connection: &connection,
                repair: &repair,
                actions: &actions,
                details: Some(&details),
            };
            let result = match destination {
                Some(path) => report::save_pdf_at(&path, &report),
                None => report_folder().and_then(|folder| report::save_pdf_in(&folder, &report)),
            };
            let _ = sender.send(result.map_err(|error| error.to_string()));
        });
        self.saved = Saved::Saving(receiver);
    }

    fn tick(&mut self) -> Vec<UiClick> {
        let now = Instant::now();
        if self.remote.is_some()
            && self.session.remaining(now) <= SESSION_LIFETIME - SESSION_TIME
            && self.session.stop_survey()
        {
            self.cancel_running();
        }
        if let Some(running) = &self.running {
            let outcome = match running.result.try_recv() {
                Ok(outcome) => Some(outcome),
                Err(mpsc::TryRecvError::Empty) => None,
                Err(mpsc::TryRecvError::Disconnected) => {
                    Some(Outcome::Unavailable("stopped unexpectedly".into()))
                }
            };
            if let Some(outcome) = outcome {
                let id = running.id;
                self.activity = match &outcome {
                    Outcome::Unavailable(reason) => {
                        format!("{} could not run: {reason}.", checks::label(id))
                    }
                    _ => String::new(),
                };
                self.session.finish(id, outcome, now);
                self.running = None;
            }
        }
        if let Some(reason) = self.session.tick(now) {
            self.cancel_running();
            if let Some(remote) = &self.remote {
                remote.end(&reason);
            }
        }
        let clicks = self.remote_events();
        if self.running.is_none() {
            if let Some(id) = self.session.start_next(now) {
                self.start_check(id);
            }
        }
        if remote::remote_enabled() && self.remote.is_none() && !self.session.is_ended() {
            self.remote = Some(remote::spawn_remote(
                self.session.deadline() - SESSION_LIFETIME,
            ));
            self.link = Link::Starting;
        }
        if self.session.is_ended()
            && self.running.is_none()
            && self.remote.as_ref().is_none_or(RemoteLink::is_finished)
        {
            if let Saved::NotStarted = self.saved {
                self.save_report(None);
            }
        }
        self.poll_update();
        if let Saved::Saving(receiver) = &self.saved {
            match receiver.try_recv() {
                Ok(Ok(path)) => self.saved = Saved::Done(path),
                Ok(Err(reason)) => self.saved = Saved::Failed(reason),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.saved = Saved::Failed("the report writer stopped unexpectedly".into())
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if matches!(self.saved, Saved::Done(_)) && change_record::size() > self.recorded {
            self.save_report(None);
        }
        if let Some(remote) = &self.remote {
            self.console_access = remote.streams.lock().unwrap().console_access();
        }
        self.render();
        if let Some(remote) = &self.remote {
            let mut streams = remote.streams.lock().unwrap();
            self.main_view.publish(&mut streams);
            self.hardware_view.publish(&mut streams);
        }
        clicks
    }

    fn poll_update(&mut self) {
        match &self.update {
            Update::Checking(receiver) => match receiver.try_recv() {
                Ok(Some(release)) => self.update = Update::Available(release),
                Ok(None) | Err(mpsc::TryRecvError::Disconnected) => self.update = Update::Off,
                Err(mpsc::TryRecvError::Empty) => {}
            },
            Update::Installing(receiver) => match receiver.try_recv() {
                Ok(Ok(program)) => {
                    // The new copy waits for this process to end before it opens.
                    let started = std::process::Command::new(&program)
                        .arg("--after-update")
                        .arg(std::process::id().to_string())
                        .spawn();
                    match started {
                        Ok(_) => unsafe {
                            DestroyWindow(self.hwnd);
                        },
                        Err(error) => {
                            self.notice = Some(format!(
                                "The update is installed. Start the Diagnostic Tool again to use it ({error})."
                            ));
                            self.update = Update::Off;
                        }
                    }
                }
                Ok(Err(reason)) => {
                    self.notice = Some(format!("The update did not install: {reason}."));
                    self.update = Update::Off;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.notice = Some("The update stopped unexpectedly.".into());
                    self.update = Update::Off;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            },
            Update::Off | Update::Available(_) => {}
        }
    }

    /// Downloads, verifies and installs the release in the background.
    fn start_update(&mut self) {
        let (Update::Available(release), Some(source)) = (&self.update, update::SOURCE.as_ref())
        else {
            return;
        };
        let release = release.clone();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let result = std::env::current_exe()
                .map_err(|error| format!("this program's location is unknown ({error})"))
                .and_then(|program| {
                    let bytes = update::download(source, &release)?;
                    update::install(&program, &bytes, &release)?;
                    Ok(program)
                });
            let _ = sender.send(result);
        });
        self.notice = None;
        self.update = Update::Installing(receiver);
    }

    fn remote_events(&mut self) -> Vec<UiClick> {
        let mut clicks = Vec::new();
        let events: Vec<_> = self
            .remote
            .as_ref()
            .map(|link| link.events.try_iter().collect())
            .unwrap_or_default();
        for event in events {
            match event {
                RemoteEvent::Code(code) => self.link = Link::Code(code),
                RemoteEvent::Waiting => self.link = Link::Waiting,
                RemoteEvent::Paired => self.link = Link::Paired,
                RemoteEvent::Busy(words) => self.link = Link::Busy(words),
                RemoteEvent::Retrying => self.link = Link::Retrying,
                RemoteEvent::Click(click) => clicks.push(click),
                RemoteEvent::KeepAwake(state) => self.keep_awake = state.held,
                RemoteEvent::Expiring => {
                    self.notice = Some("The support session ends in five minutes.".into());
                }
                RemoteEvent::Activity(message) => self.activity = message,
                RemoteEvent::Ended(reason) => {
                    self.link = Link::Off;
                    self.keep_awake = false;
                    self.end(EndReason::ConnectionEnded(reason.into()));
                }
            }
        }
        clicks
    }

    fn toggle_pause(&mut self) {
        match self.session.phase() {
            Phase::Running => {
                if self.session.pause() {
                    self.cancel_running();
                }
                self.activity =
                    "Paused. The check that was running will start again when you resume.".into();
            }
            Phase::Paused => {
                self.session.resume();
                self.activity.clear();
            }
            Phase::Ended(_) => {}
        }
        if let Some(remote) = &self.remote {
            let paused = *self.session.phase() == Phase::Paused;
            remote.pause.store(paused, Ordering::SeqCst);
        }
        self.render();
    }

    fn view_status(&self) -> (Tone, String, String) {
        if self.shutdown_pending && !self.session.is_ended() {
            return (
                Tone::Warn,
                "Windows may be shutting down".into(),
                self.activity.clone(),
            );
        }
        if let Link::Busy(words) = &self.link {
            if !self.session.is_ended() {
                return (Tone::Warn, BUSY_BADGE.into(), busy_subtitle(words));
            }
        }
        let remote_status = match &self.link {
            Link::Code(code) => Some((
                Tone::Running,
                format!("Waiting for {}", display_operator()),
                format!("Read this code to {}: {code}", display_operator()),
            )),
            Link::Paired => Some((
                Tone::Ok,
                format!("Connected to {}", display_operator()),
                format!(
                    "{} is connected. You can keep using your computer.",
                    display_operator_first()
                ),
            )),
            Link::Waiting => Some((
                Tone::Running,
                format!("Waiting for {}", display_operator()),
                "The support service is waiting for your technician to connect.".into(),
            )),
            Link::Retrying => Some((
                Tone::Warn,
                "Reconnecting".into(),
                "The connection was interrupted. No new checks run until it returns.".into(),
            )),
            Link::Starting => Some((
                Tone::Running,
                "Connecting".into(),
                format!("Connecting to {}'s support service.", display_operator()),
            )),
            Link::Off | Link::Busy(_) => None,
        };
        match (self.session.phase(), &self.saved) {
            (Phase::Paused, _) => (
                Tone::Warn,
                "Paused".into(),
                "Paused. Nothing new starts until you resume.".into(),
            ),
            (Phase::Running, _) => remote_status.unwrap_or((
                Tone::Running,
                "Checking".into(),
                "Read-only checks are running. You can keep using your computer.".into(),
            )),
            (Phase::Ended(_), Saved::NotStarted | Saved::Saving(_)) => (
                Tone::Running,
                "Saving".into(),
                "Saving your findings report.".into(),
            ),
            (Phase::Ended(reason), Saved::Done(_)) => (
                if *reason == EndReason::Completed {
                    Tone::Ok
                } else {
                    Tone::Neutral
                },
                match reason {
                    EndReason::Completed => "Finished",
                    EndReason::Stopped => "Stopped",
                    _ => "Session ended",
                }
                .into(),
                "Your findings report is saved in Documents.".into(),
            ),
            (Phase::Ended(_), Saved::Failed(_)) => (
                Tone::Warn,
                "Not saved".into(),
                "The findings report could not be saved.".into(),
            ),
        }
    }

    fn view_message(&self) -> (Tone, String) {
        match &self.saved {
            _ if self.notice.is_some() => (Tone::Warn, self.notice.clone().unwrap_or_default()),
            Saved::Done(path) => (
                Tone::Neutral,
                ui_layout::saved_lines(&path.to_string_lossy(), 60),
            ),
            Saved::Failed(reason) => (
                Tone::Warn,
                format!("{reason}. Choose Save report as to pick another folder."),
            ),
            _ => (Tone::Neutral, self.activity.clone()),
        }
    }

    fn view_buttons(&self) -> impl Iterator<Item = (Action, String, bool)> {
        let has_inventory = !self.session.inventory().is_empty();
        let mut right = vec![(Action::Hardware, "View hardware".into(), has_inventory)];
        let left = match (&self.session.phase(), &self.saved) {
            (Phase::Running | Phase::Paused, _) => {
                let pause = if *self.session.phase() == Phase::Paused {
                    "Resume"
                } else {
                    "Pause"
                };
                vec![
                    (Action::Pause, pause.into(), true),
                    (
                        Action::Stop,
                        if matches!(self.link, Link::Paired | Link::Retrying) {
                            "Disconnect"
                        } else {
                            "Stop"
                        }
                        .into(),
                        true,
                    ),
                ]
            }
            (Phase::Ended(_), Saved::Failed(_)) => {
                vec![(Action::SaveAs, "Save report as".into(), true)]
            }
            (Phase::Ended(_), saved) => {
                let ready = matches!(saved, Saved::Done(_));
                vec![
                    (Action::Open, "Open report".into(), ready),
                    (Action::Folder, "Show in folder".into(), ready),
                ]
            }
        };
        if self.session.is_ended() {
            let closable = !matches!(self.saved, Saved::NotStarted | Saved::Saving(_));
            right.push((Action::Close, "Close".into(), closable));
        }
        right.extend(match &self.update {
            Update::Available(release) => Some((
                Action::Update,
                format!("Update to {}", release.version),
                self.session.is_ended()
                    && !matches!(self.saved, Saved::NotStarted | Saved::Saving(_)),
            )),
            Update::Installing(_) => Some((Action::Update, "Updating".into(), false)),
            Update::Off | Update::Checking(_) => None,
        });
        left.into_iter().chain(right)
    }

    fn view(&self, now: Instant) -> MainView {
        let (tone, badge, subtitle) = self.view_status();
        let kept_awake = self.keep_awake && !self.session.is_ended();
        let console_open = self.console_access == ConsoleAccess::Open && !self.session.is_ended();
        let (message_tone, message) = self.view_message();
        let (done, total) = self.session.progress();
        let remaining = self.session.remaining(now).as_secs();
        let right = if self.session.is_ended() {
            String::new()
        } else {
            format!("Session ends in {}:{:02}", remaining / 60, remaining % 60)
        };
        let available = self.hardware_window.is_none();
        let paused = *self.session.phase() == Phase::Paused;
        let mut buttons: Vec<_> = self
            .view_buttons()
            .map(|(action, caption, enabled)| view::Button {
                action: action.command(paused).into(),
                caption: caption.as_str().into(),
                enabled: enabled && available,
            })
            .collect();
        if matches!(self.link, Link::Paired) && self.console_access == ConsoleAccess::Closed {
            buttons.push(view::Button {
                action: CONSOLE_OPEN_CONTROL.into(),
                caption: "Open administrator console".into(),
                enabled: available && !self.session.is_ended(),
            });
        }
        let rows: Vec<_> = self
            .session
            .rows()
            .iter()
            .map(|row| {
                let (tone, brief) = match &row.state {
                    CheckState::Waiting => (Tone::Waiting, "Waiting".to_string()),
                    CheckState::Running => (Tone::Running, "Checking".to_string()),
                    CheckState::NotRun => (Tone::NotRun, "Not run".to_string()),
                    CheckState::Done { outcome, .. } => match outcome {
                        Outcome::Found(finding) => (
                            match finding.grade {
                                Grade::Serious => Tone::Serious,
                                Grade::Flagged => Tone::Flag,
                                Grade::Clear => Tone::Ok,
                            },
                            finding.brief.clone(),
                        ),
                        Outcome::Unavailable(_) => (Tone::Unavailable, "Unavailable".to_string()),
                        Outcome::Stopped => (Tone::NotRun, "Not run".to_string()),
                    },
                };
                let opens_tool = crate::tools::tool_for(row.id).map(|_| {
                    let action = row_command(row.id);
                    buttons.push(view::Button {
                        action: action.as_str().into(),
                        caption: row.label.into(),
                        enabled: available,
                    });
                    action.as_str().into()
                });
                view::Row {
                    id: row.id.into(),
                    label: row.label.into(),
                    result: support_wire::text::Filtered::cut(&brief, 256),
                    tone,
                    opens_tool,
                }
            })
            .collect();
        MainView {
            title: "Diagnostic Tool".into(),
            badge: view::Badge {
                tone,
                text: badge.as_str().into(),
            },
            subtitle: subtitle.as_str().into(),
            progress: view::ProgressBar {
                done: done as u32,
                total: total as u32,
                left: format!("{done} of {total} checks").as_str().into(),
                right: right.as_str().into(),
            },
            rows_page: view::Page {
                offset: 0,
                total: rows.len() as u32,
            },
            rows,
            message: view::Message {
                tone: message_tone,
                text: support_wire::text::Filtered::cut(&message, 2048),
            },
            buttons,
            remote: view::RemoteStatus {
                link: match self.link {
                    Link::Off => view::LinkStatus::Off,
                    Link::Starting | Link::Waiting => view::LinkStatus::Starting,
                    Link::Code(_) => view::LinkStatus::Code,
                    Link::Busy(_) | Link::Retrying => view::LinkStatus::Retrying,
                    Link::Paired => view::LinkStatus::Paired,
                },
                operator: matches!(self.link, Link::Paired).then(|| display_operator().into()),
                keep_awake: kept_awake,
                console_open,
            },
        }
    }

    fn render(&mut self) {
        let c = &self.controls;
        let view = self.view(Instant::now());
        let indicators = support_indicators(&view.remote);
        let relayout = ui::window_text(c.badge) != view.badge.text.as_str()
            || ui::window_text(c.subtitle).lines().count() != view.subtitle.lines().count()
            || ui::window_text(c.indicators).lines().count() != indicators.lines().count();
        let paused = *self.session.phase() == Phase::Paused;
        ui::set_text(c.title, &view.title);
        ui::set_tone(c.badge, view.badge.tone);
        ui::set_text(c.badge, &view.badge.text);
        ui::set_text(c.subtitle, &view.subtitle);
        ui::set_text(c.indicators, &indicators);
        let view::ProgressBar {
            done,
            total,
            left,
            right,
        } = &view.progress;
        ui::set_text(c.progress_left, left);
        ui::set_text(c.progress_right, right);
        ui::set_value(c.progress, done * 1000 / total.max(&1));
        ui::set_text(c.progress, &format!("{done} of {total} checks complete"));
        for (row, hwnd) in view.rows.iter().zip(&c.rows) {
            ui::set_tone(*hwnd, row.tone);
            ui::set_text(*hwnd, &format!("{}: {}", row.label, row.result));
            if row.opens_tool.is_some() {
                ui::enable(*hwnd, self.hardware_window.is_none());
            }
        }
        ui::set_tone(c.message, view.message.tone);
        ui::set_text(c.message, &view.message.text);
        let mut plan = Vec::new();
        let mut first = None;
        for (action, hwnd) in &c.buttons {
            let entry = view
                .buttons
                .iter()
                .find(|button| button.action == action.command(paused));
            ui::show(*hwnd, entry.is_some());
            if let Some(button) = entry {
                ui::set_text(*hwnd, &button.caption);
                ui::enable(*hwnd, button.enabled);
                if *action == Action::Update {
                    ui::set_kind(*hwnd, Kind::Update);
                    self.place_update(*hwnd, &button.caption);
                    continue;
                }
                plan.push((*action, button.caption.to_string()));
                if button.enabled
                    && first.is_none()
                    && !matches!(action, Action::Hardware | Action::Close)
                {
                    first = Some(*hwnd);
                }
                let primary = matches!(action, Action::Open | Action::SaveAs);
                let ghost = *action == Action::Hardware;
                ui::set_kind(
                    *hwnd,
                    if primary {
                        Kind::Primary
                    } else if ghost {
                        Kind::Ghost
                    } else {
                        Kind::Secondary
                    },
                );
            }
        }
        if plan != self.button_plan {
            self.button_plan = plan;
            self.layout();
            if let Some(first) = first {
                unsafe { SetFocus(first) };
            }
        } else if relayout {
            self.layout();
        }
        self.main_view.update(View::Main(view));
        let spinning = self.running.is_some() || matches!(self.saved, Saved::Saving(_));
        unsafe {
            if spinning {
                SetTimer(self.hwnd, SPIN, 50, None);
            } else {
                KillTimer(self.hwnd, SPIN);
            }
        }
    }

    fn button(&self, action: Action) -> Option<HWND> {
        self.controls
            .buttons
            .iter()
            .find(|(a, _)| *a == action)
            .map(|(_, hwnd)| *hwnd)
    }

    /// The update button sits right-aligned on the footer line, below Close.
    fn place_update(&self, hwnd: HWND, caption: &str) {
        let dpi = ui::dpi_of(self.hwnd);
        let layout = self.geometry(dpi);
        let w = ui::button_width(self.hwnd, caption) + scale(dpi, ui::UPDATE_ICON + 8);
        let h = scale(dpi, grid::BUTTON_H);
        ui::place(
            hwnd,
            Rect {
                x: layout.footer.right() - w,
                y: layout.footer.y + (layout.footer.h - h) / 2,
                w,
                h,
            },
        );
    }

    fn geometry(&self, dpi: u32) -> MainLayout {
        ui_layout::main_layout_with_status(
            dpi,
            self.controls.rows.len(),
            2,
            ui::window_text(self.controls.subtitle).lines().count() as i32,
            ui::window_text(self.controls.indicators).lines().count() as i32,
        )
    }

    /// Places every control for the window's DPI and fits the client area.
    fn layout(&self) {
        let dpi = ui::dpi_of(self.hwnd);
        let c = &self.controls;
        let layout = self.geometry(dpi);
        // The open help pane widens the window; the controls above keep their place.
        let client_w = layout.client_w + help_pane::room(self.hwnd, dpi);
        help_pane::place(self.hwnd, client_w, layout.client_h, dpi);
        ui::place(c.title, layout.title);
        let badge_w = ui::text_width(self.hwnd, ui::fonts(dpi).caption, &ui::window_text(c.badge))
            + scale(dpi, 34);
        let badge_w = badge_w.max(scale(dpi, 120));
        ui::place(
            c.badge,
            Rect {
                x: layout.badge_right - badge_w,
                y: layout.badge_y,
                w: badge_w,
                h: scale(dpi, grid::BADGE_H),
            },
        );
        ui::place(c.subtitle, layout.subtitle);
        ui::place(c.progress_left, layout.progress_label);
        ui::place(c.progress_right, layout.progress_label);
        ui::place(c.progress, layout.progress_bar);
        for (hwnd, rect) in c.rows.iter().zip(&layout.rows) {
            ui::place(*hwnd, *rect);
        }
        ui::place(c.message, layout.message);
        ui::place(c.indicators, layout.indicators);
        ui::place(c.footer, layout.footer);
        let widths = |set: &[(Action, String)]| -> Vec<i32> {
            set.iter()
                .map(|(_, caption)| ui::button_width(self.hwnd, caption))
                .collect()
        };
        let (left, right): (Vec<_>, Vec<_>) =
            self.button_plan.iter().cloned().partition(|(action, _)| {
                matches!(
                    action,
                    Action::Pause | Action::Stop | Action::Open | Action::Folder | Action::SaveAs
                )
            });
        let placed = ui_layout::place_buttons(
            dpi,
            &widths(&left),
            &widths(&right),
            layout.title.x,
            layout.client_w - 2 * layout.title.x,
            layout.buttons_y,
        );
        if let Some((left_rects, right_rects)) = placed {
            for ((action, _), rect) in left
                .iter()
                .zip(left_rects)
                .chain(right.iter().zip(right_rects))
            {
                if let Some(hwnd) = self.button(*action) {
                    ui::place(hwnd, rect);
                }
            }
        }
        if let Some(hwnd) = self.button(Action::Update) {
            self.place_update(hwnd, &ui::window_text(hwnd));
        }
        ui::set_cards(self.hwnd, vec![layout.card]);
        let mut frame = RECT {
            left: 0,
            top: 0,
            right: client_w,
            bottom: layout.client_h,
        };
        unsafe {
            AdjustWindowRectExForDpi(&mut frame, STYLE, 0, EX_STYLE, ui::frame_dpi(self.hwnd));
            SetWindowPos(
                self.hwnd,
                std::ptr::null_mut(),
                0,
                0,
                frame.right - frame.left,
                frame.bottom - frame.top,
                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    }

    fn click_target(&self, command: &str) -> Option<ClickTarget> {
        if self.session.is_ended() {
            return None;
        }
        if command.starts_with("ui.hardware.") {
            let hwnd = self.hardware_window?;
            let (control, id) = dialog::hardware_control(hwnd, command)?;
            return Some(ClickTarget::Control(hwnd, id, control));
        }
        if unsafe { IsWindowEnabled(self.hwnd) } == 0 {
            return None;
        }
        if command == CONSOLE_OPEN_CONTROL {
            return Some(ClickTarget::Console);
        }
        let paused = *self.session.phase() == Phase::Paused;
        if let Some(action) = ACTIONS
            .iter()
            .find(|action| action.command(paused) == command)
        {
            return Some(ClickTarget::Control(
                self.hwnd,
                *action as usize,
                self.button(*action)?,
            ));
        }
        let index = self
            .session
            .rows()
            .iter()
            .position(|row| row_command(row.id) == command)?;
        Some(ClickTarget::Control(
            self.hwnd,
            ROW_BASE + index,
            self.controls.rows[index],
        ))
    }
}

/// The hardware view of the inventory check's fields.
#[cfg(debug_assertions)]
pub fn hardware_dialog(fields: &[(String, String)]) -> dialog::Dialog {
    dialog::hardware(&hardware_view(fields))
}

fn hardware_view(fields: &[(String, String)]) -> HardwareView {
    let pairs = |lines: Vec<String>| -> Vec<view::Item> {
        lines
            .into_iter()
            .map(|line| match line.split_once(": ") {
                Some((key, value)) => view::Item::Pair {
                    label: key.into(),
                    value: support_wire::text::Filtered::cut(value, 256),
                },
                None => view::Item::Para {
                    text: line.as_str().into(),
                },
            })
            .collect()
    };
    let items = pairs(inventory_view::summary(fields));
    let mut sections = vec![view::Section {
        heading: None,
        items,
    }];
    let parts = inventory_view::module_details(fields);
    if !parts.is_empty() {
        sections.push(view::Section {
            heading: Some("Memory modules".into()),
            items: pairs(parts),
        });
    }
    HardwareView {
        title: "Hardware - Diagnostic Tool".into(),
        heading: "Hardware at a glance".into(),
        intro: "Reported by Windows. Before ordering parts, check the power supply, case size, connectors, cooling and compatibility by hand. Serial numbers are not collected.".into(),
        sections_page: view::Page { offset: 0, total: sections.len() as u32 },
        sections,
        buttons: [("ui.hardware.done", "Done"), ("ui.hardware.copy", "Copy all")]
            .into_iter()
            .map(|(action, caption)| view::Button { action: action.into(), caption: caption.into(), enabled: true })
            .collect(),
    }
}

fn tick() {
    for click in with_app(App::tick).unwrap_or_default() {
        let prepared = with_app(|app| {
            let slot = if click.command.starts_with("ui.hardware.") {
                &app.hardware_view
            } else {
                &app.main_view
            };
            (slot.for_click(&click), app.click_target(&click.command))
        });
        if let Some((views, target)) = prepared {
            click.dispatch(&views, target, |target| {
                if let ClickTarget::Control(hwnd, id, control) = target {
                    unsafe {
                        SendMessageW(hwnd, WM_COMMAND, id | REPLICA_COMMAND, control as LPARAM)
                    };
                }
            });
        }
    }
}

/// Documents, or in debug builds a QA folder fixed at compile time.
fn report_folder() -> std::io::Result<PathBuf> {
    #[cfg(debug_assertions)]
    if let Some(folder) = option_env!("DIAGNOSTIC_QA_REPORT_FOLDER") {
        return Ok(PathBuf::from(folder));
    }
    report::documents_folder()
}

fn save_as_path(owner: HWND) -> Option<PathBuf> {
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetSaveFileNameW, OFN_NOREADONLYRETURN, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST,
        OPENFILENAMEW,
    };
    let mut file = [0u16; 1024];
    let initial = wide("Diagnostic-Tool-Findings.pdf");
    file[..initial.len()].copy_from_slice(&initial);
    let filter = wide("PDF files\0*.pdf\0");
    let title = wide("Save findings report as");
    let extension = wide("pdf");
    let mut dialog: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    dialog.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    dialog.hwndOwner = owner;
    dialog.lpstrFilter = filter.as_ptr();
    dialog.nFilterIndex = 1;
    dialog.lpstrFile = file.as_mut_ptr();
    dialog.nMaxFile = file.len() as u32;
    dialog.lpstrTitle = title.as_ptr();
    dialog.lpstrDefExt = extension.as_ptr();
    dialog.Flags = OFN_PATHMUSTEXIST | OFN_OVERWRITEPROMPT | OFN_NOREADONLYRETURN;
    if unsafe { GetSaveFileNameW(&mut dialog) } == 0 {
        return None;
    }
    let len = file.iter().position(|value| *value == 0)?;
    Some(PathBuf::from(String::from_utf16_lossy(&file[..len])))
}

/// ShellExecute's answer when no app is set to open the file type.
const SE_ERR_NOASSOC: isize = 31;

/// Opens a file or folder with its usual app; ShellExecute's result code, over 32 on success.
fn shell_open(owner: HWND, path: &std::path::Path) -> isize {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    unsafe {
        ShellExecuteW(
            owner,
            wide("open").as_ptr(),
            wide(&path.to_string_lossy()).as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        ) as isize
    }
}

/// What to tell the user when the report could not be opened; `None` when it opened.
/// Starts the background check when this build has an update source.
fn start_update_check() -> Update {
    let Some(source) = update::SOURCE.as_ref() else {
        return Update::Off;
    };
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        // A failed check is silent: the tool works the same without it.
        let found = update::check(source, env!("CARGO_PKG_VERSION"))
            .ok()
            .flatten();
        let _ = sender.send(found);
    });
    Update::Checking(receiver)
}

fn open_problem(exists: bool, code: isize) -> Option<String> {
    if !exists {
        return Some(
            "The report is no longer in that folder; it was moved or deleted. Show in folder opens the folder."
                .into(),
        );
    }
    match code {
        33.. => None,
        SE_ERR_NOASSOC => Some(
            "No app on this PC is set to open PDF files. Show in folder finds the report, and a web browser can open it."
                .into(),
        ),
        code => Some(format!("Windows could not open the report (error {code}).")),
    }
}

fn open_report(owner: HWND, path: &std::path::Path) -> Option<String> {
    if !path.is_file() {
        return open_problem(false, 0);
    }
    open_problem(true, shell_open(owner, path))
}

/// Opens Explorer on the report's folder with the file selected, or on the folder alone
/// when the file is gone.
fn show_in_folder(owner: HWND, path: &std::path::Path) -> Option<String> {
    use windows_sys::Win32::UI::Shell::{ILCreateFromPathW, ILFree, SHOpenFolderAndSelectItems};
    let folder = path.parent().unwrap_or(path);
    if !path.is_file() {
        let opened = folder.is_dir() && shell_open(owner, folder) > 32;
        return Some(if opened {
            "The report is no longer in this folder; it was moved or deleted.".into()
        } else {
            format!("The folder {} could not be opened.", folder.display())
        });
    }
    let item = unsafe { ILCreateFromPathW(wide(&path.to_string_lossy()).as_ptr()) };
    let result = if item.is_null() {
        -1
    } else {
        let result = unsafe { SHOpenFolderAndSelectItems(item, 0, std::ptr::null(), 0) };
        unsafe { ILFree(item) };
        result
    };
    if result >= 0 || shell_open(owner, folder) > 32 {
        None
    } else {
        Some(format!(
            "Windows could not show the folder (error 0x{result:08X})."
        ))
    }
}

fn on_command(hwnd: HWND, id: usize) {
    if id >= ROW_BASE {
        let check =
            with_app(|app| app.session.rows().get(id - ROW_BASE).map(|row| row.id)).flatten();
        if let Some(check) = check {
            crate::tools::open(hwnd, check);
        }
        return;
    }
    let Some(action) = ACTIONS.iter().copied().find(|a| *a as usize == id) else {
        return;
    };
    match action {
        Action::Pause => {
            with_app(App::toggle_pause);
        }
        Action::Stop => {
            with_app(|app| {
                app.end(EndReason::Stopped);
                app.activity = "Stopping. The report will include every finished check.".into();
                app.render();
            });
        }
        Action::Open | Action::Folder => {
            let path = with_app(|app| match &app.saved {
                Saved::Done(path) => Some(path.clone()),
                _ => None,
            })
            .flatten();
            if let Some(path) = path {
                let notice = if action == Action::Open {
                    open_report(hwnd, &path)
                } else {
                    show_in_folder(hwnd, &path)
                };
                with_app(|app| {
                    app.notice = notice;
                    app.render();
                });
            }
        }
        Action::SaveAs => {
            if let Some(path) = save_as_path(hwnd) {
                with_app(|app| {
                    app.save_report(Some(path));
                    app.render();
                });
            }
        }
        Action::Hardware => {
            if let Some(mut model) = with_app(|app| hardware_view(app.session.inventory())) {
                let content = dialog::hardware(&model);
                dialog::show_tracked(hwnd, &content, |window| {
                    with_app(|app| {
                        app.hardware_window = Some(window);
                        app.hardware_view.open(View::Hardware(model.clone()));
                        app.render();
                    });
                });
                model.heading = "Hardware view closed".into();
                model.intro = Default::default();
                model.sections.clear();
                model.sections_page = Default::default();
                model.buttons.clear();
                with_app(|app| {
                    app.hardware_window = None;
                    app.hardware_view.update(View::Hardware(model));
                    app.render();
                });
            }
        }
        Action::Close => unsafe {
            DestroyWindow(hwnd);
        },
        Action::Update => {
            with_app(|app| {
                app.start_update();
                app.render();
            });
        }
    }
}

pub(crate) fn record_hardware_click(hwnd: HWND, command: &str) {
    with_app(|app| {
        if app.hardware_window == Some(hwnd) {
            if let Some(remote) = &app.remote {
                remote.streams.lock().unwrap().friend_click(command);
            }
        }
    });
}

fn record_main_click(id: usize) {
    with_app(|app| {
        let Some(remote) = app.remote.as_ref().filter(|remote| !remote.is_finished()) else {
            return;
        };
        let command = if id >= ROW_BASE {
            app.session
                .rows()
                .get(id - ROW_BASE)
                .map(|row| row_command(row.id))
        } else {
            ACTIONS
                .iter()
                .find(|action| **action as usize == id)
                .map(|action| {
                    action
                        .command(*app.session.phase() == Phase::Paused)
                        .to_owned()
                })
        };
        if let Some(command) = command {
            remote.streams.lock().unwrap().friend_click(&command);
        }
    });
}

unsafe extern "system" fn window_proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    match msg {
        WM_PAINT => {
            ui::paint_surface(hwnd);
            0
        }
        WM_ERASEBKGND => 1,
        WM_MEASUREITEM => crate::toolwin::measure_item(hwnd, l),
        WM_DRAWITEM => help_pane::draw(hwnd, l).unwrap_or_else(|| ui::draw_item(l)),
        WM_CTLCOLORLISTBOX => {
            let colors = ui::current();
            SetTextColor(w as HDC, colors.text);
            SetBkColor(w as HDC, colors.card);
            SetDCBrushColor(w as HDC, colors.card);
            GetStockObject(DC_BRUSH) as LRESULT
        }
        WM_COMMAND => {
            match w & 0xFFFF {
                help_pane::BUTTON => help_pane::toggle(hwnd, |hwnd| {
                    with_app(|app| app.layout());
                    InvalidateRect(hwnd, std::ptr::null(), 1);
                }),
                // The pane's paragraphs are to read; a click on one does nothing.
                help_pane::LIST => {}
                id => {
                    if w & REPLICA_COMMAND == 0 {
                        record_main_click(id);
                    }
                    on_command(hwnd, id);
                }
            }
            0
        }
        WM_TIMER if w == TICK => {
            tick();
            0
        }
        WM_TIMER if w == SPIN => {
            ui::SPIN.fetch_add(24, Ordering::Relaxed);
            with_app(|app| {
                let row = app
                    .running
                    .as_ref()
                    .and_then(|r| app.session.rows().iter().position(|row| row.id == r.id));
                if let Some(index) = row {
                    InvalidateRect(app.controls.rows[index], std::ptr::null(), 0);
                }
            });
            0
        }
        WM_QUERYENDSESSION => {
            with_app(|app| {
                app.shutdown_pending = true;
                app.render();
            });
            1
        }
        WM_ENDSESSION => {
            with_app(|app| {
                app.shutdown_pending = false;
                if let Some(reason) = remote::windows_end_reason(w != 0, l as u32) {
                    app.end(reason);
                    if let Some(remote) = &app.remote {
                        remote.wait_for_bye();
                    }
                } else {
                    app.render();
                }
            });
            0
        }
        WM_CLOSE => {
            // First close stops the session and saves; the window stays until the report exists.
            let close = with_app(|app| {
                if !app.session.is_ended() {
                    app.end(EndReason::Closed);
                    app.render();
                    false
                } else {
                    !matches!(app.saved, Saved::NotStarted | Saved::Saving(_))
                }
            });
            if close == Some(true) {
                DestroyWindow(hwnd);
            }
            0
        }
        WM_DPICHANGED => {
            let suggested = &*(l as *const RECT);
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                suggested.left,
                suggested.top,
                0,
                0,
                SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
            with_app(|app| app.layout());
            0
        }
        WM_SETTINGCHANGE | WM_THEMECHANGED | WM_SYSCOLORCHANGE => {
            ui::refresh_palette();
            ui::style_frame(hwnd);
            InvalidateRect(hwnd, std::ptr::null(), 1);
            0
        }
        WM_DESTROY => {
            APP.with(|cell| {
                if let Ok(mut slot) = cell.try_borrow_mut() {
                    if let Some(mut app) = slot.take() {
                        app.end(EndReason::Closed);
                        if let Some(remote) = app.remote.take() {
                            remote.wait_for_bye();
                        }
                        if let Some(running) = app.running.take() {
                            let _ = running.result.recv_timeout(Duration::from_secs(2));
                        }
                    }
                }
            });
            crate::toolwin::close_all();
            help_pane::forget(hwnd);
            change_record::finish();
            ui::forget_window(hwnd);
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, w, l),
    }
}

/// Creates the status window and starts the session. Returns the window handle.
pub fn open() -> Option<HWND> {
    let hwnd = create()?;
    // A record that cannot be made leaves the report saying no repair was run, as before.
    let _ = change_record::start_for_this_process();
    let remote = remote::remote_enabled();
    let lifetime = if remote {
        SESSION_LIFETIME
    } else {
        SESSION_TIME
    };
    let session = Session::new(Instant::now(), lifetime, remote);
    start(hwnd, session, Saved::NotStarted, start_update_check());
    Some(hwnd)
}

/// The status window over a session that has ended, with its report saved at `report` and
/// no record or update check of its own, for the screenshot mode.
#[cfg(debug_assertions)]
pub fn open_finished(session: Session, report: PathBuf) -> Option<HWND> {
    let hwnd = create()?;
    start(hwnd, session, Saved::Done(report), Update::Off);
    Some(hwnd)
}

#[cfg(debug_assertions)]
pub enum SupportPreview<'a> {
    Busy(&'a str),
    Connected,
}

#[cfg(debug_assertions)]
pub fn open_support_preview(session: Session, preview: SupportPreview<'_>) -> Option<HWND> {
    let hwnd = create()?;
    start(hwnd, session, Saved::NotStarted, Update::Off);
    with_app(|app| {
        match preview {
            SupportPreview::Busy(words) => app.link = Link::Busy(words.into()),
            SupportPreview::Connected => {
                app.link = Link::Paired;
                app.keep_awake = true;
                app.console_access = ConsoleAccess::Open;
            }
        }
        ui::set_text(
            app.controls.footer,
            &format!(
                "Version {}  ·  Support session with your technician",
                env!("CARGO_PKG_VERSION")
            ),
        );
        app.render();
    });
    Some(hwnd)
}

/// Registers the class and creates the window, styled and still hidden.
fn create() -> Option<HWND> {
    let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
    let name = wide(CLASS);
    let class = WNDCLASSW {
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(window_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: instance,
        hIcon: crate::app_icon(),
        hCursor: unsafe { LoadCursorW(std::ptr::null_mut(), IDC_ARROW) },
        hbrBackground: std::ptr::null_mut(),
        lpszMenuName: std::ptr::null(),
        lpszClassName: name.as_ptr(),
    };
    if unsafe { RegisterClassW(&class) == 0 && GetLastError() != ERROR_CLASS_ALREADY_EXISTS } {
        return None;
    }
    let hwnd = unsafe {
        CreateWindowExW(
            EX_STYLE,
            name.as_ptr(),
            wide("Diagnostic Tool").as_ptr(),
            STYLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            400,
            400,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance,
            std::ptr::null(),
        )
    };
    if hwnd.is_null() {
        return None;
    }
    ui::style_frame(hwnd);
    Some(hwnd)
}

/// Builds the controls over `session`, centres the window and shows it.
fn start(hwnd: HWND, session: Session, saved: Saved, update: Update) {
    let rows: Vec<HWND> = session
        .rows()
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let text = format!("{}: Waiting", row.label);
            if crate::tools::tool_for(row.id).is_some() {
                ui::row_button(hwnd, ROW_BASE + index, &text)
            } else {
                ui::text(hwnd, Kind::Row, Tone::Waiting, true, &text)
            }
        })
        .collect();
    if let Some(first) = rows.first() {
        ui::mark_first(*first);
    }
    let footer = format!(
        "Version {}  ·  {}",
        env!("CARGO_PKG_VERSION"),
        if remote::remote_enabled() {
            format!("Support session with {}", site::operator())
        } else {
            "Local checks only".into()
        }
    );
    let controls = Controls {
        title: ui::text(hwnd, Kind::Title, Tone::Neutral, false, "Diagnostic Tool"),
        badge: ui::text(hwnd, Kind::Badge, Tone::Running, false, "Checking"),
        subtitle: ui::text(hwnd, Kind::Muted, Tone::Neutral, false, ""),
        progress_left: ui::text(hwnd, Kind::Caption, Tone::Neutral, false, ""),
        progress_right: ui::text(hwnd, Kind::Caption, Tone::Waiting, false, ""),
        progress: ui::text(hwnd, Kind::Progress, Tone::Neutral, false, ""),
        rows,
        message: ui::text(hwnd, Kind::Muted, Tone::Neutral, false, ""),
        indicators: ui::text(hwnd, Kind::Body, Tone::Neutral, false, ""),
        footer: ui::text(hwnd, Kind::Caption, Tone::Neutral, false, &footer),
        buttons: ACTIONS
            .iter()
            .map(|action| {
                (
                    *action,
                    ui::button(hwnd, *action as usize, Kind::Secondary, ""),
                )
            })
            .collect(),
    };
    help_pane::make(hwnd, crate::help::HUB);
    APP.with(|cell| {
        *cell.borrow_mut() = Some(App {
            hwnd,
            session,
            running: None,
            saved,
            remote: None,
            main_view: ViewSlot::default(),
            hardware_view: ViewSlot::default(),
            hardware_window: None,
            link: Link::Off,
            keep_awake: false,
            console_access: ConsoleAccess::Unavailable,
            shutdown_pending: false,
            activity: String::new(),
            notice: None,
            update,
            controls,
            button_plan: Vec::new(),
            recorded: 0,
        })
    });
    tick();
    // Centre on the monitor under the cursor once the DPI-correct size is known.
    let mut frame = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    unsafe { GetWindowRect(hwnd, &mut frame) };
    let area = crate::dialog::work_area(hwnd);
    let (fw, fh) = (frame.right - frame.left, frame.bottom - frame.top);
    unsafe {
        SetWindowPos(
            hwnd,
            std::ptr::null_mut(),
            area.left + ((area.right - area.left) - fw).max(0) / 2,
            area.top + ((area.bottom - area.top) - fh).max(0) / 2,
            0,
            0,
            SWP_NOSIZE | SWP_NOZORDER,
        );
        SetTimer(hwnd, TICK, 250, None);
        ShowWindow(hwnd, SW_SHOW);
        // Focus rings appear only once the keyboard is used, as in Windows' own dialogs.
        SendMessageW(hwnd, WM_CHANGEUISTATE, UIS_INITIALIZE as usize, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t11_busy_words_and_connected_indicators_fit_at_96_and_144_dpi() {
        let words = "anchor meadow lantern pebble violet";
        let busy = busy_subtitle(words);
        assert_eq!(busy.lines().last(), Some(words));
        assert_eq!(words.split_whitespace().count(), 5);
        let indicators = support_indicators(&view::RemoteStatus {
            link: view::LinkStatus::Paired,
            operator: None,
            keep_awake: true,
            console_open: true,
        });
        let hwnd = std::ptr::null_mut();
        for dpi in [96, 144] {
            let fonts = ui::fonts(dpi);
            let layout = ui_layout::main_layout_with_status(dpi, 13, 2, 2, 2);
            let title = layout.title.x + ui::text_width(hwnd, fonts.title, "Diagnostic Tool");
            let badge = ui::text_width(hwnd, fonts.caption, BUSY_BADGE) + scale(dpi, 34);
            assert!(
                title + scale(dpi, 8) <= layout.badge_right - badge,
                "busy badge must fit at {dpi} DPI"
            );
            assert!(
                ui::text_height(hwnd, fonts.body, &busy, layout.subtitle.w) <= layout.subtitle.h
            );
            assert!(
                ui::text_height(hwnd, fonts.body, &indicators, layout.indicators.w)
                    <= layout.indicators.h
            );
            for line in busy.lines().chain(indicators.lines()) {
                assert!(
                    ui::text_width(hwnd, fonts.body, line) <= layout.subtitle.w,
                    "{line} must fit at {dpi} DPI"
                );
            }
        }
    }

    #[test]
    fn a_report_that_will_not_open_says_why() {
        assert_eq!(open_problem(true, 42), None);
        let gone = open_problem(false, 42).expect("a moved report must be reported");
        assert!(gone.contains("moved or deleted"), "{gone}");
        let no_app = open_problem(true, SE_ERR_NOASSOC).expect("no PDF app must be reported");
        assert!(no_app.contains("No app on this PC is set to open PDF files"));
        let other = open_problem(true, 2).expect("a shell error must be reported");
        assert_eq!(other, "Windows could not open the report (error 2).");
    }
}
