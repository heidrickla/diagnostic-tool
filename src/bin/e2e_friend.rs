//! A headless friend for the end-to-end harness: it runs the support client the GUI runs, prints
//! each event as one JSON line, and ends the session with the reason read from stdin.
use std::io::BufRead;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use diagnostics::action_journal::ActionJournal;
use diagnostics::support_client::{
    self, ConsoleAccess, Event, LocalSession, Stop, Streams, UiClick, ViewSlot,
    CONSOLE_OPEN_CONTROL,
};
use serde_json::{json, Value};
use support_wire::session::ByeReason;
use support_wire::view::{
    Badge, Button, LinkStatus, MainView, Message, Page, ProgressBar, RemoteStatus, Tone, View,
};
use tokio::sync::watch;
use windows_sys::Win32::System::Com::{CoInitializeEx, COINIT_APARTMENTTHREADED};
use windows_sys::Win32::System::LibraryLoader::{
    SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

/// The only origin the e2e overrides apply to.
const ENDPOINT: &str = "https://localhost";

/// The bye a stdin word asks for; `crash` leaves without one, as a killed process does.
fn end_reason(word: &str) -> Option<Option<ByeReason>> {
    match word {
        "stop" | "disconnect" => Some(Some(ByeReason::FriendDisconnect)),
        "close" => Some(Some(ByeReason::FriendClosed)),
        "logoff" => Some(Some(ByeReason::Logoff)),
        "crash" => Some(None),
        _ => None,
    }
}

/// `journal <path>` writes the action journal as JSON lines and `report <path>` the findings PDF
/// the GUI would save, each answered with an event line; any other word is not this function's.
fn save_evidence(word: &str, journal: &Mutex<ActionJournal>) -> Option<Value> {
    let (what, path) = word.split_once(' ')?;
    let snapshot = journal.lock().unwrap().snapshot();
    let saved = match what {
        "journal" => std::fs::write(path, snapshot.dump()).map_err(|error| error.to_string()),
        "report" => {
            let now = Instant::now();
            let session = diagnostics::session::Session::new(now, Duration::from_secs(300), false);
            let report = diagnostics::report::Report {
                session: &session,
                version: env!("CARGO_PKG_VERSION"),
                connection: "Support",
                repair: "No repairs",
                actions: &snapshot,
                details: None,
            };
            diagnostics::report::save_pdf_at(std::path::Path::new(path), &report)
                .map(|_| ())
                .map_err(|error| error.to_string())
        }
        _ => return None,
    };
    Some(json!({"event": "saved", "what": what, "path": path, "error": saved.err()}))
}

/// The main window's replica without a window: once paired it offers the console button the GUI
/// offers, and a click is checked against the published snapshot exactly as the GUI checks it.
struct Replica {
    streams: Arc<Mutex<Streams>>,
    paired: AtomicBool,
    shown: Mutex<ViewSlot>,
}

impl Replica {
    fn view(&self) -> MainView {
        let paired = self.paired.load(Ordering::SeqCst);
        let access = self.streams.lock().unwrap().console_access();
        let mut buttons = Vec::new();
        if paired && access == ConsoleAccess::Closed {
            buttons.push(Button {
                action: CONSOLE_OPEN_CONTROL.into(),
                caption: "Open administrator console".into(),
                enabled: true,
            });
        }
        MainView {
            title: "Diagnostic Tool".into(),
            badge: Badge {
                tone: Tone::Neutral,
                text: "e2e friend".into(),
            },
            subtitle: "".into(),
            progress: ProgressBar {
                done: 0,
                total: 0,
                left: "".into(),
                right: "".into(),
            },
            rows: Vec::new(),
            rows_page: Page::default(),
            message: Message {
                tone: Tone::Neutral,
                text: "".into(),
            },
            buttons,
            remote: RemoteStatus {
                link: if paired {
                    LinkStatus::Paired
                } else {
                    LinkStatus::Starting
                },
                operator: None,
                keep_awake: false,
                console_open: access == ConsoleAccess::Open,
            },
        }
    }

    /// Publishes a new snapshot when the model changed since the last one.
    fn refresh(&self) {
        let mut shown = self.shown.lock().unwrap();
        shown.update(View::Main(self.view()));
        shown.publish(&mut self.streams.lock().unwrap());
    }

    fn click(&self, click: UiClick) {
        let views = {
            let mut shown = self.shown.lock().unwrap();
            shown.update(View::Main(self.view()));
            shown.for_click(&click)
        };
        let target = (click.command.as_str() == CONSOLE_OPEN_CONTROL).then_some(());
        click.dispatch(&views, target, |()| {});
    }
}

fn event_line(replica: &Replica, event: Event) -> Value {
    match event {
        Event::Code(code) => json!({"event": "code", "code": code}),
        Event::Waiting => json!({"event": "waiting"}),
        Event::Paired => {
            replica.paired.store(true, Ordering::SeqCst);
            json!({"event": "paired"})
        }
        Event::Busy(words) => json!({"event": "busy", "words": words}),
        Event::Retrying => {
            replica.paired.store(false, Ordering::SeqCst);
            json!({"event": "retrying"})
        }
        Event::Click(click) => {
            let command = click.command.as_str().to_owned();
            replica.click(click);
            json!({"event": "click", "command": command})
        }
        Event::KeepAwake(state) => json!({"event": "keep_awake", "held": state.held}),
        Event::Expiring => json!({"event": "expiring"}),
        Event::Activity(message) => json!({"event": "activity", "message": message}),
        Event::Ended(reason) => json!({"event": "ended", "reason": reason}),
    }
}

fn main() {
    unsafe {
        // The same start as the GUI's, so the helper path below is the one it runs.
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
        CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32);
    }
    let args: Vec<String> = std::env::args().collect();
    if args.iter().skip(1).any(|arg| arg == "--elevated-helper") {
        let Ok(launch) = diagnostics::console::LaunchArgs::parse(&args[1..]) else {
            return;
        };
        std::process::exit(if diagnostics::console::run_helper(launch).is_ok() {
            0
        } else {
            2
        });
    }

    let (stop, receiver) = watch::channel(None);
    let journal = Arc::new(Mutex::new(ActionJournal::default()));
    let stdin_journal = journal.clone();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            if let Some(result) = save_evidence(line.trim(), &stdin_journal) {
                println!("{result}");
                continue;
            }
            if let Some(reason) = end_reason(line.trim()) {
                let _ = stop.send(Some(Stop {
                    reason,
                    at: Instant::now(),
                }));
                return;
            }
        }
        // A closed stdin means the harness is gone: end as a closed window.
        let _ = stop.send(Some(Stop {
            reason: Some(ByeReason::FriendClosed),
            at: Instant::now(),
        }));
    });
    let streams = Arc::new(Mutex::new(Streams::default()));
    let replica = Arc::new(Replica {
        streams: streams.clone(),
        paired: AtomicBool::new(false),
        shown: Mutex::new(ViewSlot::default()),
    });
    // The console's state changes inside the support client, so the replica follows it by polling.
    std::thread::spawn({
        let replica = replica.clone();
        move || loop {
            replica.refresh();
            std::thread::sleep(Duration::from_millis(250));
        }
    });
    let local = LocalSession {
        stop: receiver,
        pause: Arc::new(AtomicBool::new(false)),
        streams,
        journal,
        started: Instant::now(),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(support_client::run_with_console(ENDPOINT, local, |event| {
        println!("{}", event_line(&replica, event));
    }));
}
