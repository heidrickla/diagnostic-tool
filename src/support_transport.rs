//! Consented, catalog-only execution for the friend link.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, TryLockError};
use std::thread;
use std::time::{Duration, Instant};

use support_wire::{action::Progress, filter, limits::TOOLKIT_RESULT_MAX, text::FilteredJson};

const COMMAND_LIFETIME: Duration = Duration::from_secs(15);

/// The longest a command may run on the client: its toolkit bound, else 15 seconds.
pub fn command_lifetime(command_id: &str, args: &[String]) -> Duration {
    crate::protocol::toolkit_seconds(command_id, args).map_or(COMMAND_LIFETIME, Duration::from_secs)
}
/// The friend-side hook for a command with typed arguments. A toolkit tool's arguments
/// are checked again here before it runs.
pub fn execute_typed(
    command: &str,
    args: &[String],
    consent: bool,
    cancelled: Arc<AtomicBool>,
    deadline: Instant,
    progress: impl Fn(Progress),
) -> Result<Ran, String> {
    if !consent
        || cancelled.load(Ordering::SeqCst)
        || !support_wire::catalog::is_remote_command(command)
    {
        return Err("command not consented".into());
    }
    crate::protocol::check_arguments(command, args)?;
    let stage = |done| Progress {
        done,
        total: Some(1),
        ..Progress::default()
    };
    progress(stage(0));
    let result = match crate::protocol::toolkit_tool(command) {
        Some(tool) => Ok(run_toolkit(tool, args, cancelled, deadline)),
        None => crate::run_catalog(command, cancelled).map(|text| Ran::Output(cap_output(&text))),
    };
    if matches!(result, Ok(Ran::Output(_))) {
        progress(stage(1));
    }
    result
}

/// What became of a command the client ran.
#[derive(Debug, PartialEq, Eq)]
pub enum Ran {
    /// The redacted, capped result to upload.
    Output(String),
    /// The tool reported an error; its redacted message is uploaded instead.
    Failed(String),
    /// A tool abandoned by an earlier Stop or deadline has not finished yet.
    Busy,
    Cancelled,
    DeadlinePassed,
}

impl Ran {
    /// One phrase for the activity record.
    pub fn outcome(&self) -> String {
        match self {
            Ran::Output(text) => format!("finished, {} bytes", text.len()),
            Ran::Failed(message) => format!("failed: {message}"),
            Ran::Busy => "refused: the previous tool is still finishing".into(),
            Ran::Cancelled => "stopped before it finished".into(),
            Ran::DeadlinePassed => "deadline passed before it finished".into(),
        }
    }
}

/// One toolkit tool at a time, including one abandoned by Stop or a deadline.
static TOOL_GATE: Mutex<()> = Mutex::new(());

/// Runs a toolkit tool in-process and waits until it finishes, the deadline passes or
/// `cancelled` is set. Tools take no cancellation flag, so Stop, Disconnect and the
/// deadline end the wait, not the tool: it runs on to its own time limit and its result
/// is dropped, and the gate refuses another tool until then.
pub fn run_toolkit(
    tool: &'static crate::tools::Tool,
    args: &[String],
    cancelled: Arc<AtomicBool>,
    deadline: Instant,
) -> Ran {
    if cancelled.load(Ordering::SeqCst) {
        return Ran::Cancelled;
    }
    let parsed = match crate::tools::Args::parse(args, tool.usage) {
        Ok(parsed) => parsed,
        Err(error) => return Ran::Failed(redact_text(error.lines().next().unwrap_or_default())),
    };
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let _held = match TOOL_GATE.try_lock() {
            Ok(held) => held,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                let _ = sender.send(None);
                return;
            }
        };
        let _ = sender.send(Some((tool.run)(&parsed)));
    });
    loop {
        if cancelled.load(Ordering::SeqCst) {
            return Ran::Cancelled;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ran::DeadlinePassed;
        }
        match receiver.recv_timeout(left.min(Duration::from_millis(100))) {
            Ok(None) => return Ran::Busy,
            Ok(Some(Ok(output))) => return Ran::Output(render(&output)),
            Ok(Some(Err(message))) => return Ran::Failed(redact_text(&message)),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Ran::Failed("the tool stopped unexpectedly".into())
            }
        }
    }
}

/// The JSON readings when the tool has them, else its text; redacted and capped.
fn render(output: &crate::tools::Output) -> String {
    if output.data.is_null() && output.text.trim().is_empty() {
        return "The tool returned no output.".into();
    }
    if output.data.is_null() {
        return cap_output(&redact_text(&output.text));
    }
    let mut data = output.data.clone();
    redact_value(&mut data, &crate::events::local_names());
    cap_output(&serde_json::to_string(&FilteredJson::new(data)).unwrap_or_default())
}

/// `events::redact` line by line, keeping each line's indent.
fn redact_text(text: &str) -> String {
    let names = crate::events::local_names();
    text.lines()
        .map(|line| {
            let body = line.trim_start();
            let indent = &line[..line.len() - body.len()];
            if body.is_empty() {
                String::new()
            } else {
                format!("{indent}{}", crate::events::redact(body, &names))
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn redact_value(value: &mut serde_json::Value, names: &[String]) {
    match value {
        serde_json::Value::String(text) => *text = crate::events::redact(text, names),
        serde_json::Value::Array(items) => items.iter_mut().for_each(|v| redact_value(v, names)),
        serde_json::Value::Object(map) => map.values_mut().for_each(|v| redact_value(v, names)),
        _ => {}
    }
}

/// Filters before truncating. Preserve tabs and line breaks in the result.
pub fn cap_output(text: &str) -> String {
    let kept: String = filter::withhold(text)
        .chars()
        .filter(|&c| !c.is_control() || c == '\n' || c == '\t')
        .collect();
    filter::cut_withheld(&kept, TOOLKIT_RESULT_MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::{Args, Output, Tool};
    /// Tests that run a toolkit tool share the one-tool gate, so they take turns.
    static SERIAL: Mutex<()> = Mutex::new(());
    /// Held by a test to keep the fixture tool running.
    static HOLD: Mutex<()> = Mutex::new(());

    fn held() -> Result<Output, String> {
        drop(HOLD.lock().unwrap_or_else(|p| p.into_inner()));
        Ok(Output::text("released".into()))
    }
    static SLOW: Tool = Tool {
        spec: &support_wire::catalog::ToolSpec {
            name: "slow",
            summary: "fixture",
            usage: "Usage: toolkit slow",
            local_only_switches: &[],
        },
        run: |_: &Args| held(),
    };

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| arg.to_string()).collect()
    }

    #[test]
    fn stop_and_deadline_end_the_wait_and_the_gate_holds_until_the_tool_ends() {
        let _serial = serial();
        let cancelled = Arc::new(AtomicBool::new(true));
        let far = Instant::now() + Duration::from_secs(10);
        assert_eq!(run_toolkit(&SLOW, &[], cancelled, far), Ran::Cancelled);

        let hold = HOLD.lock().unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let stopper = cancelled.clone();
        let started = Instant::now();
        let stop = thread::spawn(move || {
            thread::sleep(Duration::from_millis(150));
            stopper.store(true, Ordering::SeqCst);
        });
        assert_eq!(run_toolkit(&SLOW, &[], cancelled, far), Ran::Cancelled);
        assert!(started.elapsed() < Duration::from_secs(2));
        stop.join().unwrap();

        let fresh = Arc::new(AtomicBool::new(false));
        assert_eq!(run_toolkit(&SLOW, &[], fresh.clone(), far), Ran::Busy);
        drop(hold);
        drop(TOOL_GATE.lock().unwrap_or_else(|p| p.into_inner()));

        let hold = HOLD.lock().unwrap();
        let soon = Instant::now() + Duration::from_millis(150);
        assert_eq!(
            run_toolkit(&SLOW, &[], fresh.clone(), soon),
            Ran::DeadlinePassed
        );
        drop(hold);
        drop(TOOL_GATE.lock().unwrap_or_else(|p| p.into_inner()));
        assert_eq!(
            run_toolkit(&SLOW, &[], fresh, far),
            Ran::Output("released".into())
        );
    }

    #[test]
    fn a_live_toolkit_command_runs_in_process_capped_and_uploadable() {
        let _serial = serial();
        let command = "toolkit.battery";
        let cancelled = Arc::new(AtomicBool::new(false));
        let deadline = Instant::now() + command_lifetime("toolkit.battery", &[]);
        assert!(execute_typed(command, &[], false, cancelled.clone(), deadline, |_| {}).is_err());
        assert!(execute_typed(
            command,
            &strings(&["--all"]),
            true,
            cancelled.clone(),
            deadline,
            |_| {}
        )
        .is_err());
        let ran = execute_typed(command, &[], true, cancelled, deadline, |_| {}).unwrap();
        let Ran::Output(upload) = ran else {
            panic!("{ran:?}")
        };
        assert!(upload.len() <= TOOLKIT_RESULT_MAX);
        assert!(crate::protocol::toolkit_output_valid(&upload), "{upload}");
    }

    #[test]
    fn results_are_filtered_before_the_output_limit() {
        let short = "Drive C: 120 GB free\n\tok\u{7}";
        assert_eq!(cap_output(short), "Drive C: 120 GB free\n\tok");
        let long = cap_output(&"x".repeat(10_000));
        assert!(long.len() <= TOOLKIT_RESULT_MAX && long.len() < 10_000);
        let key = ["111111"; 8].join("-");
        let text = format!("{} {key}", "x".repeat(TOOLKIT_RESULT_MAX - 32));
        let output = cap_output(&text);
        assert!(!output.contains("111111"));
        assert!(output.ends_with(filter::WITHHELD));
    }

    #[test]
    fn results_are_redacted_keeping_lines_and_json_shape() {
        let text = redact_text("Owner: someone@example.com\n  Gateway 192.168.1.1\n\nend");
        assert_eq!(text, "Owner: [email]\n  Gateway [address]\n\nend");
        let mut data = serde_json::json!({
            "path": "C:\\Users\\someone\\AppData\\x.exe",
            "items": [{"mac": "00-11-22-33-44-55"}],
            "count": 3
        });
        redact_value(&mut data, &[]);
        assert_eq!(data["path"], "C:\\Users\\[user]\\AppData\\x.exe");
        assert_eq!(data["items"][0]["mac"], "[hardware address]");
        assert_eq!(data["count"], 3);
    }
}
