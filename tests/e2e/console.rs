//! Scenarios 3, 4, 12 and 15 of the end-to-end plan: the administrator console through the relay,
//! with a real elevated helper. The harness has to run elevated; the friend inherits that token.
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use support_wire::{
    action::{ActionRecord, ActionState, ArgValue, LogRow},
    console::ConsoleStatus,
    exec::ExecState,
    ids::{ActionId, SessionId},
};

use crate::harness::{self, Dashboard};
use crate::rig::{run, Rig, CONSOLE_BUTTON, CONSOLE_UP, LIMIT};

const FRIEND_PATH: &str = "/friend/ws";

/// The newest version of each `console.line` row of a session, oldest line first.
pub fn console_lines(dash: &Dashboard, session: SessionId) -> Vec<ActionRecord> {
    let mut order = Vec::new();
    let mut newest = HashMap::new();
    for entry in dash.logs.get(&session).into_iter().flatten() {
        if let LogRow::Action(row) = &entry.row {
            if row.command.as_str() == "console.line" {
                if !newest.contains_key(&row.action_id) {
                    order.push(row.action_id);
                }
                newest.insert(row.action_id, row.clone());
            }
        }
    }
    order
        .into_iter()
        .map(|id| newest.remove(&id).unwrap())
        .collect()
}

/// The text the line was typed as, as the row records it.
pub fn line_text(row: &ActionRecord) -> String {
    match row.args.get("text") {
        Some(ArgValue::Text { value }) => value.as_str().to_owned(),
        _ => String::new(),
    }
}

/// Every state the line's row went through, oldest first.
pub fn line_states(dash: &Dashboard, session: SessionId, id: ActionId) -> Vec<ActionState> {
    dash.logs
        .get(&session)
        .into_iter()
        .flatten()
        .filter_map(|entry| match &entry.row {
            LogRow::Action(row) if row.action_id == id => Some(row.state),
            _ => None,
        })
        .collect()
}

/// How many console lines the session's log holds now; the next line typed is the one after them.
pub fn lines_so_far(dash: &Dashboard, session: SessionId) -> usize {
    console_lines(dash, session).len()
}

/// Waits for the line after the first `already` ones to reach a state `ready` accepts. Lines are
/// found by position, since the row's text is only known when the shell's line editor loads.
pub async fn wait_line(
    dash: &mut Dashboard,
    session: SessionId,
    already: usize,
    limit: Duration,
    ready: impl Fn(&ActionRecord) -> bool,
) -> ActionRecord {
    let line = |dash: &Dashboard| console_lines(dash, session).into_iter().nth(already);
    let waited = dash
        .try_wait(limit, |dash| line(dash).is_some_and(|row| ready(&row)))
        .await;
    if let Err(why) = waited {
        let held: Vec<_> = console_lines(dash, session)
            .iter()
            .map(|row| (line_text(row), row.state))
            .collect();
        let rows: Vec<_> = dash
            .logs
            .get(&session)
            .into_iter()
            .flatten()
            .filter_map(|entry| match &entry.row {
                LogRow::Action(row) => Some(format!(
                    "{} {:?} {}",
                    row.command,
                    row.state,
                    row.error
                        .as_ref()
                        .map_or(String::new(), |e| e.chars().take(80).collect::<String>())
                )),
                LogRow::Gap(_) => None,
            })
            .collect();
        panic!(
            "no acceptable row for console line {already}: {why}; lines {held:?}; every row {rows:?};              console tail: {}",
            {
                let raw = dash.console_text(session);
                let from = raw.len().saturating_sub(700);
                format!("{:?}", &raw[raw.ceil_char_boundary(from)..])
            }
        );
    }
    line(&*dash).unwrap()
}

/// The console text without terminal escape sequences, for a short readable excerpt.
fn plain(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                for end in chars.by_ref() {
                    if end.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else if !c.is_control() || c == '\n' {
            out.push(c);
        }
    }
    out
}

fn tail(text: &str, chars: usize) -> String {
    let text = plain(text);
    let skip = text.chars().count().saturating_sub(chars);
    text.chars()
        .skip(skip)
        .collect::<String>()
        .replace('\n', " | ")
}

fn host_year() -> String {
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", "(Get-Date).Year"])
        .output()
        .expect("powershell runs");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[test]
#[ignore = "needs E2E=1, WSL Debian, the t15-1 relay example and an elevated harness"]
fn e2e_3_console_line_runs_get_date_and_streams_its_output_at_consecutive_offsets() {
    run(async {
        let mut rig = Rig::start_console("3-console-line").await;
        let mut paired = rig.pair().await;
        let session = paired.session;
        rig.open_console(&mut paired.dash, session).await;

        let n = lines_so_far(&paired.dash, session);
        paired.dash.type_text(session, "Get-Date\r").await;
        let done = wait_line(&mut paired.dash, session, n, LIMIT, |row| {
            row.state.is_final()
        })
        .await;
        let states = line_states(&paired.dash, session, done.action_id);
        rig.evidence
            .note(format!("console.line Get-Date row states: {states:?}"));
        assert_eq!(done.state, ActionState::Done, "{done:?}");
        assert_eq!(
            states.first().copied(),
            Some(ActionState::Running),
            "the row should start running: {states:?}"
        );

        let year = host_year();
        paired
            .dash
            .wait("the date in the console output", LIMIT, |dash| {
                let text = plain(&dash.console_text(session));
                text.rfind(&year).is_some_and(|at| text[at..].contains(':'))
            })
            .await;
        let breaks = paired.dash.console_breaks(session);
        let text = paired.dash.console_text(session);
        rig.evidence.note(format!(
            "{} console chunks, {} bytes, tail: {}",
            paired.dash.console_chunks.len(),
            text.len(),
            tail(&text, 160)
        ));
        assert!(
            breaks.is_empty(),
            "console offsets are not consecutive: {breaks:?}"
        );
        let offsets: Vec<u64> = paired.dash.console_chunks.iter().map(|c| c.1).collect();
        assert_eq!(
            offsets.first(),
            Some(&0),
            "output does not start at offset 0"
        );
        rig.finish();
    });
}

#[test]
#[ignore = "needs E2E=1, WSL Debian, the t15-1 relay example and an elevated harness"]
fn e2e_4_console_click_naming_the_view_before_a_newer_one_is_done() {
    run(async {
        let mut rig = Rig::start_console("4-console-older-version").await;
        let mut paired = rig.pair().await;
        let session = paired.session;
        let dash = &mut paired.dash;
        dash.subscribe(session, None).await;
        let shown = |dash: &Dashboard| {
            dash.views
                .get(&session)
                .filter(|snapshot| snapshot.view.enabled(CONSOLE_BUTTON))
                .map(|snapshot| support_wire::view::ViewRef {
                    generation: snapshot.generation,
                    version: snapshot.version,
                })
        };
        dash.wait("the replica's console button", CONSOLE_UP, |dash| {
            shown(dash).is_some()
        })
        .await;
        let older = shown(dash).unwrap();
        rig.press_console(dash, session).await;
        dash.wait("a snapshot while the console is open", LIMIT, |dash| {
            dash.views.get(&session).is_some_and(|snapshot| {
                snapshot.generation == older.generation
                    && snapshot.version > older.version
                    && !snapshot.view.enabled(CONSOLE_BUTTON)
            })
        })
        .await;

        // Closing the console shows the button again in a newer view; the app still holds the
        // view the first click named for 20 s, so the exit follows the open at once.
        dash.type_text(session, "exit 3\r").await;
        dash.wait("a newer view with the button enabled", LIMIT, |dash| {
            shown(dash).is_some_and(|view| {
                view.generation == older.generation && view.version > older.version
            })
        })
        .await;
        let newest = shown(dash).unwrap();
        rig.evidence.note(format!(
            "click names view {}:{} while the dashboard holds {}:{}",
            older.generation, older.version, newest.generation, newest.version,
        ));
        let exec = dash
            .click_naming(session, CONSOLE_BUTTON, Some(older))
            .await;
        dash.wait("the older click's final answer", LIMIT, |dash| {
            dash.answers
                .iter()
                .any(|answer| answer.exec_id == exec && answer.state.is_final())
        })
        .await;
        let answer = dash
            .answers
            .iter()
            .rfind(|answer| answer.exec_id == exec && answer.state.is_final())
            .unwrap()
            .state
            .clone();
        assert_eq!(
            answer,
            ExecState::Done,
            "a click naming view {older:?} while {newest:?} shows ended {answer:?}"
        );
        rig.finish();
    });
}

#[test]
#[ignore = "needs E2E=1, WSL Debian, the t15-1 relay example and an elevated harness"]
fn e2e_3_console_line_row_carries_the_text_that_was_typed() {
    run(async {
        let mut rig = Rig::start_console("3-console-text").await;
        let mut paired = rig.pair().await;
        let session = paired.session;
        rig.open_console(&mut paired.dash, session).await;
        let n = lines_so_far(&paired.dash, session);
        paired.dash.type_text(session, "Get-Date\r").await;
        let row = wait_line(&mut paired.dash, session, n, LIMIT, |row| {
            row.state.is_final()
        })
        .await;
        rig.evidence
            .note(format!("the row's text is {:?}", line_text(&row)));
        assert_eq!(line_text(&row), "Get-Date", "{row:?}");
        rig.finish();
    });
}

#[test]
#[ignore = "needs E2E=1, WSL Debian, the t15-1 relay example and an elevated harness"]
fn e2e_4_failing_line_is_red_and_exit_3_closes_the_console_until_it_is_reopened() {
    run(async {
        let mut rig = Rig::start_console("4-console-red").await;
        let mut paired = rig.pair().await;
        let session = paired.session;
        let first = rig.open_console(&mut paired.dash, session).await;

        let n = lines_so_far(&paired.dash, session);
        paired.dash.type_text(session, "cmd /c exit 4\r").await;
        let row = wait_line(&mut paired.dash, session, n, LIMIT, |row| {
            row.state.is_final()
        })
        .await;
        rig.evidence.note(format!(
            "`cmd /c exit 4`: {:?}, outcome {:?}, error {:?}",
            row.state, row.outcome, row.error
        ));
        assert_eq!(row.state, ActionState::Failed, "{row:?}");
        assert!(row.state.is_failure(), "a failing line is a red row");
        assert!(
            row.outcome.as_ref().is_some_and(|text| text.contains('4')),
            "the row does not carry exit code 4: {row:?}"
        );
        paired
            .dash
            .wait(
                "the console still open after a failed line",
                LIMIT,
                |dash| {
                    dash.console_states
                        .get(&session)
                        .is_some_and(|state| state.status == ConsoleStatus::Open)
                },
            )
            .await;

        let n = lines_so_far(&paired.dash, session);
        paired.dash.type_text(session, "exit 3\r").await;
        let row = wait_line(&mut paired.dash, session, n, LIMIT, |row| {
            row.state.is_final()
        })
        .await;
        rig.evidence.note(format!(
            "`exit 3`: {:?}, outcome {:?}, error {:?}",
            row.state, row.outcome, row.error
        ));
        assert_eq!(row.state, ActionState::Failed, "{row:?}");
        assert!(
            row.outcome
                .as_ref()
                .or(row.error.as_ref())
                .is_some_and(|text| text.contains('3')),
            "the row does not carry exit code 3: {row:?}"
        );
        paired
            .dash
            .wait("the console closed with exit code 3", LIMIT, |dash| {
                dash.console_states.get(&session).is_some_and(|state| {
                    state.status == ConsoleStatus::Closed { exit_code: Some(3) }
                })
            })
            .await;
        let closed = paired.dash.console_states[&session].clone();
        rig.evidence.note(format!(
            "console closed: epoch {}, status {:?}",
            closed.epoch, closed.status
        ));
        assert!(
            closed.epoch > first.epoch,
            "closing did not fence the epoch"
        );

        let reopened = rig.press_console(&mut paired.dash, session).await;
        assert!(reopened.epoch >= closed.epoch);
        let n = lines_so_far(&paired.dash, session);
        paired.dash.type_text(session, "Get-Date\r").await;
        let again = wait_line(&mut paired.dash, session, n, LIMIT, |row| {
            row.state.is_final()
        })
        .await;
        rig.evidence.note(format!(
            "after reopening at epoch {}: Get-Date row {:?}",
            reopened.epoch, again.state
        ));
        assert_eq!(again.state, ActionState::Done, "{again:?}");
        rig.finish();
    });
}

/// The ranges `(epoch, from, to)` input was skipped over, by the relay's rows and the helper's frames.
fn skipped_ranges(
    rig: &Rig,
    dash: &Dashboard,
    session: SessionId,
) -> (Vec<(u64, u64, u64)>, usize) {
    let mut ranges = Vec::new();
    let number = |row: &ActionRecord, key: &str| match row.args.get(key) {
        Some(ArgValue::Number { value }) => *value as u64,
        other => panic!("input_skipped row has no number {key}: {other:?}"),
    };
    let mut relay_rows = 0;
    for entry in dash.logs.get(&session).into_iter().flatten() {
        if let LogRow::Action(row) = &entry.row {
            if row.command.as_str() == "input_skipped" {
                relay_rows += 1;
                ranges.push((number(row, "epoch"), number(row, "from"), number(row, "to")));
            }
        }
    }
    for (_, body) in rig.front.bodies_of(FRIEND_PATH, true, "input_skipped") {
        ranges.push((
            body["epoch"].as_u64().unwrap(),
            body["from"].as_u64().unwrap(),
            body["to"].as_u64().unwrap(),
        ));
    }
    ranges.sort_unstable();
    ranges.dedup();
    (ranges, relay_rows)
}

/// Whether every input byte the relay handed the friend is either reported written or reported
/// skipped, and never both. Returns the counts and the problems found.
fn input_coverage(rig: &Rig, dash: &Dashboard, session: SessionId) -> (String, Vec<String>) {
    let mut written: HashMap<u64, u64> = HashMap::new();
    for (_, body) in rig.front.bodies_of(FRIEND_PATH, true, "console_written") {
        let (epoch, offset) = (
            body["epoch"].as_u64().unwrap(),
            body["offset"].as_u64().unwrap(),
        );
        let top = written.entry(epoch).or_default();
        *top = (*top).max(offset);
    }
    let (ranges, relay_rows) = skipped_ranges(rig, dash, session);
    let (mut total, mut wrote, mut skipped) = (0u64, 0u64, 0u64);
    let mut problems = Vec::new();
    for (_, body) in rig.front.bodies_of(FRIEND_PATH, false, "console_input") {
        let epoch = body["epoch"].as_u64().unwrap();
        let from = body["offset"].as_u64().unwrap();
        let to = from + body["data"].as_str().unwrap().len() as u64;
        let top = written.get(&epoch).copied().unwrap_or(0);
        for byte in from..to {
            total += 1;
            let was_written = byte < top;
            let was_skipped = ranges
                .iter()
                .any(|&(e, a, b)| e == epoch && (a..b).contains(&byte));
            wrote += u64::from(was_written);
            skipped += u64::from(was_skipped);
            if was_written == was_skipped && problems.len() < 5 {
                problems.push(format!(
                    "epoch {epoch} offset {byte}: written {was_written}, skipped {was_skipped}"
                ));
            }
        }
    }
    let summary = format!(
        "{total} input bytes handed to the friend: {wrote} written, {skipped} skipped; \
         {} skipped ranges ({relay_rows} relay rows), written tops by epoch {written:?}",
        ranges.len()
    );
    (summary, problems)
}

fn markers(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// One flood-paste-interrupt round: the writer to run, the label for its marker files, the paste as
/// (frames, lines per frame) and how long to wait before interrupting.
#[derive(Clone, Copy)]
struct Flood<'a> {
    writer: &'a str,
    label: &'a str,
    paste: (usize, usize),
    settle: Duration,
}

/// What one flood-paste-interrupt round did, for the evidence and the checks that follow it.
struct Round {
    answer: ExecState,
    epoch_before: u64,
    epoch_after: u64,
    ended: ActionRecord,
}

/// Starts `writer`, pastes 200 marker lines behind it, interrupts it, and waits for the console to be
/// open again in a later epoch. The relay and the helper may fence the epoch on their own meanwhile
/// (the helper restarts a console whose output it cannot drain), so the interrupt may find its target gone.
async fn flood_paste_interrupt(
    rig: &mut Rig,
    dash: &mut Dashboard,
    session: SessionId,
    flood: &Flood<'_>,
    markers_dir: &Path,
) -> Round {
    let Flood {
        writer,
        label,
        paste,
        settle,
    } = *flood;
    let epoch_before = dash.console_states[&session].epoch;
    let n = lines_so_far(dash, session);
    dash.type_text(session, &format!("{writer}\r")).await;
    let running = wait_line(dash, session, n, LIMIT, |row| {
        row.state != ActionState::Queued
    })
    .await;
    // Lines pasted behind the writer: none can run while it holds the prompt.
    let (frames, lines) = paste;
    for frame in 0..frames {
        let mut text = String::new();
        for line in frame * lines..(frame + 1) * lines {
            text.push_str(&format!(
                "ni '{}\\{label}{line:03}' -ItemType File | Out-Null\r",
                markers_dir.display()
            ));
        }
        dash.type_text(session, &text).await;
    }
    dash.pump_for(settle).await;
    let epoch = dash.console_states[&session].epoch;
    let exec = dash.interrupt(session, epoch, running.action_id).await;
    dash.wait(
        &format!("{label}: the interrupt's final answer"),
        LIMIT,
        |dash| {
            dash.answers
                .iter()
                .any(|answer| answer.exec_id == exec && answer.state.is_final())
        },
    )
    .await;
    let answer = dash
        .answers
        .iter()
        .rfind(|answer| answer.exec_id == exec)
        .unwrap()
        .state
        .clone();
    let ended = wait_line(dash, session, n, LIMIT, |row| row.state.is_final()).await;
    dash.wait(
        &format!("{label}: the console open in a later epoch"),
        LIMIT,
        |dash| {
            dash.console_states.get(&session).is_some_and(|state| {
                state.epoch > epoch_before && state.status == ConsoleStatus::Open
            })
        },
    )
    .await;
    let epoch_after = dash.console_states[&session].epoch;
    rig.evidence.note(format!(
        "{label}: interrupt at epoch {epoch} answered {answer:?}; writer row {:?} ({:?}); \
         epoch {epoch_before} -> {epoch_after}",
        ended.state,
        ended.outcome.as_ref().map(|text| text.to_string()),
    ));
    Round {
        answer,
        epoch_before,
        epoch_after,
        ended,
    }
}

#[test]
#[ignore = "needs E2E=1, WSL Debian, the t15-1 relay example and an elevated harness"]
fn e2e_12_saturated_console_a_large_paste_and_an_interrupt_leave_no_marker_and_account_for_every_input_byte(
) {
    run(async {
        let mut rig = Rig::start_console("12-saturated").await;
        let mut paired = rig.pair().await;
        let session = paired.session;
        rig.open_console(&mut paired.dash, session).await;
        let markers_dir = rig.dir.join("markers");
        std::fs::create_dir_all(&markers_dir).unwrap();

        // Round one: a writer that keeps running but can be drained, so the interrupt itself ends it.
        let steady = flood_paste_interrupt(
            &mut rig,
            &mut paired.dash,
            session,
            &Flood {
                writer: "while(1){[Console]::Write('x'*512); Start-Sleep -Milliseconds 20}",
                label: "steady",
                paste: (2, 100),
                settle: Duration::from_secs(2),
            },
            &markers_dir,
        )
        .await;
        assert_eq!(
            steady.answer,
            ExecState::Done,
            "the interrupt ended {:?}",
            steady.answer
        );
        assert!(
            steady.epoch_after > steady.epoch_before,
            "the interrupt did not fence the epoch"
        );
        assert!(steady.ended.state.is_final());
        let (summary, problems) = input_coverage(&rig, &paired.dash, session);
        rig.evidence.note(format!(
            "input coverage after the interrupt round: {summary}"
        ));
        assert!(
            problems.is_empty(),
            "input bytes neither written nor skipped, or both: {problems:?}; {summary}"
        );

        // Round two: an unthrottled writer floods the helper's output queue. The helper discards what
        // it cannot drain and restarts the console on its own; an interrupt that arrives afterwards
        // finds its target gone.
        let n = lines_so_far(&paired.dash, session);
        let epoch_before = paired.dash.console_states[&session].epoch;
        paired
            .dash
            .type_text(session, "while(1){[Console]::Write('x'*4096)}\r")
            .await;
        let writer = wait_line(&mut paired.dash, session, n, LIMIT, |row| {
            row.state != ActionState::Queued
        })
        .await;
        // The plan's 200 lines, in two frames of 100 as the first round pastes them.
        for frame in 0..2 {
            let mut paste = String::new();
            for line in frame * 100..(frame + 1) * 100 {
                paste.push_str(&format!(
                    "ni '{}\\flood{line:03}' -ItemType File | Out-Null\r",
                    markers_dir.display()
                ));
            }
            paired.dash.type_text(session, &paste).await;
        }
        let restarted = paired
            .dash
            .try_wait(LIMIT, |dash| {
                plain(&dash.console_text(session))
                    .contains("Console restarted after its output queue overflowed")
            })
            .await;
        assert!(
            restarted.is_ok(),
            "the flood never restarted the console: {restarted:?}"
        );
        let ended = wait_line(&mut paired.dash, session, n, LIMIT, |row| {
            row.state.is_final()
        })
        .await;
        let epoch_after = paired.dash.console_states[&session].epoch;
        let text = plain(&paired.dash.console_text(session));
        let discards: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("output discarded"))
            .collect();
        rig.evidence.note(format!(
            "flood: writer row {:?} ({:?}); epoch {epoch_before} -> {epoch_after}; discard notices {discards:?}",
            ended.state,
            ended.outcome.as_ref().map(|outcome| outcome.to_string())
        ));
        assert!(
            epoch_after > epoch_before,
            "the restart did not fence the epoch"
        );
        assert!(ended.state.is_failure(), "{ended:?}");
        assert!(
            !discards.is_empty(),
            "no discard notice reached the dashboard"
        );
        let exec = paired
            .dash
            .interrupt(session, epoch_before, writer.action_id)
            .await;
        paired
            .dash
            .wait("the late interrupt's final answer", LIMIT, |dash| {
                dash.answers
                    .iter()
                    .any(|answer| answer.exec_id == exec && answer.state.is_final())
            })
            .await;
        let late = paired
            .dash
            .answers
            .iter()
            .rfind(|answer| answer.exec_id == exec)
            .unwrap()
            .state
            .clone();
        rig.evidence.note(format!(
            "interrupt of the restarted writer answered {late:?}"
        ));
        assert!(
            matches!(late, ExecState::Expired { .. } | ExecState::Refused { .. }),
            "an interrupt of a writer that is gone ended {late:?}"
        );

        // Nothing pasted behind either writer may run, now or later.
        paired.dash.pump_for(Duration::from_secs(3)).await;
        let found = markers(&markers_dir);
        rig.evidence
            .note(format!("marker files after both interrupts: {found:?}"));
        assert!(found.is_empty(), "pasted lines ran: {found:?}");
        let breaks = paired.dash.console_breaks(session);
        assert!(
            breaks.is_empty(),
            "console offsets broke under saturation: {breaks:?}"
        );
        rig.finish();
    });
}

#[test]
#[ignore = "needs E2E=1, WSL Debian, the t15-1 relay example and an elevated harness"]
fn e2e_12_input_pasted_behind_an_interrupted_writer_is_written_or_reported_skipped() {
    run(async {
        let mut rig = Rig::start_console("12-flood-coverage").await;
        let mut paired = rig.pair().await;
        let session = paired.session;
        rig.open_console(&mut paired.dash, session).await;
        let markers_dir = rig.dir.join("markers");
        std::fs::create_dir_all(&markers_dir).unwrap();
        flood_paste_interrupt(
            &mut rig,
            &mut paired.dash,
            session,
            &Flood {
                writer: "while(1){[Console]::Write('x'*512); Start-Sleep -Milliseconds 20}",
                label: "steady",
                paste: (2, 100),
                settle: Duration::from_secs(2),
            },
            &markers_dir,
        )
        .await;
        let (summary, problems) = input_coverage(&rig, &paired.dash, session);
        rig.evidence.note(format!("input coverage: {summary}"));
        assert!(
            problems.is_empty(),
            "input bytes neither written nor skipped: {problems:?}; {summary}"
        );
        rig.finish();
    });
}

#[test]
#[ignore = "needs E2E=1, WSL Debian, the t15-1 relay example and an elevated harness"]
fn e2e_12_console_runs_a_line_typed_after_a_flood_restart_that_followed_a_ten_kilobyte_paste() {
    run(async {
        let mut rig = Rig::start_console("12-flood-then-line").await;
        let mut paired = rig.pair().await;
        let session = paired.session;
        rig.open_console(&mut paired.dash, session).await;
        let markers_dir = rig.dir.join("markers");
        std::fs::create_dir_all(&markers_dir).unwrap();
        flood_paste_interrupt(
            &mut rig,
            &mut paired.dash,
            session,
            &Flood {
                writer: "while(1){[Console]::Write('x'*4096)}",
                label: "flood",
                paste: (1, 100),
                settle: Duration::from_millis(300),
            },
            &markers_dir,
        )
        .await;
        paired.dash.pump_for(Duration::from_secs(2)).await;
        let n = lines_so_far(&paired.dash, session);
        paired.dash.type_text(session, "Get-Date\r").await;
        let row = wait_line(
            &mut paired.dash,
            session,
            n,
            Duration::from_secs(20),
            |row| row.state.is_final(),
        )
        .await;
        assert_eq!(row.state, ActionState::Done, "{row:?}");
        rig.finish();
    });
}

fn tasklist_pids(image: &str) -> Vec<u32> {
    let out = Command::new("tasklist.exe")
        .args(["/FI", &format!("IMAGENAME eq {image}"), "/FO", "CSV", "/NH"])
        .output()
        .expect("tasklist runs");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.split("\",\"").nth(1)?.parse().ok())
        .collect()
}

/// The two process ids the console printed as `PIDS <cmd> <ping>`.
fn printed_pids(text: &str) -> Option<(u32, u32)> {
    let text = plain(text);
    text.match_indices("PIDS ").find_map(|(at, _)| {
        let mut words = text[at + 5..]
            .split_whitespace()
            .take(2)
            .map(|word| word.parse::<u32>())
            .collect::<Vec<_>>()
            .into_iter();
        Some((words.next()?.ok()?, words.next()?.ok()?))
    })
}

#[test]
#[ignore = "needs E2E=1, WSL Debian, the t15-1 relay example and an elevated harness"]
fn e2e_15_disconnect_completes_only_when_the_job_has_no_processes() {
    run(async {
        let mut rig = Rig::start_console("15-disconnect").await;
        let mut paired = rig.pair().await;
        let session = paired.session;
        let before = tasklist_pids("ping.exe");
        rig.open_console(&mut paired.dash, session).await;

        // A detached cmd running ping gives a child and a grandchild of the console's PowerShell.
        let detached = "$c = Start-Process -PassThru -WindowStyle Hidden cmd -ArgumentList '/c','ping -t localhost > nul'; \
                        Start-Sleep 2; $g = (Get-CimInstance Win32_Process -Filter \"ParentProcessId=$($c.Id) and Name='ping.exe'\").ProcessId; \
                        \"PIDS $($c.Id) $g\"";
        let n = lines_so_far(&paired.dash, session);
        paired
            .dash
            .type_text(session, &format!("{detached}\r"))
            .await;
        paired
            .dash
            .wait("the detached pids", LIMIT, |dash| {
                printed_pids(&dash.console_text(session)).is_some()
            })
            .await;
        let (cmd_pid, ping_pid) = printed_pids(&paired.dash.console_text(session)).unwrap();
        wait_line(&mut paired.dash, session, n, LIMIT, |row| {
            row.state.is_final()
        })
        .await;

        // A foreground ping holds the prompt, so Disconnect arrives with a line running.
        let foreground = "cmd /c ping -t localhost";
        paired
            .dash
            .type_text(session, &format!("{foreground}\r"))
            .await;
        wait_line(&mut paired.dash, session, n + 1, LIMIT, |row| {
            row.state == ActionState::Running
        })
        .await;
        paired.dash.pump_for(Duration::from_secs(2)).await;
        let mut pings: Vec<u32> = tasklist_pids("ping.exe")
            .into_iter()
            .filter(|pid| !before.contains(pid))
            .collect();
        pings.sort_unstable();
        pings.dedup();
        let mut watched = pings.clone();
        watched.extend([cmd_pid, ping_pid]);
        watched.sort_unstable();
        watched.dedup();
        rig.evidence.note(format!(
            "before Disconnect: detached cmd {cmd_pid} with ping {ping_pid}; new ping.exe pids {pings:?}; watching {watched:?}"
        ));
        assert!(
            pings.len() >= 2 && pings.contains(&ping_pid),
            "expected the detached and the foreground ping, found {pings:?}"
        );
        let alive: Vec<u32> = watched
            .iter()
            .copied()
            .filter(|p| harness::process_alive(*p))
            .collect();
        assert_eq!(
            alive, watched,
            "some watched processes were not running before Disconnect"
        );

        rig.friend.say("stop");
        let activity = rig.friend.expect_where("activity", LIMIT, |event| {
            event["message"]
                .as_str()
                .is_some_and(|text| text.starts_with("Administrator console stopped"))
        });
        let message = activity["message"].as_str().unwrap().to_owned();
        let survivors: Vec<u32> = watched
            .iter()
            .copied()
            .filter(|p| harness::process_alive(*p))
            .collect();
        rig.evidence.note(format!(
            "friend activity before ended: \"{message}\"; watched processes still running: {survivors:?}"
        ));
        let ended = rig.friend.expect("ended", LIMIT);
        let position = |name: &str| {
            rig.friend
                .seen
                .iter()
                .position(|event| event["event"] == name)
                .unwrap()
        };
        rig.evidence.note(format!(
            "friend events: activity at {}, ended at {} ({})",
            position("activity"),
            position("ended"),
            ended["reason"]
        ));
        assert_eq!(
            message,
            "Administrator console stopped with 0 active processes"
        );
        assert!(
            position("activity") < position("ended"),
            "ended came before the process count"
        );
        assert!(
            survivors.is_empty(),
            "Disconnect reported zero processes while {survivors:?} still ran"
        );
        rig.finish();
    });
}
