//! Scenario 10 of the end-to-end plan, toolkit and console parts: two friends on two machine keys
//! paired to one technician at the same time never see each other's commands, rows or console.
use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

use support_wire::{
    action::{ActionState, LogRow},
    exec::ExecState,
    ids::{ExecId, ScriptId, SessionId},
    session::Lifecycle,
};

use crate::console::{line_text, lines_so_far, wait_line};
use crate::harness::{Dashboard, Seen};
use crate::rig::{pair_friend, run, Rig, LIMIT};

const FRIEND_PATH: &str = "/friend/ws";

/// A console line that prints a marker only the running line can produce, then writes a marker file.
fn marker_line(side: &str, dir: &Path) -> String {
    format!(
        "('MARKER-' + '{side}' + '-ONLY ' + $pid); Set-Content -Path '{}\\marker.txt' -Value '{side}-ONLY'",
        dir.display()
    )
}

/// Everything the front carried on the connection a session's friend holds, as text.
pub fn friend_frames(rig: &Rig, session: SessionId) -> Vec<(bool, String)> {
    let wanted = serde_json::to_value(session).unwrap();
    let conns: HashSet<u64> = rig
        .front
        .bodies_of(FRIEND_PATH, false, "welcome")
        .into_iter()
        .filter(|(_, body)| body["session_id"] == wanted)
        .map(|(conn, _)| conn)
        .collect();
    assert!(
        !conns.is_empty(),
        "no friend connection welcomed session {session}"
    );
    rig.front
        .frames()
        .into_iter()
        .filter(|frame| conns.contains(&frame.conn))
        .filter_map(|frame| match frame.seen {
            Seen::Text(text) => Some((frame.to_relay, text)),
            Seen::Close(_) => None,
        })
        .collect()
}

/// The execution ids the relay delivered to a friend: those of the dashboard's commands (`invoke`,
/// `cancel`, `console_signal`, `script_run`) and every id in any frame, which also holds the
/// keep-awake commands the relay issues itself and the ids it lists in `exec_query`.
fn delivered_ids(frames: &[(bool, String)]) -> (HashSet<String>, HashSet<String>) {
    let (mut commands, mut all) = (HashSet::new(), HashSet::new());
    for (_, text) in frames.iter().filter(|(to_relay, _)| !to_relay) {
        let Ok(envelope) = serde_json::from_str::<serde_json::Value>(text) else {
            continue;
        };
        let body = &envelope["body"];
        if let Some(id) = body["exec_id"].as_str() {
            all.insert(id.to_owned());
            if matches!(
                body["type"].as_str(),
                Some("invoke" | "cancel" | "console_signal" | "script_run")
            ) {
                commands.insert(id.to_owned());
            }
        }
        for id in body["ids"].as_array().into_iter().flatten() {
            all.extend(id.as_str().map(str::to_owned));
        }
    }
    (commands, all)
}

fn issued_for(dash: &Dashboard, session: SessionId) -> HashSet<ExecId> {
    dash.issued
        .iter()
        .filter(|(owner, _)| *owner == session)
        .map(|(_, exec)| *exec)
        .collect()
}

/// The shell pid a console printed after its marker, once the whole number has arrived.
fn marker_pid(text: &str, side: &str) -> Option<String> {
    let marker = format!("MARKER-{side}-ONLY ");
    let rest = &text[text.find(&marker)? + marker.len()..];
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    // The number is whole only when something other than a digit follows it.
    (!digits.is_empty() && rest.len() > digits.len()).then_some(digits)
}

fn text_of(dash: &Dashboard, session: SessionId) -> String {
    dash.console_text(session)
}

#[test]
#[ignore = "needs E2E=1, WSL Debian, the t15-1 relay example and an elevated harness"]
fn e2e_10_two_concurrent_sessions_never_cross_in_exec_ids_rows_console_or_files() {
    run(async {
        let mut rig = Rig::start_console("10-isolation").await;
        let mut friend_b = rig.another_friend("keys-b");
        let mut dash = rig.dashboard("valid").await;
        let (a, _) = pair_friend(&mut rig.friend, &mut dash, &mut rig.evidence).await;
        let (b, _) = pair_friend(&mut friend_b, &mut dash, &mut rig.evidence).await;
        assert_ne!(a, b, "two friends were given one session");
        let known = |s: &support_wire::session::SessionSummary| s.machine.is_some();
        let fp_a = dash
            .wait_session(a, "A's machine fingerprint", LIMIT, known)
            .await
            .machine
            .unwrap();
        let fp_b = dash
            .wait_session(b, "B's machine fingerprint", LIMIT, known)
            .await
            .machine
            .unwrap();
        assert_ne!(fp_a, fp_b, "two key directories gave one machine key");
        rig.evidence.note(format!(
            "session A {a} on machine {fp_a}; session B {b} on machine {fp_b}"
        ));

        rig.open_console(&mut dash, a).await;
        rig.open_console(&mut dash, b).await;

        // One toolkit command and one console line for each, sent back to back.
        let (dir_a, dir_b) = (rig.dir.join("marks-a"), rig.dir.join("marks-b"));
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        let tool_a = dash.invoke(a, "toolkit.battery", &[]).await;
        let tool_b = dash.invoke(b, "toolkit.battery", &[]).await;
        let (line_a, line_b) = (marker_line("A", &dir_a), marker_line("B", &dir_b));
        let (n_a, n_b) = (lines_so_far(&dash, a), lines_so_far(&dash, b));
        dash.type_text(a, &format!("{line_a}\r")).await;
        dash.type_text(b, &format!("{line_b}\r")).await;
        for (exec, name) in [(tool_a, "A"), (tool_b, "B")] {
            let row = dash
                .wait_row(exec, &format!("{name}'s battery row"), LIMIT, |row| {
                    row.state.is_final()
                })
                .await;
            assert_eq!(row.state, ActionState::Done, "{name}: {row:?}");
        }
        for (session, n, name) in [(a, n_a, "A"), (b, n_b, "B")] {
            let row = wait_line(&mut dash, session, n, LIMIT, |row| row.state.is_final()).await;
            assert_eq!(
                row.state,
                ActionState::Done,
                "{name}'s console line: {row:?}"
            );
        }
        for (side, other) in [("A", "B"), ("B", "A")] {
            let session = if side == "A" { a } else { b };
            dash.wait(&format!("{side}'s marker in its console"), LIMIT, |d| {
                marker_pid(&text_of(d, session), side).is_some()
            })
            .await;
            let text = text_of(&dash, session);
            assert!(
                !text.contains(&format!("MARKER-{other}-ONLY")),
                "{other}'s marker is in {side}'s console"
            );
        }
        let (text_a, text_b) = (text_of(&dash, a), text_of(&dash, b));
        let (pid_a, pid_b) = (
            marker_pid(&text_a, "A").unwrap(),
            marker_pid(&text_b, "B").unwrap(),
        );
        rig.evidence.note(format!(
            "console A printed its shell pid {pid_a}, console B printed {pid_b}"
        ));
        assert_ne!(pid_a, pid_b, "both consoles are one shell");

        // The files: each marker file is in its own directory with its own content.
        for (dir, side) in [(&dir_a, "A"), (&dir_b, "B")] {
            let content = std::fs::read_to_string(dir.join("marker.txt")).unwrap_or_default();
            let names: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .flatten()
                .map(|entry| entry.file_name())
                .collect();
            assert_eq!(
                content.trim(),
                format!("{side}-ONLY"),
                "marker file of {side}"
            );
            assert_eq!(
                names.len(),
                1,
                "extra files in {side}'s directory: {names:?}"
            );
        }
        rig.evidence
            .note("marker files: marks-a holds A-ONLY, marks-b holds B-ONLY, nothing else");

        // Exec ids: what each friend was sent is what the dashboard issued for its session.
        let (issued_a, issued_b) = (issued_for(&dash, a), issued_for(&dash, b));
        let (frames_a, frames_b) = (friend_frames(&rig, a), friend_frames(&rig, b));
        let ((got_a, all_a), (got_b, all_b)) = (delivered_ids(&frames_a), delivered_ids(&frames_b));
        rig.evidence.note(format!(
            "dashboard commands issued for A {} and B {}; delivered to friend A {} (of {} ids in all) and friend B {} (of {})",
            issued_a.len(),
            issued_b.len(),
            got_a.len(),
            all_a.len(),
            got_b.len(),
            all_b.len()
        ));
        let hex = |ids: &HashSet<ExecId>| ids.iter().map(ExecId::to_hex).collect::<HashSet<_>>();
        let (hex_a, hex_b) = (hex(&issued_a), hex(&issued_b));
        assert!(
            got_a.is_subset(&hex_a),
            "friend A was sent commands it was not issued: {:?}",
            &got_a - &hex_a
        );
        assert!(
            got_b.is_subset(&hex_b),
            "friend B was sent commands it was not issued: {:?}",
            &got_b - &hex_b
        );
        assert!(hex_a.is_disjoint(&hex_b));
        assert!(
            all_a.is_disjoint(&all_b),
            "an id reached both friends: {:?}",
            &all_a & &all_b
        );
        assert!(
            all_a.is_disjoint(&hex_b) && all_b.is_disjoint(&hex_a),
            "a friend was sent an id the dashboard issued for the other session"
        );

        // Nothing on either friend's connection carries the other's exec id, marker or directory.
        for (frames, foreign_ids, foreign_texts, name) in [
            (&frames_a, &hex_b, ["MARKER-B-ONLY", "marks-b"], "A"),
            (&frames_b, &hex_a, ["MARKER-A-ONLY", "marks-a"], "B"),
        ] {
            for (to_relay, text) in frames {
                for needle in foreign_ids.iter().map(String::as_str).chain(foreign_texts) {
                    assert!(
                        !text.contains(needle),
                        "friend {name}'s connection ({}) carried {needle}",
                        if *to_relay { "to relay" } else { "from relay" }
                    );
                }
            }
        }

        // The relay's action log per session holds only that session's ids and lines.
        let (own_a, own_b) = (&hex_a | &all_a, &hex_b | &all_b);
        for (session, mine, foreign, name) in [(a, &own_a, &own_b, "A"), (b, &own_b, &own_a, "B")] {
            for entry in &dash.logs[&session] {
                let LogRow::Action(row) = &entry.row else {
                    continue;
                };
                if let Some(exec) = row.exec_id {
                    let exec = exec.to_hex();
                    assert!(
                        mine.contains(&exec) && !foreign.contains(&exec),
                        "session {name}'s log holds row {} with exec id {exec}",
                        row.command
                    );
                }
                if row.command.as_str() == "console.line" {
                    let text = line_text(row);
                    assert!(
                        !text.contains(if name == "A" { "marks-b" } else { "marks-a" }),
                        "session {name}'s log holds the other's line: {text}"
                    );
                }
            }
        }
        rig.evidence.note(format!(
            "action logs: A {} rows, B {} rows, every exec id owned by its own session",
            dash.logs[&a].len(),
            dash.logs[&b].len()
        ));

        // A command naming the other session's fingerprint is refused by the relay, unsent.
        let missing = ScriptId([7; 16]);
        let across_a = dash.script_run(a, fp_b, missing).await;
        let across_b = dash.script_run(b, fp_a, missing).await;
        let own = dash.script_run(a, fp_a, missing).await;
        dash.wait("the three script answers", LIMIT, |d| {
            [across_a, across_b, own].iter().all(|id| {
                d.answers
                    .iter()
                    .any(|a| a.exec_id == *id && a.state.is_final())
            })
        })
        .await;
        let answer = |id: ExecId| {
            dash.answers
                .iter()
                .rfind(|answer| answer.exec_id == id && answer.state.is_final())
                .unwrap()
                .state
                .clone()
        };
        let reason = |state: ExecState| match state {
            ExecState::Refused { reason } => reason.to_string(),
            other => format!("{other:?}"),
        };
        let (r_a, r_b, r_own) = (
            reason(answer(across_a)),
            reason(answer(across_b)),
            reason(answer(own)),
        );
        rig.evidence.note(format!(
            "script_run on A naming B's fingerprint: {r_a}; on B naming A's: {r_b}; \
             on A naming A's own (script absent): {r_own}"
        ));
        assert_eq!(r_a, "script target is unavailable");
        assert_eq!(r_b, "script target is unavailable");
        assert_ne!(
            r_own, "script target is unavailable",
            "the own-fingerprint control was refused by the binding check too"
        );
        let runs = |frames: &[(bool, String)]| {
            frames
                .iter()
                .filter(|(to_relay, text)| !to_relay && text.contains("\"script_run\""))
                .count()
        };
        let (frames_a, frames_b) = (friend_frames(&rig, a), friend_frames(&rig, b));
        assert_eq!(
            (runs(&frames_a), runs(&frames_b)),
            (0, 0),
            "a refused script run reached a friend"
        );

        // Disconnecting A leaves B live and working.
        rig.friend.say("stop");
        dash.wait_session(a, "A disconnected", LIMIT, |s| {
            s.lifecycle == Lifecycle::DisconnectedByFriend
        })
        .await;
        dash.pump_for(Duration::from_secs(1)).await;
        assert_eq!(
            dash.sessions[&b].lifecycle,
            Lifecycle::Live,
            "B ended with A"
        );
        let after = dash.invoke(b, "toolkit.battery", &[]).await;
        let row = dash
            .wait_row(after, "B's command after A left", LIMIT, |row| {
                row.state.is_final()
            })
            .await;
        assert_eq!(row.state, ActionState::Done, "{row:?}");
        let n = lines_so_far(&dash, b);
        dash.type_text(b, "Get-Date\r").await;
        let row = wait_line(&mut dash, b, n, LIMIT, |row| row.state.is_final()).await;
        assert_eq!(row.state, ActionState::Done, "{row:?}");
        rig.evidence
            .note("after Disconnect on A: session B stayed Live, ran a toolkit command and a console line");
        drop(friend_b);
        rig.finish();
    });
}
