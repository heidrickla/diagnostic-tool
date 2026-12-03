//! Scenario 5 of the end-to-end plan and the script leg of scenario 10: a saved script runs on a
//! friend's elevated console through the relay, and a run is bound to one session and machine.
use std::path::Path;

use support_wire::{
    action::ActionState,
    console::ConsoleStatus,
    exec::ExecState,
    ids::{ExecId, Fingerprint, SessionId},
    request::{ParamKind, Script, ScriptConsole, ScriptDraft, ScriptParam, ScriptRun},
};

use crate::harness::Dashboard;
use crate::isolation::friend_frames;
use crate::rig::{pair_friend, run, Paired, Rig, LIMIT};

const FRIEND_PATH: &str = "/friend/ws";
const OPERATOR_PATH: &str = "/operator/ws";
const BODY: &str = "param($Name, $Mark, $Wait)\n\
Start-Sleep -Seconds ([int]$Wait)\n\
Add-Content -Path $Mark -Value ('ran ' + $Name)\n\
Write-Output ('SCRIPT-OUT ' + $Name + ' pid ' + $PID)";

fn draft(edit: Option<&Script>, description: &str) -> ScriptDraft {
    let param = |name: &str, kind, default: Option<&str>| ScriptParam {
        name: name.into(),
        kind,
        default: default.map(Into::into),
    };
    ScriptDraft {
        id: edit.map(|script| script.id),
        version: edit.map(|script| script.version),
        name: "E2E marker script".into(),
        description: description.into(),
        body: BODY.into(),
        parameters: vec![
            param("Name", ParamKind::Text, Some("world")),
            param("Mark", ParamKind::Text, None),
            param("Wait", ParamKind::Number, Some("0")),
        ],
    }
}

/// A run of `script` as the Run button builds it: the marker file and the pause are its parameters.
fn run_of(
    console: ScriptConsole,
    session: SessionId,
    machine: Fingerprint,
    script: &Script,
    name: &str,
    mark: &Path,
    wait: u32,
) -> ScriptRun {
    ScriptRun {
        exec_id: ExecId(rand::random()),
        session_id: session,
        machine,
        script_id: script.id,
        version: script.version,
        console,
        expires_ms: crate::harness::now_ms() + support_wire::limits::SCRIPT_RUN_VALID_MS,
        params: [
            ("Name", name.into()),
            ("Mark", mark.display().to_string().as_str().into()),
            ("Wait", wait.to_string().as_str().into()),
        ]
        .into_iter()
        .collect(),
    }
}

fn marks(file: &Path) -> Vec<String> {
    std::fs::read_to_string(file)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn answers_of(dash: &Dashboard, exec: ExecId) -> Vec<ExecState> {
    dash.answers
        .iter()
        .filter(|answer| answer.exec_id == exec)
        .map(|answer| answer.state.clone())
        .collect()
}

async fn final_answer(dash: &mut Dashboard, exec: ExecId, what: &str) -> ExecState {
    dash.wait(what, LIMIT, |dash| {
        answers_of(dash, exec).iter().any(ExecState::is_final)
    })
    .await;
    answers_of(dash, exec)
        .into_iter()
        .rfind(ExecState::is_final)
        .unwrap()
}

/// The run's refusal: a red row and a final answer that both name `check`, and no `script_run`
/// frame for it on any friend connection.
async fn refused_naming(
    rig: &Rig,
    dash: &mut Dashboard,
    exec: ExecId,
    check: &str,
) -> (serde_json::Value, String) {
    let state = final_answer(dash, exec, "the refusal").await;
    let ExecState::Refused { reason } = state else {
        panic!("the run was not refused: {state:?}")
    };
    // The reply carries the red row itself; support-wire's decoder drops it, so read it off the front.
    let wanted = exec.to_hex();
    let row = rig
        .front
        .bodies_of(OPERATOR_PATH, false, "exec_state")
        .into_iter()
        .find_map(|(_, body)| {
            let row = &body["refusal"];
            (row["exec_id"] == wanted.as_str()).then(|| row.clone())
        })
        .unwrap_or_else(|| {
            panic!("the relay sent no refusal row; the run's answer was {reason:?}")
        });
    assert_eq!(row["state"], "refused", "{row}");
    let text = row["outcome"].as_str().unwrap_or_default();
    assert!(
        reason.contains(check) && text.contains(check),
        "the refusal does not name the {check} check: answer {reason:?}, row {row}"
    );
    let sent = rig
        .front
        .bodies_of(FRIEND_PATH, false, "script_run")
        .into_iter()
        .filter(|(_, body)| body["exec_id"] == exec.to_hex().as_str())
        .count();
    assert_eq!(sent, 0, "a refused run reached a friend");
    (row, reason.to_string())
}

/// One paired friend with its console open and a saved script, the start of every case below.
struct Setup {
    rig: Rig,
    paired: Paired,
    machine: Fingerprint,
    script: Script,
    mark: std::path::PathBuf,
}

async fn setup(name: &str) -> Setup {
    let mut rig = Rig::start_console(name).await;
    let mut paired = rig.pair().await;
    let session = paired.session;
    let machine = paired
        .dash
        .wait_session(session, "the machine fingerprint", LIMIT, |s| {
            s.machine.is_some()
        })
        .await
        .machine
        .unwrap();
    rig.open_console(&mut paired.dash, session).await;
    let marks_dir = rig.dir.join("marks");
    std::fs::create_dir_all(&marks_dir).unwrap();
    let script = paired.dash.save_script(draft(None, "first version")).await;
    rig.evidence.note(format!(
        "saved script {} at version {}",
        script.id, script.version
    ));
    Setup {
        rig,
        paired,
        machine,
        script,
        mark: marks_dir.join("run.txt"),
    }
}

#[test]
#[ignore = "needs E2E=1, WSL Debian, the t15-1 relay example and an elevated harness"]
fn e2e_5_script_runs_are_bound_to_the_session_and_machine_and_run_once() {
    run(async {
        let Setup {
            mut rig,
            mut paired,
            machine,
            script,
            mark,
        } = setup("5-scripts").await;
        let session = paired.session;
        let dash = &mut paired.dash;

        // A good run: output and the final state reach the dashboard, and the body ran.
        let good = run_of(
            dash.script_console(session),
            session,
            machine,
            &script,
            "world",
            &mark,
            0,
        );
        let exec = dash.send_script_run(good).await;
        let done = dash
            .wait_row(exec, "the good run to finish", LIMIT, |row| {
                row.state.is_final()
            })
            .await;
        let states: Vec<_> = dash.rows(exec).iter().map(|row| row.state).collect();
        rig.evidence
            .note(format!("good run row states, oldest first: {states:?}"));
        assert_eq!(done.state, ActionState::Done, "{done:?}");
        assert_eq!(done.command.as_str(), "script.run");
        assert_eq!(
            states.first().copied(),
            Some(ActionState::Running),
            "{states:?}"
        );
        assert_eq!(
            final_answer(dash, exec, "the good run").await,
            ExecState::Done
        );
        dash.wait("the script's output", LIMIT, |dash| {
            dash.console_text(session).contains("SCRIPT-OUT world pid ")
        })
        .await;
        assert_eq!(marks(&mark), ["ran world"], "the script's marker file");
        rig.evidence.note(
            "good run: Done, output SCRIPT-OUT reached the console stream, marker file written",
        );

        // A resend while it runs and another after it ended: the stored state comes back, one run.
        let slow = run_of(
            dash.script_console(session),
            session,
            machine,
            &script,
            "resent",
            &mark,
            4,
        );
        let exec = dash.send_script_run(slow.clone()).await;
        dash.wait("the slow run to start", LIMIT, |dash| {
            answers_of(dash, exec).contains(&ExecState::Running)
        })
        .await;
        let before = answers_of(dash, exec).len();
        dash.send_script_run(slow.clone()).await;
        dash.wait("an answer to the resend", LIMIT, |dash| {
            answers_of(dash, exec).len() > before
        })
        .await;
        assert_eq!(
            answers_of(dash, exec)[before],
            ExecState::Running,
            "the resend was not answered with the stored state"
        );
        assert_eq!(
            final_answer(dash, exec, "the slow run").await,
            ExecState::Done
        );
        let before = answers_of(dash, exec).len();
        dash.send_script_run(slow).await;
        dash.wait("an answer to the late resend", LIMIT, |dash| {
            answers_of(dash, exec).len() > before
        })
        .await;
        assert_eq!(answers_of(dash, exec)[before], ExecState::Done);
        dash.pump_for(std::time::Duration::from_secs(1)).await;
        assert_eq!(
            marks(&mark),
            ["ran world", "ran resent"],
            "a resent run ran again"
        );
        let delivered = rig
            .front
            .bodies_of(FRIEND_PATH, false, "script_run")
            .into_iter()
            .filter(|(_, body)| body["exec_id"] == exec.to_hex().as_str())
            .count();
        rig.evidence.note(format!(
            "resend while running and after it ended: stored state returned each time; marker file has one line for the run; the relay wrote {delivered} script_run frame(s) for it"
        ));
        let rows: Vec<_> = dash.rows(exec).iter().map(|row| row.state).collect();
        assert_eq!(
            rows.iter().filter(|state| state.is_final()).count(),
            1,
            "the run's row ended more than once: {rows:?}"
        );

        // A wrong machine: another fingerprint than the session's.
        let other = Fingerprint([9; 32]);
        let exec = dash
            .send_script_run(run_of(
                dash.script_console(session),
                session,
                other,
                &script,
                "x",
                &mark,
                0,
            ))
            .await;
        let (_, reason) = refused_naming(&rig, dash, exec, "script target").await;
        rig.evidence
            .note(format!("run naming another machine: refused, {reason}"));

        // A wrong session: one the relay does not hold.
        let exec = dash
            .send_script_run(run_of(
                dash.script_console(session),
                SessionId([0xAB; 16]),
                machine,
                &script,
                "x",
                &mark,
                0,
            ))
            .await;
        let (_, reason) = refused_naming(&rig, dash, exec, "session").await;
        rig.evidence
            .note(format!("run naming an unknown session: refused, {reason}"));

        // A stale version: the script was edited after the Run button was built.
        let edited = dash
            .save_script(draft(Some(&script), "second version"))
            .await;
        assert!(
            edited.version > script.version,
            "an edit did not raise the version"
        );
        let exec = dash
            .send_script_run(run_of(
                dash.script_console(session),
                session,
                machine,
                &script,
                "stale",
                &mark,
                0,
            ))
            .await;
        let (_, reason) = refused_naming(&rig, dash, exec, "").await;
        rig.evidence.note(format!(
            "run of version {} after an edit to {}: refused, {reason}",
            script.version, edited.version
        ));
        let exec = dash
            .send_script_run(run_of(
                dash.script_console(session),
                session,
                machine,
                &edited,
                "fresh",
                &mark,
                0,
            ))
            .await;
        assert_eq!(
            final_answer(dash, exec, "the current version").await,
            ExecState::Done
        );
        assert_eq!(marks(&mark).last().map(String::as_str), Some("ran fresh"));
        assert!(!marks(&mark).iter().any(|line| line.contains("stale")));

        // A closed console: the run is refused until the console is opened again.
        let n = crate::console::lines_so_far(dash, session);
        dash.type_text(session, "exit 3\r").await;
        crate::console::wait_line(dash, session, n, LIMIT, |row| row.state.is_final()).await;
        dash.wait("the console to close", LIMIT, |dash| {
            dash.console_states
                .get(&session)
                .is_some_and(|state| matches!(state.status, ConsoleStatus::Closed { .. }))
        })
        .await;
        let exec = dash
            .send_script_run(run_of(
                dash.script_console(session),
                session,
                machine,
                &edited,
                "closed",
                &mark,
                0,
            ))
            .await;
        let (_, reason) = refused_naming(&rig, dash, exec, "script target").await;
        rig.evidence.note(format!(
            "run while the console is closed: refused, {reason}"
        ));
        assert!(!marks(&mark).iter().any(|line| line.contains("closed")));
        rig.finish();
    });
}

#[test]
#[ignore = "needs E2E=1, WSL Debian, the t15-1 relay example and an elevated harness"]
fn e2e_5_a_stale_version_refusal_names_the_version_check() {
    run(async {
        let Setup {
            mut rig,
            mut paired,
            machine,
            script,
            mark,
        } = setup("5-stale-version").await;
        let session = paired.session;
        let dash = &mut paired.dash;
        let edited = dash
            .save_script(draft(Some(&script), "second version"))
            .await;
        assert!(edited.version > script.version);
        let exec = dash
            .send_script_run(run_of(
                dash.script_console(session),
                session,
                machine,
                &script,
                "stale",
                &mark,
                0,
            ))
            .await;
        let (_, reason) = refused_naming(&rig, dash, exec, "version").await;
        rig.evidence.note(format!("stale run refused, {reason}"));
        rig.finish();
    });
}

#[test]
#[ignore = "needs E2E=1, WSL Debian, the t15-1 relay example and an elevated harness"]
fn e2e_10_a_script_run_for_friend_a_never_reaches_friend_b() {
    run(async {
        let mut rig = Rig::start_console("10-scripts").await;
        let mut friend_b = rig.another_friend("keys-b");
        let mut dash = rig.dashboard("valid").await;
        let (a, _) = pair_friend(&mut rig.friend, &mut dash, &mut rig.evidence).await;
        let (b, _) = pair_friend(&mut friend_b, &mut dash, &mut rig.evidence).await;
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
        rig.open_console(&mut dash, a).await;
        rig.open_console(&mut dash, b).await;
        let (dir_a, dir_b) = (rig.dir.join("marks-a"), rig.dir.join("marks-b"));
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        let (mark_a, mark_b) = (dir_a.join("run.txt"), dir_b.join("run.txt"));
        let script = dash.save_script(draft(None, "shared")).await;

        let run_a = dash
            .send_script_run(run_of(
                dash.script_console(a),
                a,
                fp_a,
                &script,
                "A-ONLY",
                &mark_a,
                0,
            ))
            .await;
        assert_eq!(
            final_answer(&mut dash, run_a, "A's run").await,
            ExecState::Done
        );
        dash.wait("A's output", LIMIT, |dash| {
            dash.console_text(a).contains("SCRIPT-OUT A-ONLY pid ")
        })
        .await;
        dash.pump_for(std::time::Duration::from_secs(1)).await;
        assert_eq!(marks(&mark_a), ["ran A-ONLY"]);
        assert!(
            !mark_b.exists() && !dash.console_text(b).contains("A-ONLY"),
            "A's run reached B's machine or console"
        );
        let frames_b = friend_frames(&rig, b);
        assert!(
            frames_b
                .iter()
                .all(|(_, text)| !text.contains("script_run") && !text.contains(&run_a.to_hex())),
            "friend B's connection carried A's run"
        );
        let frames_a = friend_frames(&rig, a);
        let delivered = frames_a
            .iter()
            .filter(|(to_relay, text)| !to_relay && text.contains("\"script_run\""))
            .count();
        assert!(delivered >= 1, "friend A was never sent its run");
        rig.evidence.note(format!(
            "run for A: Done, marker in A's directory only; B's connection carried no script_run and nothing of run {run_a}; A's carried {delivered}"
        ));

        // The same in the other direction, and each friend's fingerprint on the other's session.
        let run_b = dash
            .send_script_run(run_of(
                dash.script_console(b),
                b,
                fp_b,
                &script,
                "B-ONLY",
                &mark_b,
                0,
            ))
            .await;
        assert_eq!(
            final_answer(&mut dash, run_b, "B's run").await,
            ExecState::Done
        );
        dash.pump_for(std::time::Duration::from_secs(1)).await;
        assert_eq!(marks(&mark_b), ["ran B-ONLY"]);
        assert_eq!(
            marks(&mark_a),
            ["ran A-ONLY"],
            "B's run reached A's machine"
        );
        assert!(!dash.console_text(a).contains("B-ONLY"));
        let across_a = dash
            .send_script_run(run_of(
                dash.script_console(a),
                a,
                fp_b,
                &script,
                "CROSS",
                &mark_a,
                0,
            ))
            .await;
        let across_b = dash
            .send_script_run(run_of(
                dash.script_console(b),
                b,
                fp_a,
                &script,
                "CROSS",
                &mark_b,
                0,
            ))
            .await;
        for exec in [across_a, across_b] {
            let (_, reason) = refused_naming(&rig, &mut dash, exec, "script target").await;
            rig.evidence.note(format!(
                "run naming the other's fingerprint: refused, {reason}"
            ));
        }
        dash.pump_for(std::time::Duration::from_secs(1)).await;
        assert_eq!(marks(&mark_a), ["ran A-ONLY"]);
        assert_eq!(marks(&mark_b), ["ran B-ONLY"]);
        drop(friend_b);
        rig.finish();
    });
}
