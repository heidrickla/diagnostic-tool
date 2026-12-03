//! Scenarios 1, 2, 6 (state only) and 7 of the end-to-end plan, against a real friend process.
use std::time::Duration;

use support_wire::{
    action::{ActionState, LogRow},
    exec::ExecState,
    limits,
    session::Lifecycle,
};

use crate::rig::{run, Rig, LIMIT};

const FRIEND_PATH: &str = "/friend/ws";

#[test]
#[ignore = "needs E2E=1, WSL Debian and the t15-1 relay example"]
fn e2e_1_pair_the_friends_code_reaches_live_on_both_sides() {
    run(async {
        let mut rig = Rig::start("1-pair").await;
        let mut paired = rig.pair().await;
        let state = paired.dash.subscribe(paired.session, None).await;
        assert_eq!(state.session.lifecycle, Lifecycle::Live, "{state:?}");
        assert_eq!(state.session.connection_id, Some(paired.person));
        assert!(state.session.machine.is_some(), "no machine fingerprint");
        paired
            .dash
            .wait("the person's machine list", LIMIT, |dash| {
                dash.state.as_ref().is_some_and(|state| {
                    state
                        .connections
                        .iter()
                        .any(|person| person.id == paired.person && person.machines.len() == 1)
                })
            })
            .await;
        rig.evidence.note(format!(
            "session {} is {:?} for connection {} with fingerprint {:?}",
            state.session.session_id, state.session.lifecycle, paired.person, state.session.machine
        ));
        rig.finish();
    });
}

#[test]
#[ignore = "needs E2E=1, WSL Debian and the t15-1 relay example"]
fn e2e_2_toolkit_command_runs_on_the_friend_and_a_refused_one_never_reaches_it() {
    run(async {
        let mut rig = Rig::start("2-toolkit").await;
        let mut paired = rig.pair().await;
        let session = paired.session;
        paired.dash.subscribe(session, None).await;

        let exec = paired.dash.invoke(session, "toolkit.battery", &[]).await;
        let done = paired
            .dash
            .wait_row(exec, "the battery row to finish", LIMIT, |row| {
                row.state.is_final()
            })
            .await;
        let states: Vec<_> = paired.dash.rows(exec).iter().map(|row| row.state).collect();
        rig.evidence.note(format!(
            "toolkit.battery row states, oldest first: {states:?}"
        ));
        assert_eq!(done.state, ActionState::Done, "{done:?}");
        assert_eq!(
            states.first().copied(),
            Some(ActionState::Running),
            "the row should start running: {states:?}"
        );
        let outcome = done.outcome.expect("a toolkit result");
        assert!(
            !outcome.is_empty() && outcome.len() <= limits::TOOLKIT_RESULT_MAX,
            "{} bytes",
            outcome.len()
        );
        rig.evidence.note(format!(
            "result is {} bytes: {}",
            outcome.len(),
            outcome.as_str()
        ));

        let refused = paired
            .dash
            .invoke(session, "toolkit.crashes", &["--days", "366"])
            .await;
        let row = paired
            .dash
            .wait_row(refused, "the refused row", LIMIT, |row| {
                row.state.is_final()
            })
            .await;
        assert_eq!(row.state, ActionState::Refused, "{row:?}");
        assert!(row.state.is_failure(), "a refusal is a red row");
        rig.evidence.note(format!(
            "toolkit.crashes --days 366 row: {:?}, error {:?}",
            row.state, row.error
        ));
        let invoked: Vec<_> = rig
            .front
            .bodies_of(FRIEND_PATH, false, "invoke")
            .into_iter()
            .map(|(_, body)| body["command"].as_str().unwrap_or_default().to_owned())
            .collect();
        assert_eq!(
            invoked,
            ["toolkit.battery"],
            "the refused command must not reach the friend"
        );
        rig.finish();
    });
}

#[test]
#[ignore = "needs E2E=1, WSL Debian and the t15-1 relay example"]
fn e2e_6_keep_awake_state_is_held_then_released_then_held_again() {
    run(async {
        let mut rig = Rig::start("6-keep-awake").await;
        let mut paired = rig.pair().await;
        let session = paired.session;
        paired.dash.subscribe(session, None).await;

        let held = paired
            .dash
            .wait_session(session, "keep awake held with a time", LIMIT, |summary| {
                summary
                    .keep_awake
                    .as_ref()
                    .is_some_and(|awake| awake.held && awake.since_ms.is_some())
            })
            .await;
        let since = held.keep_awake.unwrap().since_ms.unwrap();
        rig.evidence
            .note(format!("after pairing: held since {since}"));
        let reported = |event: &serde_json::Value, held| event["held"] == held;
        let friend_held = rig
            .friend
            .seen
            .iter()
            .find(|event| event["event"] == "keep_awake" && reported(event, true))
            .cloned()
            .unwrap_or_else(|| {
                rig.friend
                    .expect_where("keep_awake", LIMIT, |event| reported(event, true))
            });
        rig.evidence.note(format!("friend event: {friend_held}"));

        let off = paired.dash.set_keep_awake(session, false).await;
        rig.friend
            .expect_where("keep_awake", LIMIT, |event| reported(event, false));
        let released = paired
            .dash
            .wait_session(session, "keep awake released", LIMIT, |summary| {
                summary.keep_awake.as_ref().is_some_and(|awake| !awake.held)
            })
            .await;
        paired
            .dash
            .wait("the off command's final answer", LIMIT, |dash| {
                dash.answers
                    .iter()
                    .any(|answer| answer.exec_id == off && answer.state == ExecState::Done)
            })
            .await;
        rig.evidence
            .note(format!("after toggling off: {:?}", released.keep_awake));

        let on = paired.dash.set_keep_awake(session, true).await;
        rig.friend
            .expect_where("keep_awake", LIMIT, |event| reported(event, true));
        let again = paired
            .dash
            .wait_session(session, "keep awake held again", LIMIT, |summary| {
                summary
                    .keep_awake
                    .as_ref()
                    .is_some_and(|awake| awake.held && awake.since_ms.is_some())
            })
            .await;
        paired
            .dash
            .wait("the on command's final answer", LIMIT, |dash| {
                dash.answers
                    .iter()
                    .any(|answer| answer.exec_id == on && answer.state == ExecState::Done)
            })
            .await;
        let since_again = again.keep_awake.unwrap().since_ms.unwrap();
        rig.evidence
            .note(format!("after toggling on: held since {since_again}"));
        assert!(
            since_again >= since,
            "held-since went backwards: {since_again} < {since}"
        );
        rig.finish();
    });
}

#[test]
#[ignore = "needs E2E=1, WSL Debian and the t15-1 relay example"]
fn e2e_7_cut_and_resync_leaves_one_gapless_log_and_one_final_row() {
    run(async {
        let mut rig = Rig::start("7-cut").await;
        let mut paired = rig.pair().await;
        let session = paired.session;
        paired.dash.subscribe(session, None).await;

        let exec = paired
            .dash
            .invoke(session, "toolkit.perf", &["--seconds", "8"])
            .await;
        paired
            .dash
            .wait_row(exec, "the perf row to be running", LIMIT, |row| {
                row.state == ActionState::Running
            })
            .await;
        rig.front.cut();
        rig.evidence.note("front cut with toolkit.perf running");
        let ended = paired.dash.close_within(LIMIT).await;
        assert!(
            !matches!(ended, crate::harness::Next::Quiet),
            "the dashboard socket survived the cut"
        );
        rig.friend.expect("retrying", LIMIT);

        let old = paired.dash;
        let cursor = old.cursor();
        rig.evidence.note(format!(
            "dashboard dropped holding {} rows through log index {cursor}",
            old.log.len()
        ));
        let mut dash = rig.dashboard("valid").await;
        dash.subscribe(session, Some(cursor)).await;
        let summary = dash
            .wait_session(
                session,
                "the session live again after a resume",
                LIMIT,
                |s| s.lifecycle == Lifecycle::Live && s.link.reconnects >= 1,
            )
            .await;
        rig.evidence.note(format!(
            "session live again, reconnects {}",
            summary.link.reconnects
        ));
        let finished = dash
            .wait_row(
                exec,
                "the perf row to finish after the cut",
                Duration::from_secs(60),
                |row| row.state.is_final(),
            )
            .await;
        rig.evidence
            .note(format!("perf row ended {:?}", finished.state));
        let after = dash.invoke(session, "toolkit.battery", &[]).await;
        dash.wait_row(after, "a command after the resume", LIMIT, |row| {
            row.state == ActionState::Done
        })
        .await;

        let mut indexes: Vec<u64> = old.log.iter().map(|entry| entry.log_index).collect();
        indexes.extend(dash.log.iter().map(|entry| entry.log_index));
        let held = indexes.len();
        let mut sorted = indexes.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), held, "a log index arrived twice: {indexes:?}");
        let last = *sorted.last().unwrap();
        assert_eq!(
            sorted,
            (1..=last).collect::<Vec<_>>(),
            "the two dashboards together miss a log index"
        );
        let finals = old
            .log
            .iter()
            .chain(dash.log.iter())
            .filter(|entry| {
                matches!(&entry.row, LogRow::Action(row)
                    if row.exec_id == Some(exec) && row.state.is_final())
            })
            .count();
        assert_eq!(finals, 1, "the perf command has {finals} final rows");
        rig.evidence.note(format!(
            "log indexes 1..={last} held once each; perf has one final row"
        ));

        let welcomes = rig.front.bodies_of(FRIEND_PATH, false, "welcome");
        let hellos = rig.front.bodies_of(FRIEND_PATH, true, "hello");
        assert!(
            welcomes.len() >= 2 && hellos.len() >= 2,
            "the app did not reconnect"
        );
        assert_eq!(
            welcomes[0].1["session_id"],
            welcomes[welcomes.len() - 1].1["session_id"],
            "the app got a new session instead of resuming"
        );
        assert!(
            hellos[hellos.len() - 1].1.get("resume").is_some(),
            "the app's second hello carried no resume token"
        );
        rig.evidence
            .note("the app resumed the same session with its token");
        rig.finish();
    });
}
