//! Script runs bound to one session: refusals, the version recheck, resends and reporting.
use super::*;
use crate::console::{
    Event as HelperEvent, HelperFixture, PermitId, RunGate, ScriptBlock, Session,
};
use ring::digest::{digest, SHA256};
use support_wire::{
    console::{ConsoleState, ConsoleStatus},
    ids::{ConsoleId, Fingerprint, ScriptId, SessionId},
    request::{AppScriptRun, ScriptConsole, ScriptSuperseded},
};

const SESSION: u8 = 5;
const SCRIPT_NAME: &str = "Fixture script";
const CONSOLE: ConsoleId = ConsoleId([6; 16]);
const BODY: &str = "param($Name, $Token)\nWrite-Output \"hello $Name\"";

fn machine() -> Fingerprint {
    let public = Identity::fixture([7; 32]).public();
    Fingerprint(digest(&SHA256, &public.0).as_ref().try_into().unwrap())
}

fn script_run(exec: u8, version: u64) -> AppScriptRun {
    AppScriptRun {
        grant_id: GrantId([0; 16]),
        exec_id: ExecId([exec; 16]),
        actor: ClientActor::Operator,
        session_id: SessionId([SESSION; 16]),
        machine: machine(),
        console: ScriptConsole {
            id: CONSOLE,
            epoch: 0,
        },
        script_id: ScriptId([3; 16]),
        version,
        name: SCRIPT_NAME.into(),
        body: BODY.into(),
        params: [("Name", "world".into()), ("Token", "hunter2".into())]
            .into_iter()
            .collect(),
        secret_params: vec!["Token".into()],
        valid_for_ms: support_wire::limits::SCRIPT_RUN_VALID_MS,
    }
}

/// The relay end and the helper end of one paired session, both held by the test.
struct Ends {
    relay: Option<FixtureRelay>,
    listener: tokio::net::TcpListener,
    server: Arc<ServerConfig>,
    resume: ResumeToken,
    helper: HelperFixture,
    frames: Vec<AppToRelay>,
    runs: Vec<(ScriptBlock, PermitId)>,
    revocations: Vec<ExecId>,
    hold_revocations: bool,
}

impl Ends {
    async fn send(&mut self, mut body: RelayToApp) {
        let id = match &body {
            RelayToApp::ScriptRun(run) => Some(run.exec_id),
            RelayToApp::Invoke(invoke) if invoke_bound_ms(invoke).is_some() => Some(invoke.exec_id),
            _ => None,
        };
        if let Some(exec_id) = id {
            let start = self.frames.len();
            send_relay(
                self.relay.as_mut().unwrap(),
                RelayToApp::ExecutionPrepare(support_wire::messages::ExecutionPrepare { exec_id }),
            )
            .await;
            self.until(
                "the app must anchor a grant before its runnable body",
                |ends| {
                    ends.frames[start..].iter().any(|frame| {
                        matches!(frame,
                    AppToRelay::ExecutionReady(ready) if ready.exec_id == exec_id)
                    })
                },
            )
            .await;
            let grant_id = self.frames[start..]
                .iter()
                .find_map(|frame| match frame {
                    AppToRelay::ExecutionReady(ready) if ready.exec_id == exec_id => {
                        Some(ready.grant_id)
                    }
                    _ => None,
                })
                .unwrap();
            match &mut body {
                RelayToApp::ScriptRun(run) => run.grant_id = grant_id,
                RelayToApp::Invoke(invoke) => invoke.grant_id = grant_id,
                _ => unreachable!(),
            }
        }
        send_relay(self.relay.as_mut().unwrap(), body).await;
    }

    fn helper_event(&self, event: HelperEvent) {
        self.helper.events.try_send(event).unwrap();
    }

    fn collect_runs(&mut self) {
        while let Ok(request) = self.helper.requests.try_recv() {
            if let crate::console::Request::Run(block, permit) = request {
                self.runs.push((block, permit));
            }
        }
        while let Ok(id) = self.helper.revocations.try_recv() {
            self.revocations.push(id);
            if !self.hold_revocations {
                self.revoke_reply(id, false);
            }
        }
    }

    fn revoke_reply(&self, id: ExecId, started: bool) {
        self.helper_event(HelperEvent::RunRevoked {
            exec_id: id,
            started,
        });
    }

    async fn query(&mut self, ids: Vec<ExecId>) {
        self.send(RelayToApp::ExecQuery(support_wire::messages::ExecIds {
            ids,
        }))
        .await;
    }

    async fn reconnect(&mut self) {
        drop(self.relay.take());
        let mut relay = accept_relay(&self.listener, self.server.clone()).await;
        self.resume = admit_console(&mut relay, SESSION, 0, Some(&self.resume)).await;
        self.relay = Some(relay);
    }

    /// Reads app frames, acknowledging journal pages, until `found` holds.
    async fn until(&mut self, what: &str, mut found: impl FnMut(&Self) -> bool) {
        let wait = async {
            while !found(self) {
                tokio::select! {
                    frame = read_app(self.relay.as_mut().unwrap()) => {
                        if let AppToRelay::JournalEntries(page) = &frame {
                            let through = page.entries.last().unwrap().index;
                            let ack = support_wire::messages::JournalAck { through };
                            send_relay(self.relay.as_mut().unwrap(), RelayToApp::JournalAck(ack)).await;
                        }
                        self.frames.push(frame);
                    }
                    _ = sleep(Duration::from_millis(10)) => {}
                }
                self.collect_runs();
            }
        };
        if timeout(Duration::from_secs(10), wait).await.is_err() {
            panic!("{what}; frames: {:?}", self.frames);
        }
    }

    fn answers(&self, exec: u8) -> Vec<ExecState> {
        self.frames
            .iter()
            .filter_map(|frame| match frame {
                AppToRelay::ExecState(states) => Some(states.answers.iter()),
                _ => None,
            })
            .flatten()
            .filter(|answer| answer.exec_id == ExecId([exec; 16]))
            .map(|answer| answer.state.clone())
            .collect()
    }

    fn runs_of(&self, exec: u8) -> usize {
        let id = ExecId([exec; 16]);
        self.runs
            .iter()
            .filter(|(run, _)| run.authorization.exec_id == id)
            .count()
    }

    fn console_text(&self) -> String {
        self.frames
            .iter()
            .filter_map(|frame| match frame {
                AppToRelay::ConsoleOutput(output) => Some(output.data.as_str()),
                _ => None,
            })
            .collect()
    }

    fn start_line(&self, exec: u8, failure: Option<&str>) {
        let action_id = ActionId([exec; 16]);
        self.helper_event(HelperEvent::ScriptStarted {
            exec_id: ExecId([exec; 16]),
        });
        if let Some(failure) = failure {
            self.helper_event(HelperEvent::LineFinished {
                action_id,
                failure: Some(failure.into()),
            });
        }
    }

    fn finish_line(&self, exec: u8) {
        self.helper_event(HelperEvent::LineFinished {
            action_id: ActionId([exec; 16]),
            failure: None,
        });
    }
}

fn refusal(state: &ExecState) -> Option<&str> {
    match state {
        ExecState::Refused { reason } => Some(reason.as_str()),
        _ => None,
    }
}

fn final_state(answers: &[ExecState]) -> Option<&ExecState> {
    answers.iter().find(|state| state.is_final())
}

/// Runs a paired session with an open fake console and hands both ends to `drive`.
async fn session<F>(drive: impl FnOnce(Ends) -> F) -> Vec<ActionRecord>
where
    F: Future<Output = Ends>,
{
    let (endpoint, listener, server) = loopback_endpoint().await;
    let (_stop, stop_rx) = watch::channel(None);
    let local = console_session(stop_rx, Arc::default());
    let (helper_session, helper) = Session::fixture();
    let mut state = SessionState::new(local.journal.clone());
    state.console = Some(console_hook::Console::with_session(helper_session));
    helper
        .events
        .try_send(HelperEvent::State(ConsoleState {
            console_id: Some(CONSOLE),
            epoch: 0,
            running_action_id: None,
            status: ConsoleStatus::Open,
            held_back: 0,
        }))
        .unwrap();
    let app = connect_session(
        endpoint,
        Identity::fixture([7; 32]),
        seal::SessionSeal::generate().unwrap().public(),
        &local,
        &mut state,
        &|_| {},
    );
    let relay = async {
        let mut relay = accept_relay(&listener, server.clone()).await;
        let resume = admit_console(&mut relay, SESSION, 0, None).await;
        let mut ends = Ends {
            relay: Some(relay),
            listener,
            server,
            resume,
            helper,
            frames: Vec::new(),
            runs: Vec::new(),
            revocations: Vec::new(),
            hold_revocations: false,
        };
        // The relay offers a run only once the app reports its console open.
        ends.until("the console was never reported open", |ends| {
            ends.frames.iter().any(|frame| {
                matches!(frame, AppToRelay::ConsoleState(state) if state.status == ConsoleStatus::Open)
            })
        })
        .await;
        let mut ends = drive(ends).await;
        end_console_session(ends.relay.as_mut().unwrap()).await;
        ends
    };
    let (result, _ends) = timeout(Duration::from_secs(30), async { tokio::join!(app, relay) })
        .await
        .expect("the fixture session did not end");
    assert_eq!(result, "The technician ended the session");
    let entries = local.journal.lock().unwrap().snapshot().entries;
    entries.into_iter().map(|entry| entry.record).collect()
}

async fn refused_binding(change: impl FnOnce(&mut AppScriptRun), check: &str) {
    let mut run = script_run(1, 2);
    change(&mut run);
    let records = session(|mut ends| async move {
        ends.send(RelayToApp::ScriptRun(run)).await;
        ends.until("the run was never answered", |ends| {
            final_state(&ends.answers(1)).is_some()
        })
        .await;
        let answers = ends.answers(1);
        let Some(reason) = final_state(&answers).and_then(refusal) else {
            panic!("the run was not refused: {answers:?}");
        };
        assert!(
            reason.contains(check),
            "the refusal does not name the {check} check: {reason}"
        );
        assert_eq!(ends.runs_of(1), 0, "a refused run reached the helper");
        ends
    })
    .await;
    let row = records
        .iter()
        .find(|record| record.exec_id == Some(ExecId([1; 16])))
        .expect("the refusal has a row");
    assert_eq!(row.state, ActionState::Refused);
    assert_eq!(row.command, "script.run");
    assert!(row.outcome.as_deref().unwrap().contains(check));
}

#[tokio::test]
async fn t13_a_run_for_another_session_is_refused() {
    refused_binding(|run| run.session_id = SessionId([9; 16]), "session").await;
}

#[tokio::test]
async fn t13_a_run_for_another_machine_is_refused() {
    refused_binding(|run| run.machine = Fingerprint([9; 32]), "machine").await;
}

#[tokio::test]
async fn regression_a_run_waiting_in_the_app_cannot_cross_a_console_restart() {
    session(|mut ends| async move {
        ends.send(RelayToApp::ScriptRun(script_run(1, 1))).await;
        ends.until("the first run never reached the helper", |ends| {
            ends.runs_of(1) == 1
        })
        .await;
        ends.start_line(1, None);
        ends.send(RelayToApp::ScriptRun(script_run(2, 1))).await;
        ends.until("the second run never queued", |ends| {
            ends.answers(2).contains(&ExecState::Received)
        })
        .await;
        ends.helper_event(HelperEvent::State(ConsoleState {
            console_id: Some(CONSOLE),
            epoch: 1,
            running_action_id: None,
            status: ConsoleStatus::Open,
            held_back: 0,
        }));
        ends.finish_line(1);
        ends.until(
            "the waiting run neither reached the helper nor received a final state",
            |ends| ends.runs_of(2) != 0 || final_state(&ends.answers(2)).is_some(),
        )
        .await;
        assert_eq!(
            ends.runs_of(2),
            0,
            "a queued script must never reach the helper after a console restart"
        );
        assert!(final_state(&ends.answers(2))
            .and_then(refusal)
            .is_some_and(|reason| reason.contains("epoch")));
        ends
    })
    .await;
}

#[tokio::test]
async fn changing_the_offered_runs_console_or_epoch_revokes_at_the_helper() {
    for (console_id, epoch, expected) in [
        (ConsoleId([8; 16]), 0, "the script's console was replaced"),
        (CONSOLE, 1, "the script's console epoch changed"),
    ] {
        session(|mut ends| async move {
            ends.send(RelayToApp::ScriptRun(script_run(1, 1))).await;
            ends.until("the offered run never reached the helper", |ends| {
                ends.runs_of(1) == 1
            })
            .await;
            ends.helper_event(HelperEvent::State(ConsoleState {
                console_id: Some(console_id),
                epoch,
                running_action_id: None,
                status: ConsoleStatus::Open,
                held_back: 0,
            }));
            ends.until(
                "a moved console or epoch must revoke its offered run",
                |ends| ends.revocations.contains(&ExecId([1; 16])),
            )
            .await;
            ends.until("the revoked run did not finish", |ends| {
                final_state(&ends.answers(1)).is_some()
            })
            .await;
            assert_eq!(
                final_state(&ends.answers(1)).and_then(refusal),
                Some(expected)
            );
            ends
        })
        .await;
    }
}

#[tokio::test]
async fn regression_a_new_version_revokes_the_older_run_already_waiting_in_the_helper() {
    session(|mut ends| async move {
        ends.hold_revocations = true;
        ends.send(RelayToApp::ScriptRun(script_run(1, 1))).await;
        ends.until("the first version never reached the helper", |ends| {
            ends.runs_of(1) == 1
        })
        .await;
        let (run, permit) = &ends.runs[0];
        let gate = RunGate::open(*permit, &run.authorization).unwrap();
        assert!(
            gate.current(),
            "the helper must be able to start the current version"
        );
        ends.send(RelayToApp::ScriptRun(script_run(2, 2))).await;
        ends.until("the second version never reached the app", |ends| {
            ends.answers(2).contains(&ExecState::Received)
        })
        .await;
        assert!(
            gate.current(),
            "a newer version must use a helper transition instead of changing the app permit"
        );
        let id = ExecId([1; 16]);
        ends.until(
            "the older run did not reach the helper revocation boundary",
            |ends| ends.revocations.contains(&id),
        )
        .await;
        let before = ends.answers(1).len();
        ends.query(vec![id]).await;
        ends.until("the unacknowledged revocation was not queried", |ends| {
            ends.answers(1).len() > before
        })
        .await;
        assert_eq!(
            ends.answers(1)[before],
            ExecState::Received,
            "revoking must remain pending until the helper answers"
        );
        assert_eq!(
            ends.runs_of(2),
            0,
            "the app must keep the offered slot until revocation is acknowledged"
        );
        ends.revoke_reply(id, false);
        ends.until("the helper withdrawal was not reported", |ends| {
            final_state(&ends.answers(1)).is_some()
        })
        .await;
        assert_eq!(
            final_state(&ends.answers(1)).and_then(refusal),
            Some("the script version is stale")
        );
        ends
    })
    .await;
}

#[tokio::test]
async fn a_run_for_a_replaced_console_is_refused() {
    refused_binding(
        |run| run.console.id = ConsoleId([8; 16]),
        "console was replaced",
    )
    .await;
}

#[tokio::test]
async fn a_saved_version_revokes_the_older_run_waiting_in_the_helper_at_once() {
    session(|mut ends| async move {
        ends.send(RelayToApp::ScriptRun(script_run(1, 1))).await;
        ends.until("the first version never reached the helper", |ends| {
            ends.runs_of(1) == 1
        })
        .await;
        ends.send(RelayToApp::ScriptSuperseded(ScriptSuperseded {
            script_id: ScriptId([3; 16]),
            version: 2,
        }))
        .await;
        ends.until(
            "a saved version must ask the helper to withdraw the older run",
            |ends| ends.revocations.contains(&ExecId([1; 16])),
        )
        .await;
        ends
    })
    .await;
}

#[tokio::test]
async fn a_deleted_script_revokes_its_waiting_run() {
    session(|mut ends| async move {
        ends.send(RelayToApp::ScriptRun(script_run(1, 1))).await;
        ends.until("the run never reached the helper", |ends| {
            ends.runs_of(1) == 1
        })
        .await;
        ends.send(RelayToApp::ScriptSuperseded(ScriptSuperseded {
            script_id: ScriptId([3; 16]),
            version: u64::MAX,
        }))
        .await;
        ends.until("a delete must revoke the waiting run", |ends| {
            ends.revocations.contains(&ExecId([1; 16]))
        })
        .await;
        ends
    })
    .await;
}

#[tokio::test]
async fn a_run_that_won_go_keeps_its_outcome_across_revocation() {
    session(|mut ends| async move {
        ends.hold_revocations = true;
        let id = ExecId([1; 16]);
        ends.send(RelayToApp::ScriptRun(script_run(1, 1))).await;
        ends.until("the run never reached the helper", |ends| {
            ends.runs_of(1) == 1
        })
        .await;
        ends.send(RelayToApp::ScriptRun(script_run(2, 2))).await;
        ends.until("no revocation reached the helper", |ends| {
            ends.revocations.contains(&id)
        })
        .await;
        ends.start_line(1, None);
        ends.finish_line(1);
        ends.until("the winning run was never reported running", |ends| {
            ends.answers(1).contains(&ExecState::Running)
        })
        .await;
        assert!(
            final_state(&ends.answers(1)).is_none(),
            "a completed run must hold its result until the pending helper acknowledgement"
        );
        ends.revoke_reply(id, true);
        ends.until("the winning run's own result was replaced", |ends| {
            final_state(&ends.answers(1)) == Some(&ExecState::Done)
        })
        .await;
        ends
    })
    .await;
}

#[tokio::test]
async fn a_run_with_no_validity_left_never_reaches_the_run_queue() {
    session(|mut ends| async move {
        let mut run = script_run(1, 1);
        run.valid_for_ms = 0;
        ends.send(RelayToApp::ScriptRun(run)).await;
        ends.until("the expired run was neither offered nor answered", |ends| {
            ends.runs_of(1) != 0 || final_state(&ends.answers(1)).is_some()
        })
        .await;
        assert_eq!(
            ends.runs_of(1),
            0,
            "a run expired at receipt must never be offered"
        );
        assert_eq!(
            final_state(&ends.answers(1)),
            Some(&expired(SCRIPT_EXPIRED))
        );
        ends
    })
    .await;
}

#[tokio::test]
async fn reconnect_reports_that_offered_and_queued_runs_expired_with_the_link() {
    session(|mut ends| async move {
        ends.send(RelayToApp::ScriptRun(script_run(1, 1))).await;
        ends.until("the offered run never reached the helper", |ends| {
            ends.runs_of(1) == 1
        })
        .await;
        ends.send(RelayToApp::ScriptRun(script_run(2, 1))).await;
        ends.until("the second run never queued", |ends| {
            ends.answers(2).contains(&ExecState::Received)
        })
        .await;
        ends.reconnect().await;
        let ids = vec![ExecId([1; 16]), ExecId([2; 16])];
        ends.until(
            "a dropped relay link must revoke both the offered and the queued run",
            |ends| ids.iter().all(|id| ends.revocations.contains(id)),
        )
        .await;
        ends.frames.clear();
        ends.query(ids).await;
        ends.until("reconnect did not answer both runs", |ends| {
            (1..=2).all(|id| final_state(&ends.answers(id)).is_some())
        })
        .await;
        for id in 1..=2 {
            assert_eq!(
                final_state(&ends.answers(id)),
                Some(&expired(SCRIPT_LINK_DROPPED)),
                "a dropped relay link must expire every unstarted run on reconnect"
            );
        }
        assert_eq!(
            ends.runs_of(2),
            0,
            "a queued run was offered after reconnect"
        );
        ends
    })
    .await;
}

#[tokio::test]
async fn t13_a_stale_version_is_refused_on_arrival_and_again_before_delivery() {
    let records = session(|mut ends| async move {
        ends.send(RelayToApp::ScriptRun(script_run(1, 2))).await;
        ends.until("the helper never received run 1", |ends| {
            ends.runs_of(1) == 1
        })
        .await;
        ends.start_line(1, None);
        ends.send(RelayToApp::ScriptRun(script_run(2, 1))).await;
        ends.until("the older version was never answered", |ends| {
            final_state(&ends.answers(2)).is_some()
        })
        .await;
        let answers = ends.answers(2);
        assert!(
            final_state(&answers)
                .and_then(refusal)
                .is_some_and(|reason| reason.contains("stale")),
            "an older version than one already run was not refused as stale: {answers:?}"
        );
        // Run 3 waits behind run 1; run 4 brings a newer version, which revokes 3 on arrival.
        ends.send(RelayToApp::ScriptRun(script_run(3, 3))).await;
        ends.send(RelayToApp::ScriptRun(script_run(4, 4))).await;
        ends.until("run 4 was never received", |ends| {
            ends.answers(4).contains(&ExecState::Received)
        })
        .await;
        ends.finish_line(1);
        ends.until("run 4 never reached the helper", |ends| {
            ends.runs_of(4) == 1
        })
        .await;
        ends.until("run 3 was never answered", |ends| {
            final_state(&ends.answers(3)).is_some()
        })
        .await;
        let answers = ends.answers(3);
        assert!(
            final_state(&answers)
                .and_then(refusal)
                .is_some_and(|reason| reason.contains("stale")),
            "the version was not rechecked before delivery: {answers:?}"
        );
        assert_eq!(
            ends.runs_of(3),
            0,
            "a superseded version reached the helper"
        );
        ends.start_line(4, None);
        ends.finish_line(4);
        ends.until("run 4 never finished", |ends| {
            ends.answers(4).contains(&ExecState::Done)
        })
        .await;
        ends
    })
    .await;
    let refused = records
        .iter()
        .filter(|record| record.state == ActionState::Refused)
        .filter_map(|record| record.exec_id)
        .collect::<Vec<_>>();
    assert_eq!(refused, [ExecId([2; 16]), ExecId([3; 16])]);
}

#[tokio::test]
async fn t13_a_resent_run_is_answered_from_the_table_and_runs_once() {
    session(|mut ends| async move {
        ends.send(RelayToApp::ScriptRun(script_run(1, 2))).await;
        ends.until("the helper never received the run", |ends| {
            ends.runs_of(1) == 1
        })
        .await;
        ends.start_line(1, None);
        ends.until("the run never started", |ends| {
            ends.answers(1).contains(&ExecState::Running)
        })
        .await;
        let before = ends.answers(1).len();
        ends.send(RelayToApp::ScriptRun(script_run(1, 2))).await;
        ends.until("the resend was not answered", |ends| {
            ends.answers(1).len() > before
        })
        .await;
        assert_eq!(
            ends.answers(1)[before],
            ExecState::Running,
            "the resend was not answered with the stored state"
        );
        ends.finish_line(1);
        ends.until("the run never finished", |ends| {
            ends.answers(1).contains(&ExecState::Done)
        })
        .await;
        let before = ends.answers(1).len();
        ends.send(RelayToApp::ScriptRun(script_run(1, 2))).await;
        ends.until("the late resend was not answered", |ends| {
            ends.answers(1).len() > before
        })
        .await;
        assert_eq!(ends.answers(1)[before], ExecState::Done);
        sleep(Duration::from_millis(200)).await;
        ends.collect_runs();
        assert_eq!(ends.runs_of(1), 1, "a resent run reached the helper again");
        ends
    })
    .await;
}

#[tokio::test]
async fn t13_a_good_run_reports_its_output_and_final_state() {
    let records = session(|mut ends| async move {
        ends.send(RelayToApp::ScriptRun(script_run(1, 2))).await;
        ends.until("the helper never received the run", |ends| {
            ends.runs_of(1) == 1
        })
        .await;
        let (run, _) = ends.runs.last().unwrap();
        assert_eq!(run.body, BODY);
        assert_eq!(run.params["Name"], "world");
        assert_eq!(run.authorization.session_id, SessionId([SESSION; 16]));
        assert_eq!(run.authorization.machine, machine());
        assert_eq!(
            run.authorization.console,
            ScriptConsole {
                id: CONSOLE,
                epoch: 0
            }
        );
        assert_eq!(run.authorization.script_id, ScriptId([3; 16]));
        assert_eq!(run.authorization.version, 2);
        ends.start_line(1, None);
        ends.until("the started run was not reported running", |ends| {
            ends.answers(1).contains(&ExecState::Running)
        })
        .await;
        ends.helper_event(HelperEvent::Output(
            format!("hello world {KEY}\r\n").into_bytes(),
        ));
        ends.finish_line(1);
        ends.until(
            "the run's output and final state were not reported",
            |ends| {
                ends.answers(1).contains(&ExecState::Done)
                    && ends.console_text().contains("hello world")
            },
        )
        .await;
        let reported = ends.answers(1);
        let reported = reported
            .iter()
            .filter(|state| **state != ExecState::Received)
            .collect::<Vec<_>>();
        assert_eq!(reported, [&ExecState::Running, &ExecState::Done]);
        assert!(
            !ends.console_text().contains(LAST),
            "a key the script printed passed the filter"
        );

        ends.send(RelayToApp::ScriptRun(script_run(2, 2))).await;
        ends.until("the helper never received the failing run", |ends| {
            ends.runs_of(2) == 1
        })
        .await;
        ends.start_line(2, Some("PowerShell command exited with code 4"));
        ends.until("the failing run was not reported", |ends| {
            final_state(&ends.answers(2)).is_some()
        })
        .await;
        let answers = ends.answers(2);
        assert!(
            matches!(
                final_state(&answers),
                Some(ExecState::Failed { reason })
                    if reason.as_str() == "PowerShell command exited with code 4"
            ),
            "{answers:?}"
        );
        ends
    })
    .await;
    let rows = records
        .iter()
        .filter(|record| record.exec_id == Some(ExecId([1; 16])))
        .collect::<Vec<_>>();
    assert_eq!(
        rows.iter().map(|row| row.state).collect::<Vec<_>>(),
        [ActionState::Running, ActionState::Done]
    );
    let row = rows[1];
    assert_eq!(row.command, "script.run");
    assert_eq!(row.kind, ActionKind::Script);
    assert_eq!(row.args["name"].display().as_str(), SCRIPT_NAME);
    assert_eq!(row.args["version"].display().as_str(), "2");
    assert_eq!(
        row.args["first_line"].display().as_str(),
        "param($Name, $Token)"
    );
    assert_eq!(row.args["body"].display().as_str(), BODY);
    let params = row.args["params"].display();
    assert!(params.contains("Name=world"), "{params}");
    assert!(
        params.contains("Token=[withheld, 7 characters]") && !params.contains("hunter2"),
        "a secret parameter reached the row: {params}"
    );
    assert!(
        !records
            .iter()
            .any(|record| record.command == "console.line"),
        "the script's console line was recorded as a separate row"
    );
    let failed = records
        .iter()
        .find(|record| record.exec_id == Some(ExecId([2; 16])) && record.state.is_final())
        .unwrap();
    assert_eq!(failed.state, ActionState::Failed);
}

#[tokio::test]
async fn t13_cancel_drops_a_queued_run_and_interrupts_a_running_one() {
    use support_wire::session::Cancel;

    session(|mut ends| async move {
        ends.send(RelayToApp::ScriptRun(script_run(1, 2))).await;
        ends.until("the helper never received run 1", |ends| {
            ends.runs_of(1) == 1
        })
        .await;
        ends.start_line(1, None);
        ends.send(RelayToApp::ScriptRun(script_run(2, 2))).await;
        ends.until("run 2 was never queued", |ends| {
            ends.answers(2).contains(&ExecState::Received)
        })
        .await;
        for (cancel, target) in [(8, 2), (9, 1)] {
            ends.send(RelayToApp::Cancel(Cancel {
                exec_id: ExecId([cancel; 16]),
                target_exec_id: ExecId([target; 16]),
            }))
            .await;
        }
        ends.until("the queued run was not cancelled", |ends| {
            final_state(&ends.answers(2)) == Some(&ExecState::Cancelled)
                && final_state(&ends.answers(8)) == Some(&ExecState::Done)
        })
        .await;
        let mut signal = None;
        ends.until("no interrupt reached the helper", |ends| {
            signal = signal
                .take()
                .or_else(|| ends.helper.interrupts.try_recv().ok());
            signal.is_some()
        })
        .await;
        let signal = signal.unwrap();
        assert_eq!(signal.exec_id, ExecId([9; 16]));
        assert_eq!(signal.target_action_id, ActionId([1; 16]));
        ends.helper_event(HelperEvent::Reply {
            exec_id: ExecId([9; 16]),
            state: ExecState::Done,
        });
        ends.helper_event(HelperEvent::LineFinished {
            action_id: ActionId([1; 16]),
            failure: Some("PowerShell command failed".into()),
        });
        ends.until("the interrupted run was not reported cancelled", |ends| {
            final_state(&ends.answers(1)) == Some(&ExecState::Cancelled)
                && final_state(&ends.answers(9)) == Some(&ExecState::Done)
        })
        .await;
        assert_eq!(ends.runs_of(2), 0, "a cancelled run reached the helper");
        ends
    })
    .await;
}

#[tokio::test]
async fn a_revocation_the_helper_never_answers_ends_when_the_helper_does() {
    session(|mut ends| async move {
        ends.hold_revocations = true;
        ends.send(RelayToApp::ScriptRun(script_run(1, 1))).await;
        ends.until("the first version never reached the helper", |ends| {
            ends.runs_of(1) == 1
        })
        .await;
        ends.send(RelayToApp::ScriptRun(script_run(2, 2))).await;
        ends.until(
            "the older run did not reach the helper's revocation",
            |ends| ends.revocations.contains(&ExecId([1; 16])),
        )
        .await;
        // The helper stops without answering the revocation.
        ends.helper_event(HelperEvent::Stopped {
            active_processes: 0,
        });
        ends.until("the unanswered revocation never ended", |ends| {
            final_state(&ends.answers(1)).is_some()
        })
        .await;
        assert_eq!(
            final_state(&ends.answers(1)),
            Some(&ExecState::Failed {
                reason: "the helper closed before it confirmed whether the script started".into()
            }),
            "an unanswered revocation must end as unconfirmed when the helper goes"
        );
        ends
    })
    .await;
}

#[tokio::test]
async fn a_delayed_grant_is_charged_from_ready_before_it_can_reach_the_helper() {
    session(|mut ends| async move {
        let mut run = script_run(1, 1);
        run.valid_for_ms = 100;
        let start = ends.frames.len();
        send_relay(
            ends.relay.as_mut().unwrap(),
            RelayToApp::ExecutionPrepare(support_wire::messages::ExecutionPrepare {
                exec_id: run.exec_id,
            }),
        )
        .await;
        ends.until("the app did not anchor Ready", |ends| {
            ends.frames[start..].iter().any(|frame| {
                matches!(frame,
                AppToRelay::ExecutionReady(ready) if ready.exec_id == ExecId([1; 16]))
            })
        })
        .await;
        run.grant_id = ends.frames[start..]
            .iter()
            .find_map(|frame| match frame {
                AppToRelay::ExecutionReady(ready) => Some(ready.grant_id),
                _ => None,
            })
            .unwrap();
        sleep(Duration::from_millis(150)).await;
        // Bypass Ends::send's normal synthetic handshake to deliver this exact delayed grant.
        send_relay(ends.relay.as_mut().unwrap(), RelayToApp::ScriptRun(run)).await;
        ends.until("the delayed grant was not settled", |ends| {
            final_state(&ends.answers(1)).is_some()
        })
        .await;
        assert!(matches!(
            final_state(&ends.answers(1)),
            Some(ExecState::Expired { .. })
        ));
        assert_eq!(
            ends.runs_of(1),
            0,
            "the helper received a grant after its Ready deadline"
        );
        ends
    })
    .await;
}
