//! One scenario's setup: the relay, the front, a friend process and the first pairing.
use std::future::Future;
use std::path::PathBuf;
use std::time::Duration;

use support_wire::{
    console::{ConsoleState, ConsoleStatus},
    exec::ExecState,
    ids::{ConnectionId, SessionId},
    request::{ReplyOutcome, RequestOp},
    session::{Lifecycle, SessionSummary},
};

use crate::evidence::Evidence;
use crate::harness::{self, Dashboard, Friend, Front, Relay, Route};

pub const LIMIT: Duration = Duration::from_secs(30);

/// Runs a scenario's body on a runtime, once the run is asked for and the friend is built.
pub fn run(body: impl Future<Output = ()>) {
    assert!(harness::e2e_requested(), "set E2E=1 to run this test");
    harness::friend_exe();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(body);
}

/// The relay, the front and the friend a scenario runs against. The friend is declared first so it
/// is stopped before the front and the relay it talks to.
pub struct Rig {
    pub friend: Friend,
    pub front: Front,
    pub relay: Relay,
    pub evidence: Evidence,
    pub keys: PathBuf,
    pub dir: PathBuf,
}

/// A friend that has paired, and the dashboard that paired it.
pub struct Paired {
    pub dash: Dashboard,
    pub session: SessionId,
    pub person: ConnectionId,
}

impl Rig {
    /// Ends the scenario: the drop below writes the frame log and cleans up.
    pub fn finish(self) {}

    pub async fn start(name: &str) -> Rig {
        let dir = harness::scratch(name);
        let mut evidence = Evidence::new(name);
        let relay = Relay::start();
        evidence.note(format!("relay listening at {}", relay.addr));
        let front = Front::start(relay.addr, &dir).await;
        evidence.note(format!("TLS front listening at {}", front.addr));
        let keys = dir.join("keys");
        let friend = Friend::spawn(&front, &keys);
        Rig {
            friend,
            front,
            relay,
            evidence,
            keys,
            dir,
        }
    }

    /// A console scenario: the console's helper asks Windows to elevate the friend's exe, so the
    /// harness has to be elevated already (the friend inherits that token).
    pub async fn start_console(name: &str) -> Rig {
        assert!(
            harness::is_elevated(),
            "console scenarios need an elevated harness: start the test run with Start-Process -Verb RunAs"
        );
        let mut rig = Rig::start(name).await;
        rig.evidence
            .note("harness token is elevated, so the friend and its console helper are too");
        rig
    }

    pub fn route(&self) -> Route<'_> {
        Route::Front(&self.front)
    }

    /// A dashboard that has said hello through the front with the named minted token.
    pub async fn dashboard(&self, token: &str) -> Dashboard {
        Dashboard::connect_on(self.route(), &self.relay.token(token)).await
    }

    /// Another friend process with its own machine key directory, so it is a second machine.
    pub fn another_friend(&self, name: &str) -> Friend {
        Friend::spawn(&self.front, &self.dir.join(name))
    }

    /// Scenario 1: the friend shows a code, a dashboard enters it, both sides report paired.
    pub async fn pair(&mut self) -> Paired {
        let mut dash = self.dashboard("valid").await;
        let (session, person) = pair_friend(&mut self.friend, &mut dash, &mut self.evidence).await;
        Paired {
            dash,
            session,
            person,
        }
    }

    /// Opens the administrator console from the dashboard's replica click and waits for it to be
    /// open, as the technician does: the button appears once the helper is up.
    pub async fn open_console(&mut self, dash: &mut Dashboard, session: SessionId) -> ConsoleState {
        dash.subscribe(session, None).await;
        self.press_console(dash, session).await
    }

    /// Clicks the console button on a dashboard that already follows the session.
    pub async fn press_console(
        &mut self,
        dash: &mut Dashboard,
        session: SessionId,
    ) -> ConsoleState {
        dash.wait("the replica's console button", CONSOLE_UP, |dash| {
            dash.views
                .get(&session)
                .is_some_and(|snapshot| snapshot.view.enabled(CONSOLE_BUTTON))
        })
        .await;
        let exec = dash.click(session, CONSOLE_BUTTON).await;
        dash.wait("the console click's final answer", LIMIT, |dash| {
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
            "the console click ended {answer:?}"
        );
        dash.wait("the console to report open", LIMIT, |dash| {
            dash.console_states
                .get(&session)
                .is_some_and(|state| state.status == ConsoleStatus::Open)
        })
        .await;
        let state = dash.console_states[&session].clone();
        self.evidence.note(format!(
            "console open: epoch {}, replica click answered {answer:?}",
            state.epoch
        ));
        state
    }
}

/// The replica control the technician clicks to open the console.
pub const CONSOLE_BUTTON: &str = "ui.main.console_open";
/// The elevation and the helper's pipe can take a while on a loaded machine.
pub const CONSOLE_UP: Duration = Duration::from_secs(60);

/// A friend shows its code, `dash` enters it for a new person, both sides report paired.
pub async fn pair_friend(
    friend: &mut Friend,
    dash: &mut Dashboard,
    evidence: &mut Evidence,
) -> (SessionId, ConnectionId) {
    friend.expect("waiting", LIMIT);
    let code = friend.expect("code", LIMIT);
    let code = code["code"].as_str().expect("a code text").to_owned();
    evidence.note(format!("friend shows pair code {code}"));
    let person = dash.new_person().await;
    let outcome = dash
        .request(RequestOp::Pair {
            code: code.as_str().into(),
            connection_id: person,
        })
        .await;
    let ReplyOutcome::Ok { value } = outcome else {
        panic!("the relay refused the friend's own code: {outcome:?}")
    };
    let summary: SessionSummary = serde_json::from_value(value.as_value().clone()).unwrap();
    assert_eq!(summary.lifecycle, Lifecycle::Live, "{summary:?}");
    friend.expect("paired", LIMIT);
    evidence.note(format!(
        "paired: session {} is {:?}",
        summary.session_id, summary.lifecycle
    ));
    (summary.session_id, person)
}

/// Writes the front's frame log beside the observations, stops the friend and removes the scratch
/// directory, whether the scenario passed or panicked.
impl Drop for Rig {
    fn drop(&mut self) {
        self.evidence.attach("frames.txt", &self.front.frame_log());
        self.friend.kill();
        // The console helper outlives the friend briefly and holds the directory as its cwd.
        for _ in 0..50 {
            if std::fs::remove_dir_all(&self.dir).is_ok() || !self.dir.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}
