//! Scenarios 8, 9, 11 and 13 of the end-to-end plan: what the relay does with a hostile friend socket,
//! a code used twice, a resume after Disconnect and an expired Access token.
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::signature::{Ed25519KeyPair, KeyPair};
use support_wire::{
    action::ActionState,
    envelope::{close, WIRE_VERSION},
    exec::ExecState,
    ids::{MachineKey, ResumeToken},
    messages::{AppToRelay, OperatorToRelay, RelayToApp},
    request::{ReplyOutcome, RequestOp},
    session::{AppHello, Bye, ByeReason, ClientActor, Lifecycle, OperatorHello},
};

use crate::harness::{self, Machine, Next, RawSocket};
use crate::rig::{run, Rig, LIMIT};

const FRIEND_PATH: &str = "/friend/ws";
/// The relay's leeway on an Access token at the upgrade (`access::LEEWAY`).
const LEEWAY_SECS: u64 = 30;

fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs_f64()
}

#[test]
#[ignore = "needs E2E=1, WSL Debian and the t15-1 relay example"]
fn e2e_8_hostile_friend_sockets_are_closed_with_their_codes_and_the_live_friend_is_untouched() {
    run(async {
        let mut rig = Rig::start("8-hostile-friend").await;
        let mut paired = rig.pair().await;
        let session = paired.session;
        paired.dash.subscribe(session, None).await;

        let mut operator_hello = RawSocket::friend(rig.route()).await;
        operator_hello
            .send(&OperatorToRelay::Hello(OperatorHello {
                wire: WIRE_VERSION,
                actor: ClientActor::Operator,
                client: "hostile".into(),
            }))
            .await;
        let code = operator_hello.close_code(LIMIT).await;
        rig.evidence.note(format!(
            "operator hello on the friend socket: close {code:?}"
        ));
        assert_eq!(
            code,
            Some(close::MALFORMED),
            "operator hello on a friend link"
        );

        // The frame declares 300 KiB and sends 4 KiB: with the whole frame in flight the relay closes
        // with it unread and a TCP reset can overtake the close frame on this host.
        let mut oversize = RawSocket::friend(rig.route()).await;
        oversize.send_declared(300 * 1024, 4 * 1024).await;
        let code = oversize.close_code(LIMIT).await;
        rig.evidence.note(format!(
            "a frame declaring 300 KiB on the friend socket: close {code:?}"
        ));
        assert_eq!(code, Some(close::TOO_LARGE), "a frame declaring 300 KiB");

        let machine = Machine::from_seed([41; 32]);
        let liar = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
        let mut forged = RawSocket::friend(rig.route()).await;
        forged.hello_and_prove(machine.hello(None), &liar).await;
        let code = forged.close_code(LIMIT).await;
        rig.evidence
            .note(format!("a proof signed by another key: close {code:?}"));
        assert_eq!(code, Some(1008), "a proof signed by the wrong key");

        let known = Machine::from_seed([43; 32]);
        let mut proven = RawSocket::friend(rig.route()).await;
        proven.hello_and_prove(known.hello(None), &known.key).await;
        proven.expect("welcome", LIMIT).await;
        proven
            .send(&OperatorToRelay::Request(support_wire::request::Request {
                request_id: 1,
                op: RequestOp::ListScripts {},
            }))
            .await;
        let code = proven.close_code(LIMIT).await;
        rig.evidence.note(format!(
            "an operator request after a valid proof: close {code:?}"
        ));
        assert_eq!(
            code,
            Some(close::WRONG_LINK),
            "an operator frame on a friend link"
        );

        let summary = paired
            .dash
            .wait_session(session, "the live friend still live", LIMIT, |summary| {
                summary.lifecycle == Lifecycle::Live
            })
            .await;
        let exec = paired.dash.invoke(session, "toolkit.battery", &[]).await;
        let row = paired
            .dash
            .wait_row(exec, "a command on the live friend", LIMIT, |row| {
                row.state.is_final()
            })
            .await;
        assert_eq!(row.state, ActionState::Done, "{row:?}");
        assert_eq!(
            summary.link.reconnects, 0,
            "the live friend's link was touched"
        );
        rig.evidence
            .note("the live friend stayed live and ran a command after all four attacks");
        rig.finish();
    });
}

#[test]
#[ignore = "needs E2E=1, WSL Debian and the t15-1 relay example"]
fn e2e_9_a_stolen_code_pairs_once_and_a_second_operator_socket_cannot_reuse_it() {
    run(async {
        let mut rig = Rig::start("9-stolen-code").await;
        rig.friend.expect("waiting", LIMIT);
        let code = rig.friend.expect("code", LIMIT)["code"]
            .as_str()
            .expect("a code text")
            .to_owned();
        let mut first = rig.dashboard("valid").await;
        let mut second = rig.dashboard("valid").await;
        let first_person = first.new_person().await;
        let second_person = second.new_person().await;
        let pair = |person| RequestOp::Pair {
            code: code.as_str().into(),
            connection_id: person,
        };
        let (a, b) = tokio::join!(
            first.request(pair(first_person)),
            second.request(pair(second_person))
        );
        rig.evidence
            .note(format!("simultaneous pairs: first {a:?}, second {b:?}"));
        let first_won = matches!(a, ReplyOutcome::Ok { .. });
        assert_ne!(
            first_won,
            matches!(b, ReplyOutcome::Ok { .. }),
            "exactly one of two simultaneous pairs must win"
        );
        let (winner, loser, won, lost) = if first_won {
            (&mut first, &mut second, first_person, second_person)
        } else {
            (&mut second, &mut first, second_person, first_person)
        };
        rig.friend.expect("paired", LIMIT);

        for (who, socket, person) in [("winner", &mut *winner, won), ("loser", &mut *loser, lost)] {
            let outcome = socket.request(pair(person)).await;
            rig.evidence
                .note(format!("the {who} uses the code again: {outcome:?}"));
            assert!(
                matches!(&outcome, ReplyOutcome::Refused { reason }
                    if reason.as_str() == "invalid or expired pair code"),
                "the {who}'s later use must fail as a wrong code: {outcome:?}"
            );
        }
        loser
            .wait("the connection list after pairing", LIMIT, |dash| {
                dash.state.as_ref().is_some_and(|state| {
                    state
                        .connections
                        .iter()
                        .find(|person| person.id == won)
                        .is_some_and(|person| person.machines.len() == 1)
                })
            })
            .await;
        let state = loser.state.clone().unwrap();
        let machines = |id| {
            state
                .connections
                .iter()
                .find(|person| person.id == id)
                .map(|person| person.machines.len())
        };
        assert_eq!(machines(lost), Some(0), "the losing person got the machine");
        rig.evidence
            .note("one person holds the machine; the other holds none");
        rig.finish();
    });
}

#[test]
#[ignore = "needs E2E=1, WSL Debian and the t15-1 relay example"]
fn e2e_11_resume_and_command_resend_are_refused_after_the_friend_pressed_disconnect() {
    run(async {
        let mut rig = Rig::start("11-after-disconnect").await;
        let mut paired = rig.pair().await;
        let session = paired.session;
        paired.dash.subscribe(session, None).await;

        let done = paired.dash.invoke(session, "toolkit.battery", &[]).await;
        paired
            .dash
            .wait_row(done, "the first command to finish", LIMIT, |row| {
                row.state == ActionState::Done
            })
            .await;
        let running = paired
            .dash
            .invoke(session, "toolkit.perf", &["--seconds", "8"])
            .await;
        paired
            .dash
            .wait_row(running, "the perf row to be running", LIMIT, |row| {
                row.state == ActionState::Running
            })
            .await;

        // A raw friend shows the replay works while a session is alive, so a refusal below is about Disconnect.
        let control = Machine::from_seed([61; 32]);
        let mut first = RawSocket::friend(rig.route()).await;
        first
            .hello_and_prove(control.hello(None), &control.key)
            .await;
        let RelayToApp::Welcome(welcome) = first.expect("welcome", LIMIT).await else {
            unreachable!()
        };
        let RelayToApp::PairCode(pair_code) = first.expect("pair_code", LIMIT).await else {
            unreachable!()
        };
        let person = paired.dash.new_person().await;
        let outcome = paired
            .dash
            .request(RequestOp::Pair {
                code: pair_code.code,
                connection_id: person,
            })
            .await;
        assert!(matches!(outcome, ReplyOutcome::Ok { .. }), "{outcome:?}");
        first.expect("paired", LIMIT).await;
        let control_session = welcome.session_id;
        let token = ResumeToken::new(*welcome.resume.as_bytes());
        drop(first);
        let mut second = RawSocket::friend(rig.route()).await;
        second
            .hello_and_prove(control.hello(Some(token)), &control.key)
            .await;
        let RelayToApp::Welcome(resumed) = second.expect("welcome", LIMIT).await else {
            unreachable!()
        };
        assert_eq!(resumed.session_id, control_session);
        rig.evidence
            .note("control: a raw friend's resume with its token is welcomed while it is paired");
        second
            .send(&AppToRelay::Bye(Bye {
                reason: ByeReason::FriendDisconnect,
            }))
            .await;
        paired
            .dash
            .wait_session(
                control_session,
                "the control session ended",
                LIMIT,
                |summary| summary.lifecycle == Lifecycle::DisconnectedByFriend,
            )
            .await;
        let mut third = RawSocket::friend(rig.route()).await;
        third
            .hello_and_prove(
                control.hello(Some(ResumeToken::new(*resumed.resume.as_bytes()))),
                &control.key,
            )
            .await;
        let code = third.close_code(LIMIT).await;
        rig.evidence.note(format!(
            "control: the same resume after its bye: close {code:?}"
        ));
        assert_eq!(code, Some(1008), "the control's resume after Disconnect");

        // The real friend's last token and hello, as the front carried them.
        let session_hex = session.to_hex();
        let (_, last_welcome) = rig
            .front
            .bodies_of(FRIEND_PATH, false, "welcome")
            .into_iter()
            .rfind(|(_, body)| body["session_id"] == session_hex)
            .expect("the front carried the friend's welcome");
        let (_, friend_hello) = rig
            .front
            .bodies_of(FRIEND_PATH, true, "hello")
            .into_iter()
            .rfind(|(_, body)| body["app_version"] != "e2e raw friend")
            .expect("the front carried the friend's hello");
        let key = Ed25519KeyPair::from_seed_unchecked(&harness::machine_seed(&rig.keys)).unwrap();
        let public = MachineKey(key.public_key().as_ref().try_into().unwrap()).to_hex();
        assert_eq!(
            friend_hello["machine_key"], public,
            "the seed is the friend's key"
        );
        let mut replay = friend_hello.clone();
        replay.as_object_mut().unwrap().remove("type");
        replay["resume"] = last_welcome["resume"].clone();
        let replay: AppHello = serde_json::from_value(replay).unwrap();
        let before = paired.dash.answers.len();

        rig.friend.say("stop");
        let ended = rig.friend.expect("ended", LIMIT);
        assert_eq!(ended["reason"], "Support session stopped");
        let summary = paired
            .dash
            .wait_session(session, "the session after Disconnect", LIMIT, |summary| {
                summary.lifecycle == Lifecycle::DisconnectedByFriend
            })
            .await;
        rig.evidence.note(format!(
            "after Disconnect the dashboard shows {:?} (session.js: \"<name> pressed Disconnect.\")",
            summary.lifecycle
        ));

        let mut raw = RawSocket::friend(rig.route()).await;
        raw.hello_and_prove(replay, &key).await;
        let code = raw.close_code(LIMIT).await;
        rig.evidence.note(format!(
            "the friend's last token, signed with its own key, after Disconnect: close {code:?}"
        ));
        assert_eq!(
            code,
            Some(1008),
            "a resume after the friend pressed Disconnect"
        );

        paired
            .dash
            .invoke_with(session, running, "toolkit.perf", &["--seconds", "8"])
            .await;
        paired
            .dash
            .invoke_with(session, done, "toolkit.battery", &[])
            .await;
        let fresh = paired.dash.invoke(session, "toolkit.battery", &[]).await;
        paired
            .dash
            .wait("an answer for each resend", LIMIT, |dash| {
                [running, done, fresh].iter().all(|id| {
                    dash.answers[before..]
                        .iter()
                        .any(|answer| answer.exec_id == *id)
                })
            })
            .await;
        let answer = |id| {
            paired.dash.answers[before..]
                .iter()
                .find(|answer| answer.exec_id == id)
                .map(|answer| answer.state.clone())
                .unwrap()
        };
        rig.evidence.note(format!(
            "resend of the in-flight command: {:?}; of the finished one: {:?}; a new command: {:?}",
            answer(running),
            answer(done),
            answer(fresh)
        ));
        assert!(
            matches!(
                answer(running),
                ExecState::Refused { .. } | ExecState::Expired { .. }
            ),
            "the in-flight command's resend after Disconnect: {:?}",
            answer(running)
        );
        assert!(
            matches!(answer(fresh), ExecState::Refused { .. }),
            "a new command after Disconnect: {:?}",
            answer(fresh)
        );
        let invokes = |id: support_wire::ids::ExecId| {
            rig.front
                .bodies_of(FRIEND_PATH, false, "invoke")
                .iter()
                .filter(|(_, body)| body["exec_id"] == id.to_hex())
                .count()
        };
        assert_eq!(invokes(running), 1, "the resend reached the friend");
        assert_eq!(invokes(done), 1, "the finished command ran again");
        assert_eq!(
            invokes(fresh),
            0,
            "a command after Disconnect reached the friend"
        );
        rig.finish();
    });
}

#[test]
#[ignore = "needs E2E=1, WSL Debian and the t15-1 relay example"]
fn e2e_13_an_upgraded_socket_closes_4401_at_token_expiry_and_a_fresh_token_resyncs() {
    run(async {
        let mut rig = Rig::start("13-token-expiry").await;
        let short = rig.relay.token("short");
        let expires = harness::token_expiry(&short);
        let mut socket = rig.dashboard("short").await;
        rig.evidence.note(format!(
            "short-lived socket upgraded {:.1}s before its token expires",
            expires as f64 - unix_now()
        ));
        let paired = rig.pair().await;
        let session = paired.session;
        socket
            .wait(
                "the short-lived socket to be told of the live session",
                LIMIT,
                |dash| {
                    dash.sessions
                        .get(&session)
                        .is_some_and(|summary| summary.lifecycle == Lifecycle::Live)
                },
            )
            .await;
        rig.evidence.note(format!(
            "short-lived socket was told the session is live {:.1}s before expiry",
            expires as f64 - unix_now()
        ));
        let ended = socket
            .close_within(Duration::from_secs(20 + LEEWAY_SECS + 5))
            .await;
        let at = unix_now();
        let Next::Closed(code) = ended else {
            panic!("the socket ended without a close frame")
        };
        rig.evidence.note(format!(
            "closed {code:?} at {:+.1}s from the token's exp",
            at - expires as f64
        ));
        assert_eq!(code, Some(close::TOKEN_EXPIRED), "the close code at expiry");
        assert!(
            at >= expires as f64 - 1.5 && at <= (expires + LEEWAY_SECS) as f64,
            "closed {:+.1}s from exp",
            at - expires as f64
        );

        let mut fresh = rig.dashboard("valid").await;
        assert_eq!(
            fresh
                .sessions
                .get(&session)
                .map(|summary| summary.lifecycle.clone()),
            Some(Lifecycle::Live),
            "the fresh socket's first state"
        );
        fresh.subscribe(session, None).await;
        let exec = fresh.invoke(session, "toolkit.battery", &[]).await;
        fresh
            .wait_row(exec, "a command through the fresh socket", LIMIT, |row| {
                row.state == ActionState::Done
            })
            .await;
        let mut indexes: Vec<u64> = fresh.log.iter().map(|entry| entry.log_index).collect();
        indexes.sort_unstable();
        let last = *indexes.last().unwrap();
        assert_eq!(
            indexes,
            (1..=last).collect::<Vec<_>>(),
            "the fresh socket's log has a gap or a repeat"
        );
        rig.evidence.note(format!(
            "fresh token: state, then log 1..={last} and a command"
        ));
        rig.finish();
    });
}
