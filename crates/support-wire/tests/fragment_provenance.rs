use support_wire::envelope::decode;
use support_wire::exec::{ExecAnswer, ExecState};
use support_wire::filter::OutboundFilter;
use support_wire::ids::ExecId;
use support_wire::messages::{AppToRelay, ExecStates, Link};
use support_wire::text::Filtered;

const KEY: &str = "123453-234564-345675-456786-567897-678997-111111-222222";

fn failed(reason: &str) -> AppToRelay {
    AppToRelay::ExecState(ExecStates {
        answers: vec![ExecAnswer {
            exec_id: ExecId([0x22; 16]),
            state: ExecState::Failed {
                reason: reason.into(),
            },
        }],
    })
}

fn sent(writer: &mut OutboundFilter, text: &str) -> String {
    let frame = writer.encode(&failed(text)).unwrap();
    let AppToRelay::ExecState(states) = decode::<AppToRelay>(Link::Friend, &frame).unwrap().body
    else {
        panic!("wrong frame");
    };
    let ExecState::Failed { reason } = &states.answers[0].state else {
        panic!("wrong state");
    };
    reason.to_string()
}

#[test]
fn a_recognized_key_field_withholds_the_continuation_in_the_next_frame() {
    let mut writer = OutboundFilter::new();
    let first = sent(&mut writer, &format!("PS> {KEY}"));
    assert!(!first.chars().any(|c| c.is_ascii_digit()));
    let continuation = sent(&mut writer, "-333333-444444 done");
    assert!(
        !continuation.chars().any(|c| c.is_ascii_digit()),
        "continuation escaped: {continuation:?}"
    );
}

#[test]
fn a_key_split_between_unrecognized_fields_keeps_the_existing_control() {
    let mut writer = OutboundFilter::new();
    let cut = KEY.len() / 2;
    let _ = sent(&mut writer, &KEY[..cut]);
    let last = sent(&mut writer, &format!("{}-333333-444444 done", &KEY[cut..]));
    assert!(!last.chars().any(|c| c.is_ascii_digit()));
}

#[test]
fn a_recognized_key_field_withholds_a_sibling_fields_continuation() {
    let mut writer = OutboundFilter::new();
    let AppToRelay::ExecState(mut states) = failed(&format!("PS> {KEY}")) else {
        unreachable!()
    };
    states.answers.push(ExecAnswer {
        exec_id: ExecId([0x23; 16]),
        state: ExecState::Failed {
            reason: "-333333-444444 done".into(),
        },
    });
    let frame = writer.encode(&AppToRelay::ExecState(states)).unwrap();
    let AppToRelay::ExecState(states) = decode::<AppToRelay>(Link::Friend, &frame).unwrap().body
    else {
        unreachable!()
    };
    let ExecState::Failed { reason } = &states.answers[1].state else {
        unreachable!()
    };
    assert!(
        !reason.chars().any(|c| c.is_ascii_digit()),
        "sibling continuation escaped: {reason:?}"
    );
}

#[test]
fn constructors_and_joins_preserve_the_field_reading() {
    let (left, right) = KEY.split_at(27);
    let a = Filtered::new(left);
    let b = Filtered::new(right.trim_start_matches('-'));
    for reason in [
        Filtered::new(KEY),
        Filtered::cut(KEY, 1024),
        Filtered::join([&a, &b], "-"),
    ] {
        let mut writer = OutboundFilter::new();
        let body = AppToRelay::ExecState(ExecStates {
            answers: vec![ExecAnswer {
                exec_id: ExecId([7; 16]),
                state: ExecState::Failed { reason },
            }],
        });
        let _ = writer.encode(&body).unwrap();
        let tail = sent(&mut writer, "-333333 done");
        assert!(!tail.chars().any(|c| c.is_ascii_digit()), "{tail:?}");
    }
}

#[test]
fn a_persons_literal_marker_is_not_scanner_provenance() {
    let mut writer = OutboundFilter::new();
    let _ = sent(&mut writer, support_wire::filter::WITHHELD);
    assert_eq!(sent(&mut writer, "-333333 done"), "-333333 done");
}

#[test]
fn renamed_map_order_keeps_the_final_frames_continuation() {
    use support_wire::action::*;
    use support_wire::ids::ActionId;
    use support_wire::messages::JournalEntries;
    for command in ["", "ordinary terminal text"] {
        let mut writer = OutboundFilter::new();
        let first = AppToRelay::JournalEntries(JournalEntries {
            from: 1,
            entries: vec![JournalEntry {
                index: 1,
                at_ms: 1,
                record: ActionRecord {
                    action_id: ActionId([1; 16]),
                    exec_id: None,
                    actor: Actor::App,
                    kind: ActionKind::Session,
                    command: command.into(),
                    args: [
                        (
                            &KEY[..27],
                            ArgValue::Text {
                                value: KEY[27..].into(),
                            },
                        ),
                        (
                            "Z",
                            ArgValue::Text {
                                value: "prose".into(),
                            },
                        ),
                    ]
                    .into_iter()
                    .collect(),
                    started_ms: None,
                    ended_ms: None,
                    state: ActionState::Done,
                    outcome: None,
                    error: None,
                    progress: None,
                },
            }],
        });
        let first = writer.encode(&first).unwrap();
        assert!(!first.contains("123453"));
        let tail = sent(&mut writer, "-333333 done");
        if command.is_empty() {
            assert!(
                !tail.contains("333333"),
                "continuation escaped after map reorder: {tail}"
            );
        } else {
            assert_eq!(
                tail, "-333333 done",
                "ordinary text must end the source run"
            );
        }
    }
}

fn journal_record(
    command: &str,
    args: &[(&str, &str)],
    error: Option<&str>,
) -> support_wire::action::ActionRecord {
    use support_wire::action::*;
    ActionRecord {
        action_id: support_wire::ids::ActionId([1; 16]),
        exec_id: None,
        actor: Actor::App,
        kind: ActionKind::Session,
        command: command.into(),
        args: args
            .iter()
            .map(|&(name, value)| {
                (
                    name,
                    ArgValue::Text {
                        value: value.into(),
                    },
                )
            })
            .collect(),
        started_ms: None,
        ended_ms: None,
        state: ActionState::Done,
        outcome: None,
        error: error.map(Filtered::new),
        progress: None,
    }
}

#[test]
fn a_journal_record_carries_the_reading_of_its_serialized_order() {
    // The same reorder through the journal's record filter: the withheld label moves after
    // "Z", so the record ends inside the run and the next record's continuation is withheld.
    for (last, held) in [("", true), ("ordinary terminal text", false)] {
        let mut filter = support_wire::filter::MessageFilter::new();
        let mut first = journal_record(last, &[(&KEY[..27], &KEY[27..]), ("Z", "prose")], None);
        filter.filter_record(&mut first).unwrap();
        let shown = serde_json::to_string(&first).unwrap();
        assert!(!shown.contains("123453"), "{shown}");
        let mut next = journal_record("", &[], Some("-333333 done"));
        filter.filter_record(&mut next).unwrap();
        let next = next.error.unwrap();
        assert_eq!(!next.contains("333333"), held, "{last:?}: {next}");
    }
}

#[test]
fn a_journal_record_reads_a_withheld_field_by_its_source_shape() {
    // The error's key was withheld when it was made; its source shape still continues the run
    // into the outcome. One leaf shared by two fields gets the reading of each place: the
    // progress phase follows " done", so it starts no run.
    use support_wire::action::Progress;
    let shared = Filtered::new("-333333-444444-555555-666666-777777-888888-999999 done");
    let mut record = journal_record("", &[], Some(&format!("A: {KEY}")));
    record.outcome = Some(shared.clone());
    record.progress = Some(Progress {
        phase: Some(shared.clone()),
        done: 0,
        total: None,
        item: None,
    });
    support_wire::filter::MessageFilter::new()
        .filter_record(&mut record)
        .unwrap();
    let outcome = record.outcome.unwrap();
    assert!(!outcome.contains("333333"), "outcome: {outcome}");
    assert_eq!(record.progress.unwrap().phase.unwrap(), shared);
    // The filtered record still continues its run into the next frame.
    let mut writer = OutboundFilter::new();
    let mut again = journal_record("", &[], Some(&format!("A: {KEY}")));
    support_wire::filter::MessageFilter::new()
        .filter_record(&mut again)
        .unwrap();
    let first = writer
        .encode(&AppToRelay::JournalEntries(
            support_wire::messages::JournalEntries {
                from: 1,
                entries: vec![support_wire::action::JournalEntry {
                    index: 1,
                    at_ms: 1,
                    record: again,
                }],
            },
        ))
        .unwrap();
    assert!(!first.contains("123453"));
    let tail = sent(&mut writer, "-333333 done");
    assert!(!tail.contains("333333"), "continuation escaped: {tail}");
}

#[test]
fn generated_valid_key_fragments_compose_like_the_whole_at_every_cut() {
    for seed in 0..16 {
        let key = (0..8)
            .map(|group| format!("{:06}", ((seed * 101 + group * 13) % 65_536) * 11))
            .collect::<Vec<_>>()
            .join("-");
        let colored = key.replace('-', "\x1b[31m-\x1b[0m");
        for text in [
            format!("prefix {key} suffix"),
            format!("prefix {colored} suffix"),
        ] {
            let expected = Filtered::new(&text);
            for cut in 0..=text.len() {
                if !text.is_char_boundary(cut) {
                    continue;
                }
                let first = Filtered::new(&text[..cut]);
                let second = Filtered::new(&text[cut..]);
                assert_eq!(
                    Filtered::join([&first, &second], ""),
                    expected,
                    "seed {seed}, cut {cut}"
                );
            }
        }
    }
}

#[test]
fn a_cut_field_keeps_the_source_reading_of_a_withheld_run() {
    // The first three groups stand alone; the cut field opens with a whole key, withheld
    // alone. Read joined, they are one eleven-group run, withheld whole, cut or not.
    use support_wire::action::*;
    use support_wire::ids::ActionId;
    use support_wire::messages::JournalEntries;
    let error = format!(
        "-456786-567897-678997-111111-222222-333333-444444-555555 {}",
        "x".repeat(200)
    );
    for (name, error) in [
        ("whole", Filtered::new(&error)),
        ("cut", Filtered::cut(&error, 100)),
    ] {
        let body = AppToRelay::JournalEntries(JournalEntries {
            from: 1,
            entries: vec![JournalEntry {
                index: 1,
                at_ms: 1,
                record: ActionRecord {
                    action_id: ActionId([1; 16]),
                    exec_id: None,
                    actor: Actor::App,
                    kind: ActionKind::Session,
                    command: "123453-234564-345675".into(),
                    args: Default::default(),
                    started_ms: None,
                    ended_ms: None,
                    state: ActionState::Done,
                    outcome: None,
                    error: Some(error),
                    progress: None,
                },
            }],
        });
        let frame = OutboundFilter::new().encode(&body).unwrap();
        assert!(
            !frame.contains("123453"),
            "{name}: run head escaped: {}",
            &*frame
        );
    }
}
