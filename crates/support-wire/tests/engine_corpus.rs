use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use support_wire::recovery::{RecoveryCommand, RecoveryRequest, RecoveryStatus, RecoveryWatch};

fn round_trip<T: DeserializeOwned + Serialize>(name: &str) -> T {
    let path = format!(
        "{}/tests/engine_corpus/v1.0/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let input: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let typed: T = serde_json::from_value(input.clone()).unwrap();
    assert_eq!(serde_json::to_value(&typed).unwrap(), input, "{name}");
    typed
}

#[test]
fn recovery_channel_corpus_round_trips() {
    let commands = round_trip::<Vec<RecoveryRequest>>("commands");
    assert_eq!(
        commands
            .iter()
            .map(|request| request.verb)
            .collect::<Vec<_>>(),
        RecoveryCommand::ALL
    );
    let status = round_trip::<RecoveryStatus>("status");
    let watch = round_trip::<Vec<RecoveryWatch>>("watch");
    assert_eq!(watch.len(), 2);
    assert!(watch.iter().all(|frame| frame.status == status));
}

#[test]
fn serialized_engine_types_withhold_a_live_key() {
    use support_wire::key::RecoveryKey;
    use support_wire::recovery::*;

    let key =
        RecoveryKey::parse("123453-234564-345675-456786-567897-678997-111111-222222").unwrap();
    key.with_dashed(|text| {
        fn check(value: &impl Serialize, dashed: &str, digits: &[u8]) {
            let json = serde_json::to_vec(value).unwrap();
            assert!(!json
                .windows(dashed.len())
                .any(|part| part == dashed.as_bytes()));
            assert!(!json.windows(digits.len()).any(|part| part == digits));
            assert!(json
                .windows(b"[recovery key withheld]".len())
                .any(|part| part == b"[recovery key withheld]"));
        }
        let digits = key.digits();
        let contiguous = std::str::from_utf8(digits).unwrap();
        let source = RecoverySource {
            serial: Some(text.into()),
            image_path: Some(contiguous.into()),
            ..Default::default()
        };
        let cycle = PortCycleProgress {
            unavailable_reason: Some(text.into()),
            result: Some(contiguous.into()),
            abandoned_calls: vec![text.into()],
            ..Default::default()
        };
        let progress = RecoveryProgress {
            phase: Some(text.into()),
            pause_reasons: vec![contiguous.into()],
            destination_folder: Some(text.into()),
            events_log: Some(contiguous.into()),
            recent_commands: vec![text.into()],
            port_cycle: Some(cycle.clone()),
            ..Default::default()
        };
        let window = RecoveryWindow {
            id: 1,
            kind: text.into(),
            commandable: true,
            source: source.clone(),
            progress: progress.clone(),
        };
        let id = RecoveryRequestId::Text(contiguous.into());
        let request = RecoveryRequest {
            v: 1,
            id: id.clone(),
            verb: RecoveryCommand::Start,
            window: Some(1),
            to: Some(text.into()),
        };
        check(&id, text, digits);
        check(&request, text, digits);
        check(&source, text, digits);
        check(&cycle, text, digits);
        check(&progress, text, digits);
        check(&window, text, digits);
        let status = RecoveryStatus {
            windows: vec![window],
        };
        check(&status, text, digits);
        check(
            &RecoveryWatch {
                v: 1,
                id,
                result: RecoveryWatchResult::Done,
                event: RecoveryWatchEvent::Status,
                status,
            },
            text,
            digits,
        );
        // Scalar enums have no data fields that could contain a key.
        let scalar_values = [
            serde_json::to_vec(&RecoveryCommand::ALL).unwrap(),
            serde_json::to_vec(&RecoveryRunState::Running).unwrap(),
            serde_json::to_vec(&PortCycleRequestState::Pending).unwrap(),
            serde_json::to_vec(&RecoveryWatchResult::Done).unwrap(),
            serde_json::to_vec(&RecoveryWatchEvent::Heartbeat).unwrap(),
        ];
        for json in scalar_values {
            assert!(!json.windows(text.len()).any(|part| part == text.as_bytes()));
            assert!(!json.windows(digits.len()).any(|part| part == digits));
        }
    });
}
