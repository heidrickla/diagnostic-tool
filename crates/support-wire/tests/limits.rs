//! The frame limits (`limits::frame`), each checked at the one boundary: a frame over one is
//! refused by `decode` on receipt, and the same body by `encode` before it is sent, both
//! with 1009. The guard reads the limits from `limits.rs`, so a limit added there without a
//! case here fails.
use std::collections::BTreeSet;
use std::path::Path;

use serde_json::Value;
use support_wire::envelope::{decode, encode, Body, Frame, WireError};
use support_wire::filter::{OutboundFilter, WITHHELD};
use support_wire::limits;
use support_wire::messages::{AppToRelay, OperatorToRelay, RelayToApp, RelayToOperator};

fn frame(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!(
            "tests/corpus/v{}.{}",
            support_wire::envelope::WIRE_VERSION.major,
            support_wire::envelope::WIRE_VERSION.minor
        ))
        .join(format!("{name}.json"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn text(bytes: usize) -> Value {
    Value::String("x".repeat(bytes))
}

/// One case: the limit's name and value, the corpus frame it grows, and how.
struct Case {
    limit: &'static str,
    cap: usize,
    file: &'static str,
    grow: fn(&mut Value),
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            limit: "MESSAGE_MAX",
            cap: limits::MESSAGE_MAX,
            file: "relay_to_operator.state",
            grow: |v| v["body"]["connections"][0]["notes"] = text(300 * 1024),
        },
        Case {
            limit: "CATCHUP_PAGE_MAX",
            cap: limits::CATCHUP_PAGE_MAX,
            file: "app_to_relay.journal_entries",
            grow: |v| v["body"]["entries"][0]["record"]["command"] = text(130 * 1024),
        },
        Case {
            limit: "CATCHUP_PAGE_MAX",
            cap: limits::CATCHUP_PAGE_MAX,
            file: "relay_to_operator.catchup_page",
            grow: |v| v["body"]["entries"][1]["row"]["command"] = text(130 * 1024),
        },
        Case {
            limit: "VIEW_SNAPSHOT_MAX",
            cap: limits::VIEW_SNAPSHOT_MAX,
            file: "app_to_relay.view_snapshot",
            grow: |v| v["body"]["view"]["subtitle"] = text(70 * 1024),
        },
        Case {
            limit: "SCRIPT_RUN_MAX",
            cap: limits::SCRIPT_RUN_MAX,
            file: "operator_to_relay.script_run",
            // 40 KiB of text escapes to 240 KiB.
            grow: |v| v["body"]["params"]["Verbose"] = Value::String("\u{1}".repeat(40 * 1024)),
        },
        Case {
            limit: "CONSOLE_OUTPUT_FRAME",
            cap: limits::CONSOLE_OUTPUT_FRAME,
            file: "app_to_relay.console_output",
            grow: |v| v["body"]["data"] = text(17 * 1024),
        },
        Case {
            limit: "CONSOLE_OUTPUT_FRAME",
            cap: limits::CONSOLE_OUTPUT_FRAME,
            file: "relay_to_operator.console_output",
            grow: |v| v["body"]["data"] = text(17 * 1024),
        },
        Case {
            limit: "CONSOLE_INPUT_FRAME",
            cap: limits::CONSOLE_INPUT_FRAME,
            file: "operator_to_relay.console_input",
            grow: |v| v["body"]["data"] = text(17 * 1024),
        },
        Case {
            limit: "CONSOLE_INPUT_FRAME",
            cap: limits::CONSOLE_INPUT_FRAME,
            file: "relay_to_app.console_input",
            grow: |v| v["body"]["data"] = text(17 * 1024),
        },
        Case {
            limit: "SCRIPT_TEXT_MAX",
            cap: limits::SCRIPT_TEXT_MAX,
            file: "relay_to_app.script_run",
            grow: |v| v["body"]["body"] = text(65 * 1024),
        },
        Case {
            limit: "SCRIPT_TEXT_MAX",
            cap: limits::SCRIPT_TEXT_MAX,
            file: "operator_to_relay.request",
            grow: |v| v["body"]["script"]["body"] = text(65 * 1024),
        },
        Case {
            limit: "ACTION_ERROR_MAX",
            cap: limits::ACTION_ERROR_MAX,
            file: "app_to_relay.journal_entries",
            grow: |v| v["body"]["entries"][0]["record"]["error"] = text(3 * 1024),
        },
        Case {
            limit: "ACTION_ERROR_MAX",
            cap: limits::ACTION_ERROR_MAX,
            file: "relay_to_operator.action",
            grow: |v| v["body"]["entry"]["row"]["error"] = text(3 * 1024),
        },
        Case {
            limit: "TOOLKIT_RESULT_MAX",
            cap: limits::TOOLKIT_RESULT_MAX,
            file: "relay_to_operator.action",
            grow: |v| v["body"]["entry"]["row"]["outcome"] = text(5 * 1024),
        },
        Case {
            limit: "TOOLKIT_RESULT_MAX",
            cap: limits::TOOLKIT_RESULT_MAX,
            file: "relay_to_operator.catchup_page",
            grow: |v| v["body"]["entries"][1]["row"]["outcome"] = text(5 * 1024),
        },
    ]
}

/// The limit's cap from a refusal, and its close code.
fn refused(result: Result<(), WireError>) -> Option<(usize, u16)> {
    match result {
        Err(error @ WireError::TooLarge { cap, .. }) => Some((cap, error.close_code())),
        _ => None,
    }
}

/// Decodes `text` as `B`, and encodes the body it holds, read past the decoder.
fn both<B: Body>(
    text: &str,
    body: Value,
    encode: impl FnOnce(&B) -> Result<Frame, WireError>,
) -> (Result<(), WireError>, Result<(), WireError>) {
    let received = decode::<B>(B::LINK, text).map(drop);
    let sent = serde_json::from_value::<B>(body)
        .map_err(|error| panic!("the grown body does not read: {error}"))
        .and_then(|body| encode(&body).map(drop));
    (received, sent)
}

/// The names `limits.rs` declares in `pub mod frame`.
fn frame_limits() -> BTreeSet<String> {
    let source = include_str!("../src/limits.rs");
    let start = source
        .find("pub mod frame {")
        .expect("limits.rs has a frame module");
    let block = &source[start..];
    let block = &block[..block.find("\n}\n").expect("the frame module ends")];
    block
        .lines()
        .filter_map(|line| line.trim().strip_prefix("pub const "))
        .map(|rest| rest.split(':').next().unwrap().trim().to_string())
        .collect()
}

/// The guard: every frame limit has a case, and each case is refused on receipt and on send.
#[test]
fn every_frame_limit_is_checked_by_decode_and_encode() {
    let declared = frame_limits();
    assert!(declared.len() >= 9, "{declared:?}");
    let covered: BTreeSet<String> = cases().iter().map(|c| c.limit.to_string()).collect();
    assert_eq!(
        declared, covered,
        "frame limits without a case, or cases without a limit"
    );
    for case in cases() {
        let mut value = frame(case.file);
        let as_sent = decodes_as_it_is(case.file, &value);
        assert!(as_sent, "{}: the corpus frame itself is refused", case.file);
        (case.grow)(&mut value);
        let text = value.to_string();
        let body = value["body"].clone();
        let (received, sent) = match case.file.split('.').next().unwrap() {
            "app_to_relay" => both(&text, body, |body| OutboundFilter::new().encode(body)),
            "relay_to_app" => both(&text, body, encode::<RelayToApp>),
            "operator_to_relay" => both(&text, body, encode::<OperatorToRelay>),
            "relay_to_operator" => both(&text, body, encode::<RelayToOperator>),
            other => panic!("{other}"),
        };
        let expected = Some((case.cap, 1009));
        assert_eq!(
            refused(received),
            expected,
            "{} {}: decode",
            case.limit,
            case.file
        );
        assert_eq!(
            refused(sent),
            expected,
            "{} {}: encode",
            case.limit,
            case.file
        );
    }
}

fn split_error(left_len: usize, padding: usize) -> Value {
    const DIGITS: &str = "123453234564345675456786567897678997111111222222";
    let (left, right) = DIGITS.split_at(left_len);
    let mut value = frame("app_to_relay.journal_entries");
    let record = &mut value["body"]["entries"][0]["record"];
    record["command"] = Value::String(format!("!{left}"));
    record["error"] = Value::String(format!("{right}{}", "x".repeat(padding)));
    value
}

#[test]
fn filtered_send_and_receive_measure_the_same_error_bytes() {
    let padding = limits::ACTION_ERROR_MAX - 1;
    let mut value = split_error(47, padding);
    let body: AppToRelay = serde_json::from_value(value["body"].clone()).unwrap();
    decode::<AppToRelay>(AppToRelay::LINK, &value.to_string()).unwrap();

    let expected = WireError::TooLarge {
        what: "action error",
        bytes: padding + WITHHELD.len(),
        cap: limits::ACTION_ERROR_MAX,
    };
    let record = &mut value["body"]["entries"][0]["record"];
    record["error"] = Value::String(format!("{WITHHELD}{}", "x".repeat(padding)));
    assert_eq!(
        decode::<AppToRelay>(AppToRelay::LINK, &value.to_string()).map(drop),
        Err(expected)
    );
    let mut filter = OutboundFilter::new();
    let state = |reason: &str| {
        let mut value = frame("app_to_relay.exec_state");
        value["body"]["answers"] = serde_json::json!([{
            "exec_id": "22222222222222222222222222222222",
            "state": "failed",
            "reason": reason,
        }]);
        serde_json::from_value::<AppToRelay>(value["body"].take()).unwrap()
    };
    filter
        .encode(&state("12345323456434567545678656789767899711111122222"))
        .unwrap();
    assert_eq!(filter.encode(&body).map(drop), Err(expected));
    assert!(filter.encode(&state("2")).unwrap().contains(WITHHELD));
}

#[test]
fn filtered_send_accepts_an_error_that_shrinks_to_the_cap() {
    let value = split_error(1, limits::ACTION_ERROR_MAX - WITHHELD.len());
    let body: AppToRelay = serde_json::from_value(value["body"].clone()).unwrap();
    assert_eq!(
        refused(decode::<AppToRelay>(AppToRelay::LINK, &value.to_string()).map(drop)),
        Some((limits::ACTION_ERROR_MAX, 1009))
    );
    let frame = OutboundFilter::new().encode(&body).unwrap();
    let received = decode::<AppToRelay>(AppToRelay::LINK, &frame).unwrap();
    let AppToRelay::JournalEntries(page) = received.body else {
        panic!("not a journal page");
    };
    let error = page.entries[0].record.error.as_deref().unwrap();
    assert_eq!(error.len(), limits::ACTION_ERROR_MAX);
    assert!(error.starts_with(WITHHELD));
}

/// Whether the corpus frame `file` decodes as it is.
fn decodes_as_it_is(file: &str, value: &Value) -> bool {
    let text = value.to_string();
    match file.split('.').next().unwrap() {
        "app_to_relay" => decode::<AppToRelay>(AppToRelay::LINK, &text).is_ok(),
        "relay_to_app" => decode::<RelayToApp>(RelayToApp::LINK, &text).is_ok(),
        "operator_to_relay" => decode::<OperatorToRelay>(OperatorToRelay::LINK, &text).is_ok(),
        "relay_to_operator" => decode::<RelayToOperator>(RelayToOperator::LINK, &text).is_ok(),
        _ => false,
    }
}
