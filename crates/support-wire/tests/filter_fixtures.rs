//! The recovery key filter's fixtures (technician dashboard design, "BitLocker keys"): keys in
//! both forms with every separator, keys printed over two lines (LF and CRLF, with and without
//! a hyphen ending the first line and VT sequences around the break), numbered prose next
//! to wrapped keys, console output split
//! at every byte position into two and three chunks, keys inside VT sequences, keys across
//! the string fields of one message and across two messages, and numeric columns and long
//! digit tokens on both sides of the filtering boundary.
//!
//! The filter has no clock: a delay between chunks reaches it only as a chunk boundary, so
//! splitting at every position covers the delays; the app's own test (with `Start-Sleep`
//! between the halves) covers the timing.
//!
//! Every path reads text the same two ways (as shown, escape sequences removed; and as raw
//! bytes): the stream, one text, the fields of a message, text cut to a limit, an action's
//! error, a text read from the wire. Each fixture with escape sequences runs on every path.
use support_wire::action::{ActionKind, ActionRecord, ActionState, Actor};
use support_wire::console::ConsoleOutput;
use support_wire::envelope::decode;
use support_wire::exec::{ExecAnswer, ExecState};
use support_wire::filter::{
    contains_key, cut_withheld, withhold, MessageFilter, OutboundFilter, StreamFilter, CARRY_CHARS,
    HOLD_MAX, STRING_MAX, WITHHELD,
};
use support_wire::ids::{ActionId, ExecId};
use support_wire::key::find_separated_keys;
use support_wire::messages::{AppToRelay, ExecStates, Link, OperatorToRelay};
use support_wire::text::{Filtered, FilteredJson, FilteredMap, StreamText};

const KEY: &str = "123453-234564-345675-456786-567897-678997-111111-222222";
const DIGITS: &str = "123453234564345675456786567897678997111111222222";
const SEPARATORS: &[&str] = &[
    "-", " ", "\u{a0}", "\u{2010}", "\u{2011}", "\u{2012}", "\u{2013}", "\u{2212}",
];

fn keys() -> Vec<String> {
    let mut keys: Vec<String> = SEPARATORS.iter().map(|s| KEY.replace('-', s)).collect();
    keys.push(DIGITS.into());
    keys
}

/// Texts that hold no key and must pass every filter unchanged.
fn near_misses() -> Vec<String> {
    let groups: Vec<&str> = KEY.split('-').collect();
    vec![
        format!("{KEY}1"),
        groups[..7].join("-"),
        KEY.replace("222222", "222223"),
        KEY.replace("111111", "1111111"),
        KEY.replacen('-', "--", 1),
        KEY.replace('-', "."),
        format!("{DIGITS}1"),
        format!("1{DIGITS}"),
        DIGITS[..47].to_string(),
        DIGITS.replace("222222", "222223"),
        column(&groups, "\r\n", Some(7)),
        column(&groups[..7], "\r\n", None),
        "PS C:\\> manage-bde -status C: 2026-11-07 08:30:12 1048576 bytes".into(),
    ]
}

/// One group to a line: a column of numbers, the group at `bad` made one that is not a
/// multiple of 11.
fn column(groups: &[&str], line_break: &str, bad: Option<usize>) -> String {
    let lines: Vec<String> = groups
        .iter()
        .enumerate()
        .map(|(at, group)| {
            if bad == Some(at) {
                "222223".to_string()
            } else {
                group.to_string()
            }
        })
        .collect();
    lines.join(line_break)
}

/// How a key may be broken over two lines, and the escape sequences that stay after the mark.
const BREAKS: &[(&str, &str)] = &[
    ("\n", ""),
    ("\r\n", ""),
    ("\x1b[0m\r\n\x1b[32m", "\x1b[0m\x1b[32m"),
    ("\x1b[K\r\n", "\x1b[K"),
];

/// The key with a line break after its first `groups` groups, the first line ending in a
/// hyphen when `hyphen` says so (as a half printed by `Write-Output` may).
fn broken(groups: usize, line_break: &str, hyphen: bool) -> String {
    let all: Vec<&str> = KEY.split('-').collect();
    let hyphen = if hyphen { "-" } else { "" };
    format!(
        "{}{hyphen}{line_break}{}",
        all[..groups].join("-"),
        all[groups..].join("-")
    )
}

/// Console output whose text is `text` whole, as the stream filter releases it.
fn piece(text: &str) -> StreamText {
    let mut filter = StreamFilter::new();
    let first = filter.push(text.as_bytes());
    StreamText::joined([&first, &filter.finish()])
}

/// Whether `text` holds no key in either reading, nor any of the key's six-digit groups
/// written out as they were.
fn clean(text: &str) -> bool {
    !contains_key(text) && !KEY.split('-').any(|group| text.contains(group))
}

/// `text` through every path that is not a stream, each as its own whole text: `withhold`,
/// `Filtered`, a message's field, text cut to a limit, an action's error, a field read from
/// the wire, and a report filtered as a whole.
fn every_path(text: &str) -> Vec<(&'static str, String)> {
    let mut field = text.to_string();
    MessageFilter::new().filter_strings(&mut [&mut field]);
    let mut record = ActionRecord {
        action_id: ActionId([1; 16]),
        exec_id: None,
        actor: Actor::Operator,
        kind: ActionKind::Console,
        command: "console.line".into(),
        args: Default::default(),
        started_ms: None,
        ended_ms: None,
        state: ActionState::Failed,
        outcome: None,
        error: None,
        progress: None,
    };
    record.set_error(text);
    let read: Filtered = serde_json::from_value(serde_json::Value::String(text.into())).unwrap();
    let report = format!("Actions\n  console.line failed: {text}\n");
    vec![
        ("withhold", withhold(text)),
        ("Filtered", Filtered::new(text).to_string()),
        ("message field", field),
        ("cut", cut_withheld(text, text.len() + 64)),
        ("action error", record.error.unwrap().to_string()),
        ("read from the wire", read.to_string()),
        ("report", withhold(&report)),
    ]
}

/// The stream filter's whole output for `text` pushed in the pieces `cuts` makes.
fn streamed(text: &[u8], cuts: &[usize]) -> String {
    let mut filter = StreamFilter::new();
    let mut out = String::new();
    let mut at = 0;
    for &cut in cuts {
        out.push_str(&filter.push(&text[at..cut]));
        at = cut;
    }
    out.push_str(&filter.push(&text[at..]));
    out.push_str(&filter.finish());
    out
}

#[test]
fn a_whole_key_in_either_form_is_withheld_with_every_separator() {
    for key in keys() {
        let text = format!("Numerical Password:\r\n    Password:\r\n      {key}\r\n");
        let expected = format!("Numerical Password:\r\n    Password:\r\n      {WITHHELD}\r\n");
        assert_eq!(withhold(&text), expected, "{key:?}");
        assert!(contains_key(&text));
        assert_eq!(streamed(text.as_bytes(), &[]), expected, "{key:?}");
    }
}

#[test]
fn a_key_split_at_every_byte_into_two_and_three_chunks_is_withheld() {
    for key in keys() {
        let text = format!("before {key} after");
        let expected = format!("before {WITHHELD} after");
        let b = text.as_bytes();
        for first in 0..=b.len() {
            assert_eq!(streamed(b, &[first]), expected, "{key:?} cut at {first}");
        }
        // Three chunks: every pair of cuts inside and around the key.
        let start = "before ".len();
        let end = start + key.len();
        for first in start.saturating_sub(2)..=end {
            for second in first..=(end + 2).min(b.len()) {
                assert_eq!(
                    streamed(b, &[first, second]),
                    expected,
                    "{key:?} cut at {first} and {second}"
                );
            }
        }
    }
}

#[test]
fn near_misses_pass_unchanged_at_every_split() {
    for text in near_misses() {
        assert_eq!(withhold(&text), text);
        assert!(!contains_key(&text), "{text}");
        let line = format!("> {text} <");
        let b = line.as_bytes();
        for first in 0..=b.len() {
            assert_eq!(streamed(b, &[first]), line, "cut at {first}");
        }
    }
}

#[test]
fn a_key_inside_vt_sequences_is_withheld_and_the_sequences_kept() {
    let groups: Vec<&str> = KEY.split('-').collect();
    let mut text = String::from("\x1b[2J\x1b[32m");
    let mut kept = String::new();
    for (index, group) in groups.iter().enumerate() {
        if index > 0 {
            text.push('-');
        }
        let (a, b) = group.split_at(3);
        text.push_str(a);
        let colour = format!("\x1b[3{}m", index % 8);
        text.push_str(&colour);
        kept.push_str(&colour);
        text.push_str(b);
    }
    text.push_str("\x1b]0;title\x07\x1b[0m done");
    let expected = format!("\x1b[2J\x1b[32m{WITHHELD}{kept}\x1b]0;title\x07\x1b[0m done");
    assert_eq!(streamed(text.as_bytes(), &[]), expected);
    let b = text.as_bytes();
    for first in 0..=b.len() {
        assert_eq!(streamed(b, &[first]), expected, "cut at {first}");
    }
    // Read as raw bytes, the digits around each sequence are short groups: only the reading
    // as shown finds this key, and every path reads it so.
    assert!(contains_key(&text));
    for (path, out) in every_path(&text) {
        assert!(clean(&out), "{path}: {out:?}");
        assert!(out.contains(WITHHELD), "{path}: {out:?}");
    }
}

#[test]
fn a_key_in_an_escape_sequences_own_text_is_withheld_on_every_path() {
    // A window title, a hyperlink and a DCS string: shown, they are nothing; as bytes, keys.
    for (open, close) in [
        ("\x1b]0;", "\x07"),
        ("\x1b]8;;https://x/", "\x1b\\"),
        ("\x1bP", "\x1b\\"),
        ("\x1b[", "m"),
    ] {
        for key in [KEY.to_string(), DIGITS.to_string()] {
            let text = format!("ok {open}{key}{close} done");
            assert!(contains_key(&text), "{text:?}");
            for (path, out) in every_path(&text) {
                assert!(clean(&out), "{path}: {out:?}");
                assert!(out.contains(" done"), "{path}: {out:?}");
            }
            let b = text.as_bytes();
            for first in 0..=b.len() {
                let out = streamed(b, &[first]);
                assert!(clean(&out), "cut at {first}: {out:?}");
            }
        }
    }
}

#[test]
fn a_key_split_by_escapes_across_fields_and_messages_is_withheld() {
    let coloured = |text: &str| text.replace('-', "-\x1b[1m");
    let (left, right) = KEY.split_at(27);
    // Two fields of one message.
    let mut a = coloured(left);
    let mut b = coloured(right);
    let mut filter = MessageFilter::new();
    assert!(filter.filter_strings(&mut [&mut a, &mut b]));
    assert!(clean(&format!("{a}{b}")), "{a:?} {b:?}");
    // Two messages: the second part is withheld.
    let mut filter = MessageFilter::new();
    let mut first = format!("printed {}", coloured(left));
    filter.filter_strings(&mut [&mut first]);
    let mut second = format!("{} and on", coloured(right));
    assert!(filter.filter_strings(&mut [&mut second]));
    assert!(second.starts_with(WITHHELD), "{second:?}");
}

#[test]
fn a_candidate_flooded_with_escape_sequences_is_withheld_not_released() {
    let groups: Vec<&str> = KEY.split('-').collect();
    // One valid group and its separator, then more than the hold limit of colour codes, then
    // the other seven groups: shown, the eight groups are one key.
    let flood = "\x1b[31m\x1b[0m".repeat(HOLD_MAX / 9 + 1);
    let rest = groups[1..].join("-");
    let text = format!("PS> {}-{flood}{rest} done", groups[0]);
    for chunk in [7, 64, 4096, text.len()] {
        let mut filter = StreamFilter::new();
        let mut out = String::new();
        for part in text.as_bytes().chunks(chunk) {
            out.push_str(&filter.push(part));
        }
        out.push_str(&filter.finish());
        assert!(!contains_key(&out), "chunks of {chunk}");
        assert!(
            !out.contains(groups[0]),
            "chunks of {chunk}: the first group left"
        );
        assert!(out.contains(WITHHELD), "chunks of {chunk}");
        assert!(out.ends_with(" done"), "chunks of {chunk}");
        // In small chunks the limit is reached first: the first group at least is withheld
        // there. In large ones the key is complete first and withheld as a key.
        let limit = filter.withheld_at_limit();
        assert!(
            if chunk <= 64 { limit >= 7 } else { limit == 0 },
            "chunks of {chunk}: {limit}"
        );
    }
    // An escape sequence left open past its own limit is read as text, not held for ever,
    // and the candidate before it is withheld: a terminal may still read it as one sequence.
    let mut filter = StreamFilter::new();
    let open = format!("123453-\x1b]0;{}", "x".repeat(HOLD_MAX));
    let out = filter.push(open.as_bytes());
    assert!(
        out.starts_with(&format!("{WITHHELD}\x1b]0;x")),
        "{:?}",
        &out[..40]
    );
    assert!(!out.contains("123453"));
    assert_eq!(filter.held_chars(), 0);
}

#[test]
fn a_stream_run_survives_the_hold_limit_at_every_byte_split() {
    let flood = "\x1b[m".repeat(HOLD_MAX / 3 + 1);
    let (first, rest) = KEY.split_at(4);
    let text = format!("{first}{flood}{rest} done");
    for cut in (0..=text.len()).rev() {
        let out = streamed(text.as_bytes(), &[cut]);
        assert!(
            !out.bytes().any(|byte| byte.is_ascii_digit()),
            "a digit of the run escaped the stream hold limit at byte {cut}"
        );
        assert!(
            out.contains(WITHHELD) && out.ends_with("done"),
            "the stream lost the marker or following text at byte {cut}"
        );
    }
}

#[test]
fn a_message_run_survives_the_carry_limit_across_later_messages() {
    let flood = "\x1b[m".repeat(STRING_MAX / 3 + 1);
    let (first, rest) = KEY.split_at(4);
    for cut in 0..=rest.len() {
        let mut filter = MessageFilter::new();
        let mut candidate = format!("printed {first}{flood}");
        assert!(filter.filter_strings(&mut [&mut candidate]));
        assert_eq!(filter.carried_chars(), 0);

        let (left, right) = rest.split_at(cut);
        for mut part in [left.to_owned(), format!("{right} done")] {
            filter.filter_strings(&mut [&mut part]);
            assert!(
                !part.bytes().any(|byte| byte.is_ascii_digit()),
                "a digit of the run escaped the message carry limit at byte {cut}"
            );
        }
    }
}

#[test]
fn an_innocent_long_digit_stream_passes_both_storage_limits() {
    let long = "7".repeat(HOLD_MAX + 1);
    let flooded = format!("123450{}{long}", "\x1b[m".repeat(HOLD_MAX / 3 + 1));
    for (text, chunk) in [(&long, 31), (&flooded, flooded.len() - long.len())] {
        let mut stream = StreamFilter::new();
        let mut out = String::new();
        for part in text.as_bytes().chunks(chunk) {
            out.push_str(&stream.push(part));
            assert!(stream.held_chars() <= CARRY_CHARS);
        }
        out.push_str(&stream.finish());
        assert!(
            out == *text,
            "the stream withheld an innocent overlong token"
        );
        assert_eq!(stream.withheld_at_limit(), 0);

        let mut messages = MessageFilter::new();
        let (prefix, rest) = text.split_at(chunk);
        for part in [prefix, rest] {
            let mut field = part.to_owned();
            assert!(
                !messages.filter_strings(&mut [&mut field]) && field == part,
                "the message withheld an innocent overlong token"
            );
            assert!(messages.carried_chars() <= CARRY_CHARS);
        }
    }
}

#[test]
fn overflow_keeps_split_terminal_sequences_and_the_current_token_position() {
    for text in [KEY, DIGITS] {
        let flood = "\x1b[m".repeat(HOLD_MAX / 3 + 1);
        let first = format!("{}{flood}\x1b[", &text[..4]);
        let second = format!("31m{}\x1b[", &text[4..13]);
        let third = format!("32m{}\x1b[33m{}!123450 done", &text[13..15], &text[15..]);
        let mut stream = StreamFilter::new();
        assert_eq!(stream.push(first.as_bytes()), WITHHELD);
        assert!(
            stream.push(second.as_bytes()).is_empty(),
            "the stream released bytes from an interleaved sequence or its token"
        );
        assert_eq!(
            stream.push(third.as_bytes()),
            "!123450 done",
            "the stream released bytes from an interleaved sequence or its token"
        );
        assert!(stream.finish().is_empty());

        // A message keeps the complete sequences after the mark, as for any withheld text
        // whose sequences hold no key; the stream above dropped them at its hold limit.
        let mut messages = MessageFilter::new();
        for (mut part, suffix) in [
            (first, flood.as_str()),
            (second, ""),
            (third, "!123450 done"),
        ] {
            assert!(messages.filter_strings(&mut [&mut part]));
            assert_eq!(
                part,
                format!("{WITHHELD}{suffix}"),
                "a message released bytes from an interleaved sequence or its token"
            );
        }
    }
}

#[test]
fn a_message_withholds_partial_groups_after_recognizing_the_run() {
    let mut filter = MessageFilter::new();
    for (mut part, suffix) in [
        (format!("{KEY}-\r"), ""),
        ("\n123".to_owned(), ""),
        ("453-234564!123450 done".to_owned(), "!123450 done"),
    ] {
        filter.filter_strings(&mut [&mut part]);
        assert_eq!(
            part,
            format!("{WITHHELD}{suffix}"),
            "a message exposed a partial continuation of a recognized run"
        );
    }
}

/// Control text that adds no visible characters, longer than the carry: OSC titles and
/// hyperlinks, a DCS string, a run of colour codes, and one CSI with many parameters.
fn long_runs() -> Vec<(&'static str, String)> {
    vec![
        ("OSC BEL", format!("\x1b]0;{}\x07", "t".repeat(200))),
        (
            "OSC ST",
            format!("\x1b]8;;https://{}\x1b\\", "a".repeat(200)),
        ),
        ("DCS", format!("\x1bP1$r{}\x1b\\", "q".repeat(200))),
        ("CSI run", "\x1b[38;5;196m\x1b[0m".repeat(12)),
        ("long CSI", format!("\x1b[{}m", "1;".repeat(100))),
    ]
}

/// The key with `run` after the separator that follows group `after`.
fn key_with_run(run: &str, after: usize) -> String {
    let groups: Vec<&str> = KEY.split('-').collect();
    let (left, right) = groups.split_at(after + 1);
    format!("{}-{run}{}", left.join("-"), right.join("-"))
}

#[test]
fn long_control_text_between_groups_does_not_release_a_key_in_one_text() {
    for (name, run) in long_runs() {
        for after in 0..7 {
            let text = format!("PS> {} done", key_with_run(&run, after));
            assert!(contains_key(&text), "{name} after {after}: not a key shown");
            for (path, out) in every_path(&text) {
                assert!(clean(&out), "{name} after {after}, {path}: {out:?}");
                assert!(out.contains(WITHHELD), "{name} after {after}, {path}");
            }
            let bytes = text.as_bytes();
            for cuts in [
                vec![],
                vec![4],
                vec![12, 30],
                vec![bytes.len() / 2],
                vec![bytes.len() - 6],
            ] {
                let out = streamed(bytes, &cuts);
                assert!(
                    clean(&out),
                    "{name} after {after}, stream at {cuts:?}: {out:?}"
                );
            }
            for chunk in [1, 7, 64] {
                let cuts: Vec<usize> = (chunk..bytes.len()).step_by(chunk).collect();
                let out = streamed(bytes, &cuts);
                assert!(
                    clean(&out),
                    "{name} after {after}, chunks of {chunk}: {out:?}"
                );
            }
        }
    }
}

#[test]
fn long_control_text_between_groups_does_not_release_a_key_across_messages() {
    let groups: Vec<&str> = KEY.split('-').collect();
    let rest = groups[1..].join("-");
    for (name, run) in long_runs() {
        // The run ends the first message, or starts the second; and two fields of one message.
        for (one, two) in [
            (
                format!("printed {}-{run}", groups[0]),
                format!("{rest} and on"),
            ),
            (
                format!("printed {}-", groups[0]),
                format!("{run}{rest} and on"),
            ),
        ] {
            assert!(
                contains_key(&format!("{one}{two}")),
                "{name}: not a key shown"
            );
            let mut filter = MessageFilter::new();
            let mut first = one.clone();
            filter.filter_strings(&mut [&mut first]);
            let mut second = two.clone();
            assert!(
                filter.filter_strings(&mut [&mut second]),
                "{name}: {second:?}"
            );
            assert!(
                !contains_key(&format!("{first}{second}")),
                "{name}: {first:?} {second:?}"
            );
            assert!(!second.contains(&rest[..13]), "{name}: {second:?}");
            assert!(filter.carried_chars() <= CARRY_CHARS, "{name}");

            let mut a = one.clone();
            let mut b = two.clone();
            assert!(
                MessageFilter::new().filter_strings(&mut [&mut a, &mut b]),
                "{name}"
            );
            assert!(clean(&format!("{a}{b}")), "{name}: {a:?} {b:?}");
        }
    }
}

/// Escape sequences longer than the filter skips: an OSC ended by BEL, a DCS ended by ST
/// and a CSI with too many parameters; with `digits`, an OSC number and CSI parameters.
fn overlong_runs(digits: bool) -> [String; 3] {
    let (osc, parameter) = if digits { ("0;", "1;") } else { ("", ";") };
    [
        format!("\x1b]{osc}{}\x07", "t".repeat(STRING_MAX + 10)),
        format!("\x1bP{}\x1b\\", "q".repeat(STRING_MAX + 10)),
        format!("\x1b[{}m", parameter.repeat(400 / parameter.len())),
    ]
}

#[test]
fn control_text_past_its_limit_withholds_the_run_on_both_sides() {
    // A terminal may skip an escape sequence past the filter's bound and join the groups on
    // either side of it: the candidate before it is withheld, and so is the run after it.
    let groups: Vec<&str> = KEY.split('-').collect();
    let rest = groups[1..].join("-");
    let gone = |out: &str| {
        !contains_key(out) && !groups.iter().any(|g| out.contains(g)) && out.contains(WITHHELD)
    };
    for run in overlong_runs(true) {
        let text = format!("PS> {}-{run}{rest} done", groups[0]);
        for (path, out) in every_path(&text) {
            assert!(gone(&out), "{path}: {:?}", &out[..60]);
        }
        let bytes = text.as_bytes();
        for chunk in [7, 64, 4096, bytes.len()] {
            let cuts: Vec<usize> = (chunk..bytes.len()).step_by(chunk).collect();
            let out = streamed(bytes, &cuts);
            assert!(gone(&out), "chunks of {chunk}: {:?}", &out[..60]);
        }
        let mut filter = MessageFilter::new();
        let mut first = format!("printed {}-{run}", groups[0]);
        filter.filter_strings(&mut [&mut first]);
        let mut second = format!("{rest} and on");
        filter.filter_strings(&mut [&mut second]);
        assert!(
            gone(&format!("{first}{second}")),
            "messages: {:?}",
            &first[..40]
        );
    }
}

/// Whether `out` holds no ASCII digit beyond a leading part of `allowed`.
fn digits_within(out: &str, allowed: &str) -> bool {
    let digits: String = out.chars().filter(char::is_ascii_digit).collect();
    allowed.starts_with(&digits)
}

#[test]
fn the_run_after_an_overlong_escape_is_withheld_at_every_split() {
    let groups: Vec<&str> = KEY.split('-').collect();
    let rest = groups[1..].join("-");
    for run in overlong_runs(false) {
        let text = format!("PS> {}-{run}{rest} done", groups[0]);
        let bytes = text.as_bytes();
        for cut in 0..=bytes.len() {
            let out = streamed(bytes, &[cut]);
            assert!(
                !out.bytes().any(|b| b.is_ascii_digit()) && out.ends_with(" done"),
                "stream cut at {cut}: {:?}",
                &out[..out.len().min(60)]
            );
            if !text.is_char_boundary(cut) {
                continue;
            }
            // A message may send the first group as the residual before the sequence
            // arrives, but nothing after it.
            let mut filter = MessageFilter::new();
            let mut first = text[..cut].to_string();
            let mut second = text[cut..].to_string();
            filter.filter_strings(&mut [&mut first]);
            filter.filter_strings(&mut [&mut second]);
            assert!(
                digits_within(&first, groups[0]) && digits_within(&second, ""),
                "messages cut at {cut}: {:?} {:?}",
                &first[..first.len().min(60)],
                &second[..second.len().min(60)]
            );
        }
        // Ordinary text around an overlong sequence passes unchanged.
        let innocent = format!("PS> dir{run}{rest} done");
        assert_eq!(withhold(&innocent), innocent);
        let middle = innocent.len() / 2;
        assert_eq!(streamed(innocent.as_bytes(), &[9, middle]), innocent);
    }
}

#[test]
fn a_run_joined_only_across_message_fields_keeps_its_continuation() {
    // The fields dropped the separator between the fourth and fifth groups, so only the
    // reading that joins fields at a group boundary sees the run; its later groups follow,
    // in the same message or the next, cut at every byte.
    let first = "123453-234564-345675-456786";
    let second = "567897-678997-111111-222222-333333-444444 done";
    let recognized = "567897-678997-111111-222222".len();
    for cut in 0..=second.len() {
        let mut filter = MessageFilter::new();
        let mut a = first.to_string();
        let mut b = second[..cut].to_string();
        let mut c = second[cut..].to_string();
        filter.filter_strings(&mut [&mut a, &mut b]);
        filter.filter_strings(&mut [&mut c]);
        if cut < recognized {
            assert_eq!(
                (a.as_str(), b.as_str()),
                (first, &second[..cut]),
                "cut {cut}"
            );
        } else {
            assert!(
                digits_within(&format!("{a}{b}"), ""),
                "cut {cut}: {a:?} {b:?}"
            );
        }
        assert!(digits_within(&c, ""), "cut {cut}: {c:?}");
    }
}

/// An app frame failing an execution for `reason`.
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

/// The reason a frame made by `failed` carries on the wire.
fn sent_reason(frame: &support_wire::envelope::Frame) -> String {
    let AppToRelay::ExecState(states) = decode::<AppToRelay>(Link::Friend, frame).unwrap().body
    else {
        panic!("not an execution state");
    };
    match &states.answers[0].state {
        ExecState::Failed { reason } => reason.to_string(),
        state => panic!("{state:?}"),
    }
}

#[test]
fn the_outbound_filter_keeps_a_runs_continuation_past_the_frame_that_recognized_it() {
    // A run of ten groups is sent in three frames cut at every pair of bytes. A field that
    // recognized the key already retains its non-secret reading for the session filter.
    let text = format!("PS> {KEY}-333333-444444 done");
    let key_end = 4 + KEY.len();
    for one in 5..key_end {
        for two in one..=text.len() {
            let parts = [&text[..one], &text[one..two], &text[two..]];
            let mut writer = OutboundFilter::new();
            let mut end = 0;
            for (index, part) in parts.iter().enumerate() {
                end += part.len();
                let sent = sent_reason(&writer.encode(&failed(part)).unwrap());
                if end < key_end {
                    assert_eq!(sent, *part, "cuts {one}, {two}: frame {index}");
                } else {
                    assert!(
                        digits_within(&sent, ""),
                        "cuts {one}, {two}: frame {index} sent {sent:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_held_run_of_short_escape_sequences_past_the_string_limit_withholds_the_candidate_before_it() {
    // Each sequence is short enough to be skipped, so none is too long; together they pass the
    // carry's bound on control text, and the candidate before them is withheld, not carried.
    let groups: Vec<&str> = KEY.split('-').collect();
    let rest = groups[1..].join("-");
    let run = "\x1b[1m".repeat(STRING_MAX / 4 + 50);
    assert!(run.len() > STRING_MAX && run.len() < HOLD_MAX);
    let gone = |out: &str| !contains_key(out) && !out.contains(groups[0]) && out.contains(WITHHELD);
    let mut filter = MessageFilter::new();
    let mut first = format!("printed {}-{run}", groups[0]);
    assert!(
        filter.filter_strings(&mut [&mut first]),
        "{:?}",
        &first[..40]
    );
    assert!(gone(&first), "{:?}", &first[..40]);
    assert_eq!(filter.carried_chars(), 0);
    let mut second = format!("{rest} and on");
    filter.filter_strings(&mut [&mut second]);
    assert!(
        gone(&format!("{first}{second}")),
        "messages: {:?}",
        &first[..40]
    );
}

#[test]
fn a_released_piece_read_again_is_unchanged() {
    // What the stream filter releases, read from the wire one piece at a time, is what was
    // sent: offsets count those bytes on every side.
    let mut texts: Vec<String> = near_misses().iter().map(|t| format!("> {t} <")).collect();
    texts.push(format!("1-{KEY} x"));
    texts.push(format!("{}{KEY}", "1 ".repeat(30)));
    for text in texts {
        let b = text.as_bytes();
        for first in 0..=b.len() {
            let mut filter = StreamFilter::new();
            for piece in [
                filter.push(&b[..first]),
                filter.push(&b[first..]),
                filter.finish(),
            ] {
                let json = serde_json::to_string(&piece).unwrap();
                let read: StreamText = serde_json::from_str(&json).unwrap();
                assert_eq!(read, piece, "{text:?} cut at {first}");
            }
        }
    }
    // A piece that holds a whole key between its first and last runs is withheld when read.
    let read: StreamText = serde_json::from_str(&format!("\"x {KEY} y\"")).unwrap();
    assert_eq!(read, format!("x {WITHHELD} y"));
}

#[test]
fn a_candidate_is_held_until_a_character_rules_it_out() {
    let mut filter = StreamFilter::new();
    assert_eq!(filter.push(b"PS> 123453-234"), "PS> ");
    assert_eq!(filter.held_chars(), 10);
    assert_eq!(filter.push(b"564"), "");
    assert_eq!(filter.held_chars(), 13);
    // A letter ends the run: two groups are not a key.
    assert_eq!(filter.push(b"x"), "123453-234564x");
    assert_eq!(filter.held_chars(), 0);
    // A run of 49 digits is ruled out by its 49th digit.
    assert_eq!(filter.push(DIGITS.as_bytes()), "");
    assert_eq!(filter.held_chars(), 48);
    assert_eq!(filter.push(b"9"), format!("{DIGITS}9"));
    // Exactly 48, then the stream ends: a key.
    assert_eq!(filter.push(format!(" {DIGITS}").as_bytes()), " ");
    assert_eq!(filter.finish(), WITHHELD);
}

#[test]
fn split_utf8_and_escape_sequences_are_held_whole() {
    let mut filter = StreamFilter::new();
    // A no-break space separator and an escape sequence arrive a byte at a time.
    let text = format!("{}\x1b[1m!", KEY.replace('-', "\u{a0}"));
    let mut out = String::new();
    for byte in text.as_bytes() {
        out.push_str(&filter.push(std::slice::from_ref(byte)));
    }
    out.push_str(&filter.finish());
    assert_eq!(out, format!("{WITHHELD}\x1b[1m!"));
    // Bytes that are not UTF-8 come out as U+FFFD and end a run.
    let mut filter = StreamFilter::new();
    let out = filter.push(b"123453\xFF234564 ok");
    assert_eq!(out, "123453\u{FFFD}234564 ok");
}

#[test]
fn a_key_across_the_string_fields_of_one_message_is_withheld_in_each() {
    let (left, right) = KEY.split_at(27);
    let mut a = format!("read {left}");
    let mut b = format!("{right} done");
    let mut filter = MessageFilter::new();
    assert!(filter.filter_strings(&mut [&mut a, &mut b]));
    assert_eq!(a, format!("read {WITHHELD}"));
    assert_eq!(b, format!("{WITHHELD} done"));

    // The fields dropped the separator between two groups.
    let (left, right) = KEY.split_at(27);
    let mut a = left.to_string();
    let mut b = right.trim_start_matches('-').to_string();
    let mut filter = MessageFilter::new();
    assert!(filter.filter_strings(&mut [&mut a, &mut b]));
    assert_eq!((a.as_str(), b.as_str()), (WITHHELD, WITHHELD));

    // A contiguous key split mid-group.
    let (left, right) = DIGITS.split_at(20);
    let mut a = left.to_string();
    let mut b = right.to_string();
    let mut filter = MessageFilter::new();
    assert!(filter.filter_strings(&mut [&mut a, &mut b]));
    assert_eq!((a.as_str(), b.as_str()), (WITHHELD, WITHHELD));
}

#[test]
fn a_key_completed_by_the_next_message_has_its_second_part_withheld() {
    let (left, right) = KEY.split_at(30);
    let mut filter = MessageFilter::new();
    let mut first = format!("printed {left}");
    filter.filter_strings(&mut [&mut first]);
    // Residual: the first part has already left.
    assert_eq!(first, format!("printed {left}"));
    let mut second = format!("{right} and more");
    assert!(filter.filter_strings(&mut [&mut second]));
    assert_eq!(second, format!("{WITHHELD} and more"));
    assert!(filter.carried_chars() <= CARRY_CHARS);

    // Through whole encoded messages, as the app's link writer sends them.
    let mut writer = OutboundFilter::new();
    let part = |offset: u64, data: &str| {
        AppToRelay::ConsoleOutput(ConsoleOutput {
            offset,
            data: piece(data),
        })
    };
    let one = writer.encode(&part(0, &format!("key {left}"))).unwrap();
    let two = writer.encode(&part(40, &format!("{right}\r\n"))).unwrap();
    assert!(one.contains(left));
    assert!(!two.contains(&right[1..7]), "{}", two.as_str());
    let back = decode::<AppToRelay>(Link::Friend, &two).unwrap();
    let AppToRelay::ConsoleOutput(output) = back.body else {
        panic!("not console output");
    };
    // The line break after the eighth group may still join a ninth, so it is masked too.
    assert_eq!(output.data, "*".repeat(right.len() + 2));
}

#[test]
fn near_misses_in_messages_pass_and_the_carry_stays_bounded() {
    let mut filter = MessageFilter::new();
    for text in near_misses() {
        let mut field = text.clone();
        let mut other = String::from("next field");
        assert!(
            !filter.filter_strings(&mut [&mut field, &mut other]),
            "{text}"
        );
        assert_eq!(field, text);
        assert!(filter.carried_chars() <= CARRY_CHARS);
    }
    let mut long = "7".repeat(500);
    filter.filter_strings(&mut [&mut long]);
    assert!(filter.carried_chars() <= CARRY_CHARS);
}

#[test]
fn every_string_of_a_json_value_is_filtered_keys_included() {
    let value = FilteredJson::new(serde_json::json!({
        "args": {"line": format!("manage-bde shows {KEY}")},
        "list": ["ok", DIGITS, 42],
        KEY: "a field named by a key",
    }));
    let value = value.as_value();
    let text = value.to_string();
    assert!(!text.contains("123453"), "{text}");
    assert_eq!(value["list"][1], WITHHELD);
    assert_eq!(value["list"][2], 42);
    assert_eq!(value[WITHHELD], "a field named by a key");
    assert_eq!(
        value["args"]["line"],
        format!("manage-bde shows {WITHHELD}")
    );
}

#[test]
fn a_withheld_key_name_keeps_every_value_of_the_object() {
    let other = KEY.replace('-', " ");
    let value = FilteredJson::new(serde_json::json!({
        WITHHELD: "already named so",
        KEY: "named by a key",
        other.as_str(): "named by the key again",
    }));
    let value = value.as_value();
    let object = value.as_object().unwrap();
    assert_eq!(object.len(), 3, "{value}");
    let mut values: Vec<&str> = object.values().map(|v| v.as_str().unwrap()).collect();
    values.sort();
    assert_eq!(
        values,
        [
            "already named so",
            "named by a key",
            "named by the key again"
        ]
    );
    assert!(!contains_key(&value.to_string()), "{value}");
    assert_eq!(value[WITHHELD], "already named so");
    // The same through text read from the wire.
    let json = support_wire::text::FilteredJson::new(serde_json::json!({
        KEY: 1,
        WITHHELD: 2,
    }));
    assert_eq!(json.as_value().as_object().unwrap().len(), 2);
}

#[test]
fn typed_script_parameters_keep_distinct_entries_after_redaction() {
    let mut value: serde_json::Value = serde_json::from_str(include_str!(
        "corpus/v2.0/operator_to_relay.script_run.json"
    ))
    .unwrap();
    value["body"]["params"] = serde_json::json!({
        KEY: "named by the key",
        WITHHELD: "already named so",
        format!("{WITHHELD} (2)"): "reserved too",
    });
    let decoded = decode::<OperatorToRelay>(Link::Operator, &value.to_string()).unwrap();
    let OperatorToRelay::ScriptRun(run) = decoded.body else {
        panic!("not a script run");
    };
    let params = serde_json::to_value(&run.params).unwrap();
    assert_eq!(params.as_object().unwrap().len(), 3, "{params}");
    assert_eq!(params[WITHHELD], "already named so");
    assert_eq!(params[format!("{WITHHELD} (2)")], "reserved too");
    assert_eq!(params[format!("{WITHHELD} (3)")], "named by the key");
    assert!(!contains_key(&params.to_string()), "{params}");
}

#[test]
fn released_console_pieces_keep_their_bytes_and_offsets_on_the_wire() {
    let mut stream = StreamFilter::new();
    let chunks = [
        "5 ",
        "0000",
        "11-000022-000033-000044-000055-000066-000077-000088 tail\r\n",
    ];
    let mut pieces = chunks.map(|chunk| stream.push(chunk.as_bytes())).to_vec();
    pieces.push(stream.finish());
    let expected = format!("5 {WITHHELD} tail\r\n");
    assert_eq!(
        pieces.iter().map(|piece| piece.len()).sum::<usize>(),
        expected.len()
    );

    let mut writer = OutboundFilter::new();
    let mut offset = 0;
    let mut received = String::new();
    for piece in pieces.into_iter().filter(|piece| !piece.is_empty()) {
        let body = AppToRelay::ConsoleOutput(ConsoleOutput {
            offset,
            data: piece.clone(),
        });
        let frame = writer.encode(&body).unwrap();
        let sent: serde_json::Value = serde_json::from_str(&frame).unwrap();
        assert_eq!(sent["body"]["data"], piece.as_str());
        let AppToRelay::ConsoleOutput(output) =
            decode::<AppToRelay>(Link::Friend, &frame).unwrap().body
        else {
            panic!("not console output");
        };
        assert_eq!(output.offset, received.len() as u64);
        assert_eq!(output.data, piece);
        received.push_str(&output.data);
        offset += piece.len() as u64;
    }
    assert_eq!(received, expected);
}

#[test]
fn large_typed_map_decode_keeps_every_renamed_label_within_budget() {
    const LABELS: usize = 4500;
    let params: serde_json::Map<_, _> = (0..LABELS)
        .map(|i| {
            let group = i * 11;
            (
                format!("{group:06}{group:06}000055000066000011000022000033000044"),
                serde_json::json!(""),
            )
        })
        .collect();
    let input = serde_json::Value::Object(params).to_string();
    let started = std::time::Instant::now();
    let decoded: FilteredMap<Filtered> = serde_json::from_str(&input).unwrap();
    let elapsed = started.elapsed();
    assert_eq!(decoded.len(), LABELS);
    eprintln!("decoded {} bytes in {elapsed:?}", input.len());
    assert!(elapsed < std::time::Duration::from_secs(1), "{elapsed:?}");
}

#[test]
fn text_is_filtered_before_and_after_it_is_cut() {
    let text = format!("{}{KEY}", "x".repeat(40));
    let cut = cut_withheld(&text, 60);
    assert!(cut.len() <= 60, "{cut}");
    assert!(!cut.contains("1234"), "{cut}");
    let nine = format!("{KEY}-111111");
    let cut = cut_withheld(&nine, KEY.len() + 30);
    assert_eq!(
        cut, WITHHELD,
        "the whole run must be withheld before cutting"
    );
}

#[test]
fn a_key_printed_over_two_lines_is_withheld_at_every_split() {
    for (line_break, kept) in BREAKS {
        for groups in 1..8 {
            for hyphen in [false, true] {
                let key = broken(groups, line_break, hyphen);
                let text = format!("PS> {key}\r\nPS> ");
                let expected = format!("PS> {WITHHELD}{kept}\r\nPS> ");
                assert!(contains_key(&text), "{key:?}");
                for (path, out) in every_path(&text) {
                    assert!(clean(&out), "{key:?}, {path}: {out:?}");
                    assert!(out.contains(WITHHELD), "{key:?}, {path}: {out:?}");
                }
                let b = text.as_bytes();
                assert_eq!(streamed(b, &[]), expected, "{key:?}");
                for first in 0..=b.len() {
                    assert_eq!(streamed(b, &[first]), expected, "{key:?} cut at {first}");
                }
            }
        }
    }
}

#[test]
fn a_key_printed_in_two_halves_is_withheld_with_the_break_cut_three_ways() {
    for (line_break, kept) in BREAKS {
        let key = broken(4, line_break, true);
        let text = format!("PS> {key}\r\nPS> ");
        let expected = format!("PS> {WITHHELD}{kept}\r\nPS> ");
        let b = text.as_bytes();
        let at = text.find(line_break).unwrap();
        for first in at.saturating_sub(2)..=at + line_break.len() + 2 {
            for second in first..=(at + line_break.len() + 4).min(b.len()) {
                assert_eq!(
                    streamed(b, &[first, second]),
                    expected,
                    "{key:?} cut at {first} and {second}"
                );
            }
        }
    }
}

#[test]
fn a_key_and_adjacent_valid_group_lines_are_withheld_together() {
    for (text, end) in [
        (format!("111111\r\n{KEY}\r\ndone"), "\r\ndone"),
        (format!("{KEY}\r\n111111\r\ndone"), "\r\ndone"),
        (format!("{KEY}\n{KEY}\ndone"), "\ndone"),
    ] {
        let expected = format!("{WITHHELD}{end}");
        assert_eq!(withhold(&text), expected, "{text:?}");
        let b = text.as_bytes();
        for first in 0..=b.len() {
            assert_eq!(streamed(b, &[first]), expected, "{text:?} cut at {first}");
        }
    }
}

#[test]
fn wrapped_keys_beside_numbered_prose_are_withheld_in_whole_text() {
    for (line_break, kept) in BREAKS {
        for groups in 1..8 {
            let key = broken(groups, line_break, true);
            let text = format!("Volume 3\r\n{key}\r\nVolume 4");
            let expected = format!("Volume 3\r\n{WITHHELD}{kept}\r\nVolume 4");
            assert_eq!(
                withhold(&text),
                expected,
                "wrapped key after numbered prose escaped whole-text filtering"
            );
            for (path, out) in every_path(&text) {
                assert!(clean(&out), "wrapped key escaped {path}");
            }
            if kept.is_empty() {
                let found = find_separated_keys(&text).map(|range| &text[range]);
                assert!(found.eq([key.as_str()]), "wrapped key escaped key lookup");
            }
        }
    }
}

#[test]
fn wrapped_keys_beside_six_digit_prose_are_withheld() {
    let heading = "Volume 333333\r\n";
    for groups in 1..8 {
        let key = broken(groups, "\r\n", false);
        let text = format!("{heading}{key}\r\nDone");
        let expected = format!("Volume {WITHHELD}\r\nDone");
        assert_eq!(
            withhold(&text),
            expected,
            "the heading group joins the wrapped key"
        );
        for cut in 0..=text.len() {
            assert_eq!(streamed(text.as_bytes(), &[cut]), expected, "split {cut}");
        }
    }
}

#[test]
fn invalid_tokens_break_a_wrapped_run_beside_numbered_prose() {
    for groups in 2..7 {
        let key = broken(groups, "\r\n", true);
        for (sample, expected) in [
            (format!("1-{key}"), format!("1-{WITHHELD}")),
            (format!("{key}-1"), format!("{WITHHELD}-1")),
            (
                key.replace("222222", "222223"),
                key.replace("222222", "222223"),
            ),
        ] {
            let text = format!("Volume 3\r\n{sample}\r\nVolume 4");
            let expected = format!("Volume 3\r\n{expected}\r\nVolume 4");
            assert_eq!(withhold(&text), expected);
            let mut field = text.clone();
            MessageFilter::new().filter_strings(&mut [&mut field]);
            assert_eq!(field, expected);
            for cut in 0..=text.len() {
                assert_eq!(streamed(text.as_bytes(), &[cut]), expected, "split {cut}");
            }
        }
    }
}

#[test]
fn wrapped_keys_beside_numbered_prose_are_withheld_at_every_chunk_split() {
    for (line_break, kept) in BREAKS {
        for groups in 1..8 {
            for hyphen in [false, true] {
                let key = broken(groups, line_break, hyphen);
                let text = format!("Volume 3\r\n{key}\r\nVolume 4");
                let expected = format!("Volume 3\r\n{WITHHELD}{kept}\r\nVolume 4");
                let bytes = text.as_bytes();
                for cut in 0..=bytes.len() {
                    assert_eq!(
                        streamed(bytes, &[cut]),
                        expected,
                        "wrapped key after numbered prose escaped stream filtering at split {cut}"
                    );
                }
                let cuts: Vec<_> = (1..bytes.len()).collect();
                assert_eq!(streamed(bytes, &cuts), expected);
            }
        }
    }
}

#[test]
fn wrapped_keys_beside_numbered_prose_are_withheld_across_fields() {
    for groups in 1..8 {
        let key = broken(groups, "\r\n", true);
        let text = format!("Volume 3\r\n{key}\r\nVolume 4");
        for cut in 0..=text.len() {
            let (first, second) = text.split_at(cut);
            let (mut first, mut second) = (first.to_owned(), second.to_owned());
            assert!(
                MessageFilter::new().filter_strings(&mut [&mut first, &mut second]),
                "wrapped key after numbered prose escaped joined message filtering at split {cut}"
            );
            assert!(clean(&format!("{first}{second}")), "split {cut}");
        }
    }
}

#[test]
fn wrapped_keys_beside_numbered_prose_are_withheld_across_frames() {
    let heading = "Volume 3\r\n";
    let end = "\r\nVolume 4";
    for groups in 1..8 {
        let key = broken(groups, "\r\n", true);
        let text = format!("{heading}{key}{end}");
        let key_end = heading.len() + key.len();
        for cut in heading.len() + 1..key_end {
            let (first, second) = text.split_at(cut);
            let mut messages = MessageFilter::new();
            let mut a = first.to_owned();
            messages.filter_strings(&mut [&mut a]);
            let mut b = second.to_owned();
            assert!(
                messages.filter_strings(&mut [&mut b]),
                "wrapped key after numbered prose escaped message carry at split {cut}"
            );
            assert_eq!(b, format!("{WITHHELD}{end}"));

            let mut outbound = OutboundFilter::new();
            let part = |offset, data| {
                AppToRelay::ConsoleOutput(ConsoleOutput {
                    offset,
                    data: piece(data),
                })
            };
            outbound.encode(&part(0, first)).unwrap();
            let frame = outbound.encode(&part(cut as u64, second)).unwrap();
            let sent: serde_json::Value = serde_json::from_str(&frame).unwrap();
            let mask = "*".repeat(key_end - cut);
            assert_eq!(
                sent["body"]["data"],
                format!("{mask}{end}"),
                "wrapped key after numbered prose escaped outbound filtering at split {cut}"
            );
            assert_eq!(sent["body"]["offset"], cut as u64);
        }
    }
}

#[test]
fn wrapped_candidates_stay_live_across_multiple_breaks() {
    let heading = "Volume 3\r\n";
    let end = "\r\nVolume 4";
    for wraps in 1..1 << 7 {
        let mut key = String::new();
        for (index, group) in KEY.split('-').enumerate() {
            if index > 0 {
                key.push_str(if wraps & (1 << (index - 1)) == 0 {
                    "-"
                } else {
                    "-\r\n"
                });
            }
            key.push_str(group);
        }
        let text = format!("{heading}{key}{end}");
        let expected = format!("{heading}{WITHHELD}{end}");
        let cuts: Vec<_> = (1..text.len()).collect();
        assert_eq!(streamed(text.as_bytes(), &cuts), expected, "wraps {wraps}");
        let (first, rest) = text.split_at(heading.len() + key.len() - 1);
        let (mut first, mut rest) = (first.to_owned(), rest.to_owned());
        let mut filter = MessageFilter::new();
        assert!(
            !filter.filter_strings(&mut [&mut first]),
            "the key is incomplete"
        );
        assert!(
            filter.filter_strings(&mut [&mut rest]),
            "the message carry lost a pending candidate"
        );
        assert_eq!(rest, format!("{WITHHELD}{end}"));
    }
}

#[test]
fn wrapped_candidates_keep_context_when_raw_and_visible_holds_differ() {
    let heading = "Volume 1\x1b[0m123453\r\n";
    let key = KEY.replace('-', "-\r\n");
    let text = format!("{heading}{key}\r\nDone");
    let expected = format!("Volume 1\x1b[0m{WITHHELD}\r\nDone");
    assert_eq!(withhold(&text), expected);
    for cut in 0..=text.len() {
        assert_eq!(
            streamed(text.as_bytes(), &[cut]),
            expected,
            "the raw hold lost the visible heading context at split {cut}"
        );
    }
}

#[test]
fn a_key_printed_over_two_lines_is_withheld_across_fields_and_messages() {
    let key = broken(4, "\r\n", true);
    let (first, second) = key.split_once("\r\n").unwrap();
    // One field holding the break.
    let mut field = format!("printed {key} done");
    assert!(MessageFilter::new().filter_strings(&mut [&mut field]));
    assert_eq!(field, format!("printed {WITHHELD} done"));
    // The break at the end of one field and at the start of the next.
    for (one, two) in [
        (format!("{first}\r\n"), second.to_string()),
        (first.to_string(), format!("\r\n{second}")),
    ] {
        let (mut a, mut b) = (one.clone(), two.clone());
        assert!(MessageFilter::new().filter_strings(&mut [&mut a, &mut b]));
        assert!(clean(&format!("{a}{b}")), "{a:?} {b:?}");
        // Two messages: the second part is withheld.
        let mut filter = MessageFilter::new();
        let mut a = one.clone();
        filter.filter_strings(&mut [&mut a]);
        let mut b = two.clone();
        assert!(filter.filter_strings(&mut [&mut b]), "{one:?} {two:?}");
        assert!(!b.contains(&second[..13]), "{one:?} {two:?}: {b:?}");
    }
    // The CR ends one message and the LF starts the next.
    let mut filter = MessageFilter::new();
    let mut a = format!("{first}\r");
    filter.filter_strings(&mut [&mut a]);
    let mut b = format!("\n{second}");
    assert!(filter.filter_strings(&mut [&mut b]));
    assert!(!b.contains(&second[..13]), "{b:?}");
}

#[test]
fn a_column_of_numbers_that_is_not_a_key_passes_in_a_message() {
    let groups: Vec<&str> = KEY.split('-').collect();
    for text in [
        column(&groups, "\r\n", Some(3)),
        column(&groups[..7], "\n", None),
    ] {
        let mut field = text.clone();
        assert!(!MessageFilter::new().filter_strings(&mut [&mut field]));
        assert_eq!(field, text);
    }
}

fn check_column_boundary(heading: &str, end: &str) {
    let key = KEY.replace('-', "\r\n");
    let text = format!("{heading}{key}{end}");
    // A valid final group of the heading joins the column under the run rule.
    let kept_heading = heading.strip_suffix("333333\r\n").unwrap_or(heading);
    let expected = format!("{kept_heading}{WITHHELD}{end}");
    assert_eq!(
        withhold(&text),
        expected,
        "whole text exposed the column key"
    );
    for cut in 0..=text.len() {
        assert_eq!(
            streamed(text.as_bytes(), &[cut]),
            expected,
            "stream exposed the column key at split {cut}"
        );
    }

    let key_end = heading.len() + key.len();
    for cut in heading.len()..key_end {
        let (first, second) = text.split_at(cut);
        let mut messages = MessageFilter::new();
        messages.filter_strings(&mut [&mut first.to_owned()]);
        let mut second_message = second.to_owned();
        messages.filter_strings(&mut [&mut second_message]);
        assert_eq!(
            second_message,
            format!("{WITHHELD}{end}"),
            "message carry exposed the column key at split {cut}"
        );

        // Outbound carry must complete a key that neither stream piece saw on its own.
        let first_piece = piece(first);
        let second_piece = piece(second);
        if first_piece.as_str() != first || second_piece.as_str() != second {
            continue;
        }
        let mut outbound = OutboundFilter::new();
        let part = |offset, data: &str| {
            AppToRelay::ConsoleOutput(ConsoleOutput {
                offset,
                data: piece(data),
            })
        };
        outbound.encode(&part(0, first)).unwrap();
        let frame = outbound.encode(&part(cut as u64, second)).unwrap();
        let sent: serde_json::Value = serde_json::from_str(&frame).unwrap();
        let mask = "*".repeat(key_end - cut);
        assert_eq!(
            sent["body"]["data"],
            format!("{mask}{end}"),
            "outbound carry exposed the column key at split {cut}"
        );
        assert_eq!(sent["body"]["offset"], cut as u64);
    }
}

#[test]
fn a_column_key_after_a_prose_line_ending_in_a_group_is_withheld() {
    check_column_boundary("Volume 333333\r\n", "\r\nDone");
}

#[test]
fn a_column_key_before_a_prose_line_starting_in_digits_is_withheld() {
    check_column_boundary("Volume 3\r\n", "\r\n3 volumes found");
}

#[test]
fn a_key_starts_after_an_invalid_digit_token() {
    for invalid in ["1234567", "999999"] {
        let text = format!("{invalid}-{KEY}");
        let expected = format!("{invalid}-{WITHHELD}");
        assert_eq!(
            withhold(&text),
            expected,
            "invalid token {invalid} hid the key"
        );
        for cut in 0..=text.len() {
            assert_eq!(streamed(text.as_bytes(), &[cut]), expected, "split {cut}");
        }
    }
}

#[test]
fn continuation_groups_keep_the_same_marker_across_vt_sequences() {
    for tail in [
        "-123453",
        "\x1b[0m-123453",
        "-\x1b[0m123453",
        "-12\x1b[0m3453",
    ] {
        let text = format!("{KEY}{tail} done");
        let escapes = if tail.contains('\x1b') { "\x1b[0m" } else { "" };
        let expected = format!("{WITHHELD}{escapes} done");
        assert_eq!(
            withhold(&text),
            expected,
            "whole text split a run at a VT sequence"
        );
        for cut in 0..=text.len() {
            assert_eq!(
                streamed(text.as_bytes(), &[cut]),
                expected,
                "stream split a run at byte {cut}"
            );
        }
    }
    let group_count = 100;
    let group = "\x1b[0m-123453";
    let mut stream = StreamFilter::new();
    let mut out = stream.push(KEY.as_bytes()).to_string();
    for _ in 0..group_count {
        out.push_str(&stream.push(group.as_bytes()));
        assert!(
            stream.held_chars() <= 7 * (6 + 3) + 6,
            "the two views held a long run after its eighth group"
        );
    }
    out.push_str(&stream.finish());
    assert_eq!(out, format!("{WITHHELD}{}", "\x1b[0m".repeat(group_count)));
}

#[test]
fn finishing_a_stream_ends_marker_coalescing() {
    let mut stream = StreamFilter::new();
    for _ in 0..2 {
        assert!(stream.push(KEY.as_bytes()).is_empty());
        assert_eq!(
            stream.finish(),
            WITHHELD,
            "each console stream needs its own marker"
        );
    }
}

#[test]
fn joined_groups_beyond_the_eighth_are_withheld() {
    for extra in ["-123453", "-123453-234564"] {
        let text = format!("{KEY}{extra}");
        assert_eq!(
            withhold(&text),
            WITHHELD,
            "long run escaped whole-text filtering"
        );
        for cut in 0..=text.len() {
            assert_eq!(streamed(text.as_bytes(), &[cut]), WITHHELD, "split {cut}");
        }
    }
}

#[test]
fn numeric_columns_follow_the_run_length() {
    let groups: Vec<_> = KEY.split('-').collect();
    let short = format!("Volume 3\r\n{}\r\nDone", groups[..7].join("\r\n"));
    assert_eq!(
        withhold(&short),
        short,
        "seven groups beside prose must pass"
    );
    for count in 8..=96 {
        let key = groups
            .iter()
            .copied()
            .cycle()
            .take(count)
            .collect::<Vec<_>>()
            .join("\r\n");
        assert_eq!(
            withhold(&key),
            WITHHELD,
            "column with {count} groups escaped filtering"
        );
        let cuts: Vec<usize> = (1..key.len()).collect();
        assert_eq!(
            streamed(key.as_bytes(), &cuts),
            WITHHELD,
            "column with {count} groups escaped the stream"
        );
    }
}

#[test]
fn planted_keys_are_withheld_with_bounded_streaming_at_arbitrary_cuts() {
    let mut seed = 0x40c9_541a_cd56_3808u64;
    let mut pick = |count: usize| {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        ((seed >> 32) as usize) % count
    };
    let mut noise = SEPARATORS.to_vec();
    noise.extend([
        "333333",
        "222223",
        "1234567",
        "999999",
        "some prose",
        "3 volumes",
        "\r",
        "\n",
        "\r\n",
    ]);
    for case in 0..80 {
        let mut text = String::new();
        let mut planted = Vec::new();
        for index in 0..=case % 4 {
            for _ in 0..pick(14) {
                text.push_str(noise[pick(noise.len())]);
            }
            if index == case % 4 {
                break;
            }
            text.push_str(" key: 333333\r\n");
            for group in 0..8 {
                if group != 0 {
                    let inline = if pick(3) == 0 {
                        ""
                    } else {
                        SEPARATORS[pick(SEPARATORS.len())]
                    };
                    text.push_str(inline);
                    if inline.is_empty() || pick(2) == 0 {
                        text.push_str(["\n", "\r\n"][pick(2)]);
                    }
                }
                let digits = format!("{:06}", 11 * (51_000 + 24 * case + 8 * index + group));
                text.push_str(&digits);
                planted.push(digits);
            }
            text.push_str("\r\n3 volumes found.");
        }
        let expected = withhold(&text);
        for digits in &planted {
            assert!(
                !expected.contains(digits),
                "whole text exposed a planted key in case {case}"
            );
        }
        let check = |cuts: &[usize]| {
            let mut stream = StreamFilter::new();
            let mut out = String::new();
            let mut at = 0;
            for cut in cuts.iter().copied().chain([text.len()]) {
                out.push_str(&stream.push(&text.as_bytes()[at..cut]));
                assert!(
                    stream.held_chars() <= 7 * (6 + 3) + 6,
                    "stream retention exceeded the bound in case {case} at byte {cut}"
                );
                at = cut;
            }
            out.push_str(&stream.finish());
            assert_eq!(
                out, expected,
                "stream differs from whole text in case {case} at {cuts:?}"
            );
            for digits in &planted {
                assert!(
                    !out.contains(digits),
                    "stream exposed a planted key in case {case}"
                );
            }
        };
        check(&(1..text.len()).collect::<Vec<_>>());
        for cut in 0..=text.len() {
            if text.len() <= 192 || pick(8) == 0 {
                check(&[cut]);
            }
        }
    }
}
