//! BitLocker recovery key filtering and exact reading.
//!
//! A group is a maximal ASCII digit token of exactly six digits, a multiple of 11 at
//! most 720,885. An inline separator (hyphen, U+2010 through U+2013, U+2212, space or
//! no-break space), or LF or CRLF with an optional inline separator before it, joins
//! two groups. A run ends at any other gap or token.
//!
//! The filter withholds a whole run of eight or more groups, or a token of exactly 48
//! digits with eight valid chunks. The strict reader takes eight joined groups or 48
//! contiguous digits for a typed key and only runs of eight groups for key lookup.
use std::cmp::Ordering;
use std::fmt;
use std::ops::Range;

use zeroize::{Zeroize, Zeroizing};

/// Digits in a recovery key.
pub const KEY_DIGITS: usize = 48;
const GROUP_DIGITS: usize = 6;
const GROUPS: u8 = (KEY_DIGITS / GROUP_DIGITS) as u8;
const GROUP_MAX: u32 = u16::MAX as u32 * 11;

/// A recovery key group is a multiple of 11 below 65536 * 11.
pub fn valid_group(value: u32) -> bool {
    value.is_multiple_of(11) && value <= GROUP_MAX
}

/// Stands, in the visible reading, for each byte of an escape sequence too long to skip: a
/// terminal may skip it and join the text on either side. Never a byte of UTF-8 text.
pub(crate) const AMBIGUOUS: u8 = 0xFF;
/// Stands between two texts of a message in the reading that joins them at a group
/// boundary: after a six-digit token it is a separator, anywhere else nothing.
pub(crate) const BOUNDARY: u8 = 0xFE;
/// A digit whose complete key was already withheld. This byte cannot occur in UTF-8 text.
pub(crate) const ABSTRACT_DIGIT: u8 = 0xFD;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Separator {
    Start,
    /// A text boundary right after a group: joins like an inline separator, and an inline
    /// separator or line break may still follow it.
    Boundary,
    Inline,
    Cr,
    Line,
    NoBreakSpace,
    ThreeBytes,
    Dash,
    Minus,
}

impl Separator {
    fn next(self, byte: u8) -> Option<Self> {
        Some(match (self, byte) {
            (Self::Start | Self::Boundary, b'-' | b' ') | (Self::NoBreakSpace, 0xA0) => {
                Self::Inline
            }
            (Self::Start | Self::Boundary, 0xC2) => Self::NoBreakSpace,
            (Self::Start | Self::Boundary, 0xE2) => Self::ThreeBytes,
            (Self::ThreeBytes, 0x80) => Self::Dash,
            (Self::ThreeBytes, 0x88) => Self::Minus,
            (Self::Dash, 0x90..=0x93) | (Self::Minus, 0x92) => Self::Inline,
            (Self::Start | Self::Boundary | Self::Inline, b'\r') => Self::Cr,
            (Self::Start | Self::Boundary | Self::Inline | Self::Cr, b'\n') => Self::Line,
            _ => return None,
        })
    }

    fn joins(self) -> bool {
        matches!(self, Self::Boundary | Self::Inline | Self::Line)
    }
}

/// The information needed to validate a token without carrying its digits in the state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Digits {
    len: usize,
    remainder: u8,
    limit: Ordering,
    valid_chunks: bool,
}

impl Digits {
    const EMPTY: Self = Self {
        len: 0,
        remainder: 0,
        limit: Ordering::Equal,
        valid_chunks: true,
    };

    fn push(mut self, byte: u8) -> Self {
        let index = self.len % GROUP_DIGITS;
        let place = 10u32.pow((GROUP_DIGITS - 1 - index) as u32);
        let limit_digit = (GROUP_MAX / place % 10) as u8;
        let digit = byte - b'0';
        self.limit = self.limit.then(digit.cmp(&limit_digit));
        self.remainder = (self.remainder * 10 + digit) % 11;
        self.len += 1;
        if self.len.is_multiple_of(GROUP_DIGITS) {
            self.valid_chunks &= self.remainder == 0 && self.limit != Ordering::Greater;
            self.remainder = 0;
            self.limit = Ordering::Equal;
        }
        self
    }

    fn is_group(self) -> bool {
        self.len == GROUP_DIGITS && self.valid_chunks
    }

    fn is_contiguous(self) -> bool {
        self.len == KEY_DIGITS && self.valid_chunks
    }

    fn can_complete(self) -> bool {
        // With one digit left, the required residue must fit in a single decimal digit.
        self.valid_chunks
            && self.limit != Ordering::Greater
            && (self.len % GROUP_DIGITS != GROUP_DIGITS - 1
                || (11 - (self.remainder * 10) % 11) % 11 <= 9)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Text,
    Digits(Digits),
    DeadDigits,
    AfterGroup(Separator),
}

/// The lexical state at a byte boundary. The group count saturates once withheld.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Before {
    groups: u8,
    state: State,
    forced: bool,
}

impl Before {
    pub(crate) const NOTHING: Self = Self {
        groups: 0,
        state: State::Text,
        forced: false,
    };
    pub(crate) const DEAD_DIGITS: Self = Self {
        groups: 0,
        state: State::DeadDigits,
        forced: false,
    };

    pub(crate) fn at_withheld_group_end(self) -> bool {
        self.groups == GROUPS && self.state == State::AfterGroup(Separator::Start)
    }

    pub(crate) fn force(mut self) -> Self {
        self.forced = matches!(self.state, State::Digits(_) | State::AfterGroup(_));
        self
    }

    pub(crate) fn is_forced(self) -> bool {
        self.forced
    }

    pub(crate) fn is_withholding(self) -> bool {
        self.forced || self.groups == GROUPS
    }
}

impl Default for Before {
    fn default() -> Self {
        Self::NOTHING
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Scan {
    /// Ranges to withhold, in order. A long run adds one range per group after the eighth.
    pub keys: Vec<Range<usize>>,
    /// Continuations of a candidate whose text was already withheld at a storage bound.
    pub forced: Vec<Range<usize>>,
    /// The start of the undecided suffix, or the length if all the bytes are decided.
    pub hold: usize,
    /// The state for replaying the held suffix.
    pub before_hold: Before,
    /// The state for continuing at the end of the supplied bytes.
    pub tail: Before,
}

#[derive(Clone, Copy)]
struct Checkpoint {
    at: usize,
    before: Before,
}

struct Scanner {
    before: Before,
    pending: Checkpoint,
    token: Checkpoint,
    keys: Vec<Range<usize>>,
    forced: Vec<Range<usize>>,
}

impl Scanner {
    fn digit(&mut self, at: usize, byte: u8) {
        let digits = match self.before.state {
            State::DeadDigits => return,
            State::Digits(digits) if digits.len == KEY_DIGITS => {
                self.before = Before::DEAD_DIGITS;
                return;
            }
            State::Digits(digits) => digits,
            state => {
                self.token = Checkpoint {
                    at,
                    before: Before::NOTHING,
                };
                if !matches!(state, State::AfterGroup(separator) if separator.joins()) {
                    self.before = Before::NOTHING;
                    self.pending = self.token;
                }
                Digits::EMPTY
            }
        }
        .push(byte);

        if !digits.can_complete() {
            self.before = Before::DEAD_DIGITS;
            return;
        }
        if digits.len > GROUP_DIGITS && self.before.groups != 0 {
            self.before.groups = 0;
            self.before.forced = false;
            self.pending = self.token;
        }
        self.before.state = State::Digits(digits);
    }

    fn end_token(&mut self, at: usize, digits: Digits) {
        if digits.is_group() {
            self.before.groups = (self.before.groups + 1).min(GROUPS);
            self.before.state = State::AfterGroup(Separator::Start);
            if self.before.is_withholding() {
                self.withhold(self.pending.at..at);
                // Retain the gap until it either belongs to a further group or can pass.
                self.pending = Checkpoint {
                    at,
                    before: self.before,
                };
            }
        } else {
            if digits.is_contiguous() && self.token.at < at {
                self.withhold(self.token.at..at);
            }
            self.before = Before::NOTHING;
        }
    }

    fn withhold(&mut self, range: Range<usize>) {
        if !range.is_empty() {
            if self.before.forced {
                self.forced.push(range);
            } else {
                self.keys.push(range);
            }
        }
    }

    /// A terminal may skip the control text here: the candidate before it is withheld, and
    /// its run goes on withheld until something rules it out.
    fn ambiguous(&mut self, at: usize) {
        self.before = self.before.force();
        if self.before.forced {
            self.withhold(self.pending.at..at);
            self.pending = Checkpoint {
                at: at + 1,
                before: self.before,
            };
        }
    }

    /// A boundary between two texts ends a six-digit token as a group joined to what follows.
    fn boundary(&mut self, at: usize) {
        if let State::Digits(digits) = self.before.state {
            if digits.len == GROUP_DIGITS {
                self.end_token(at, digits);
            }
        }
        // Also reached replaying from the group's end, where the token has already ended.
        if self.before.state == State::AfterGroup(Separator::Start) {
            self.before.state = State::AfterGroup(Separator::Boundary);
        }
    }

    fn non_digit(&mut self, at: usize, byte: u8) {
        if let State::Digits(digits) = self.before.state {
            self.end_token(at, digits);
        }
        if let State::AfterGroup(separator) = self.before.state {
            if let Some(next) = separator.next(byte) {
                self.before.state = State::AfterGroup(next);
                return;
            }
        }
        self.before = Before::NOTHING;
    }
}

/// Reads each byte once. A token is settled by its terminator or the end of closed text.
pub(crate) fn scan(b: &[u8], open_end: bool, before: Before) -> Scan {
    let mut scanner = Scanner {
        before,
        pending: Checkpoint { at: 0, before },
        token: Checkpoint {
            at: 0,
            before: Before {
                groups: 0,
                state: before.state,
                forced: false,
            },
        },
        keys: Vec::new(),
        forced: Vec::new(),
    };
    for (at, &byte) in b.iter().enumerate() {
        match byte {
            b'0'..=b'9' => scanner.digit(at, byte),
            ABSTRACT_DIGIT => scanner.digit(at, b'0'),
            AMBIGUOUS => scanner.ambiguous(at),
            BOUNDARY => scanner.boundary(at),
            _ => scanner.non_digit(at, byte),
        }
    }
    let tail = scanner.before;
    if !open_end {
        if let State::Digits(digits) = tail.state {
            scanner.end_token(b.len(), digits);
        }
    }
    let (hold, before_hold) = match (open_end, tail.state) {
        (true, State::Digits(_) | State::AfterGroup(_)) => {
            (scanner.pending.at, scanner.pending.before)
        }
        (true, _) => (b.len(), tail),
        (false, _) => (b.len(), Before::NOTHING),
    };
    Scan {
        keys: scanner.keys,
        forced: scanner.forced,
        hold,
        before_hold,
        tail,
    }
}

/// Whether six digits encode one group.
fn group_valid(digits: &[u8]) -> bool {
    let mut value = digits
        .iter()
        .fold(0u32, |v, d| v * 10 + u32::from(d - b'0'));
    let valid = valid_group(value);
    value.zeroize();
    valid
}

fn digit_tokens(b: &[u8]) -> impl Iterator<Item = Range<usize>> + '_ {
    let mut at = 0;
    std::iter::from_fn(move || {
        let start = at + b[at..].iter().position(u8::is_ascii_digit)?;
        at = start + b[start..].iter().take_while(|d| d.is_ascii_digit()).count();
        Some(start..at)
    })
}

fn separated_runs(b: &[u8]) -> impl Iterator<Item = (Range<usize>, usize)> + '_ {
    let mut groups = digit_tokens(b)
        .filter(|r| r.len() == GROUP_DIGITS && group_valid(&b[r.clone()]))
        .peekable();
    std::iter::from_fn(move || {
        let mut run = groups.next()?;
        let mut count = 1;
        while let Some(next) = groups.next_if(|next| {
            b[run.end..next.start]
                .iter()
                .try_fold(Separator::Start, |separator, &byte| separator.next(byte))
                .is_some_and(Separator::joins)
        }) {
            run.end = next.end;
            count += 1;
        }
        Some((run, count))
    })
}

/// Byte ranges of keys written as runs of exactly eight separated groups in a page or key file.
pub fn find_separated_keys(text: &str) -> impl Iterator<Item = Range<usize>> {
    let ranges: Vec<_> = separated_runs(text.as_bytes())
        .filter_map(|(range, count)| (count == usize::from(GROUPS)).then_some(range))
        .collect();
    ranges.into_iter()
}

fn is_exact_key(text: &str) -> bool {
    let b = text.as_bytes();
    (b.len() == KEY_DIGITS
        && b.iter().all(u8::is_ascii_digit)
        && b.as_chunks::<GROUP_DIGITS>()
            .0
            .iter()
            .all(|group| group_valid(group)))
        || separated_runs(b).next() == Some((0..b.len(), usize::from(GROUPS)))
}

/// Why a text is not a recovery key. Never holds the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// Not 48 digits in one of the two written forms.
    NotAKey,
    /// The text is longer than a key could be written.
    TooLong,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyError::NotAKey => "not a recovery key: 48 digits in eight valid groups of six",
            KeyError::TooLong => "too long for a recovery key",
        })
    }
}

/// Bound on a written key including its seven separators and surrounding white space.
pub const KEY_TEXT_MAX: usize = 128;

/// A BitLocker recovery key: 48 digits in a fixed array in its own heap block, so the digits
/// stay where they are while the key moves. Zeroed when dropped; no Clone or Serialize.
///
/// ```compile_fail
/// fn serialize(key: &support_wire::key::RecoveryKey) {
///     let _ = serde_json::to_string(key);
/// }
/// ```
pub struct RecoveryKey {
    // Released after Drop zeroes the digits and before the allocation is freed.
    _guard: Option<Box<dyn Send + Sync>>,
    digits: Box<[u8; KEY_DIGITS]>,
}

impl RecoveryKey {
    /// Reads a key written in either form, with white space around it. The digits are
    /// written straight into the key's own block.
    pub fn parse(text: &str) -> Result<RecoveryKey, KeyError> {
        Self::parse_with_guard(text, |_| None::<()>)
    }

    /// Registers a platform guard over the stable allocation before writing the digits.
    pub fn parse_with_guard<G: Send + Sync + 'static>(
        text: &str,
        guard: impl FnOnce(&[u8; KEY_DIGITS]) -> Option<G>,
    ) -> Result<Self, KeyError> {
        if text.len() > KEY_TEXT_MAX {
            return Err(KeyError::TooLong);
        }
        let text = text.trim();
        let b = text.as_bytes();
        if !is_exact_key(text) {
            return Err(KeyError::NotAKey);
        }
        let mut key = RecoveryKey {
            _guard: None,
            digits: Box::new([0; KEY_DIGITS]),
        };
        key._guard = guard(&key.digits).map(|guard| Box::new(guard) as Box<dyn Send + Sync>);
        let mut at = 0;
        for d in b.iter().filter(|d| d.is_ascii_digit()) {
            key.digits[at] = *d;
            at += 1;
        }
        // Exact reading guarantees all 48 digits are present.
        debug_assert_eq!(at, KEY_DIGITS);
        Ok(key)
    }

    /// Reads a key from a decrypted sealed frame (`seal::KeyPlaintext`): the key as typed.
    pub fn from_plaintext(plain: &crate::seal::KeyPlaintext) -> Result<RecoveryKey, KeyError> {
        let text = std::str::from_utf8(plain.as_bytes()).map_err(|_| KeyError::NotAKey)?;
        Self::parse(text)
    }

    /// The 48 digits, ASCII. Pass them straight on; do not keep a copy.
    pub fn digits(&self) -> &[u8; KEY_DIGITS] {
        &self.digits
    }

    /// Calls `use_key` with the key as Windows wants it typed, "123456-123456-...", from a
    /// buffer on the stack that is zeroed afterwards.
    pub fn with_dashed<R>(&self, use_key: impl FnOnce(&str) -> R) -> R {
        let mut text = Zeroizing::new([b'-'; 55]);
        for (index, group) in self.digits.chunks(6).enumerate() {
            text[index * 7..index * 7 + 6].copy_from_slice(group);
        }
        // Only ASCII digits and hyphens were written.
        use_key(std::str::from_utf8(&text[..]).unwrap_or(""))
    }

    /// Whether two keys have the same digits.
    pub fn same_as(&self, other: &RecoveryKey) -> bool {
        self.digits[..] == other.digits[..]
    }

    #[cfg(test)]
    pub(crate) fn block(&self) -> *const u8 {
        self.digits.as_ptr()
    }
}

impl Drop for RecoveryKey {
    fn drop(&mut self) {
        self.digits.zeroize();
    }
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKey(48 digits, hidden)")
    }
}

impl fmt::Display for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("48 digits, hidden")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A valid key: every group a multiple of 11 at most 720,885.
    pub const KEY: &str = "123453-234564-345675-456786-567897-678997-111111-222222";
    pub const DIGITS: &str = "123453234564345675456786567897678997111111222222";

    /// One key over the whole of `text`.
    fn whole(text: &str) -> Vec<Range<usize>> {
        std::iter::once(0..text.len()).collect()
    }

    fn find_keys(text: &str) -> Vec<Range<usize>> {
        let mut ranges: Vec<Range<usize>> = Vec::new();
        for range in scan(text.as_bytes(), false, Before::NOTHING).keys {
            match ranges.last_mut() {
                Some(last) if last.end == range.start => last.end = range.end,
                _ => ranges.push(range),
            }
        }
        ranges
    }

    #[test]
    fn the_test_key_is_valid_and_a_bad_group_is_not() {
        for group in KEY.split('-') {
            assert!(valid_group(group.parse().unwrap()), "{group}");
        }
        assert!(valid_group(720_885));
        assert!(!valid_group(720_896));
        assert!(!valid_group(123_456));
    }

    #[test]
    fn keys_are_found_in_both_forms_with_every_separator() {
        assert_eq!(find_keys(KEY), whole(KEY));
        assert_eq!(find_keys(DIGITS), whole(DIGITS));
        for sep in [
            "-", " ", "\u{a0}", "\u{2010}", "\u{2011}", "\u{2012}", "\u{2013}", "\u{2212}",
        ] {
            let text = format!("key: {} done", KEY.replace('-', sep));
            let found = find_keys(&text);
            assert_eq!(found.len(), 1, "{sep:?}");
            assert_eq!(&text[found[0].clone()], KEY.replace('-', sep), "{sep:?}");
        }
        let mixed = "123453 234564-345675\u{2013}456786-567897-678997-111111-222222";
        assert_eq!(find_keys(mixed), whole(mixed));
    }

    #[test]
    fn a_key_printed_over_two_lines_is_one_key() {
        let groups: Vec<&str> = KEY.split('-').collect();
        for line_break in ["\n", "\r\n", "-\n", "-\r\n", " \r\n"] {
            for at in 1..8 {
                let text = format!(
                    "{}{line_break}{}",
                    groups[..at].join("-"),
                    groups[at..].join("-")
                );
                let framed = format!("out:\r\n{text}\r\nPS> ");
                let found = find_keys(&framed);
                assert_eq!(found.len(), 1, "{text:?}");
                assert_eq!(&framed[found[0].clone()], text, "{text:?}");
            }
        }
    }

    #[test]
    fn lines_of_valid_groups_join_the_run() {
        for text in [
            format!("111111\r\n{KEY}"),
            format!("{KEY}\r\n111111"),
            format!("{KEY}\n{KEY}"),
        ] {
            assert_eq!(find_keys(&text), whole(&text), "{text:?}");
        }
    }

    #[test]
    fn a_column_is_withheld_when_it_has_at_least_eight_joined_valid_groups() {
        let groups: Vec<&str> = KEY.split('-').collect();
        let column = |lines: &[&str]| lines.join("\r\n");
        let bad: Vec<&str> = groups
            .iter()
            .enumerate()
            .map(|(at, group)| if at == 3 { "222223" } else { group })
            .collect();
        let nine = [&groups[..], &["111111"]].concat();
        for text in [column(&bad), column(&groups[..7])] {
            assert_eq!(find_keys(&text), Vec::<Range<usize>>::new(), "{text:?}");
        }
        for text in [column(&groups), column(&nine)] {
            assert_eq!(find_keys(&text), whole(&text));
        }
    }

    #[test]
    fn a_cr_ending_an_open_text_may_still_become_a_crlf() {
        let held = |text: &str| scan(text.as_bytes(), true, Before::NOTHING);
        let half = "123453-234564-345675-456786-";
        // The run is held from its start while the line break may still arrive.
        assert_eq!(held(&format!("{half}\r")).hold, 0);
        assert_eq!(held(&format!("{half}\r\n")).hold, 0);
        // A withheld run holds only the separator that may still join what follows.
        let nine = format!("{KEY}-111111");
        assert_eq!(held(&format!("x {nine}\r")).hold, 2 + nine.len());
        assert_eq!(held(&format!("x {nine}\n")).hold, 2 + nine.len());
        // A closed text takes a lone CR as the end of the run.
        assert_eq!(
            find_keys(&format!("{half}\r567897")),
            Vec::<Range<usize>>::new()
        );
    }

    #[test]
    fn only_the_defined_tokens_and_runs_are_withheld() {
        let nine = format!("{KEY}-111111");
        let lead = format!("111111-{KEY}");
        let short = KEY.rsplit_once('-').unwrap().0.to_string();
        let seven = format!("{}-111111-1222222", short.rsplit_once('-').unwrap().0);
        let bad = KEY.replace("222222", "222223");
        let long_digits = format!("{DIGITS}1");
        let digits_bad = DIGITS.replace("222222", "222223");
        let double = KEY.replacen('-', "--", 1);
        let dotted = KEY.replace('-', ".");
        for text in [
            &short,
            &seven,
            &bad,
            &long_digits,
            &digits_bad,
            &double,
            &dotted,
            &format!("1{DIGITS}"),
            &DIGITS[..47],
        ] {
            assert_eq!(find_keys(text), Vec::<Range<usize>>::new(), "{text}");
        }
        assert_eq!(find_keys(&nine), whole(&nine));
        assert_eq!(find_keys(&lead), whole(&lead));
        // A key ended by a separator and a letter is still a key.
        assert_eq!(find_keys(&format!("{KEY}-x")), whole(KEY));
        assert_eq!(find_keys(&format!("{KEY} ")), whole(KEY));
    }

    #[test]
    fn a_recovery_key_reads_either_form_and_hides_its_digits() {
        let key = RecoveryKey::parse(&format!("  {KEY}\n")).unwrap();
        assert_eq!(&key.digits()[..], DIGITS.as_bytes());
        assert_eq!(format!("{key:?}"), "RecoveryKey(48 digits, hidden)");
        assert_eq!(key.to_string(), "48 digits, hidden");
        key.with_dashed(|text| assert_eq!(text, KEY));
        let other = RecoveryKey::parse(DIGITS).unwrap();
        assert!(key.same_as(&other));
        let spaced = RecoveryKey::parse(&KEY.replace('-', "\u{2212}")).unwrap();
        assert!(spaced.same_as(&key));
        assert_eq!(RecoveryKey::parse("123453").unwrap_err(), KeyError::NotAKey);
        assert_eq!(
            RecoveryKey::parse(&format!("{KEY} and more")).unwrap_err(),
            KeyError::NotAKey
        );
        assert_eq!(
            RecoveryKey::parse(&" ".repeat(200)).unwrap_err(),
            KeyError::TooLong
        );
    }

    #[test]
    fn the_exact_reader_accepts_one_key_in_each_written_form() {
        for inline in [
            "-", " ", "\u{a0}", "\u{2010}", "\u{2011}", "\u{2012}", "\u{2013}", "\u{2212}", "",
        ] {
            for ending in ["", "\n", "\r\n"] {
                let sep = format!("{inline}{ending}");
                let written = KEY.replace('-', &sep);
                let framed = format!("\t {written} \r\n");
                let key =
                    RecoveryKey::parse(&framed).expect("the exact reader rejected a written key");
                assert_eq!(key.digits(), DIGITS.as_bytes());
                assert_eq!(
                    find_separated_keys(&written).next(),
                    (!sep.is_empty()).then_some(0..written.len())
                );
            }
        }
        let nine = format!("{KEY}-123453");
        let nine_lines = nine.replace('-', "\r\n");
        for text in [
            nine.as_str(),
            &nine_lines,
            &format!("key: {KEY}"),
            &format!("{KEY} done"),
            &format!("{KEY}-"),
            &DIGITS[..47],
            &format!("{DIGITS}1"),
        ] {
            assert_eq!(
                RecoveryKey::parse(text).unwrap_err(),
                KeyError::NotAKey,
                "the exact reader accepted more or fewer than eight groups or surrounding text"
            );
        }
        assert!(
            find_separated_keys(&nine).next().is_none(),
            "key lookup accepted nine joined groups"
        );
        assert!(
            find_separated_keys(&nine_lines).next().is_none(),
            "key lookup sliced a nine-group column"
        );
        let prose = format!(
            "Volume 3\r\n{}\r\n3 volumes found",
            KEY.replace('-', "\r\n")
        );
        let range = find_separated_keys(&prose)
            .next()
            .expect("key lookup rejected an exact eight-group run in prose");
        assert_eq!(&prose[range], KEY.replace('-', "\r\n"));
    }

    #[test]
    fn an_open_scan_reports_the_eighth_group_and_each_continuation() {
        let text = format!("{KEY}\u{2013}\r\n123453-234564-");
        let eight = KEY.len();
        let nine = eight + "\u{2013}\r\n123453".len();
        let ten = text.len() - 1;
        let scanned = scan(text.as_bytes(), true, Before::NOTHING);
        assert_eq!(
            scanned.keys,
            [0..eight, eight..nine, nine..ten],
            "completed groups were not withheld as they arrived"
        );
        assert_eq!(
            scanned.hold, ten,
            "only the trailing gap should remain held"
        );
    }

    #[test]
    fn scan_state_can_resume_or_replay_at_each_byte() {
        let wrapped = KEY.replace('-', "\u{2212}\r\n");
        let text = format!(
            "before 333333\n{wrapped}\u{a0}123453\n3 things\r{DIGITS} {DIGITS}1 {KEY}-123453-\r"
        );
        let b = text.as_bytes();
        let whole = scan(b, false, Before::NOTHING);
        fn covered(ranges: &[Range<usize>], offset: usize) -> impl Iterator<Item = usize> + '_ {
            ranges
                .iter()
                .flat_map(move |r| r.start + offset..r.end + offset)
        }
        for at in 0..=b.len() {
            let prefix = scan(&b[..at], true, Before::NOTHING);
            assert!(
                at - prefix.hold <= 7 * (6 + 5) + 6,
                "scanner held too many bytes at {at}"
            );
            let resumed = scan(&b[at..], false, prefix.tail);
            assert_eq!(resumed.tail, whole.tail, "tail state changed at byte {at}");
            assert!(
                covered(&resumed.keys, at).eq(covered(&whole.keys, 0).filter(|&i| i >= at)),
                "resumed ranges disagree after byte {at}"
            );
            let replayed = scan(&b[prefix.hold..], false, prefix.before_hold);
            assert!(
                covered(&prefix.keys, 0)
                    .chain(covered(&replayed.keys, prefix.hold))
                    .eq(covered(&whole.keys, 0)),
                "replayed ranges disagree at byte {at}"
            );
        }
    }

    #[test]
    fn a_key_registers_its_guard_before_holding_digits() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        struct ObserveDrop(Arc<AtomicBool>);
        impl Drop for ObserveDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        let released = Arc::new(AtomicBool::new(false));
        let key = RecoveryKey::parse_with_guard(KEY, |digits| {
            assert_eq!(digits, &[0; KEY_DIGITS]);
            Some(ObserveDrop(released.clone()))
        })
        .unwrap();
        assert_eq!(key.digits(), DIGITS.as_bytes());
        assert!(!released.load(Ordering::Relaxed));
        assert!(crate::zeroing::freed_zeroed(key.block(), || drop(key)));
        assert!(released.load(Ordering::Relaxed));
    }
}
