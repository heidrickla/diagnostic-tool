//! The argument parser the toolkit tools share: `--flag value` and `--switch` arguments read
//! against a tool's usage text, so the usage is the one statement of what a tool accepts.
use std::collections::{HashMap, HashSet};

/// Parsed `--flag value` and `--switch` arguments. A flag takes a value when the tool's
/// usage text shows it as `--flag N` or `--flag NAME` (an upper-case word after it).
#[derive(Debug, Default, PartialEq)]
pub struct Args {
    values: HashMap<String, Vec<String>>,
    switches: HashSet<String>,
}

impl Args {
    pub fn parse(args: &[String], usage: &str) -> Result<Self, String> {
        let known = flags(usage);
        let mut parsed = Self::default();
        let mut args = args.iter();
        while let Some(flag) = args.next() {
            match known.get(flag.as_str()) {
                Some(true) => {
                    let value = args
                        .next()
                        .ok_or_else(|| format!("{flag} needs a value\n{usage}"))?;
                    parsed
                        .values
                        .entry(flag.clone())
                        .or_default()
                        .push(value.clone());
                }
                Some(false) => {
                    parsed.switches.insert(flag.clone());
                }
                None => return Err(format!("unknown option {flag}\n{usage}")),
            }
        }
        Ok(parsed)
    }

    pub fn switch(&self, flag: &str) -> bool {
        self.switches.contains(flag)
    }

    /// Every value given for a repeatable flag, in order.
    pub fn all(&self, flag: &str) -> &[String] {
        self.values.get(flag).map_or(&[], Vec::as_slice)
    }

    /// The last value given for a flag.
    pub fn value(&self, flag: &str) -> Option<&str> {
        self.all(flag).last().map(String::as_str)
    }

    /// A whole number within `min..=max`, or `default` when the flag is absent.
    pub fn number(&self, flag: &str, default: u64, min: u64, max: u64) -> Result<u64, String> {
        let Some(text) = self.value(flag) else {
            return Ok(default);
        };
        let value: u64 = text
            .parse()
            .map_err(|_| format!("{flag} takes a whole number, not {text}"))?;
        if !(min..=max).contains(&value) {
            return Err(format!("{flag} must be from {min} to {max}"));
        }
        Ok(value)
    }
}

/// Flags whose usage placeholder is `N`, with the range their option line states
/// ("1 to 365", "at most 365"), if it states one.
pub(crate) fn numeric_flags(usage: &str) -> HashMap<&str, Option<(u64, u64)>> {
    let trim = |word: &str| -> String {
        word.trim_matches(|c: char| matches!(c, '[' | ']' | '|' | ',' | ';' | '(' | ')' | '.'))
            .to_owned()
    };
    let mut numeric = HashMap::new();
    let words: Vec<&str> = usage.split_whitespace().collect();
    for pair in words.windows(2) {
        let flag = pair[0].trim_matches(|c: char| matches!(c, '[' | ']' | '|' | ',' | '(' | ')'));
        if flag.starts_with("--") && trim(pair[1]) == "N" {
            numeric.insert(flag, None);
        }
    }
    for line in usage.lines() {
        let words: Vec<String> = line.split_whitespace().map(trim).collect();
        let Some(entry) = words
            .first()
            .and_then(|flag| numeric.get_mut(flag.as_str()))
        else {
            continue;
        };
        let number = |index: usize| words.get(index).and_then(|w| w.parse::<u64>().ok());
        for index in 1..words.len() {
            if words[index] == "to" {
                if let (Some(min), Some(max)) = (number(index - 1), number(index + 1)) {
                    *entry = Some((min, max));
                }
            } else if words[index] == "at" && words.get(index + 1).is_some_and(|w| w == "most") {
                if let Some(max) = number(index + 2) {
                    *entry = Some((0, max));
                }
            }
        }
    }
    numeric
}

/// Flags named in a usage text, and whether each takes a value.
fn flags(usage: &str) -> HashMap<&str, bool> {
    let mut known = HashMap::new();
    let words: Vec<&str> = usage.split_whitespace().collect();
    for (index, word) in words.iter().enumerate() {
        let word = word.trim_matches(|c: char| matches!(c, '[' | ']' | '|' | ',' | '(' | ')'));
        if let Some(name) = word.strip_prefix("--") {
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_lowercase() || c == '-') {
                continue;
            }
            let takes = words.get(index + 1).is_some_and(|next| {
                let next = next.trim_matches(|c: char| matches!(c, '[' | ']' | ',' | '.'));
                !next.is_empty() && next.chars().all(|c| c.is_ascii_uppercase())
            });
            let entry = known.entry(word).or_insert(false);
            *entry |= takes;
        }
    }
    known
}
