//! Redacted text and the non-secret source shape needed when another fragment follows it.
use std::ops::Range;

use zeroize::{Zeroize, Zeroizing};

use super::{find, merge, render, Befores, Withheld};
use crate::key::ABSTRACT_DIGIT;

#[derive(Clone, Debug)]
pub(crate) struct Span {
    source: Range<usize>,
    shown: Range<usize>,
    linear: bool,
}

impl Span {
    pub(super) fn linear(source: Range<usize>, shown: usize) -> Self {
        let length = source.len();
        Self {
            source,
            shown: shown..shown + length,
            linear: true,
        }
    }

    pub(super) fn redacted(source: Range<usize>, shown: Range<usize>) -> Self {
        Self {
            source,
            shown,
            linear: false,
        }
    }

    fn project(&self, range: &Range<usize>) -> Option<Range<usize>> {
        let start = self.source.start.max(range.start);
        let end = self.source.end.min(range.end);
        (start < end).then(|| {
            if self.linear {
                self.shown.start + start - self.source.start
                    ..self.shown.start + end - self.source.start
            } else {
                self.shown.clone()
            }
        })
    }
}

#[derive(Clone, Default)]
pub(crate) struct Fragment {
    pub(super) text: String,
    pub(super) source: Zeroizing<Vec<u8>>,
    spans: Vec<Span>,
}

impl Fragment {
    pub(crate) fn new(text: &str) -> Self {
        let mut fragment = Self::literal(text);
        let found = find(fragment.source.as_slice(), false, Befores::default());
        fragment.redact(
            Withheld {
                ranges: found.withheld,
                raw: found.raw,
            },
            false,
        );
        fragment
    }

    /// A stream piece already settled by its stream filter, or generated syntax.
    pub(super) fn literal(text: &str) -> Self {
        Self {
            text: text.to_owned(),
            source: Zeroizing::new(text.as_bytes().to_vec()),
            spans: vec![Span::linear(0..text.len(), 0)],
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.text
    }

    fn project(&self, ranges: &[Range<usize>]) -> Vec<Range<usize>> {
        let mut projected: Vec<_> = ranges
            .iter()
            .flat_map(|range| self.spans.iter().filter_map(|span| span.project(range)))
            .collect();
        projected.sort_by_key(|range| range.start);
        merge(projected)
    }

    /// Redact source ranges without losing their shape or confusing a generated mark with input.
    pub(super) fn redact(&mut self, withheld: Withheld, console: bool) -> bool {
        let ranges = merge_sorted(&withheld.ranges);
        let raw = self.project(&withheld.raw);
        let shown = self.project(&ranges);
        if shown.is_empty() {
            return false;
        }
        let escapes = find(self.text.as_bytes(), false, Befores::default()).escapes;
        let mut text = String::with_capacity(self.text.len());
        let next = if console {
            let Some(masked) = (Withheld { ranges: shown, raw }).mask(&self.text, &escapes) else {
                return false;
            };
            text = masked;
            self.spans.clone()
        } else {
            let layout = render(
                &self.text,
                &shown,
                &raw,
                &escapes,
                0..self.text.len(),
                false,
                &mut text,
            );
            compose(&self.spans, &layout)
        };
        // Only the shape of recognized digits survives. The abstract byte is not valid UTF-8
        // and cannot be introduced by a person's text. It scans as a valid zero digit.
        for range in ranges {
            for byte in &mut self.source[range] {
                if byte.is_ascii_digit() {
                    *byte = ABSTRACT_DIGIT;
                }
            }
        }
        let changed = text != self.text;
        self.replace_text(text);
        self.spans = next;
        changed
    }

    /// Shown text can hold partial key residue, so the text it replaces is zeroed.
    fn replace_text(&mut self, text: String) {
        self.text.zeroize();
        self.text = text;
    }

    /// This text cut to at most `max_bytes` with a stated mark and read again as a whole, so a
    /// cut can neither split a key past the filter nor shorten a longer number into one. The
    /// kept part keeps its source shape; a cut inside a generated mark keeps none of the mark.
    pub(crate) fn cut(&self, max_bytes: usize) -> Self {
        if self.text.len() <= max_bytes {
            return self.clone();
        }
        let mark = |cut: usize| format!(" [cut: {cut} bytes not shown]");
        let mut keep = max_bytes.saturating_sub(mark(self.text.len()).len());
        while keep > 0 && !self.text.is_char_boundary(keep) {
            keep -= 1;
        }
        if let Some(inside) = self
            .spans
            .iter()
            .find(|span| !span.linear && span.shown.start < keep && keep < span.shown.end)
        {
            keep = inside.shown.start;
        }
        let spans: Vec<Span> = self
            .spans
            .iter()
            .filter(|span| span.shown.start < keep)
            .map(|span| Span {
                source: if span.linear {
                    span.source.start
                        ..span.source.start + span.shown.end.min(keep) - span.shown.start
                } else {
                    span.source.clone()
                },
                shown: span.shown.start..span.shown.end.min(keep),
                linear: span.linear,
            })
            .collect();
        // Escapes kept after a mark lie inside its source range, so the furthest end counts.
        let source = spans.iter().map(|span| span.source.end).max().unwrap_or(0);
        let kept = Self {
            text: self.text[..keep].to_owned(),
            source: Zeroizing::new(self.source[..source].to_vec()),
            spans,
        };
        Self::joined([&kept, &Self::literal(&mark(self.text.len() - keep))], "")
    }

    pub(crate) fn joined<'a>(parts: impl IntoIterator<Item = &'a Self>, separator: &str) -> Self {
        let separator = Self::new(separator);
        let mut result = Self::default();
        for (index, part) in parts.into_iter().enumerate() {
            if index != 0 {
                result.append(&separator);
            }
            result.append(part);
        }
        let found = find(&result.source, false, Befores::default());
        result.redact(
            Withheld {
                ranges: found.withheld,
                raw: found.raw,
            },
            false,
        );
        result
    }

    fn append(&mut self, part: &Self) {
        let source = self.source.len();
        let shown = self.text.len();
        self.source.extend_from_slice(&part.source);
        self.text.push_str(&part.text);
        self.spans.extend(part.spans.iter().map(|span| Span {
            source: source + span.source.start..source + span.source.end,
            shown: shown + span.shown.start..shown + span.shown.end,
            linear: span.linear,
        }));
    }

    /// Collision suffixes are generated labels, not more source text to reset the scanner.
    pub(crate) fn label(&mut self, label: &str) {
        assert!(label.starts_with(&self.text));
        self.replace_text(label.to_owned());
    }
}

fn merge_sorted(ranges: &[Range<usize>]) -> Vec<Range<usize>> {
    let mut ranges = ranges.to_vec();
    ranges.sort_by_key(|range| range.start);
    merge(ranges)
}

fn compose(previous: &[Span], next: &[Span]) -> Vec<Span> {
    let mut result = Vec::new();
    for old in previous {
        for new in next {
            let start = old.shown.start.max(new.source.start);
            let end = old.shown.end.min(new.source.end);
            if start >= end {
                continue;
            }
            let source = if old.linear {
                old.source.start + start - old.shown.start..old.source.start + end - old.shown.start
            } else {
                old.source.clone()
            };
            let shown = new.project(&(start..end)).expect("overlap checked");
            result.push(Span {
                source,
                shown,
                linear: old.linear && new.linear,
            });
        }
    }
    result
}

impl Drop for Fragment {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

impl std::fmt::Debug for Fragment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.text.fmt(f)
    }
}
impl PartialEq for Fragment {
    fn eq(&self, other: &Self) -> bool {
        self.text == other.text
    }
}
impl Eq for Fragment {}
impl PartialOrd for Fragment {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Fragment {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.text.cmp(&other.text)
    }
}
impl std::hash::Hash for Fragment {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.text.hash(state);
    }
}
