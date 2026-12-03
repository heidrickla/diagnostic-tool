//! The app's retained action records and the relay's durable journal cursor.
use std::collections::VecDeque;
use std::ops::RangeInclusive;
use std::time::{SystemTime, UNIX_EPOCH};

use support_wire::{
    action::{ActionRecord, GapCount, JournalEntry, JournalGap},
    filter::MessageFilter,
    limits,
    messages::{AppToRelay, JournalEntries},
    text::Filtered,
};

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Retention {
    Acknowledged,
    Offline,
    Gap,
}

#[derive(Clone)]
pub(crate) struct DroppedRun {
    pub(crate) range: JournalGap,
    pub(crate) retention: Retention,
}

pub struct ActionJournal {
    capacity: usize,
    entries: VecDeque<JournalEntry>,
    dropped: Vec<DroppedRun>,
    offline: VecDeque<DroppedRun>,
    filter: MessageFilter,
    head: u64,
    through: u64,
    offered: VecDeque<JournalEntry>,
    gap_offer: Option<GapOffer>,
    relay_gaps: VecDeque<RangeInclusive<u64>>,
}

struct GapOffer {
    through: u64,
    uncertain: bool,
}

impl Default for ActionJournal {
    fn default() -> Self {
        Self::new(limits::JOURNAL_ENTRIES)
    }
}

impl ActionJournal {
    pub(crate) fn new(capacity: usize) -> Self {
        assert!(capacity > 0);
        Self {
            capacity,
            entries: VecDeque::new(),
            dropped: Vec::new(),
            offline: VecDeque::new(),
            filter: MessageFilter::new(),
            head: 0,
            through: 0,
            offered: VecDeque::new(),
            gap_offer: None,
            relay_gaps: VecDeque::new(),
        }
    }

    pub(crate) fn has_room(&self) -> bool {
        self.entries.len() < self.capacity
            || self
                .entries
                .front()
                .is_some_and(|entry| entry.index <= self.through)
    }

    pub(crate) fn append(
        &mut self,
        record: ActionRecord,
        reachable: bool,
    ) -> Option<&ActionRecord> {
        if reachable && !self.has_room() {
            return None;
        }
        let at_ms = now_ms();
        let record = self.filtered(record);
        if self.entries.len() == self.capacity {
            let entry = self.entries.pop_front().expect("full journal");
            if entry.index <= self.through {
                self.remember_eviction(&entry);
            } else if self
                .offered
                .back()
                .is_none_or(|last| entry.index > last.index)
            {
                let run = DroppedRun::new(&entry, Retention::Offline);
                if let Some(tail) = self
                    .offline
                    .back_mut()
                    .filter(|tail| tail.range.to + 1 == run.range.from)
                {
                    tail.extend(run);
                } else {
                    self.offline.push_back(run);
                }
            }
        }
        self.head += 1;
        self.entries.push_back(JournalEntry {
            index: self.head,
            at_ms,
            record,
        });
        self.entries.back().map(|entry| &entry.record)
    }

    /// The record's typed text read after the records before it. Its fields keep their source
    /// shape, so the stored record, and every page sent from it, reads as the original did.
    fn filtered(&mut self, mut record: ActionRecord) -> ActionRecord {
        // Leave space for the relay's envelope and redaction by the writer.
        if self.filter.filter_record(&mut record).is_ok()
            && json_len(&record) <= limits::CATCHUP_PAGE_MAX / 4
        {
            return record;
        }
        record.command = Filtered::new("Action details unavailable");
        record.args = Default::default();
        record.progress = None;
        record.outcome = None;
        record.set_error("Action details could not be recorded in the journal");
        record
    }

    pub(crate) fn note_offer(&mut self, through: u64) -> bool {
        if !self.offered.is_empty() {
            return false;
        }
        self.offered.extend(
            self.entries
                .iter()
                .skip_while(|entry| entry.index <= self.through)
                .take_while(|entry| entry.index <= through)
                .cloned(),
        );
        true
    }

    pub(crate) fn trim_offer(&mut self, through: u64) {
        self.offered.retain(|entry| entry.index <= through);
    }

    pub(crate) fn acknowledge(&mut self, through: u64) -> bool {
        if through > self.head || through < self.through || self.cursor_is_ambiguous(through) {
            return false;
        }
        if through > self.through {
            if let Some(gap) = self.gap_offer.take().filter(|gap| gap.through == through) {
                self.relay_gaps.push_back(self.through + 1..=gap.through);
            }
        }
        self.through = through;
        while self
            .offered
            .front()
            .is_some_and(|entry| entry.index <= through)
        {
            let entry = self.offered.pop_front().expect("checked");
            if self
                .entries
                .front()
                .is_none_or(|first| entry.index < first.index)
            {
                self.remember_eviction(&entry);
            }
        }
        while self
            .offline
            .front()
            .is_some_and(|run| run.range.to <= through)
        {
            let mut run = self.offline.pop_front().expect("checked");
            run.retention = Retention::Acknowledged;
            self.remember(run);
        }
        true
    }

    pub(crate) fn resume_from(&mut self, through: u64) -> bool {
        if !self.acknowledge(through) {
            return false;
        }
        while let Some(mut run) = self.offline.pop_front() {
            run.retention = Retention::Gap;
            self.remember(run);
        }
        true
    }

    pub(crate) fn offer_gap_instead(&mut self, uncertain: bool) {
        let endpoint = if uncertain {
            // A single index cannot overlap the tail of a late partial write.
            self.offered.front()
        } else {
            self.offered.back()
        };
        self.gap_offer = endpoint.map(|entry| GapOffer {
            through: entry.index,
            uncertain,
        });
    }

    pub(crate) fn cursor_is_ambiguous(&self, through: u64) -> bool {
        // A cumulative ACK at this index could describe the summary or a late action.
        self.gap_offer
            .as_ref()
            .is_some_and(|gap| gap.uncertain && gap.through == through)
    }

    fn remember_eviction(&mut self, entry: &JournalEntry) {
        while self
            .relay_gaps
            .front()
            .is_some_and(|gap| *gap.end() < entry.index)
        {
            self.relay_gaps.pop_front();
        }
        let retention = if self
            .relay_gaps
            .front()
            .is_some_and(|gap| gap.contains(&entry.index))
        {
            Retention::Gap
        } else {
            Retention::Acknowledged
        };
        self.remember(DroppedRun::new(entry, retention));
    }

    fn remember(&mut self, run: DroppedRun) {
        if let Some(tail) = self.dropped.last_mut().filter(|tail| {
            tail.retention == run.retention
                && tail.range.to + 1 == run.range.from
                && (tail.retention != Retention::Gap || tail.range.to > self.through)
        }) {
            tail.extend(run);
        } else {
            self.dropped.push(run);
        }
    }

    pub(crate) fn page(&self, after: u64) -> Option<AppToRelay> {
        if let Some(first) = self
            .offered
            .front()
            .filter(|first| first.index == after + 1)
        {
            if let Some(gap_offer) = &self.gap_offer {
                let mut runs = self
                    .offered
                    .iter()
                    .take_while(|entry| entry.index <= gap_offer.through)
                    .map(|entry| DroppedRun::new(entry, Retention::Gap));
                let mut gap = runs.next().expect("nonempty offer");
                for run in runs {
                    gap.extend(run);
                }
                return Some(AppToRelay::JournalGap(gap.range));
            }
            return Some(AppToRelay::JournalEntries(JournalEntries {
                from: first.index,
                entries: self.offered.iter().cloned().collect(),
            }));
        }
        if let Some(run) = self
            .dropped
            .iter()
            .find(|run| run.retention == Retention::Gap && run.range.from == after + 1)
        {
            return Some(AppToRelay::JournalGap(run.range.clone()));
        }
        let mut entries = Vec::new();
        let mut bytes = 256;
        let skip = (after + 1).checked_sub(self.entries.front()?.index)? as usize;
        for entry in self.entries.iter().skip(skip) {
            bytes += json_len(entry) + 1;
            if bytes > limits::CATCHUP_PAGE_MAX {
                break;
            }
            entries.push(entry.clone());
        }
        Some(AppToRelay::JournalEntries(JournalEntries {
            from: entries.first()?.index,
            entries,
        }))
    }

    pub fn snapshot(&self) -> JournalSnapshot {
        let mut dropped = self.dropped.clone();
        dropped.extend(self.offline.iter().cloned());
        dropped.sort_by_key(|run| run.range.from);
        let entries = self
            .offered
            .iter()
            .take_while(|entry| {
                self.entries
                    .front()
                    .is_none_or(|first| entry.index < first.index)
            })
            .chain(&self.entries)
            .cloned()
            .collect();
        JournalSnapshot {
            entries,
            dropped,
            through: self.through,
            summaries_only: self
                .entries
                .front()
                .is_some_and(|entry| self.relay_gaps.iter().any(|gap| *gap.end() >= entry.index)),
        }
    }
}

/// Bytes `value` takes as JSON, counted without keeping a copy of its text.
fn json_len(value: &impl serde::Serialize) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, value).expect("journal records serialize");
    count.0
}

impl DroppedRun {
    fn new(entry: &JournalEntry, retention: Retention) -> Self {
        Self {
            range: JournalGap {
                from: entry.index,
                to: entry.index,
                first_ms: entry.at_ms,
                last_ms: entry.at_ms,
                counts: entry
                    .record
                    .state
                    .is_final()
                    .then_some(GapCount {
                        kind: entry.record.kind,
                        state: entry.record.state,
                        count: 1,
                    })
                    .into_iter()
                    .collect(),
            },
            retention,
        }
    }

    fn extend(&mut self, next: Self) {
        self.range.to = next.range.to;
        self.range.first_ms = self.range.first_ms.min(next.range.first_ms);
        self.range.last_ms = self.range.last_ms.max(next.range.last_ms);
        for count in next.range.counts {
            if let Some(previous) = self
                .range
                .counts
                .iter_mut()
                .find(|previous| previous.kind == count.kind && previous.state == count.state)
            {
                previous.count += count.count;
            } else {
                self.range.counts.push(count);
            }
        }
    }
}

#[derive(Default)]
pub struct JournalSnapshot {
    pub(crate) entries: Vec<JournalEntry>,
    pub(crate) dropped: Vec<DroppedRun>,
    pub(crate) through: u64,
    pub(crate) summaries_only: bool,
}

#[cfg(feature = "e2e")]
impl JournalSnapshot {
    /// Every entry as one JSON line, for the end-to-end canary search.
    pub fn dump(&self) -> String {
        let lines = self
            .entries
            .iter()
            .map(|entry| serde_json::to_string(entry).expect("a journal entry serializes"));
        lines.collect::<Vec<_>>().join("\n")
    }
}

#[cfg(test)]
mod tests {
    use support_wire::action::{ActionKind, ActionState, Actor};
    use support_wire::filter::OutboundFilter;
    use support_wire::ids::ActionId;

    use super::*;

    const KEY: &str = "123453-234564-345675-456786-567897-678997-111111-222222";
    const REST: &str = "-333333-444444-555555-666666-777777-888888-999999 done";

    fn record(command: &str, error: Option<&str>, outcome: Option<&str>) -> ActionRecord {
        ActionRecord {
            action_id: ActionId([1; 16]),
            exec_id: None,
            actor: Actor::App,
            kind: ActionKind::Session,
            command: Filtered::new(command),
            args: Default::default(),
            started_ms: None,
            ended_ms: None,
            state: ActionState::Failed,
            outcome: outcome.map(Filtered::new),
            error: error.map(Filtered::new),
            progress: None,
        }
    }

    fn sent(body: &AppToRelay) -> String {
        String::from(&*OutboundFilter::new().encode(body).unwrap())
    }

    /// A field whose key was withheld when it was made still continues its run into the next
    /// field and the next record: the journal keeps the reading of the original source. Fields
    /// are read in serialized order (command, error, outcome), so a command of ordinary text
    /// ends a run carried from the record before.
    #[test]
    fn a_journaled_record_keeps_the_source_reading_of_a_withheld_run() {
        let error = format!("A: {KEY}");
        let together = record("session.check", Some(&error), Some(REST));
        let direct = sent(&AppToRelay::JournalEntries(JournalEntries {
            from: 1,
            entries: vec![JournalEntry {
                index: 1,
                at_ms: 1,
                record: together.clone(),
            }],
        }));
        assert!(!direct.contains("333333"), "control: {direct}");

        let mut journal = ActionJournal::default();
        journal.append(together, true).unwrap();
        journal
            .append(record("", Some(&error), None), true)
            .unwrap();
        journal.append(record("", None, Some(REST)), true).unwrap();
        journal
            .append(record("", Some(&error), None), true)
            .unwrap();
        for entry in &journal.snapshot().entries {
            let outcome = entry.record.outcome.as_deref().unwrap_or_default();
            assert!(
                !outcome.contains("333333"),
                "stored {}: {outcome}",
                entry.index
            );
        }
        let page = journal.page(0).unwrap();
        let frame = sent(&page);
        assert!(!frame.contains("333333"), "journal page: {frame}");

        let ended = journal
            .append(record("session.check", None, Some(REST)), true)
            .unwrap();
        assert_eq!(
            ended.outcome.as_deref(),
            Some(REST),
            "control: ordinary text ends the carried run"
        );
    }
}
