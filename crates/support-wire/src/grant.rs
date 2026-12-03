//! Local, link-scoped command anchors. These values never reconstruct time from a grant's
//! arrival: Ready causally precedes the relay computing its remaining validity, so charging
//! that remaining validity from Ready is conservative even across a delayed successful flush.
use std::collections::BTreeMap;

use crate::ids::{ExecId, GrantId};

#[derive(Default)]
pub struct GrantAnchors(BTreeMap<ExecId, (GrantId, u64)>);

impl GrantAnchors {
    /// `at_ms` is sampled before Ready is written. Existing anchors cannot be renewed by
    /// duplicate prepares. The owner drops this book with its authenticated link.
    pub fn prepare(&mut self, id: ExecId, nonce: GrantId, at_ms: u64) -> Option<GrantId> {
        if let Some((nonce, _)) = self.0.get(&id) {
            return Some(*nonce);
        }
        if self.0.len() == crate::limits::EXEC_TABLE_ENTRIES {
            return None;
        }
        self.0.insert(id, (nonce, at_ms));
        Some(nonce)
    }

    pub fn anchor(&self, id: ExecId, nonce: GrantId) -> Option<u64> {
        self.0
            .get(&id)
            .and_then(|&(expected, at)| (expected == nonce).then_some(at))
    }

    /// Only the relay's final acknowledgement retires an execution on this link.
    pub fn acknowledge(&mut self, id: ExecId) {
        self.0.remove(&id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successful_delivery_delay_never_renews_authority() {
        let mut book = GrantAnchors::default();
        let id = ExecId([1; 16]);
        let nonce = GrantId([2; 16]);
        book.prepare(id, nonce, 100);
        // The relay encodes 1000 ms after Ready. Successful transport flush can take any
        // amount of time; neither receipt nor duplicate preparation may reset the anchor.
        for delay in [0, 1_000, 86_400_000, u64::MAX / 2] {
            assert_eq!(book.prepare(id, GrantId([3; 16]), 100 + delay), Some(nonce));
            let deadline = book.anchor(id, nonce).unwrap().saturating_add(1_000);
            assert_eq!(deadline, 1_100);
            assert_eq!(100 + delay < deadline, delay < 1_000);
        }
        assert_eq!(book.anchor(id, GrantId([3; 16])), None);
        assert_eq!(book.anchor(ExecId([4; 16]), nonce), None);
    }

    #[test]
    fn final_ack_releases_capacity_without_aliasing_another_link() {
        let mut book = GrantAnchors::default();
        for n in 0..crate::limits::EXEC_TABLE_ENTRIES {
            assert!(book
                .prepare(ExecId((n as u128).to_be_bytes()), GrantId([1; 16]), 10)
                .is_some());
        }
        let extra = ExecId([255; 16]);
        assert_eq!(book.prepare(extra, GrantId([2; 16]), 20), None);
        book.acknowledge(ExecId([0; 16]));
        assert!(book.prepare(extra, GrantId([2; 16]), 20).is_some());
        assert_eq!(
            GrantAnchors::default().anchor(extra, GrantId([2; 16])),
            None
        );
    }
}
