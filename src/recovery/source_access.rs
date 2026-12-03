//! One run's ownership of calls and handles that may reach its source device.
use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

#[derive(Default)]
struct State {
    disk: Option<u32>,
    next: u64,
    holders: BTreeMap<u64, Holder>,
    cycling: bool,
    epoch: u64,
    sent: bool,
    pending: bool,
    cycle_reason: Option<String>,
    cycle_result: Option<String>,
    sent_abandoned: Vec<&'static str>,
    late_log: Option<(super::events::EventLog, super::events::Figures)>,
}

#[derive(Clone, Copy)]
struct Holder {
    name: &'static str,
    abandoned: bool,
}

#[derive(Default)]
struct Unbound {
    next: u64,
    holders: BTreeMap<u64, Holder>,
    bound: BTreeMap<u64, Holder>,
    cycling: bool,
}

static UNBOUND: OnceLock<Mutex<Unbound>> = OnceLock::new();

fn unbound() -> &'static Mutex<Unbound> {
    UNBOUND.get_or_init(|| Mutex::new(Unbound::default()))
}

pub struct UnboundToken(u64);

pub enum SourceToken {
    Bound(AccessToken),
    Unbound(UnboundToken),
}

impl SourceToken {
    pub fn abandon(&self) {
        match self {
            Self::Bound(token) => token.abandon(),
            Self::Unbound(token) => token.abandon(),
        }
    }

    pub fn late_log(&self) -> Option<(super::events::EventLog, super::events::Figures)> {
        match self {
            Self::Bound(token) => token.late_log(),
            Self::Unbound(_) => None,
        }
    }
}

/// The token outlives closing every handle in the owned value.
pub struct SourceHandle<T> {
    value: T,
    tokens: Vec<SourceToken>,
}

impl<T> SourceHandle<T> {
    pub fn new(value: T, token: SourceToken) -> Self {
        Self {
            value,
            tokens: vec![token],
        }
    }

    pub fn bind(&mut self, tokens: Vec<AccessToken>) {
        self.tokens = tokens.into_iter().map(SourceToken::Bound).collect();
    }

    pub fn value_mut(&mut self) -> &mut T {
        &mut self.value
    }
}

impl<T> Deref for SourceHandle<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> DerefMut for SourceHandle<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.value
    }
}

impl UnboundToken {
    pub fn abandon(&self) {
        if let Some(holder) = unbound()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .holders
            .get_mut(&self.0)
        {
            holder.abandoned = true;
        }
    }
}

impl Drop for UnboundToken {
    fn drop(&mut self) {
        unbound()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .holders
            .remove(&self.0);
    }
}

#[derive(Clone, Default)]
pub struct SourceAccess(Arc<Mutex<State>>);

pub struct AccessToken {
    access: SourceAccess,
    id: u64,
    cycle: bool,
    global_cycle: bool,
    global_id: Option<u64>,
    epoch: u64,
}

impl AccessToken {
    /// A completed call whose data the rescue discarded does not delay a surprise reset.
    pub fn abandon(&self) {
        let mut global = unbound().lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self.access.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(holder) = state.holders.get_mut(&self.id) {
            holder.abandoned = true;
        }
        if let Some(id) = self.global_id {
            if let Some(holder) = global.bound.get_mut(&id) {
                holder.abandoned = true;
            }
        }
    }

    /// Called immediately before issuing the hub IOCTL, while the cycle claim is held.
    pub fn mark_sent(&self) -> Option<Vec<&'static str>> {
        let global = unbound().lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self.access.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.cycle || state.epoch != self.epoch || !state.pending || state.sent {
            return None;
        }
        state.sent = true;
        state.pending = false;
        let mut names: Vec<_> = state
            .holders
            .values()
            .filter(|h| h.abandoned)
            .map(|h| h.name)
            .collect();
        if self.global_cycle {
            names.extend(
                global
                    .holders
                    .values()
                    .filter(|h| h.abandoned)
                    .map(|h| h.name),
            );
            names.extend(
                global
                    .bound
                    .values()
                    .filter(|h| h.abandoned)
                    .map(|h| h.name),
            );
        }
        names.sort_unstable();
        names.dedup();
        state.sent_abandoned = names.clone();
        Some(names)
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn late_log(&self) -> Option<(super::events::EventLog, super::events::Figures)> {
        self.access
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .late_log
            .clone()
    }
}

impl SourceAccess {
    /// Covers a physical open before its run and identity can be attached.
    pub fn enter_unbound(name: &'static str) -> Result<UnboundToken, String> {
        let mut global = unbound().lock().unwrap_or_else(PoisonError::into_inner);
        if global.cycling {
            return Err("a source USB port is being cycled".into());
        }
        global.next += 1;
        let id = global.next;
        global.holders.insert(
            id,
            Holder {
                name,
                abandoned: false,
            },
        );
        Ok(UnboundToken(id))
    }

    pub fn start_drop(&self) -> u64 {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.epoch += 1;
        state.sent = false;
        state.pending = false;
        state.cycle_reason = None;
        state.cycle_result = None;
        state.sent_abandoned.clear();
        state.epoch
    }

    pub fn set_cycle_reason(&self, reason: Option<String>) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cycle_reason = reason;
    }

    pub fn cycle_reason(&self) -> Option<String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cycle_reason
            .clone()
    }

    pub fn set_cycle_result(&self, result: String) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cycle_result = Some(result);
    }

    pub fn set_cycle_result_for(&self, epoch: u64, result: String) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.epoch == epoch {
            state.cycle_result = Some(result);
        }
    }

    pub fn cycle_result(&self) -> Option<String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cycle_result
            .clone()
    }

    pub fn set_late_log(&self, log: super::events::EventLog, figures: super::events::Figures) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .late_log = Some((log, figures));
    }

    pub fn epoch(&self) -> u64 {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).epoch
    }

    pub fn sent(&self) -> bool {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).sent
    }

    pub fn pending(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pending
    }

    pub fn request_cycle(&self) -> Result<(), String> {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.sent {
            return Err("a USB port cycle was already sent for this drop".into());
        }
        state.pending = true;
        Ok(())
    }

    pub fn clear_pending(&self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pending = false;
    }

    pub fn abandoned(&self) -> Vec<&'static str> {
        let global = unbound().lock().unwrap_or_else(PoisonError::into_inner);
        let state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut names: Vec<_> = state
            .holders
            .values()
            .filter(|h| h.abandoned)
            .map(|h| h.name)
            .collect();
        if state.disk.is_some() {
            names.extend(
                global
                    .holders
                    .values()
                    .filter(|h| h.abandoned)
                    .map(|h| h.name),
            );
            names.extend(
                global
                    .bound
                    .values()
                    .filter(|h| h.abandoned)
                    .map(|h| h.name),
            );
        }
        names.sort_unstable();
        names.dedup();
        names
    }

    pub fn reported_abandoned(&self) -> Vec<&'static str> {
        let mut names = self.abandoned();
        names.extend(
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .sent_abandoned
                .iter()
                .copied(),
        );
        names.sort_unstable();
        names.dedup();
        names
    }

    pub fn bind_disk(&self, disk: Option<u32>) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.disk.is_none() {
            state.disk = disk;
        }
    }
    /// Starts a source call or holds a source handle. A cycle under the same lock bars it.
    pub fn enter(&self, name: &'static str) -> Result<AccessToken, String> {
        let mut global = unbound().lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.cycling || (state.disk.is_some() && global.cycling) {
            return Err("the source USB port is being cycled".into());
        }
        state.next += 1;
        let id = state.next;
        state.holders.insert(
            id,
            Holder {
                name,
                abandoned: false,
            },
        );
        let global_id = state.disk.map(|_| {
            global.next += 1;
            let global_id = global.next;
            global.bound.insert(
                global_id,
                Holder {
                    name,
                    abandoned: false,
                },
            );
            global_id
        });
        Ok(AccessToken {
            access: self.clone(),
            id,
            cycle: false,
            global_cycle: false,
            global_id,
            epoch: state.epoch,
        })
    }

    /// Claims the empty source for a cycle in the same critical section as every enter.
    pub fn begin_cycle(&self) -> Result<AccessToken, Vec<&'static str>> {
        let mut global = unbound().lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let global_cycle = state.disk.is_some();
        if state.sent {
            return Err(vec!["USB port cycle already sent"]);
        }
        if !state.pending {
            return Err(vec!["no USB port cycle is pending"]);
        }
        if state.cycling
            || (global_cycle && global.cycling)
            || state.holders.values().any(|h| !h.abandoned)
            || (global_cycle
                && (global.holders.values().any(|h| !h.abandoned)
                    || global.bound.values().any(|h| !h.abandoned)))
        {
            let mut holders: Vec<_> = state
                .holders
                .values()
                .filter(|h| !h.abandoned)
                .map(|h| h.name)
                .collect();
            if global_cycle {
                holders.extend(
                    global
                        .holders
                        .values()
                        .filter(|h| !h.abandoned)
                        .map(|h| h.name),
                );
                holders.extend(
                    global
                        .bound
                        .values()
                        .filter(|h| !h.abandoned)
                        .map(|h| h.name),
                );
            }
            if state.cycling || (global_cycle && global.cycling) {
                holders.push("USB port cycle");
            }
            holders.sort_unstable();
            holders.dedup();
            return Err(holders);
        }
        state.cycling = true;
        if global_cycle {
            global.cycling = true;
        }
        state.next += 1;
        Ok(AccessToken {
            access: self.clone(),
            id: state.next,
            cycle: true,
            global_cycle,
            global_id: None,
            epoch: state.epoch,
        })
    }

    pub fn holders(&self) -> Vec<&'static str> {
        let global = unbound().lock().unwrap_or_else(PoisonError::into_inner);
        let state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut holders: Vec<_> = state
            .holders
            .values()
            .filter(|h| !h.abandoned)
            .map(|h| h.name)
            .collect();
        if state.disk.is_some() {
            holders.extend(
                global
                    .holders
                    .values()
                    .filter(|h| !h.abandoned)
                    .map(|h| h.name),
            );
            holders.extend(
                global
                    .bound
                    .values()
                    .filter(|h| !h.abandoned)
                    .map(|h| h.name),
            );
        }
        if state.cycling || (state.disk.is_some() && global.cycling) {
            holders.push("USB port cycle");
        }
        holders.sort_unstable();
        holders.dedup();
        holders
    }
}

impl Drop for AccessToken {
    fn drop(&mut self) {
        let mut global = unbound().lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self.access.0.lock().unwrap_or_else(PoisonError::into_inner);
        if self.cycle {
            state.cycling = false;
            if self.global_cycle {
                global.cycling = false;
            }
        } else {
            state.holders.remove(&self.id);
            if let Some(id) = self.global_id {
                global.bound.remove(&id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicBool, Ordering};

    fn isolated_global_test(name: &str) -> bool {
        if std::env::var_os("DIAGNOSTICS_GLOBAL_CYCLE_TEST").is_some() {
            return false;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("recovery::source_access::tests::{name}"),
            ])
            .env("DIAGNOSTICS_GLOBAL_CYCLE_TEST", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "isolated test failed: {stdout} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        true
    }

    #[test]
    fn the_register_has_no_unused_source_identity_state() {
        let code = include_str!("source_access.rs");
        let code = &code[..code.find("#[cfg(test)]").unwrap()];
        assert!(!code.contains("identity: Option<super::SourceId>"));
        assert!(!code.contains("pub fn identify("));
    }

    fn has_chokes(source: &str, names: &[&str]) {
        for name in names {
            assert!(
                source.contains(&format!("source_access(\"{name}\")")),
                "missing source access for {name}"
            );
        }
    }

    #[test]
    fn copy_source_operations_enter_the_choke() {
        has_chokes(
            include_str!("copy.rs"),
            &[
                "mounted source volume geometry",
                "mounted source folder listing",
                "mounted source file metadata",
                "mounted source volume lookup",
            ],
        );
    }

    #[test]
    fn target_inventory_enters_the_choke() {
        has_chokes(include_str!("target.rs"), &["recovery volume inventory"]);
    }

    #[test]
    fn bitlocker_extent_queries_enter_the_choke() {
        let source = include_str!("bitlocker.rs");
        assert_eq!(
            source
                .matches("source_access(\"BitLocker volume extents\")")
                .count(),
            2
        );
    }

    #[test]
    fn usb_discovery_enters_the_choke() {
        has_chokes(
            include_str!("../tools/drives/usb_port.rs"),
            &["USB port discovery"],
        );
    }

    #[test]
    fn mounted_file_operations_enter_the_choke() {
        has_chokes(
            include_str!("disk.rs"),
            &["mounted source file handle", "mounted source path presence"],
        );
    }

    #[test]
    fn read_limit_operations_enter_the_choke() {
        has_chokes(
            include_str!("read_limit.rs"),
            &["read limit command", "read limit handle"],
        );
    }

    #[test]
    fn an_abandoned_call_allows_one_cycle_after_its_handle_closes() {
        let access = SourceAccess::default();
        let handle = access.enter("source disk handle").unwrap();
        let call = access.enter("source read").unwrap();
        access.request_cycle().unwrap();
        call.abandon();
        assert_eq!(access.begin_cycle().err(), Some(vec!["source disk handle"]));
        drop(handle);
        let cycle = access.begin_cycle().unwrap();
        assert_eq!(access.abandoned(), vec!["source read"]);
        cycle.mark_sent();
        drop(cycle);
        assert_eq!(
            access.begin_cycle().err(),
            Some(vec!["USB port cycle already sent"])
        );
        drop(call);
        access.start_drop();
        access.request_cycle().unwrap();
        assert!(access.begin_cycle().is_ok());
    }

    #[test]
    fn only_a_pending_current_cycle_token_can_be_sent() {
        let access = SourceAccess::default();
        assert_eq!(
            access.begin_cycle().err(),
            Some(vec!["no USB port cycle is pending"])
        );
        access.request_cycle().unwrap();
        let cycle = access.begin_cycle().unwrap();
        access.clear_pending();
        assert!(cycle.mark_sent().is_none());
        assert!(!access.sent());
        access.request_cycle().unwrap();
        assert!(cycle.mark_sent().is_some());
        access.0.lock().unwrap().pending = true;
        assert!(cycle.mark_sent().is_none());
        drop(cycle);
        access.start_drop();
        access.request_cycle().unwrap();
        let stale = access.begin_cycle().unwrap();
        access.start_drop();
        assert!(stale.mark_sent().is_none());
    }

    #[test]
    fn a_source_handle_closes_before_its_token_is_released() {
        struct Closing(SourceAccess, std::sync::Arc<AtomicBool>);
        impl Drop for Closing {
            fn drop(&mut self) {
                assert_eq!(self.0.begin_cycle().err(), Some(vec!["source handle"]));
                self.1.store(true, Ordering::Release);
            }
        }
        let access = SourceAccess::default();
        access.request_cycle().unwrap();
        let closed = std::sync::Arc::new(AtomicBool::new(false));
        let handle = SourceHandle::new(
            Closing(access.clone(), closed.clone()),
            SourceToken::Bound(access.enter("source handle").unwrap()),
        );
        drop(handle);
        assert!(closed.load(Ordering::Acquire));
        assert!(access.begin_cycle().is_ok());
    }

    #[test]
    fn a_global_cycle_refuses_the_source_reader_choke_point() {
        if isolated_global_test("a_global_cycle_refuses_the_source_reader_choke_point") {
            return;
        }
        let access = SourceAccess::default();
        access.bind_disk(Some(u32::MAX));
        access.request_cycle().unwrap();
        let cycle = access.begin_cycle().unwrap();
        assert!(SourceAccess::enter_unbound("volume inventory").is_err());
        drop(cycle);
        assert!(crate::handles::source_access("volume inventory").is_ok());
    }

    #[test]
    fn an_unbound_reader_waits_for_a_cycle_to_clear() {
        if isolated_global_test("an_unbound_reader_waits_for_a_cycle_to_clear") {
            return;
        }
        let access = SourceAccess::default();
        access.bind_disk(Some(u32::MAX));
        access.request_cycle().unwrap();
        let cycle = access.begin_cycle().unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            drop(cycle);
        });
        assert!(crate::handles::source_access("volume inventory").is_ok());
        release.join().unwrap();
    }

    #[test]
    fn cycle_and_source_access_exclude_each_other() {
        let access = SourceAccess::default();
        let read = access.enter("stuck read").unwrap();
        access.request_cycle().unwrap();
        assert_eq!(access.begin_cycle().err(), Some(vec!["stuck read"]));
        drop(read);
        let cycle = access.begin_cycle().unwrap();
        assert!(access.enter("candidate open").is_err());
        drop(cycle);
        assert!(access.enter("candidate open").is_ok());
    }

    #[test]
    fn interleavings_keep_one_pending_cycle_behind_every_source_holder() {
        let orders = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        for order in orders {
            for press_at in 0..=3 {
                let access = SourceAccess::default();
                let mut held = [
                    Some(access.enter("finder look").unwrap()),
                    Some(access.enter("unconfirmed candidate handle").unwrap()),
                    Some(access.enter("stuck read").unwrap()),
                ];
                let mut pending = false;
                let mut sent = 0;
                let mut cycle = None;
                for tick in 0..=3 {
                    if tick == press_at {
                        pending = true;
                        access.request_cycle().unwrap();
                    }
                    if tick > 0 {
                        held[order[tick - 1]].take();
                    }
                    if pending && sent == 0 {
                        match access.begin_cycle() {
                            Ok(token) => {
                                assert!(held.iter().all(Option::is_none));
                                sent += 1;
                                cycle = Some(token);
                                pending = false;
                            }
                            Err(holders) => assert!(!holders.is_empty()),
                        }
                    }
                }
                let cycle = cycle.expect("the pending press fires when the last holder returns");
                assert!(access.enter("source read").is_err());
                assert_eq!(access.begin_cycle().err(), Some(vec!["USB port cycle"]));
                drop(cycle); // The fake late IOCTL completion.
                assert_eq!(sent, 1);
            }
        }
    }
}
