//! Waiting for a drive that stopped answering. A USB drive whose adapter reset it can stay
//! listed by Windows while it answers nothing, and only a replug brings it back, often under
//! another disk number. Rescue image and Fill the gaps then pause with the map saved, ask the
//! technician to replug it, look through the disks every few seconds for the same drive, and
//! carry on with it from the same pass and place, past a skip. Only a drive that matches the
//! map as the same one is taken on its own; one that cannot be told from it ends the run for
//! the technician to confirm on Resume, and another drive is never read.
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use super::events::{Event, EventLog, Figures, PauseKind};
use super::image::{match_drive, Match, Outcome, Progress, Rescue};
use super::read_limit::ReadLimit;
use super::source_access::{SourceAccess, SourceHandle, SourceToken};
use super::timed::HealthWatch;
use super::timed::{in_time, open_source_within, owned, Job, Waited, DUTIES, OPEN_LIMIT};
use super::{BlockSource, Scope, SourceChoice, SourceId};
use crate::handles::HeldDisk;
use crate::tools::drives::{bytes_text, device, usb_port};

/// The port action is kept behind one interface so the wait can be exercised without hardware.
pub trait PortCycler: Send + Sync {
    fn cycle(
        &self,
        protected_disks: &[u32],
        cancel: &AtomicBool,
        on_send: &dyn Fn() -> bool,
    ) -> usb_port::CycleResult;
}

impl PortCycler for usb_port::UsbPort {
    fn cycle(
        &self,
        protected_disks: &[u32],
        cancel: &AtomicBool,
        on_send: &dyn Fn() -> bool,
    ) -> usb_port::CycleResult {
        self.cycle_checked_with(protected_disks, cancel, on_send)
    }
}

fn protected_disks(map_path: &Path) -> Result<Vec<u32>, String> {
    crate::live::reading("the destination disk for USB port cycling");
    match device::disks_of_path(map_path) {
        Ok(disks) if !disks.is_empty() => Ok(disks),
        Ok(_) => Err("the destination disk was not identified".into()),
        Err(why) => Err(format!("the destination disk was not identified: {why}")),
    }
}

/// How often the disks are looked through while waiting: soon enough that the run carries on
/// within seconds of the replug, and a look opens only disks of the drive's size.
pub const LOOK_EVERY: Duration = Duration::from_secs(3);
/// How long a drive that came back without its own serial number is asked again before it is
/// judged: right after a replug the bridge can leave IDENTIFY unanswered for a few seconds
/// (2026-11-09: one return gave none, the next a minute later gave it).
pub const IDENTIFY_GRACE: Duration = Duration::from_secs(20);
/// Drops in a row, with no read coming back between them, after which the run stops waiting:
/// a drive that stops again at once after every replug is not helped by another.
pub const STALLS: u32 = 3;

/// Queues the checked action used by the waiting window and command channel.
pub fn request_cycle(
    request: &std::sync::Arc<AtomicBool>,
    available: &std::sync::Arc<AtomicBool>,
    register: &Arc<Mutex<SourceAccess>>,
) -> Result<(), String> {
    let access = register.lock().unwrap_or_else(PoisonError::into_inner);
    if access.sent() {
        return Err("a USB port cycle was already sent for this drop".into());
    }
    if !available.load(Ordering::Acquire) {
        return Err(access.cycle_reason().unwrap_or_else(|| {
            "the run is not waiting for a dropped drive with a cycle available".into()
        }));
    }
    access.request_cycle()?;
    request.store(true, Ordering::Release);
    Ok(())
}

/// Finds the disks that may be the drive `meant`, opened for reading as a source is.
pub trait Finder: Send {
    fn look(&mut self, meant: &SourceId) -> Vec<Box<dyn BlockSource>>;

    fn look_registered(
        &mut self,
        meant: &SourceId,
        access: &SourceAccess,
    ) -> Vec<Box<dyn BlockSource>> {
        let Ok(_look) = access.enter("finder look") else {
            return Vec::new();
        };
        let mut found = self.look(meant);
        found.retain_mut(|source| source.bind_access(access.clone()).is_ok());
        found
    }

    fn uses_live_disks(&self) -> bool {
        false
    }

    fn release_handles(&mut self) -> Result<(), String> {
        Ok(())
    }
}

/// The disks Windows lists, looked through by number, none assumed: each disk of the drive's
/// size and sector size is opened as a source (`open_source_within`, which proves the handle
/// on the held disk and reads the drive's identity). A disk whose open did not answer in time
/// is passed over while Windows still holds that device, so a hung device is not opened again
/// every few seconds.
#[derive(Default)]
pub struct Disks {
    stuck: Vec<SourceHandle<HeldDisk>>,
}

impl Finder for Disks {
    fn uses_live_disks(&self) -> bool {
        true
    }

    fn release_handles(&mut self) -> Result<(), String> {
        self.stuck.clear();
        Ok(())
    }

    fn look(&mut self, meant: &SourceId) -> Vec<Box<dyn BlockSource>> {
        self.look_on(meant, None)
    }

    fn look_registered(
        &mut self,
        meant: &SourceId,
        access: &SourceAccess,
    ) -> Vec<Box<dyn BlockSource>> {
        let Ok(_look) = access.enter("finder look") else {
            return Vec::new();
        };
        self.look_on(meant, Some(access))
    }
}

impl Disks {
    fn look_on(
        &mut self,
        meant: &SourceId,
        access: Option<&SourceAccess>,
    ) -> Vec<Box<dyn BlockSource>> {
        self.stuck.retain(|held| held.still_held().is_ok());
        let size = meant.disk_size.unwrap_or(meant.size);
        let mut found = Vec::new();
        for number in 0..device::MAX_DISKS {
            if self.stuck.iter().any(|held| held.number() == number) {
                continue;
            }
            let token = match access {
                Some(access) => access.enter("finder disk handle").map(SourceToken::Bound),
                None => SourceAccess::enter_unbound("finder disk handle").map(SourceToken::Unbound),
            };
            let Ok(token) = token else {
                continue;
            };
            let Ok(held) = HeldDisk::open(number) else {
                continue;
            };
            let held = SourceHandle::new(held, token);
            let Ok(id) = held.identity() else {
                continue;
            };
            let other_size = id.size.is_some_and(|bytes| bytes != size);
            let other_sector = matches!((id.sector, meant.sector), (Some(a), Some(b)) if a != b);
            if other_size || other_sector {
                continue;
            }
            let opened = match access {
                Some(access) => super::timed::open_source_within_registered(
                    SourceChoice::Disk(number),
                    OPEN_LIMIT,
                    access.clone(),
                ),
                None => open_source_within(SourceChoice::Disk(number), OPEN_LIMIT),
            };
            match opened {
                Ok(source) => found.push(source),
                Err(why) if why.contains("is not answering") => self.stuck.push(held),
                Err(_) => {}
            }
        }
        found
    }
}

/// How a wait ended.
pub enum Found {
    /// The same drive is back.
    Same(Box<dyn BlockSource>),
    /// A drive is back that cannot be told from it; says why.
    Unconfirmed(Box<dyn BlockSource>, String),
    Stopped,
}

/// The waiting of one run: how disks are found, and what came of it.
pub struct Waiter {
    finder: Option<Box<dyn Finder>>,
    every: Duration,
    /// The drive the run carried on with after it came back, or one found that could not be
    /// told from it: the caller's source from now on.
    pub source: Option<Box<dyn BlockSource>>,
    stalls: u32,
    reads_at_drop: Option<u64>,
    /// `IDENTIFY_GRACE`, shorter in tests.
    grace: Duration,
    port: Option<Result<std::sync::Arc<dyn PortCycler>, String>>,
    saw_drop: bool,
    cycle_enabled: bool,
    cycle_request: std::sync::Arc<AtomicBool>,
    cycle_available: std::sync::Arc<AtomicBool>,
    cycle_grace: Duration,
    cycle_limit: Duration,
    cycle_deadline: Option<Instant>,
    announced_abandoned: bool,
    expired_reported: bool,
    access: SourceAccess,
    request_register: Arc<Mutex<SourceAccess>>,
    late_results: Arc<Mutex<Vec<(u64, usb_port::CycleResult)>>>,
    late_log: Option<(EventLog, Figures)>,
    #[cfg(test)]
    test_protected: Option<Vec<u32>>,
}

impl Waiter {
    pub fn bind_run(
        &mut self,
        source: &mut dyn BlockSource,
        health: &mut HealthWatch,
        limit: &mut ReadLimit,
    ) -> Result<(), String> {
        if let Some(access) = source.source_access() {
            self.access = access;
        }
        self.access.bind_disk(source.disk_number());
        *self
            .request_register
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = self.access.clone();
        source.bind_access(self.access.clone())?;
        health.bind_access(self.access.clone());
        limit.bind_access(self.access.clone());
        Ok(())
    }
    /// Waits by looking through the disks Windows lists.
    pub fn disks() -> Self {
        Self::with(Box::<Disks>::default(), LOOK_EVERY)
    }

    /// Never waits: a drive that stops answering ends the run, as before.
    pub fn none() -> Self {
        let access = SourceAccess::default();
        Self {
            finder: None,
            every: LOOK_EVERY,
            source: None,
            stalls: 0,
            reads_at_drop: None,
            grace: IDENTIFY_GRACE,
            port: None,
            saw_drop: false,
            cycle_enabled: true,
            cycle_request: std::sync::Arc::new(AtomicBool::new(false)),
            cycle_available: std::sync::Arc::new(AtomicBool::new(false)),
            cycle_grace: Duration::from_secs(60),
            cycle_limit: Duration::from_secs(15),
            cycle_deadline: None,
            announced_abandoned: false,
            expired_reported: false,
            access: access.clone(),
            request_register: Arc::new(Mutex::new(access)),
            late_results: Arc::new(Mutex::new(Vec::new())),
            late_log: None,
            #[cfg(test)]
            test_protected: None,
        }
    }

    /// How long a drive back without its own serial number is asked again (`IDENTIFY_GRACE`).
    pub fn grace(mut self, grace: Duration) -> Self {
        self.grace = grace;
        self
    }

    pub fn with(finder: Box<dyn Finder>, every: Duration) -> Self {
        Self {
            finder: Some(finder),
            ..Self::none()
        }
        .every(every)
    }

    fn every(mut self, every: Duration) -> Self {
        self.every = every;
        self
    }

    pub fn cycle_enabled(mut self, enabled: bool) -> Self {
        self.cycle_enabled = enabled;
        self
    }

    pub fn with_cycle_request(mut self, request: std::sync::Arc<AtomicBool>) -> Self {
        self.cycle_request = request;
        self
    }

    pub fn with_cycle_available(mut self, available: std::sync::Arc<AtomicBool>) -> Self {
        self.cycle_available = available;
        self
    }

    pub fn with_cycle_register(mut self, register: Arc<Mutex<SourceAccess>>) -> Self {
        self.request_register = register;
        self
    }

    /// Captures the source's proved port while the disk still answers.
    pub fn record_source(
        &mut self,
        number: Option<u32>,
        stop: &AtomicBool,
        report: &mut dyn FnMut(&str),
    ) {
        if self
            .finder
            .as_ref()
            .is_some_and(|finder| finder.uses_live_disks())
            && self.port.is_none()
        {
            self.port = Some(match number {
                Some(number) => match in_time(Duration::from_secs(32), Some(stop), move || {
                    usb_port::UsbPort::discover(number)
                }) {
                    Waited::Done(result) => result
                        .map(|port| std::sync::Arc::new(port) as std::sync::Arc<dyn PortCycler>),
                    Waited::Stopped => Err("USB port discovery was stopped".into()),
                    Waited::NoAnswer => {
                        Err("USB port discovery did not answer within 32 seconds".into())
                    }
                },
                None => Err("the source has no physical disk number".into()),
            });
            if let Some(Err(reason)) = &self.port {
                self.access.set_cycle_reason(Some(reason.clone()));
                report(&format!("USB port cycle unavailable: {reason}"));
            }
        }
    }

    fn cycle_once(
        &mut self,
        map_path: &Path,
        stop: &AtomicBool,
        notice: &mut dyn FnMut(WaitNotice),
    ) -> usb_port::CycleResult {
        if stop.load(Ordering::Acquire) {
            return usb_port::CycleResult::Refused("the run was stopped".into());
        }
        if self
            .cycle_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return usb_port::CycleResult::Refused(
                "the drop's 60 second cycle deadline passed".into(),
            );
        }
        if let Err(why) = self.access.request_cycle() {
            return usb_port::CycleResult::Refused(why);
        }
        let cycle = match self.access.begin_cycle() {
            Ok(token) => token,
            Err(holders) => {
                return usb_port::CycleResult::Refused(format!(
                    "source access is still held: {}",
                    holders.join(", ")
                ))
            }
        };
        let Some(port) = self.port.as_ref() else {
            self.access.clear_pending();
            return usb_port::CycleResult::Refused(
                "the source USB port was not recorded at run start".into(),
            );
        };
        let port = match port {
            Ok(port) => port,
            Err(why) => {
                self.access.clear_pending();
                return usb_port::CycleResult::Refused(why.clone());
            }
        };
        let port = std::sync::Arc::clone(port);
        let path = map_path.to_path_buf();
        #[cfg(test)]
        let test_protected = self.test_protected.clone();
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        let started = Arc::new(AtomicBool::new(false));
        let worker_started = started.clone();
        let late_results = self.late_results.clone();
        let late_log = self.late_log.clone();
        let send_log = self.late_log.clone();
        let send_available = self.cycle_available.clone();
        let send_access = self.access.clone();
        let late_access = self.access.clone();
        notice(WaitNotice::Attempting);
        let result = owned(
            Job::new("USB port cycle", self.cycle_limit),
            Some(stop),
            move || {
                worker_started.store(true, Ordering::Release);
                #[cfg(test)]
                let protected = if let Some(protected) = test_protected {
                    Ok(protected)
                } else {
                    protected_disks(&path)
                };
                #[cfg(not(test))]
                let protected = protected_disks(&path);
                let result = match protected {
                    Ok(protected) => port.cycle(&protected, &worker_cancel, &|| {
                        if let Some(abandoned) = cycle.mark_sent() {
                            send_available.store(false, Ordering::Release);
                            send_access.set_cycle_result_for(
                                cycle.epoch(),
                                "sent; awaiting hub result".into(),
                            );
                            if !abandoned.is_empty() {
                                if let Some((events, figures)) = &send_log {
                                    events.write(
                                        &Event::PortCycle {
                                            result: "sent with abandoned calls".into(),
                                            code: None,
                                            reason: format!(
                                                "hub call sent with abandoned source calls: {}",
                                                abandoned.join(", ")
                                            ),
                                        },
                                        *figures,
                                    );
                                }
                            }
                            true
                        } else {
                            false
                        }
                    }),
                    Err(why) => usb_port::CycleResult::Refused(why),
                };
                (result, cycle)
            },
            move |(late, cycle)| {
                // The claim ends before the result is told anywhere, as on time: a reader
                // told the cycle finished is not then refused as though it were running.
                let epoch = cycle.epoch();
                drop(cycle);
                late_access.set_cycle_result_for(epoch, late.describe());
                if let Some((events, figures)) = late_log {
                    let code = match &late {
                        usb_port::CycleResult::Cycled(code)
                        | usb_port::CycleResult::Failed(code) => Some(*code),
                        _ => None,
                    };
                    events.write(
                        &Event::PortCycle {
                            result: "late".into(),
                            code,
                            reason: format!(
                                "USB port cycle completed after the caller stopped waiting: {}",
                                late.describe()
                            ),
                        },
                        figures,
                    );
                }
                late_results
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((epoch, late));
            },
        );
        let result = match result {
            Waited::Done((result, _cycle)) => result,
            Waited::Stopped => {
                cancel.store(true, Ordering::Release);
                let result = usb_port::CycleResult::Cancelled(
                    "the run was stopped; the hub call may still complete".into(),
                );
                self.access.set_cycle_result(result.describe());
                return result;
            }
            Waited::NoAnswer => {
                cancel.store(true, Ordering::Release);
                if !started.load(Ordering::Acquire) {
                    let why = if DUTIES.is_closed() {
                        "the process is ending before the hub call could start"
                    } else {
                        "the hub call could not start"
                    };
                    let result = usb_port::CycleResult::NoAnswer(why.into());
                    self.access.set_cycle_result(result.describe());
                    return result;
                }
                let result = usb_port::CycleResult::Pending(format!(
                    "the hub call has not answered within {} seconds",
                    self.cycle_limit.as_secs()
                ));
                self.access.set_cycle_result(result.describe());
                return result;
            }
        };
        self.access.set_cycle_result(result.describe());
        if matches!(
            result,
            usb_port::CycleResult::Refused(_) | usb_port::CycleResult::NoAnswer(_)
        ) {
            self.access.clear_pending();
        }
        if matches!(
            result,
            usb_port::CycleResult::Cycled(_) | usb_port::CycleResult::Failed(_)
        ) {
            self.cycle_available.store(false, Ordering::Release);
        }
        result
    }

    /// The source to keep after the run, when it changed.
    pub fn take_source(&mut self) -> Option<Box<dyn BlockSource>> {
        self.source.take()
    }

    pub fn saw_drop(&self) -> bool {
        self.saw_drop
    }

    /// Looks every `every` until the drive `meant`, which the map at `map_path` names,
    /// comes back, or Stop. One look runs at a time, on its own thread, so Stop is heard
    /// within a tenth of a second. None when there is nothing to look with.
    #[cfg(test)]
    fn wait(&mut self, map_path: &Path, meant: &SourceId, stop: &AtomicBool) -> Option<Found> {
        self.wait_with_notice(map_path, meant, stop, None, &mut || Ok(()), &mut |_| {})
    }

    fn service_wait_state(
        &mut self,
        map_path: &Path,
        stop: &AtomicBool,
        cycled_at: &mut Option<Instant>,
        asked_replug: &mut bool,
        release_check: &mut dyn FnMut() -> Result<(), String>,
        notice: &mut dyn FnMut(WaitNotice),
    ) {
        if stop.load(Ordering::Acquire) {
            return;
        }
        if self
            .cycle_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
            && !self.expired_reported
        {
            self.expired_reported = true;
            self.cycle_available.store(false, Ordering::Release);
            self.cycle_request.store(false, Ordering::Release);
            self.access.clear_pending();
            notice(WaitNotice::Expired(self.access.sent()));
        }
        let late = std::mem::take(
            &mut *self
                .late_results
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        for (result_epoch, result) in late {
            if result_epoch != self.access.epoch() {
                continue;
            }
            if matches!(
                result,
                usb_port::CycleResult::Cycled(_) | usb_port::CycleResult::Failed(_)
            ) {
                self.cycle_available.store(false, Ordering::Release);
                self.cycle_request.store(false, Ordering::Release);
            }
            if matches!(result, usb_port::CycleResult::Cycled(_)) {
                *cycled_at = Some(Instant::now());
                *asked_replug = false;
            }
            notice(WaitNotice::Late(result));
        }
        if !self.announced_abandoned && self.access.sent() {
            let abandoned = self.access.abandoned();
            if !abandoned.is_empty() {
                self.announced_abandoned = true;
                notice(WaitNotice::SentWithAbandoned(abandoned.join(", ")));
            }
        }
        if !*asked_replug && cycled_at.is_some_and(|at| at.elapsed() >= self.cycle_grace) {
            *asked_replug = true;
            notice(WaitNotice::Replug);
        }
        if self.access.sent() {
            self.cycle_request.store(false, Ordering::Release);
        }
        if self.cycle_available.load(Ordering::Acquire)
            && (self.cycle_request.load(Ordering::Acquire) || self.access.pending())
        {
            let _ = release_check();
            if let Some(finder) = self.finder.as_mut() {
                let _ = finder.release_handles();
            }
            let result = self.cycle_once(map_path, stop, notice);
            self.cycle_request
                .store(self.access.pending(), Ordering::Release);
            if let usb_port::CycleResult::Refused(why) = &result {
                if self.access.pending() {
                    notice(WaitNotice::Pending(why.clone()));
                    return;
                }
            }
            *cycled_at = matches!(result, usb_port::CycleResult::Cycled(_)).then(Instant::now);
            *asked_replug = cycled_at.is_none();
            notice(WaitNotice::Cycle(result));
        }
    }

    fn wait_with_notice(
        &mut self,
        map_path: &Path,
        meant: &SourceId,
        stop: &AtomicBool,
        mut cycled_at: Option<Instant>,
        release_check: &mut dyn FnMut() -> Result<(), String>,
        notice: &mut dyn FnMut(WaitNotice),
    ) -> Option<Found> {
        // The drives found that cannot be told from the one meant, by where Windows lists
        // them and what they are, and since when that set has stood.
        let mut unsure_since: Option<(Vec<Candidate>, Instant)> = None;
        let mut asked_replug = cycled_at.is_none();
        loop {
            if stop.load(Ordering::Acquire) {
                self.cycle_available.store(false, Ordering::Release);
                return Some(Found::Stopped);
            }
            self.service_wait_state(
                map_path,
                stop,
                &mut cycled_at,
                &mut asked_replug,
                release_check,
                notice,
            );
            let mut finder = self.finder.take()?;
            let (tell, told) = mpsc::channel();
            let wanted = meant.clone();
            let access = self.access.clone();
            std::thread::spawn(move || {
                let found = finder.look_registered(&wanted, &access);
                let _ = tell.send((finder, found));
            });
            let (finder, found) = loop {
                if stop.load(Ordering::Relaxed) {
                    self.cycle_available.store(false, Ordering::Release);
                    return Some(Found::Stopped);
                }
                self.service_wait_state(
                    map_path,
                    stop,
                    &mut cycled_at,
                    &mut asked_replug,
                    release_check,
                    notice,
                );
                match told.recv_timeout(Duration::from_millis(100)) {
                    Ok(done) => break done,
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => return None,
                }
            };
            self.finder = Some(finder);
            if stop.load(Ordering::Relaxed) {
                self.cycle_available.store(false, Ordering::Release);
                return Some(Found::Stopped);
            }
            let mut unsure = Vec::new();
            for source in found {
                match returned(map_path, meant, source.identity().as_ref()) {
                    Match::Same => {
                        self.cycle_available.store(false, Ordering::Release);
                        return Some(Found::Same(source));
                    }
                    Match::Unconfirmed(why) => unsure.push((source, why)),
                    Match::Other(_) => {}
                }
            }
            // Asked again, within the grace, in case an identity was not ready yet. The grace
            // runs while the same drives stand unsure: one gone, back or newly found starts it
            // over, so every drive found has its whole grace.
            let mut set: Vec<_> = unsure
                .iter()
                .map(|(source, _)| (source.disk_number(), source.describe()))
                .collect();
            set.sort();
            unsure_since = match unsure_since {
                _ if set.is_empty() => None,
                Some((was, since)) if was == set => {
                    if since.elapsed() >= self.grace {
                        let (source, why) = unsure.swap_remove(0);
                        self.cycle_available.store(false, Ordering::Release);
                        return Some(Found::Unconfirmed(source, why));
                    }
                    Some((was, since))
                }
                _ => Some((set, Instant::now())),
            };
            let until = Instant::now() + self.every;
            loop {
                if stop.load(Ordering::Relaxed) {
                    return Some(Found::Stopped);
                }
                self.service_wait_state(
                    map_path,
                    stop,
                    &mut cycled_at,
                    &mut asked_replug,
                    release_check,
                    notice,
                );
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                std::thread::sleep(left.min(Duration::from_millis(100)));
            }
        }
    }
}

/// A drive found, by where Windows lists it and what it is.
type Candidate = (Option<u32>, String);

/// Whether a drive found is the one meant, to carry on with it unattended. Only the drive's
/// own serial number decides, not blank, on both, with the same size, sector size and part
/// of the drive. What Windows reports (the model and serial, often the USB adapter's) never
/// decides either way: a drive that comes back without its own serial, and is the same size
/// and shape, cannot be told from another and ends the run for the technician to confirm;
/// one of another size or shape is another drive.
pub fn returned(map_path: &Path, meant: &SourceId, found: Option<&SourceId>) -> Match {
    let Some(found) = found else {
        return match match_drive(map_path, Some(meant), None) {
            Match::Same => Match::Unconfirmed("the drive found gave no identity".into()),
            other => other,
        };
    };
    let own = |id: &SourceId| {
        id.drive
            .as_ref()
            .map(|drive| drive.serial.trim().to_string())
            .filter(|serial| !serial.is_empty())
    };
    if meant.size != found.size {
        return Match::Other(format!(
            "the drive found reports {} bytes, and the one being read reported {} bytes",
            found.size, meant.size
        ));
    }
    if meant.scope != found.scope {
        return Match::Other(
            "the source found is another part of the drive than the one being read".into(),
        );
    }
    if let (Some(was), Some(now)) = (meant.sector, found.sector) {
        if was != now {
            return Match::Other(format!(
                "the drive found reports {now}-byte sectors, and the one being read reported {was}-byte sectors"
            ));
        }
    }
    let sector_known = meant.sector.is_some() && meant.sector == found.sector;
    match (own(meant), own(found)) {
        (Some(was), Some(now)) if was == now && sector_known => Match::Same,
        (Some(was), Some(now)) if was == now => Match::Unconfirmed(format!(
            "{} has the serial number {now} of the drive being read, but the sector size is not known on both, so it is not carried on with unattended",
            found.text()
        )),
        (Some(was), Some(now)) => Match::Other(format!(
            "the drive found has serial number {now}, and the one being read has {was}"
        )),
        (was, _) => Match::Unconfirmed(format!(
            "{} cannot be told from another drive of its size: {}; without the drive's own serial number on both, it is not carried on with unattended",
            found.text(),
            if was.is_none() {
                "the run has no serial number of the drive itself to compare with"
            } else {
                "the drive found did not give its own serial number (its IDENTIFY was not answered through the adapter)"
            }
        )),
    }
}

/// How a pause for the drive ended.
pub enum Went {
    /// The same drive is back: the run carries on with it.
    Back(Box<dyn BlockSource>),
    /// The run ends so.
    End(Outcome),
}

enum WaitNotice {
    Attempting,
    Cycle(usb_port::CycleResult),
    Pending(String),
    Late(usb_port::CycleResult),
    Expired(bool),
    SentWithAbandoned(String),
    Replug,
}

/// The time of day, "14:02:31".
pub fn clock() -> String {
    let s = crate::clock::local(SystemTime::now());
    format!("{:02}:{:02}:{:02}", s.hour, s.minute, s.second)
}

/// What a run waiting for the drive says, for `then` ("the rescue", "Fill the gaps").
pub fn waiting_text(at: &str, then: &str) -> String {
    format!(
        "The drive stopped answering at {at}. Unplug it, wait 30 seconds and plug it back in; {then} continues when the same drive is back."
    )
}

fn cycled_text(at: &str, then: &str) -> String {
    format!("The drive stopped answering at {at}. Its USB port was cycled at {}. Waiting up to 60 seconds for the same drive; {then} continues when it returns.", clock())
}

/// What the pause says of the span a drop set aside: a zone with hangs left is read last in
/// this phase; one whose phase has had its two hangs there is left as it is; a retry pass's
/// or Fill the gaps' skip is read in a later pass.
fn skip_text(skipped: Option<(u64, u64)>, zoned: bool, open: bool) -> String {
    match skipped {
        Some((from, to)) if to > from && zoned && open => format!(
            "; the {} from byte {from} is set aside and read last, from its far side",
            bytes_text(to - from)
        ),
        Some((from, to)) if to > from && zoned => format!(
            "; the {} from byte {from} is set aside and left as it is in this phase, where the drive has now hung twice",
            bytes_text(to - from)
        ),
        Some((from, to)) if to > from => format!(
            "; the {} from byte {from} is skipped for now and read in a later pass",
            bytes_text(to - from)
        ),
        _ => String::new(),
    }
}

/// After the drive `meant` stopped answering (`why`): sets the place aside
/// (`Rescue::skip_drop`), saves the map, and waits for the drive, saying so
/// (`progress.waiting`) and logging it (`log`, kind and text). Only a whole disk with an identity is waited for, and not after
/// `STALLS` drops in a row with nothing read between. `then` names what carries on.
#[allow(clippy::too_many_arguments)]
pub fn pause(
    rescue: &mut Rescue,
    meant: Option<&SourceId>,
    why: String,
    sector: u64,
    first_skip: u64,
    release_check: &mut dyn FnMut() -> Result<(), String>,
    waiter: &mut Waiter,
    stop: &AtomicBool,
    progress: &Progress,
    log: &mut dyn FnMut(&str, String),
    then: &str,
) -> Went {
    waiter.saw_drop = true;
    waiter.access.start_drop();
    waiter.announced_abandoned = false;
    waiter.expired_reported = false;
    waiter.cycle_deadline = Some(Instant::now() + waiter.cycle_grace);
    waiter.late_log = Some((rescue.events.clone(), Figures::of(&rescue.map)));
    waiter
        .access
        .set_late_log(rescue.events.clone(), Figures::of(&rescue.map));
    let code = rescue.gone_code.take();
    rescue.events.write(
        &Event::DriveGone {
            seen: why.clone(),
            code,
        },
        Figures::of(&rescue.map),
    );
    let hang = rescue.in_flight();
    let zoned = rescue.zoned().is_some();
    let skipped = rescue.skip_drop(sector, first_skip);
    if let Err(failed) = rescue.save_during() {
        return Went::End(Outcome::Failed(failed));
    }
    rescue.publish(progress);
    let meant = match meant {
        Some(id) if id.scope == Some(Scope::Disk) && waiter.finder.is_some() => id,
        _ => return Went::End(Outcome::Gone(why)),
    };
    let reads = rescue.reads_ok();
    waiter.stalls = if waiter.reads_at_drop == Some(reads) {
        waiter.stalls + 1
    } else {
        1
    };
    waiter.reads_at_drop = Some(reads);
    if waiter.stalls >= STALLS {
        log(
            "drive stopped answering",
            format!("{why} It stopped {STALLS} times in a row with nothing read between; no longer waited for."),
        );
        return Went::End(Outcome::Gone(format!(
            "{why} It has stopped answering {STALLS} times in a row with nothing read between, so {then} no longer waits for it."
        )));
    }
    let open = hang.is_some_and(|(at, _)| rescue.zone_open(at));
    let skip = skip_text(skipped, zoned, open);
    let at = clock();
    let mut cycle_result = None;
    waiter.cycle_request.store(false, Ordering::Release);
    let port_reason = match &waiter.port {
        Some(Ok(_)) => None,
        Some(Err(reason)) => Some(reason.clone()),
        None => Some("the source USB port was not recorded at run start".into()),
    };
    waiter.access.set_cycle_reason(port_reason.clone());
    waiter
        .cycle_available
        .store(port_reason.is_none(), Ordering::Release);
    let mut cycled_at = None;
    if waiter.cycle_enabled && !stop.load(Ordering::Acquire) {
        let _ = release_check();
        if let Some(finder) = waiter.finder.as_mut() {
            let _ = finder.release_handles();
        }
        let map_path = rescue.map_path().to_path_buf();
        let result = waiter.cycle_once(&map_path, stop, &mut |notice| {
            if let WaitNotice::Attempting = notice {
                record_attempt(rescue, log);
            }
        });
        cycled_at = matches!(result, usb_port::CycleResult::Cycled(_)).then(Instant::now);
        if waiter.access.pending() {
            waiter.cycle_request.store(true, Ordering::Release);
        }
        cycle_result = Some(result);
    }
    let mut waiting = match cycle_result.as_ref() {
        Some(usb_port::CycleResult::Cycled(_)) => cycled_text(&at, then),
        Some(usb_port::CycleResult::Refused(why)) => {
            format!("USB port cycle refused: {why}. {}", waiting_text(&at, then))
        }
        Some(usb_port::CycleResult::Failed(code)) => format!(
            "USB port cycle failed with code {code}. {}",
            waiting_text(&at, then)
        ),
        Some(other) => format!(
            "USB port cycle {}. {}",
            other.describe(),
            waiting_text(&at, then)
        ),
        None if waiter.cycle_request.load(Ordering::Acquire) => format!(
            "USB port cycle pending: {}. {}",
            waiter.access.holders().join(", "),
            waiting_text(&at, then)
        ),
        None => waiting_text(&at, then),
    };
    if waiter.access.sent() {
        let abandoned = waiter.access.abandoned();
        if !abandoned.is_empty() {
            waiting.push_str(&format!(
                " Hub call sent with abandoned source calls: {}.",
                abandoned.join(", ")
            ));
            waiter.announced_abandoned = true;
        }
    }
    Progress::say(&progress.waiting, Some(waiting.clone()));
    progress
        .needs_replug
        .store(cycled_at.is_none(), Ordering::Release);
    if let Some(result) = &cycle_result {
        record_cycle(rescue, log, result);
    }
    // The window's message is the event's reason.
    rescue.events.write(
        &Event::Paused {
            kind: PauseKind::DriveGone,
            reason: waiting.clone(),
            values: serde_json::json!({
                "code": code,
                "skipped_from": skipped.map(|(from, _)| from),
                "skipped_to": skipped.map(|(_, to)| to),
                "hang_from": hang.map(|(at, _)| at),
                "hang_to": hang.map(|(at, len)| at + len),
                "zoned": zoned,
                "stalls_in_a_row": waiter.stalls,
            }),
        },
        Figures::of(&rescue.map),
    );
    log(
        "drive stopped answering",
        if cycled_at.is_some() {
            format!("{why} Waiting for the same drive after its USB port was cycled{skip}.")
        } else {
            format!("{why} Waiting for it to be plugged back in{skip}.")
        },
    );
    let mut did_cycle = cycled_at.is_some();
    let map_path = rescue.map_path().to_path_buf();
    let found = waiter.wait_with_notice(
        &map_path,
        meant,
        stop,
        cycled_at,
        release_check,
        &mut |notice| match notice {
            WaitNotice::Attempting => record_attempt(rescue, log),
            WaitNotice::Cycle(result) => {
                did_cycle = matches!(result, usb_port::CycleResult::Cycled(_));
                let text = match &result {
                    usb_port::CycleResult::Cycled(_) => cycled_text(&at, then),
                    usb_port::CycleResult::Refused(why) => {
                        format!("USB port cycle refused: {why}. {}", waiting_text(&at, then))
                    }
                    usb_port::CycleResult::Failed(code) => format!(
                        "USB port cycle failed with code {code}. {}",
                        waiting_text(&at, then)
                    ),
                    other => format!(
                        "USB port cycle {}. {}",
                        other.describe(),
                        waiting_text(&at, then)
                    ),
                };
                Progress::say(&progress.waiting, Some(text));
                progress.needs_replug.store(!did_cycle, Ordering::Release);
                record_cycle(rescue, log, &result);
            }
            WaitNotice::Pending(holders) => {
                Progress::say(
                    &progress.waiting,
                    Some(format!(
                        "USB port cycle pending: {holders}. {}",
                        waiting_text(&at, then)
                    )),
                );
            }
            WaitNotice::SentWithAbandoned(holders) => {
                Progress::say(
                    &progress.waiting,
                    Some(format!(
                        "USB port cycle sent with abandoned source calls: {holders}. {}",
                        waiting_text(&at, then)
                    )),
                );
            }
            WaitNotice::Late(result) => {
                Progress::say(
                    &progress.waiting,
                    Some(format!(
                        "USB port cycle completed late: {}. {}",
                        result.describe(),
                        waiting_text(&at, then)
                    )),
                );
            }
            WaitNotice::Expired(sent) => {
                let (state, message, reason) = if sent {
                    (
                        "sent and still in flight at 60 seconds",
                        "USB port cycle was sent and is still in flight after 60 seconds",
                        "the hub call is still in flight",
                    )
                } else {
                    (
                        "not sent within 60 seconds",
                        "USB port cycle was not sent within 60 seconds",
                        "source access remained held until the drop's cycle deadline",
                    )
                };
                Progress::say(
                    &progress.waiting,
                    Some(format!("{message}. {}", waiting_text(&at, then))),
                );
                rescue.events.write(
                    &Event::PortCycle {
                        result: state.into(),
                        code: None,
                        reason: reason.into(),
                    },
                    Figures::of(&rescue.map),
                );
            }
            WaitNotice::Replug => {
                let text = waiting_text(&at, then);
                Progress::say(&progress.waiting, Some(text.clone()));
                progress.needs_replug.store(true, Ordering::Release);
                log("USB port cycle timed out", text);
                rescue.events.write(
                    &Event::PortCycle {
                        result: "not back within 60 seconds".into(),
                        code: None,
                        reason: "the same drive did not return within 60 seconds".into(),
                    },
                    Figures::of(&rescue.map),
                );
            }
        },
    );
    waiter.cycle_available.store(false, Ordering::Release);
    progress.needs_replug.store(false, Ordering::Release);
    if did_cycle {
        let outcome = match &found {
            Some(Found::Same(_)) => "the same drive returned",
            Some(Found::Unconfirmed(_, _)) => "a drive returned without a confirmed identity",
            Some(Found::Stopped) => "the run was stopped while waiting",
            None => "the wait ended without a drive",
        };
        rescue.events.write(
            &Event::PortCycleOutcome {
                outcome: outcome.into(),
            },
            Figures::of(&rescue.map),
        );
    }
    Progress::say(&progress.waiting, None);
    match found {
        None => Went::End(Outcome::Gone(why)),
        Some(Found::Stopped) => {
            log(
                "stopped while waiting",
                "Stop was pressed while the drive was waited for.".into(),
            );
            Went::End(Outcome::Stopped)
        }
        Some(Found::Unconfirmed(source, unsure)) => {
            log(
                "drive back unconfirmed",
                format!(
                    "{} came back, and it cannot be told from the drive being read.",
                    source.describe()
                ),
            );
            waiter.source = Some(source);
            Went::End(Outcome::Unconfirmed(format!(
                "The drive stopped answering, and a drive came back that cannot be told from it: {unsure} {} did not carry on by itself.",
                capital(then)
            )))
        }
        Some(Found::Same(source)) => {
            let said = format!(
                "The drive came back at {} as {}; {then} carried on from where it was{skip}.",
                clock(),
                source.describe()
            );
            log("drive back", said.clone());
            let id = source.identity();
            let figures = Figures::of(&rescue.map);
            rescue.events.write(
                &Event::DriveBack {
                    disk_number: source.disk_number(),
                    serial: id.as_ref().map(|id| id.serial.clone()),
                    drive_serial: id.and_then(|id| id.drive).map(|d| d.serial),
                    source: source.describe(),
                },
                figures,
            );
            rescue.events.write(
                &Event::Resumed {
                    kind: PauseKind::DriveGone,
                    reason: said.clone(),
                },
                figures,
            );
            Progress::say(&progress.resumed, Some(said));
            Progress::say(&progress.source, Some(source.describe()));
            Went::Back(source)
        }
    }
}

fn record_cycle(
    rescue: &mut Rescue,
    log: &mut dyn FnMut(&str, String),
    result: &usb_port::CycleResult,
) {
    let (state, code, reason) = match result {
        usb_port::CycleResult::Cycled(code) => (
            "cycled",
            Some(*code),
            "the hub accepted the port cycle".to_string(),
        ),
        usb_port::CycleResult::Refused(why) => ("refused", None, why.clone()),
        usb_port::CycleResult::Failed(code) => (
            "failed",
            Some(*code),
            format!("the USB port cycle failed with code {code}"),
        ),
        usb_port::CycleResult::Pending(why) => ("pending", None, why.clone()),
        usb_port::CycleResult::Cancelled(why) => ("cancelled", None, why.clone()),
        usb_port::CycleResult::NoAnswer(why) => ("no answer", None, why.clone()),
    };
    let text = format!("USB port cycle {state}: {reason}");
    rescue.events.write(
        &Event::PortCycle {
            result: state.into(),
            code,
            reason,
        },
        Figures::of(&rescue.map),
    );
    log("USB port cycle", text.clone());
}

fn record_attempt(rescue: &mut Rescue, log: &mut dyn FnMut(&str, String)) {
    let text = "Attempting USB port cycle";
    rescue.events.write(
        &Event::PortCycle {
            result: "attempting".into(),
            code: None,
            reason: text.into(),
        },
        Figures::of(&rescue.map),
    );
    log("USB port cycle", text.into());
}

fn capital(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::source_access::AccessToken;
    use super::*;
    use crate::recovery::Scope;
    use crate::tools::drives::ata::DriveId;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    #[test]
    fn run_start_discovery_allows_the_cycle_wait_and_topology_check() {
        let source = include_str!("wait.rs");
        let record = source.split("pub fn record_source(").nth(1).unwrap();
        let record = record.split("fn cycle_once(").next().unwrap();
        assert!(record.contains("in_time(Duration::from_secs(32)"));
    }

    struct FakePort {
        cycles: Arc<AtomicUsize>,
        held: Arc<AtomicUsize>,
    }

    #[test]
    fn an_expired_claim_is_refused_before_a_hub_call() {
        struct ClaimPort {
            ready: Arc<AtomicBool>,
            release: Arc<AtomicBool>,
            sent: Arc<AtomicBool>,
        }
        impl PortCycler for ClaimPort {
            fn cycle(
                &self,
                _: &[u32],
                _: &AtomicBool,
                on_send: &dyn Fn() -> bool,
            ) -> usb_port::CycleResult {
                self.ready.store(true, Ordering::Release);
                while !self.release.load(Ordering::Acquire) {
                    std::thread::yield_now();
                }
                if on_send() {
                    self.sent.store(true, Ordering::Release);
                    usb_port::CycleResult::Cycled(0)
                } else {
                    usb_port::CycleResult::Refused("the claim expired".into())
                }
            }
        }
        let ready = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let sent = Arc::new(AtomicBool::new(false));
        let mut waiter = Waiter::none();
        waiter.port = Some(Ok(Arc::new(ClaimPort {
            ready: ready.clone(),
            release: release.clone(),
            sent: sent.clone(),
        })));
        waiter.test_protected = Some(vec![0]);
        let access = waiter.access.clone();
        let expire = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(1);
            while !ready.load(Ordering::Acquire) && Instant::now() < deadline {
                std::thread::yield_now();
            }
            assert!(ready.load(Ordering::Acquire));
            access.clear_pending();
            release.store(true, Ordering::Release);
        });
        let result = waiter.cycle_once(
            Path::new("unused.map"),
            &AtomicBool::new(false),
            &mut |_| {},
        );
        expire.join().unwrap();
        assert!(matches!(result, usb_port::CycleResult::Refused(_)));
        assert!(!sent.load(Ordering::Acquire));
    }

    /// A hub call the test means to find still running when the caller gives up. The limit
    /// counts from the worker's spawn, so a loaded machine that starts it late reports
    /// "could not start" instead; the margin keeps that start inside the limit.
    const PENDING_LIMIT: Duration = Duration::from_millis(500);

    impl PortCycler for FakePort {
        fn cycle(
            &self,
            _: &[u32],
            cancel: &AtomicBool,
            on_send: &dyn Fn() -> bool,
        ) -> usb_port::CycleResult {
            assert!(!cancel.load(Ordering::Acquire));
            assert_eq!(self.held.load(Ordering::SeqCst), 0);
            assert!(on_send());
            self.cycles.fetch_add(1, Ordering::SeqCst);
            usb_port::CycleResult::Cycled(0)
        }
    }

    struct EmptyUntilStop {
        looks: usize,
        stop: Arc<AtomicBool>,
    }

    struct Candidate {
        held: Arc<AtomicUsize>,
        token: Option<AccessToken>,
    }

    impl Drop for Candidate {
        fn drop(&mut self) {
            self.held.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl BlockSource for Candidate {
        fn len(&self) -> u64 {
            2_000_398_934_016
        }
        fn sector_size(&self) -> u32 {
            512
        }
        fn read_at(&mut self, _: u64, _: &mut [u8]) -> Result<(), super::super::ReadError> {
            Ok(())
        }
        fn describe(&self) -> String {
            "unconfirmed candidate".into()
        }
        fn disk_number(&self) -> Option<u32> {
            Some(7)
        }
        fn identity(&self) -> Option<SourceId> {
            Some(id("bridge", None))
        }
        fn bind_access(&mut self, access: SourceAccess) -> Result<(), String> {
            self.token = Some(access.enter("unconfirmed candidate handle")?);
            Ok(())
        }
    }

    struct CandidateThenGone {
        looks: usize,
        seen: Arc<AtomicBool>,
        held: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
    }

    impl Finder for CandidateThenGone {
        fn look(&mut self, _: &SourceId) -> Vec<Box<dyn BlockSource>> {
            self.looks += 1;
            if self.looks == 1 {
                self.held.fetch_add(1, Ordering::SeqCst);
                self.seen.store(true, Ordering::Release);
                std::thread::sleep(Duration::from_millis(50));
                vec![Box::new(Candidate {
                    held: self.held.clone(),
                    token: None,
                })]
            } else {
                self.stop.store(true, Ordering::Release);
                Vec::new()
            }
        }
    }

    #[test]
    fn manual_cycle_waits_for_look_and_unconfirmed_candidate() {
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(AtomicBool::new(false));
        let held = Arc::new(AtomicUsize::new(0));
        let cycles = Arc::new(AtomicUsize::new(0));
        let request = Arc::new(AtomicBool::new(false));
        let mut waiter = Waiter::with(
            Box::new(CandidateThenGone {
                looks: 0,
                seen: seen.clone(),
                held: held.clone(),
                stop: stop.clone(),
            }),
            Duration::from_millis(20),
        )
        .cycle_enabled(false)
        .with_cycle_request(request.clone());
        waiter.port = Some(Ok(Arc::new(FakePort {
            cycles: cycles.clone(),
            held: held.clone(),
        })));
        waiter.test_protected = Some(vec![0]);
        waiter.cycle_available.store(true, Ordering::Release);
        let available = waiter.cycle_available.clone();
        let register = waiter.request_register.clone();
        let sender = std::thread::spawn(move || {
            while !seen.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            request_cycle(&request, &available, &register).unwrap();
        });
        let mut pending = Vec::new();
        let _ = waiter.wait_with_notice(
            Path::new("unused.map"),
            &id("bridge", Some("own")),
            &stop,
            None,
            &mut || Ok(()),
            &mut |notice| {
                if let WaitNotice::Pending(holders) = notice {
                    pending.push(holders)
                }
            },
        );
        sender.join().unwrap();
        assert!(pending.iter().any(|holders| holders.contains("finder look")
            || holders.contains("unconfirmed candidate handle")));
        assert_eq!(cycles.load(Ordering::SeqCst), 1);
        assert_eq!(held.load(Ordering::SeqCst), 0);
    }

    impl Finder for EmptyUntilStop {
        fn look(&mut self, _: &SourceId) -> Vec<Box<dyn BlockSource>> {
            self.looks += 1;
            if self.looks >= 5 {
                self.stop.store(true, Ordering::Release);
            }
            Vec::new()
        }
    }

    #[test]
    fn cycle_wait_releases_handles_once_then_asks_for_replug() {
        let stop = Arc::new(AtomicBool::new(false));
        let cycles = Arc::new(AtomicUsize::new(0));
        let held = Arc::new(AtomicUsize::new(0));
        let request = Arc::new(AtomicBool::new(false));
        let available = Arc::new(AtomicBool::new(true));
        let mut waiter = Waiter::with(
            Box::new(EmptyUntilStop {
                looks: 0,
                stop: stop.clone(),
            }),
            Duration::from_millis(5),
        )
        .cycle_enabled(false)
        .with_cycle_request(request.clone())
        .with_cycle_available(available.clone());
        waiter.port = Some(Ok(Arc::new(FakePort {
            cycles: cycles.clone(),
            held: held.clone(),
        })));
        waiter.test_protected = Some(vec![0]);
        waiter.cycle_grace = Duration::from_millis(10);
        request_cycle(&request, &available, &waiter.request_register).unwrap();
        let mut notices = Vec::new();
        let found = waiter.wait_with_notice(
            Path::new("unused.map"),
            &id("bridge", Some("own")),
            &stop,
            None,
            &mut || Ok(()),
            &mut |notice| {
                notices.push(match notice {
                    WaitNotice::Attempting => "attempting",
                    WaitNotice::Cycle(_) => "cycle",
                    WaitNotice::Replug => "replug",
                    WaitNotice::Pending(_) => "pending",
                    WaitNotice::Late(_) => "late",
                    WaitNotice::Expired(_) => "expired",
                    WaitNotice::SentWithAbandoned(_) => "abandoned",
                });
            },
        );
        assert!(matches!(found, Some(Found::Stopped)));
        assert_eq!(cycles.load(Ordering::SeqCst), 1);
        assert_eq!(notices, ["attempting", "cycle", "replug"]);
        assert!(request_cycle(&request, &available, &waiter.request_register).is_err());
    }

    #[test]
    fn a_held_handle_refuses_the_cycle() {
        let cycles = Arc::new(AtomicUsize::new(0));
        let mut waiter = Waiter::none();
        waiter.port = Some(Ok(Arc::new(FakePort {
            cycles: cycles.clone(),
            held: Arc::new(AtomicUsize::new(1)),
        })));
        waiter.test_protected = Some(vec![0]);
        let _held = waiter.access.enter("stuck read").unwrap();
        assert!(matches!(
            waiter.cycle_once(
                Path::new("unused.map"),
                &AtomicBool::new(false),
                &mut |_| {},
            ),
            usb_port::CycleResult::Refused(_)
        ));
        assert_eq!(cycles.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_refusal_keeps_the_cycle_available_for_a_live_release_check() {
        let cycles = Arc::new(AtomicUsize::new(0));
        let mut waiter = Waiter::with(
            Box::new(EmptyUntilStop {
                looks: 0,
                stop: Arc::new(AtomicBool::new(false)),
            }),
            Duration::from_millis(1),
        );
        waiter.port = Some(Ok(Arc::new(FakePort {
            cycles: cycles.clone(),
            held: Arc::new(AtomicUsize::new(0)),
        })));
        waiter.test_protected = Some(vec![0]);
        waiter.cycle_available.store(true, Ordering::Release);
        waiter.cycle_request.store(true, Ordering::Release);
        let mut held = Some(waiter.access.enter("health and SMART read").unwrap());
        let mut checks = 0;
        let mut pending = 0;
        let stop = AtomicBool::new(false);
        let _ = waiter.wait_with_notice(
            Path::new("unused.map"),
            &id("bridge", Some("own")),
            &stop,
            None,
            &mut || {
                checks += 1;
                if checks >= 2 {
                    held.take();
                }
                Ok(())
            },
            &mut |notice| match notice {
                WaitNotice::Pending(_) => pending += 1,
                WaitNotice::Cycle(usb_port::CycleResult::Cycled(_)) => {
                    stop.store(true, Ordering::Release);
                }
                _ => {}
            },
        );
        assert!(pending >= 1);
        assert!(checks >= 2);
        assert_eq!(cycles.load(Ordering::SeqCst), 1);
        assert!(!waiter.cycle_available.load(Ordering::Acquire));
    }

    #[test]
    fn source_register_is_per_waiter_in_tests() {
        let mut waiter = Waiter::none();
        let _opening = waiter.access.enter("candidate source open").unwrap();
        waiter.cycle_available.store(true, Ordering::Release);
        assert!(matches!(
            waiter.cycle_once(
                Path::new("unused.map"),
                &AtomicBool::new(false),
                &mut |_| {}
            ),
            usb_port::CycleResult::Refused(_)
        ));
        assert!(waiter.cycle_available.load(Ordering::Acquire));
    }

    #[test]
    fn stop_prevents_cycle_before_any_hub_call() {
        let cycles = Arc::new(AtomicUsize::new(0));
        let mut waiter = Waiter::none();
        waiter.port = Some(Ok(Arc::new(FakePort {
            cycles: cycles.clone(),
            held: Arc::new(AtomicUsize::new(0)),
        })));
        waiter.test_protected = Some(vec![0]);
        assert!(matches!(
            waiter.cycle_once(Path::new("unused.map"), &AtomicBool::new(true), &mut |_| {}),
            usb_port::CycleResult::Refused(_)
        ));
        assert_eq!(cycles.load(Ordering::SeqCst), 0);
        assert!(include_str!("wait.rs")
            .contains("if waiter.cycle_enabled && !stop.load(Ordering::Acquire)"));
    }

    #[test]
    fn discovery_refusal_is_reported_once_at_run_start() {
        struct LiveFinder;
        impl Finder for LiveFinder {
            fn uses_live_disks(&self) -> bool {
                true
            }
            fn look(&mut self, _: &SourceId) -> Vec<Box<dyn BlockSource>> {
                Vec::new()
            }
        }
        let mut waiter = Waiter::with(Box::new(LiveFinder), Duration::from_secs(1));
        let mut reports = Vec::new();
        let stop = AtomicBool::new(false);
        waiter.record_source(None, &stop, &mut |message| {
            reports.push(message.to_string())
        });
        waiter.record_source(None, &stop, &mut |message| {
            reports.push(message.to_string())
        });
        assert_eq!(reports.len(), 1);
        assert!(reports[0].contains("USB port cycle unavailable"));
        assert!(waiter.port.as_ref().unwrap().is_err());
    }

    #[test]
    fn a_timed_out_cycle_holds_access_and_reports_its_late_result() {
        struct SlowPort {
            release: Arc<AtomicBool>,
            finished: Arc<AtomicBool>,
        }
        impl PortCycler for SlowPort {
            fn cycle(
                &self,
                _: &[u32],
                _: &AtomicBool,
                on_send: &dyn Fn() -> bool,
            ) -> usb_port::CycleResult {
                assert!(on_send());
                while !self.release.load(Ordering::Acquire) {
                    std::thread::yield_now();
                }
                self.finished.store(true, Ordering::Release);
                usb_port::CycleResult::Cycled(0)
            }
        }
        let release = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));
        let mut waiter = Waiter::none();
        waiter.port = Some(Ok(Arc::new(SlowPort {
            release: release.clone(),
            finished: finished.clone(),
        })));
        waiter.test_protected = Some(vec![0]);
        waiter.cycle_limit = PENDING_LIMIT;
        waiter.cycle_available.store(true, Ordering::Release);
        let path = std::env::temp_dir().join(format!(
            "diagnostics-late-port-cycle-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let events = EventLog::default();
        events.start(
            path.clone(),
            std::fs::File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path),
        );
        waiter.late_log = Some((events.clone(), Figures::default()));
        let result = waiter.cycle_once(
            Path::new("unused.map"),
            &AtomicBool::new(false),
            &mut |_| {},
        );
        assert!(
            matches!(result, usb_port::CycleResult::Pending(_)),
            "{result:?}"
        );
        assert!(waiter.port.as_ref().unwrap().is_ok());
        assert!(!waiter.cycle_available.load(Ordering::Acquire));
        assert!(waiter.access.enter("source read").is_err());
        assert!(!finished.load(Ordering::Acquire));
        release.store(true, Ordering::Release);
        let until = Instant::now() + Duration::from_secs(1);
        while !finished.load(Ordering::Acquire) && Instant::now() < until {
            std::thread::yield_now();
        }
        assert!(finished.load(Ordering::Acquire));
        let until = Instant::now() + Duration::from_secs(1);
        while waiter.late_results.lock().unwrap().is_empty() && Instant::now() < until {
            std::thread::yield_now();
        }
        let mut notices = Vec::new();
        waiter.service_wait_state(
            Path::new("unused.map"),
            &AtomicBool::new(false),
            &mut None,
            &mut false,
            &mut || Ok(()),
            &mut |notice| notices.push(notice),
        );
        assert!(notices
            .iter()
            .any(|notice| matches!(notice, WaitNotice::Late(usb_port::CycleResult::Cycled(0)))));
        assert!(!waiter.cycle_available.load(Ordering::Acquire));
        assert!(waiter.access.enter("source read").is_ok());
        let lines = std::fs::read_to_string(&path).unwrap();
        let line: serde_json::Value = serde_json::from_str(lines.lines().last().unwrap()).unwrap();
        assert_eq!(line["result"], "late");
        assert_eq!(line["code"], 0);
        waiter.late_log = None;
        drop(events);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn stop_during_hub_call_is_cancelled_and_holds_access_until_completion() {
        struct StoppingPort {
            stop: Arc<AtomicBool>,
            reply: Mutex<mpsc::Receiver<()>>,
        }
        impl PortCycler for StoppingPort {
            fn cycle(
                &self,
                _: &[u32],
                _: &AtomicBool,
                on_send: &dyn Fn() -> bool,
            ) -> usb_port::CycleResult {
                assert!(on_send());
                self.stop.store(true, Ordering::Release);
                self.reply.lock().unwrap().recv().unwrap();
                usb_port::CycleResult::Cycled(0)
            }
        }
        let stop = Arc::new(AtomicBool::new(false));
        let (complete, reply) = mpsc::channel();
        let mut waiter = Waiter::none();
        waiter.port = Some(Ok(Arc::new(StoppingPort {
            stop: stop.clone(),
            reply: Mutex::new(reply),
        })));
        waiter.test_protected = Some(vec![0]);
        let result = waiter.cycle_once(Path::new("unused.map"), &stop, &mut |_| {});
        assert!(
            matches!(result, usb_port::CycleResult::Cancelled(_)),
            "{result:?}"
        );
        assert!(waiter.access.enter("source read").is_err());
        complete.send(()).unwrap();
        let until = Instant::now() + Duration::from_secs(1);
        while waiter.late_results.lock().unwrap().is_empty() && Instant::now() < until {
            std::thread::yield_now();
        }
        assert_eq!(
            waiter.late_results.lock().unwrap().as_slice(),
            &[(waiter.access.epoch(), usb_port::CycleResult::Cycled(0))]
        );
    }

    #[test]
    fn a_late_hub_reply_during_release_cannot_send_a_second_cycle() {
        struct DelayedPort {
            release: Arc<AtomicBool>,
            calls: Arc<AtomicUsize>,
        }
        impl PortCycler for DelayedPort {
            fn cycle(
                &self,
                _: &[u32],
                _: &AtomicBool,
                on_send: &dyn Fn() -> bool,
            ) -> usb_port::CycleResult {
                let count = self.calls.fetch_add(1, Ordering::SeqCst);
                if count == 0 {
                    while !self.release.load(Ordering::Acquire) {
                        std::thread::yield_now();
                    }
                }
                assert!(on_send());
                usb_port::CycleResult::Cycled(0)
            }
        }
        let release = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let mut waiter = Waiter::none();
        waiter.port = Some(Ok(Arc::new(DelayedPort {
            release: release.clone(),
            calls: calls.clone(),
        })));
        waiter.test_protected = Some(vec![0]);
        waiter.cycle_limit = PENDING_LIMIT;
        waiter.cycle_available.store(true, Ordering::Release);
        assert!(matches!(
            waiter.cycle_once(
                Path::new("unused.map"),
                &AtomicBool::new(false),
                &mut |_| {}
            ),
            usb_port::CycleResult::Pending(_)
        ));
        waiter.cycle_request.store(true, Ordering::Release);
        let late = waiter.late_results.clone();
        let access = waiter.access.clone();
        waiter.service_wait_state(
            Path::new("unused.map"),
            &AtomicBool::new(false),
            &mut None,
            &mut false,
            &mut || {
                release.store(true, Ordering::Release);
                let until = Instant::now() + Duration::from_secs(1);
                while (late.lock().unwrap().is_empty()
                    || access.holders().contains(&"USB port cycle"))
                    && Instant::now() < until
                {
                    std::thread::yield_now();
                }
                assert!(!late.lock().unwrap().is_empty());
                assert!(!access.holders().contains(&"USB port cycle"));
                Ok(())
            },
            &mut |_| {},
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(waiter.access.sent());
    }

    #[test]
    fn a_previous_drops_late_result_does_not_consume_the_next_press() {
        let mut waiter = Waiter::none();
        let previous = waiter.access.start_drop();
        waiter
            .late_results
            .lock()
            .unwrap()
            .push((previous, usb_port::CycleResult::Cycled(0)));
        waiter.access.start_drop();
        waiter.cycle_available.store(true, Ordering::Release);
        let mut late = false;
        waiter.service_wait_state(
            Path::new("unused.map"),
            &AtomicBool::new(false),
            &mut None,
            &mut false,
            &mut || Ok(()),
            &mut |notice| late |= matches!(notice, WaitNotice::Late(_)),
        );
        assert!(!late);
        assert!(waiter.cycle_available.load(Ordering::Acquire));
    }

    #[test]
    fn a_holder_arriving_during_release_keeps_the_press_pending() {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut waiter = Waiter::none();
        waiter.port = Some(Ok(Arc::new(FakePort {
            cycles: calls.clone(),
            held: Arc::new(AtomicUsize::new(0)),
        })));
        waiter.test_protected = Some(vec![0]);
        waiter.cycle_available.store(true, Ordering::Release);
        waiter.cycle_request.store(true, Ordering::Release);
        let access = waiter.access.clone();
        let mut holder = None;
        waiter.service_wait_state(
            Path::new("unused.map"),
            &AtomicBool::new(false),
            &mut None,
            &mut false,
            &mut || {
                holder = Some(access.enter("new source handle")?);
                Ok(())
            },
            &mut |_| {},
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(waiter.access.pending());
        assert!(waiter.cycle_request.load(Ordering::Acquire));
        drop(holder);
        waiter.service_wait_state(
            Path::new("unused.map"),
            &AtomicBool::new(false),
            &mut None,
            &mut false,
            &mut || Ok(()),
            &mut |_| {},
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn expiry_identifies_a_sent_hub_call_that_is_still_running() {
        struct SlowPort(Arc<AtomicBool>);
        impl PortCycler for SlowPort {
            fn cycle(
                &self,
                _: &[u32],
                _: &AtomicBool,
                on_send: &dyn Fn() -> bool,
            ) -> usb_port::CycleResult {
                assert!(on_send());
                while !self.0.load(Ordering::Acquire) {
                    std::thread::yield_now();
                }
                usb_port::CycleResult::Cycled(0)
            }
        }
        let release = Arc::new(AtomicBool::new(false));
        let mut waiter = Waiter::none();
        waiter.port = Some(Ok(Arc::new(SlowPort(release.clone()))));
        waiter.test_protected = Some(vec![0]);
        waiter.cycle_limit = PENDING_LIMIT;
        waiter.cycle_available.store(true, Ordering::Release);
        assert!(matches!(
            waiter.cycle_once(
                Path::new("unused.map"),
                &AtomicBool::new(false),
                &mut |_| {}
            ),
            usb_port::CycleResult::Pending(_)
        ));
        waiter.cycle_deadline = Some(Instant::now() - Duration::from_millis(1));
        let mut sent = None;
        waiter.service_wait_state(
            Path::new("unused.map"),
            &AtomicBool::new(false),
            &mut None,
            &mut false,
            &mut || Ok(()),
            &mut |notice| {
                if let WaitNotice::Expired(value) = notice {
                    sent = Some(value)
                }
            },
        );
        assert_eq!(sent, Some(true));
        release.store(true, Ordering::Release);
        let until = Instant::now() + Duration::from_secs(1);
        while waiter.late_results.lock().unwrap().is_empty() && Instant::now() < until {
            std::thread::yield_now();
        }
        assert!(!waiter.late_results.lock().unwrap().is_empty());
    }

    #[test]
    fn a_cycle_with_abandoned_calls_is_reported_to_the_window_and_events() {
        let mut waiter = Waiter::none();
        waiter.port = Some(Ok(Arc::new(FakePort {
            cycles: Arc::new(AtomicUsize::new(0)),
            held: Arc::new(AtomicUsize::new(0)),
        })));
        waiter.test_protected = Some(vec![0]);
        let call = waiter.access.enter("abandoned source read").unwrap();
        call.abandon();
        let path =
            std::env::temp_dir().join(format!("abandoned-port-cycle-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let events = EventLog::default();
        events.start(
            path.clone(),
            std::fs::File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path),
        );
        waiter.late_log = Some((events.clone(), Figures::default()));
        waiter.cycle_available.store(true, Ordering::Release);
        assert!(matches!(
            waiter.cycle_once(
                Path::new("unused.map"),
                &AtomicBool::new(false),
                &mut |_| {}
            ),
            usb_port::CycleResult::Cycled(0)
        ));
        let mut shown = false;
        waiter.service_wait_state(
            Path::new("unused.map"),
            &AtomicBool::new(false),
            &mut None,
            &mut false,
            &mut || Ok(()),
            &mut |notice| shown |= matches!(notice, WaitNotice::SentWithAbandoned(_)),
        );
        assert!(shown);
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("sent with abandoned calls"));
        drop(call);
        drop(waiter);
        drop(events);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn registered_finder_and_candidate_open_refuse_before_touching_disks() {
        let access = SourceAccess::default();
        access.request_cycle().unwrap();
        let cycle = access.begin_cycle().unwrap();
        let mut finder = Disks::default();
        assert!(finder
            .look_registered(&id("bridge", Some("own")), &access)
            .is_empty());
        let path =
            std::env::temp_dir().join(format!("registered-source-open-{}.img", std::process::id()));
        let image = SourceChoice::Image(path.clone());
        assert!(super::super::timed::open_source_within_registered(
            image.clone(),
            Duration::from_secs(1),
            access.clone()
        )
        .is_err());
        drop(cycle);
        assert!(access.enter("finder look").is_ok());
        std::fs::write(&path, vec![0u8; 512]).unwrap();
        let opened = super::super::timed::open_source_within_registered(
            image,
            Duration::from_secs(1),
            access,
        )
        .unwrap();
        assert_eq!(opened.len(), 512);
        drop(opened);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn repeated_release_checks_do_not_erase_a_stuck_read() {
        let cycles = Arc::new(AtomicUsize::new(0));
        let mut waiter = Waiter::none();
        waiter.port = Some(Ok(Arc::new(FakePort {
            cycles: cycles.clone(),
            held: Arc::new(AtomicUsize::new(0)),
        })));
        waiter.test_protected = Some(vec![0]);
        waiter.cycle_available.store(true, Ordering::Release);
        waiter.cycle_request.store(true, Ordering::Release);
        let stuck = waiter.access.enter("stuck read in driver").unwrap();
        for _ in 0..3 {
            waiter.service_wait_state(
                Path::new("unused.map"),
                &AtomicBool::new(false),
                &mut None,
                &mut false,
                &mut || Ok(()),
                &mut |_| {},
            );
            assert_eq!(cycles.load(Ordering::SeqCst), 0);
            assert!(waiter.cycle_request.load(Ordering::Acquire));
        }
        drop(stuck);
        waiter.service_wait_state(
            Path::new("unused.map"),
            &AtomicBool::new(false),
            &mut None,
            &mut false,
            &mut || Ok(()),
            &mut |_| {},
        );
        assert_eq!(cycles.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn pending_cycle_expires_at_the_drops_deadline() {
        let cycles = Arc::new(AtomicUsize::new(0));
        let mut waiter = Waiter::none();
        waiter.port = Some(Ok(Arc::new(FakePort {
            cycles: cycles.clone(),
            held: Arc::new(AtomicUsize::new(0)),
        })));
        waiter.test_protected = Some(vec![0]);
        waiter.cycle_available.store(true, Ordering::Release);
        waiter.cycle_request.store(true, Ordering::Release);
        waiter.cycle_deadline = Some(Instant::now() - Duration::from_millis(1));
        let mut expired = false;
        waiter.service_wait_state(
            Path::new("unused.map"),
            &AtomicBool::new(false),
            &mut None,
            &mut false,
            &mut || Ok(()),
            &mut |notice| expired |= matches!(notice, WaitNotice::Expired(_)),
        );
        assert!(expired);
        assert_eq!(cycles.load(Ordering::SeqCst), 0);
        assert!(!waiter.cycle_available.load(Ordering::Acquire));
        assert!(!waiter.cycle_request.load(Ordering::Acquire));
    }

    #[test]
    fn docs_describe_the_current_cycle_refusals() {
        assert!(
            !include_str!("../../README.md").contains("a source volume was mounted at run start")
        );
        assert!(
            !include_str!("../../DESIGN.md").contains("a source volume was mounted at discovery")
        );
    }

    #[test]
    fn complete_waiting_instruction_precedes_the_replug_flag() {
        let code = include_str!("wait.rs");
        let pause =
            &code[code.find("pub fn pause(").unwrap()..code.find("fn record_cycle(").unwrap()];
        let waiting = pause
            .find("Progress::say(&progress.waiting, Some(waiting.clone()))")
            .unwrap();
        let flag = pause
            .find("store(cycled_at.is_none(), Ordering::Release)")
            .unwrap();
        assert!(waiting < flag);
        let record =
            &code[code.find("fn record_cycle(").unwrap()..code.find("fn record_attempt(").unwrap()];
        assert!(!record.contains("Progress::say(&progress.waiting"));
    }

    #[test]
    fn grace_and_manual_request_are_serviced_during_a_look() {
        struct SlowLook(Arc<AtomicBool>);
        impl Finder for SlowLook {
            fn look(&mut self, _: &SourceId) -> Vec<Box<dyn BlockSource>> {
                std::thread::sleep(Duration::from_millis(150));
                self.0.store(true, Ordering::Release);
                Vec::new()
            }
        }
        let looked = Arc::new(AtomicBool::new(false));
        let request = Arc::new(AtomicBool::new(false));
        let cycles = Arc::new(AtomicUsize::new(0));
        let mut waiter = Waiter::with(Box::new(SlowLook(looked.clone())), Duration::from_millis(1))
            .with_cycle_request(request.clone());
        waiter.port = Some(Ok(Arc::new(FakePort {
            cycles: cycles.clone(),
            held: Arc::new(AtomicUsize::new(0)),
        })));
        waiter.test_protected = Some(vec![0]);
        waiter.cycle_available.store(true, Ordering::Release);
        waiter.cycle_grace = Duration::from_millis(10);
        let stop = AtomicBool::new(false);
        let pressed = request.clone();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(25));
            pressed.store(true, Ordering::Release);
        });
        let mut replug_while_looking = false;
        let mut cycle_while_looking = false;
        let mut refusals = 0;
        let _ = waiter.wait_with_notice(
            Path::new("unused.map"),
            &id("bridge", Some("own")),
            &stop,
            Some(Instant::now()),
            &mut || Ok(()),
            &mut |notice| match notice {
                WaitNotice::Replug => replug_while_looking = !looked.load(Ordering::Acquire),
                WaitNotice::Cycle(usb_port::CycleResult::Cycled(_)) => {
                    cycle_while_looking = !looked.load(Ordering::Acquire);
                    stop.store(true, Ordering::Release);
                }
                WaitNotice::Cycle(usb_port::CycleResult::Refused(_)) => refusals += 1,
                _ => {}
            },
        );
        sender.join().unwrap();
        assert!(replug_while_looking);
        assert!(!cycle_while_looking);
        assert_eq!(refusals, 0);
        assert_eq!(cycles.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn off_does_not_cycle_without_a_manual_request() {
        let stop = Arc::new(AtomicBool::new(false));
        let cycles = Arc::new(AtomicUsize::new(0));
        let mut waiter = Waiter::with(
            Box::new(EmptyUntilStop {
                looks: 4,
                stop: stop.clone(),
            }),
            Duration::from_millis(1),
        )
        .cycle_enabled(false);
        waiter.port = Some(Ok(Arc::new(FakePort {
            cycles: cycles.clone(),
            held: Arc::new(AtomicUsize::new(0)),
        })));
        waiter.test_protected = Some(vec![0]);
        waiter.cycle_available.store(true, Ordering::Release);
        let found = waiter.wait_with_notice(
            Path::new("unused.map"),
            &id("bridge", Some("own")),
            &stop,
            None,
            &mut || Ok(()),
            &mut |_| {},
        );
        assert!(matches!(found, Some(Found::Stopped)));
        assert_eq!(cycles.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn cycled_port_waits_for_the_same_drive_serial() {
        let cycles = Arc::new(AtomicUsize::new(0));
        let mut waiter = Waiter::with(
            Box::new(Slow {
                looks: 0,
                answers_from: 2,
            }),
            Duration::from_millis(1),
        );
        waiter.port = Some(Ok(Arc::new(FakePort {
            cycles: cycles.clone(),
            held: Arc::new(AtomicUsize::new(0)),
        })));
        waiter.test_protected = Some(vec![0]);
        waiter.cycle_available.store(true, Ordering::Release);
        waiter.cycle_request.store(true, Ordering::Release);
        let found = waiter.wait_with_notice(
            Path::new("image.map"),
            &id("bridge", Some("WCC1VNYJ")),
            &AtomicBool::new(false),
            None,
            &mut || Ok(()),
            &mut |_| {},
        );
        assert!(matches!(found, Some(Found::Same(_))));
        assert_eq!(cycles.load(Ordering::SeqCst), 1);
    }

    /// The guard (round 10): the pause promises a read last only for a zone with hangs left
    /// in the phase; a zone that has had its two says it is left as it is.
    #[test]
    fn the_pause_says_what_becomes_of_the_span() {
        let span = Some((4096, 8192));
        assert!(skip_text(span, true, true).contains("read last"));
        let spent = skip_text(span, true, false);
        assert!(
            spent.contains("left as it is") && !spent.contains("read last"),
            "{spent}"
        );
        assert!(skip_text(span, false, false).contains("later pass"));
        assert_eq!(skip_text(None, true, true), "");
    }

    fn id(windows_serial: &str, own: Option<&str>) -> SourceId {
        SourceId {
            model: "Seagate Expansion".into(),
            serial: windows_serial.into(),
            size: 2_000_398_934_016,
            drive: own.map(|serial| DriveId {
                model: "ST2000LM007-1R8174".into(),
                serial: serial.into(),
            }),
            sector: Some(512),
            scope: Some(Scope::Disk),
            disk_size: Some(2_000_398_934_016),
        }
    }

    /// The guard: carrying on unattended needs the drive's own serial, not blank, on both;
    /// the serial Windows reports, which can be the USB adapter's, is never enough.
    #[test]
    fn only_the_drive_s_own_serial_carries_on_unattended() {
        let map = Path::new("image.map");
        let same = |meant: &SourceId, found: &SourceId| returned(map, meant, Some(found));
        let theirs = id("NA88E0R0", Some("WCC1VNYJ"));
        assert_eq!(same(&theirs, &theirs.clone()), Match::Same);
        // The same drive serial with the sector size unknown on either side: not shown to
        // fit, so not carried on with unattended.
        let unknown = SourceId {
            sector: None,
            ..theirs.clone()
        };
        assert!(matches!(same(&theirs, &unknown), Match::Unconfirmed(_)));
        assert!(matches!(same(&unknown, &theirs), Match::Unconfirmed(_)));
        assert!(matches!(
            same(&theirs, &id("NA88E0R0", Some("WCC1OTHER"))),
            Match::Other(_)
        ));
        let adapter_only = id("NA88E0R0", None);
        assert!(matches!(
            same(&adapter_only, &adapter_only.clone()),
            Match::Unconfirmed(_)
        ));
        let blank = id("NA88E0R0", Some("  "));
        assert!(matches!(
            same(&blank, &blank.clone()),
            Match::Unconfirmed(_)
        ));
        assert!(matches!(
            same(&theirs, &adapter_only),
            Match::Unconfirmed(_)
        ));
        // Back without its own serial, and Windows now names it differently: still the
        // technician's to confirm, never waited past as another drive.
        let renamed = SourceId {
            model: "USB SATA Bridge".into(),
            ..id("000000000001", None)
        };
        assert!(matches!(same(&theirs, &renamed), Match::Unconfirmed(_)));
        let mut bigger = renamed.clone();
        bigger.size += 4096;
        assert!(matches!(same(&theirs, &bigger), Match::Other(_)));
        let mut four_k = theirs.clone();
        four_k.sector = Some(4096);
        assert!(matches!(same(&theirs, &four_k), Match::Other(_)));
        assert!(!matches!(returned(map, &theirs, None), Match::Same));
    }

    /// A disk that says it is `id`, its own identity given only from the `answers_from`th look.
    struct Shown(SourceId);

    impl BlockSource for Shown {
        fn len(&self) -> u64 {
            self.0.size
        }
        fn sector_size(&self) -> u32 {
            512
        }
        fn read_at(&mut self, _: u64, _: &mut [u8]) -> Result<(), crate::recovery::ReadError> {
            Ok(())
        }
        fn describe(&self) -> String {
            "Disk 3, Seagate Expansion".into()
        }
        fn identity(&self) -> Option<SourceId> {
            Some(self.0.clone())
        }
    }

    struct Slow {
        looks: usize,
        answers_from: usize,
    }

    impl Finder for Slow {
        fn look(&mut self, _: &SourceId) -> Vec<Box<dyn BlockSource>> {
            self.looks += 1;
            let own = (self.looks >= self.answers_from).then_some("WCC1VNYJ");
            vec![Box::new(Shown(id("NA88E0R0", own)))]
        }
    }

    /// Gone on every other look, back without its own serial between, and with it from the
    /// `answers_from`th look.
    struct Flickers {
        looks: usize,
        answers_from: usize,
    }

    impl Finder for Flickers {
        fn look(&mut self, _: &SourceId) -> Vec<Box<dyn BlockSource>> {
            self.looks += 1;
            if self.looks % 2 == 1 {
                return Vec::new();
            }
            let own = (self.looks >= self.answers_from).then_some("WCC1VNYJ");
            vec![Box::new(Shown(id("NA88E0R0", own)))]
        }
    }

    /// `Shown` listed by Windows as disk `.1`.
    struct ShownAt(SourceId, u32);

    impl BlockSource for ShownAt {
        fn len(&self) -> u64 {
            self.0.size
        }
        fn sector_size(&self) -> u32 {
            512
        }
        fn read_at(&mut self, _: u64, _: &mut [u8]) -> Result<(), crate::recovery::ReadError> {
            Ok(())
        }
        fn describe(&self) -> String {
            format!("Disk {}, Seagate Expansion", self.1)
        }
        fn disk_number(&self) -> Option<u32> {
            Some(self.1)
        }
        fn identity(&self) -> Option<SourceId> {
            Some(self.0.clone())
        }
    }

    /// Back without its own serial as disk 3 and disk 4 in turn, with it from the
    /// `answers_from`th look.
    struct Moves {
        looks: usize,
        answers_from: usize,
    }

    impl Finder for Moves {
        fn look(&mut self, _: &SourceId) -> Vec<Box<dyn BlockSource>> {
            self.looks += 1;
            let own = (self.looks >= self.answers_from).then_some("WCC1VNYJ");
            vec![Box::new(ShownAt(
                id("NA88E0R0", own),
                3 + (self.looks % 2) as u32,
            ))]
        }
    }

    /// Disk 3 unsure from the start; disk 4 beside it, unsure, from `second` on, giving its
    /// own serial from `answers` on (times since the first look).
    struct Two {
        start: Option<Instant>,
        second: Duration,
        answers: Duration,
    }

    impl Finder for Two {
        fn look(&mut self, _: &SourceId) -> Vec<Box<dyn BlockSource>> {
            let since = self.start.get_or_insert_with(Instant::now).elapsed();
            let mut found: Vec<Box<dyn BlockSource>> =
                vec![Box::new(ShownAt(id("NA88E0R0", None), 3))];
            if since >= self.second {
                let own = (since >= self.answers).then_some("WCC1VNYJ");
                found.push(Box::new(ShownAt(id("NA88E0R0", own), 4)));
            }
            found
        }
    }

    /// The guard for the whole class: every drive found has its whole grace, however many
    /// stand unsure together; a drive found late beside another got only what was left of
    /// the first one's.
    #[test]
    fn every_drive_found_has_its_whole_grace() {
        let meant = id("NA88E0R0", Some("WCC1VNYJ"));
        let finder = Two {
            start: None,
            second: Duration::from_millis(300),
            answers: Duration::from_millis(600),
        };
        let mut waiter = Waiter::with(Box::new(finder), Duration::from_millis(5))
            .grace(Duration::from_millis(500));
        assert!(matches!(
            waiter.wait(Path::new("image.map"), &meant, &AtomicBool::new(false)),
            Some(Found::Same(_))
        ));
    }

    /// Finds the drive meant, and Stop is pressed while it looks.
    struct StopWhileLooking(std::sync::Arc<AtomicBool>);

    impl Finder for StopWhileLooking {
        fn look(&mut self, _: &SourceId) -> Vec<Box<dyn BlockSource>> {
            self.0.store(true, Ordering::Relaxed);
            vec![Box::new(Shown(id("NA88E0R0", Some("WCC1VNYJ"))))]
        }
    }

    /// The guard: Stop pressed while a look runs ends the wait, even when the look found the
    /// drive; it carried the run on past the Stop.
    #[test]
    fn stop_during_a_look_ends_the_wait() {
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let mut waiter = Waiter::with(
            Box::new(StopWhileLooking(stop.clone())),
            Duration::from_millis(5),
        );
        let meant = id("NA88E0R0", Some("WCC1VNYJ"));
        assert!(matches!(
            waiter.wait(Path::new("image.map"), &meant, &stop),
            Some(Found::Stopped)
        ));
    }

    /// The guard: the grace belongs to one drive; a drive found under another disk number
    /// starts its own, rather than inheriting one that ran out on the drive before.
    #[test]
    fn the_grace_starts_over_for_another_drive() {
        let meant = id("NA88E0R0", Some("WCC1VNYJ"));
        let finder = Moves {
            looks: 0,
            answers_from: 40,
        };
        let mut waiter = Waiter::with(Box::new(finder), Duration::from_millis(5))
            .grace(Duration::from_millis(50));
        assert!(matches!(
            waiter.wait(Path::new("image.map"), &meant, &AtomicBool::new(false)),
            Some(Found::Same(_))
        ));
    }

    /// The guard: the grace is the drive's own and starts over each time it comes back; a
    /// grace that started at the first unsure look ran out for a drive that went and came
    /// again, and left it for the technician though it later gave its serial.
    #[test]
    fn the_grace_starts_over_when_the_drive_comes_back() {
        let meant = id("NA88E0R0", Some("WCC1VNYJ"));
        let finder = Flickers {
            looks: 0,
            answers_from: 40,
        };
        let mut waiter = Waiter::with(Box::new(finder), Duration::from_millis(5))
            .grace(Duration::from_millis(50));
        assert!(matches!(
            waiter.wait(Path::new("image.map"), &meant, &AtomicBool::new(false)),
            Some(Found::Same(_))
        ));
    }

    /// The guard: a drive back without its own serial is asked again for a while before it
    /// is judged, since right after a replug the adapter may not pass IDENTIFY yet; on
    /// 2026-11-09 one such return paused the rescue for a confirmation.
    #[test]
    fn a_drive_back_without_its_serial_is_asked_again() {
        let meant = id("NA88E0R0", Some("WCC1VNYJ"));
        let stop = AtomicBool::new(false);
        let map = Path::new("image.map");
        let finder = Slow {
            looks: 0,
            answers_from: 3,
        };
        let mut waiter =
            Waiter::with(Box::new(finder), Duration::from_millis(5)).grace(Duration::from_secs(5));
        assert!(matches!(
            waiter.wait(map, &meant, &stop),
            Some(Found::Same(_))
        ));
        // Past the grace it is left for the technician, saying why.
        let finder = Slow {
            looks: 0,
            answers_from: usize::MAX,
        };
        let mut waiter = Waiter::with(Box::new(finder), Duration::from_millis(5))
            .grace(Duration::from_millis(50));
        match waiter.wait(map, &meant, &stop) {
            Some(Found::Unconfirmed(_, why)) => {
                assert!(why.contains("did not give its own serial number"), "{why}")
            }
            _ => panic!("not left for the technician"),
        }
    }
}
