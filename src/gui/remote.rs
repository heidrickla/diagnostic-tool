//! Start the friend link only in a locally activated build after Start.
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use diagnostics::action_journal::ActionJournal;
use diagnostics::session::EndReason;
use diagnostics::site;
use diagnostics::support_client::{self, LocalSession, Stop, Streams};
use support_wire::{limits, session::ByeReason};
use tokio::sync::watch;
use windows_sys::Win32::UI::WindowsAndMessaging::{ENDSESSION_CLOSEAPP, ENDSESSION_LOGOFF};

pub use support_client::Event as RemoteEvent;

pub fn remote_enabled() -> bool {
    cfg!(feature = "live_support")
        && option_env!("FRIEND_SUPPORT_ACTIVATED") == Some("reviewed-activation")
        && site::SUPPORT.is_some()
        && !diagnostics::live::forbidden()
}

pub struct RemoteLink {
    pub events: mpsc::Receiver<RemoteEvent>,
    pub pause: Arc<AtomicBool>,
    pub journal: Arc<Mutex<ActionJournal>>,
    pub streams: Arc<Mutex<Streams>>,
    stop: watch::Sender<Option<Stop>>,
    stopped: mpsc::Receiver<()>,
    thread: thread::JoinHandle<()>,
}

impl RemoteLink {
    pub fn is_finished(&self) -> bool {
        self.thread.is_finished()
    }

    pub fn end(&self, reason: &EndReason) {
        self.stop.send_if_modified(|stop| {
            if stop.is_some() {
                return false;
            }
            *stop = Some(Stop {
                reason: bye_reason(reason),
                at: Instant::now(),
            });
            true
        });
    }

    pub fn wait_for_bye(&self) {
        let remaining = self.stop.borrow().map_or(Duration::ZERO, |stop| {
            Duration::from_millis(limits::BYE_SEND_MS).saturating_sub(stop.at.elapsed())
        });
        let _ = self.stopped.recv_timeout(remaining);
    }
}

fn bye_reason(reason: &EndReason) -> Option<ByeReason> {
    match reason {
        EndReason::Stopped => Some(ByeReason::FriendDisconnect),
        EndReason::Closed => Some(ByeReason::FriendClosed),
        EndReason::Logoff => Some(ByeReason::Logoff),
        EndReason::SystemShutdown => Some(ByeReason::SystemShutdown),
        EndReason::ClosedByWindows => Some(ByeReason::ClosedByWindows),
        _ => None,
    }
}

pub fn windows_end_reason(ending: bool, flags: u32) -> Option<EndReason> {
    if !ending {
        return None;
    }
    Some(if flags & ENDSESSION_LOGOFF != 0 {
        EndReason::Logoff
    } else if flags & ENDSESSION_CLOSEAPP != 0 {
        EndReason::ClosedByWindows
    } else {
        EndReason::SystemShutdown
    })
}

pub fn spawn_remote(started: Instant) -> RemoteLink {
    let (sender, events) = mpsc::channel();
    let (stop, receiver) = watch::channel(None);
    let (finished, stopped) = mpsc::channel();
    let pause = Arc::new(AtomicBool::new(false));
    let journal = Arc::new(Mutex::new(ActionJournal::default()));
    let streams = Arc::new(Mutex::new(Streams::default()));
    let local = LocalSession {
        stop: receiver,
        pause: pause.clone(),
        streams: streams.clone(),
        journal: journal.clone(),
        started,
    };
    let thread = thread::spawn(move || {
        if let (Some(site), Ok(runtime)) = (
            site::SUPPORT.as_ref(),
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build(),
        ) {
            runtime.block_on(support_client::run_with_console(
                site.endpoint,
                local,
                |event| {
                    let _ = sender.send(event);
                },
            ));
            runtime.shutdown_background();
        } else {
            let _ = sender.send(RemoteEvent::Ended("Support connection unavailable"));
        }
        let _ = finished.send(());
    });
    RemoteLink {
        events,
        pause,
        journal,
        streams,
        stop,
        stopped,
        thread,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_close_disconnect_and_windows_end_have_distinct_reasons() {
        assert_eq!(
            bye_reason(&EndReason::Closed),
            Some(ByeReason::FriendClosed)
        );
        assert_eq!(
            bye_reason(&EndReason::Stopped),
            Some(ByeReason::FriendDisconnect)
        );
        assert_eq!(windows_end_reason(false, ENDSESSION_LOGOFF), None);
        for (flags, reason) in [
            (0, ByeReason::SystemShutdown),
            (ENDSESSION_CLOSEAPP, ByeReason::ClosedByWindows),
            (ENDSESSION_LOGOFF, ByeReason::Logoff),
            (ENDSESSION_LOGOFF | ENDSESSION_CLOSEAPP, ByeReason::Logoff),
        ] {
            assert_eq!(
                bye_reason(&windows_end_reason(true, flags).unwrap()),
                Some(reason)
            );
        }
    }
}
