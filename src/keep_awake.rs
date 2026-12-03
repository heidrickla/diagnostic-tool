//! Own the Windows idle request on one thread for the duration of a support session.
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

use support_wire::session::KeepAwakeState;
use windows_sys::Win32::System::Power::{
    SetThreadExecutionState, ES_CONTINUOUS, ES_DISPLAY_REQUIRED, ES_SYSTEM_REQUIRED,
};

const HOLD: u32 = ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED;
const RELEASE: u32 = ES_CONTINUOUS;

enum Request {
    Active(bool),
    Toggle(bool),
    Report,
}

pub(crate) struct KeepAwake {
    requests: Option<mpsc::Sender<(Request, mpsc::SyncSender<KeepAwakeState>)>>,
    worker: Option<JoinHandle<()>>,
}

impl KeepAwake {
    pub(crate) fn spawn() -> std::io::Result<Self> {
        Self::with_power_api(|flags| {
            // SAFETY: these flags apply to the calling thread and take no pointers.
            unsafe { SetThreadExecutionState(flags) != 0 }
        })
    }

    pub(crate) fn with_power_api(
        mut apply: impl FnMut(u32) -> bool + Send + 'static,
    ) -> std::io::Result<Self> {
        let (requests, receive) = mpsc::channel::<(Request, mpsc::SyncSender<KeepAwakeState>)>();
        let worker = thread::Builder::new()
            .name("support keep awake".into())
            .spawn(move || {
                let mut enabled = true;
                let mut active = false;
                let mut since_ms = None;
                while let Ok((request, reply)) = receive.recv() {
                    let change = match request {
                        Request::Active(value) => {
                            active = value;
                            true
                        }
                        Request::Toggle(value) => {
                            enabled = value;
                            true
                        }
                        Request::Report => false,
                    };
                    let hold = enabled && active;
                    if change
                        && hold != since_ms.is_some()
                        && apply(if hold { HOLD } else { RELEASE })
                    {
                        since_ms = hold.then(crate::action_journal::now_ms);
                    }
                    let _ = reply.send(KeepAwakeState {
                        held: since_ms.is_some(),
                        since_ms,
                    });
                }
                if since_ms.is_some() {
                    apply(RELEASE);
                }
            })?;
        Ok(Self {
            requests: Some(requests),
            worker: Some(worker),
        })
    }

    pub(crate) fn active(&self, active: bool) -> KeepAwakeState {
        self.request(Request::Active(active))
    }

    pub(crate) fn toggle(&self, enabled: bool) -> KeepAwakeState {
        self.request(Request::Toggle(enabled))
    }

    pub(crate) fn state(&self) -> KeepAwakeState {
        self.request(Request::Report)
    }

    fn request(&self, request: Request) -> KeepAwakeState {
        let (reply, result) = mpsc::sync_channel(1);
        if let Some(tx) = &self.requests {
            if tx.send((request, reply)).is_ok() {
                if let Ok(state) = result.recv() {
                    return state;
                }
            }
        }
        released()
    }
}

pub(crate) fn released() -> KeepAwakeState {
    KeepAwakeState {
        held: false,
        since_ms: None,
    }
}

impl Drop for KeepAwake {
    fn drop(&mut self) {
        drop(self.requests.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t9_the_same_thread_holds_through_reconnect_and_releases_on_toggle_end_and_exit() {
        let (calls, observed) = mpsc::channel();
        let awake = KeepAwake::with_power_api(move |flags| {
            calls.send((thread::current().id(), flags)).unwrap();
            true
        })
        .unwrap();
        assert_eq!(awake.state(), released());
        let held = awake.active(true);
        assert!(held.held);
        assert!(held.since_ms.is_some());
        assert_eq!(awake.state(), held, "a reconnect retains the original hold");
        assert_eq!(awake.toggle(false), released());
        assert!(
            !awake.active(true).held,
            "reconnect preserves the off toggle"
        );
        assert!(awake.toggle(true).held);
        assert_eq!(awake.active(false), released());
        assert!(awake.active(true).held);
        drop(awake);
        let calls: Vec<_> = observed.try_iter().collect();
        assert_eq!(
            calls.iter().map(|(_, flags)| *flags).collect::<Vec<_>>(),
            [HOLD, RELEASE, HOLD, RELEASE, HOLD, RELEASE]
        );
        assert_ne!(calls[0].0, thread::current().id());
        assert!(calls.iter().all(|(owner, _)| *owner == calls[0].0));
    }

    #[test]
    fn t9_windows_refusal_never_looks_like_a_held_request() {
        let awake = KeepAwake::with_power_api(|_| false).unwrap();
        assert_eq!(awake.active(true), released());
        assert_eq!(awake.state(), released());
    }
}
