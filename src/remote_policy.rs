//! Small deterministic retry and session-expiry policy for the GUI worker.
use std::time::{Duration, Instant};

pub struct RemotePolicy {
    until: Instant,
    errors: usize,
}
impl RemotePolicy {
    pub fn new(now: Instant, lifetime: Duration) -> Self {
        Self {
            until: now + lifetime,
            errors: 0,
        }
    }
    pub fn deadline(&self) -> Instant {
        self.until
    }
    pub fn limit(&mut self, until: Instant) {
        self.until = self.until.min(until);
    }
    pub fn success(&mut self) {
        self.errors = 0;
    }
    pub fn failure(&mut self) -> Duration {
        let delays = support_wire::limits::RECONNECT_DELAYS_SECONDS;
        let delay = delays[self.errors];
        self.errors = (self.errors + 1).min(delays.len() - 1);
        Duration::from_secs(delay)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reconnect_backoff_reaches_thirty_seconds_and_keeps_retrying() {
        let mut policy = RemotePolicy::new(Instant::now(), Duration::from_secs(3600));
        for seconds in [1, 2, 4, 8, 15, 30, 30] {
            assert_eq!(policy.failure(), Duration::from_secs(seconds));
        }
    }
    #[test]
    fn reconnect_can_shorten_the_original_deadline() {
        let now = Instant::now();
        let mut policy = RemotePolicy::new(now, Duration::from_secs(300));
        assert_eq!(policy.failure(), Duration::from_secs(1));
        assert_eq!(policy.failure(), Duration::from_secs(2));
        policy.success();
        assert_eq!(policy.failure(), Duration::from_secs(1));
        policy.limit(now + Duration::from_secs(400));
        assert_eq!(policy.deadline(), now + Duration::from_secs(300));
        policy.limit(now + Duration::from_secs(250));
        assert_eq!(policy.deadline(), now + Duration::from_secs(250));
    }
}
