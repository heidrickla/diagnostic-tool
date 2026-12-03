//! The Access token the adapter presents on `/operator/ws`: the technician's own token for the
//! `/operator` application, from the Access client's `access login` under his sign-in. It is read
//! through the client each time a link opens and held only until the upgrade is sent.
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use zeroize::Zeroizing;

/// Cloudflare's Access client, run from the PATH.
const PROGRAM: &str = "cloudflared";
/// The header the edge reads a client's token from; it adds `Cf-Access-Jwt-Assertion` itself.
const TOKEN_HEADER: &str = "cf-access-token";
/// A token is renewed when less than this is left of it.
const MIN_LEFT_SECONDS: u64 = 60;

/// A token and the header it goes in.
pub struct Credential {
    header: &'static str,
    value: Zeroizing<String>,
}

// A token is shown only as its length.
impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Credential({}, {} characters)",
            self.header,
            self.value.len()
        )
    }
}

impl Credential {
    pub fn header(&self) -> &'static str {
        self.header
    }

    pub fn value(&self) -> &str {
        &self.value
    }
}

pub trait TokenSource: Send + Sync {
    /// A token to present now. `renew` is set when the relay refused or expired the last one.
    fn credential(&self, renew: bool) -> Result<Credential, String>;
}

/// Runs the Access client with `args` and returns what it printed.
pub trait Run {
    fn run(&self, args: &[String]) -> Result<Zeroizing<String>, String>;
}

/// The Access client on the PATH. Its own messages go to the adapter's stderr, never its stdout,
/// which carries the MCP stream; the token is read from its stdout.
pub struct Program;

impl Run for Program {
    fn run(&self, args: &[String]) -> Result<Zeroizing<String>, String> {
        let output = Command::new(PROGRAM)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .output()
            .map_err(|e| format!("{PROGRAM} could not start: {e}"))?;
        let text = Zeroizing::new(String::from_utf8_lossy(&output.stdout).into_owned());
        let mut stdout = output.stdout;
        zeroize::Zeroize::zeroize(&mut stdout);
        if !output.status.success() {
            return Err(format!(
                "{PROGRAM} {} ended with {}",
                args[1], output.status
            ));
        }
        Ok(text)
    }
}

/// Tokens from the Access client for `<origin>/operator`: its cached token while a minute of it is
/// left, else a login (which opens the technician's browser) and the token it leaves.
pub struct AccessClient<R> {
    app: String,
    runner: R,
}

impl AccessClient<Program> {
    pub fn new(origin: &str) -> AccessClient<Program> {
        AccessClient::with_runner(origin, Program)
    }
}

impl<R: Run> AccessClient<R> {
    pub fn with_runner(origin: &str, runner: R) -> AccessClient<R> {
        AccessClient {
            app: format!("{origin}/operator"),
            runner,
        }
    }

    fn cached(&self) -> Result<Zeroizing<String>, String> {
        let printed = self.runner.run(&[
            "access".into(),
            "token".into(),
            format!("-app={}", self.app),
        ])?;
        Ok(Zeroizing::new(printed.trim().to_owned()))
    }

    fn credential(token: Zeroizing<String>) -> Credential {
        Credential {
            header: TOKEN_HEADER,
            value: token,
        }
    }
}

impl<R: Run + Send + Sync> TokenSource for AccessClient<R> {
    fn credential(&self, renew: bool) -> Result<Credential, String> {
        if !renew {
            if let Ok(token) = self.cached() {
                if usable(&token, unix_seconds()) {
                    return Ok(Self::credential(token));
                }
            }
        }
        self.runner
            .run(&["access".into(), "login".into(), self.app.clone()])?;
        let token = self.cached()?;
        if !usable(&token, unix_seconds()) {
            return Err(format!(
                "{PROGRAM} left no current Access token for {}",
                self.app
            ));
        }
        Ok(Self::credential(token))
    }
}

/// The test token of an e2e build, read from its variable. The harness's front stands where the
/// edge would, so the token goes in the header the edge adds.
#[cfg(feature = "e2e")]
pub struct TestToken(Zeroizing<String>);

#[cfg(feature = "e2e")]
impl TestToken {
    pub fn from_env() -> Option<TestToken> {
        std::env::var("DT_E2E_ACCESS_TOKEN")
            .ok()
            .map(|token| TestToken(Zeroizing::new(token)))
    }
}

#[cfg(feature = "e2e")]
impl TokenSource for TestToken {
    fn credential(&self, _renew: bool) -> Result<Credential, String> {
        Ok(Credential {
            header: "cf-access-jwt-assertion",
            value: self.0.clone(),
        })
    }
}

pub(crate) fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Whether `token` is a JWT with more than a minute left before its `exp`.
pub(crate) fn usable(token: &str, now: u64) -> bool {
    let Some(payload) = token.split('.').nth(1) else {
        return false;
    };
    let Ok(payload) = URL_SAFE_NO_PAD.decode(payload) else {
        return false;
    };
    serde_json::from_slice::<serde_json::Value>(&payload)
        .ok()
        .and_then(|claims| claims["exp"].as_u64())
        .is_some_and(|exp| exp > now + MIN_LEFT_SECONDS)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

    use super::*;

    const ORIGIN: &str = "https://support.example.com";
    const APP: &str = "-app=https://support.example.com/operator";

    fn jwt(exp: u64) -> String {
        let part = |value: serde_json::Value| URL_SAFE_NO_PAD.encode(value.to_string());
        format!(
            "{}.{}.sig",
            part(serde_json::json!({"alg": "RS256"})),
            part(serde_json::json!({"exp": exp}))
        )
    }

    fn now() -> u64 {
        unix_seconds()
    }

    /// Answers `access token` from a list, one per call, and records every call.
    struct Fake {
        tokens: Mutex<Vec<Result<String, String>>>,
        calls: Mutex<Vec<String>>,
    }

    impl Fake {
        fn new(tokens: Vec<Result<String, String>>) -> Fake {
            Fake {
                tokens: Mutex::new(tokens),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Run for &Fake {
        fn run(&self, args: &[String]) -> Result<Zeroizing<String>, String> {
            self.calls.lock().unwrap().push(args.join(" "));
            if args[1] == "login" {
                return Ok(Zeroizing::new("A browser window should have opened".into()));
            }
            self.tokens.lock().unwrap().remove(0).map(Zeroizing::new)
        }
    }

    #[test]
    fn a_current_cached_token_is_used_without_a_login() {
        let token = jwt(now() + 3600);
        let fake = Fake::new(vec![Ok(format!("{token}\n"))]);
        let credential = AccessClient::with_runner(ORIGIN, &fake)
            .credential(false)
            .unwrap();
        assert_eq!(credential.header(), "cf-access-token");
        assert_eq!(credential.value(), token);
        assert_eq!(fake.calls(), [format!("access token {APP}")]);
    }

    #[test]
    fn an_expired_or_missing_token_runs_the_login_and_reads_again() {
        let fresh = jwt(now() + 3600);
        for first in [Ok(jwt(now() - 10)), Err("Unable to find token".to_owned())] {
            let fake = Fake::new(vec![first, Ok(fresh.clone())]);
            let credential = AccessClient::with_runner(ORIGIN, &fake)
                .credential(false)
                .unwrap();
            assert_eq!(credential.value(), fresh);
            assert_eq!(
                fake.calls(),
                [
                    format!("access token {APP}"),
                    "access login https://support.example.com/operator".to_owned(),
                    format!("access token {APP}"),
                ]
            );
        }
    }

    #[test]
    fn a_renewal_logs_in_even_when_the_cached_token_looks_current() {
        let fresh = jwt(now() + 3600);
        let fake = Fake::new(vec![Ok(fresh.clone())]);
        let credential = AccessClient::with_runner(ORIGIN, &fake)
            .credential(true)
            .unwrap();
        assert_eq!(credential.value(), fresh);
        assert_eq!(
            fake.calls()[0],
            "access login https://support.example.com/operator"
        );
        assert_eq!(fake.calls().len(), 2);
    }

    #[test]
    fn a_login_that_leaves_no_current_token_is_refused() {
        let fake = Fake::new(vec![Ok(jwt(now() - 10)), Ok(jwt(now() + 30))]);
        let error = AccessClient::with_runner(ORIGIN, &fake)
            .credential(false)
            .unwrap_err();
        assert!(error.contains("no current Access token"), "{error}");
    }

    #[test]
    fn a_token_is_usable_only_with_a_minute_left() {
        let now = now();
        assert!(usable(&jwt(now + 61), now));
        assert!(!usable(&jwt(now + 60), now));
        assert!(!usable("not-a-token", now));
        assert!(!usable("a.b.c", now));
    }
}
