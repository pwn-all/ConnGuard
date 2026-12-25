//! Cloudflare Turnstile as the check's second step, in place of the proof of
//! work. Off unless both keys are set.
use std::time::Duration;

use serde::Deserialize;
use tokio::sync::Semaphore;

const VERIFY_URL: &str = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
/// The widget's `action` in `static-web/guard/finish.js`.
const ACTION: &str = "connguard";
/// Each one holds a thread for up to the timeout below.
pub(crate) static REQUESTS: Semaphore = Semaphore::const_new(32);

pub(crate) struct Turnstile {
    client: reqwest::Client,
    url: String,
    pub(crate) site_key: String,
    secret: String,
}

#[derive(Deserialize)]
struct Outcome {
    success: bool,
    hostname: Option<String>,
    action: Option<String>,
    cdata: Option<String>,
    #[serde(default, rename = "error-codes")]
    errors: Vec<String>,
}

impl Turnstile {
    pub(crate) fn from_env() -> Result<Option<Self>, String> {
        let var = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
        match (
            var("CONNGUARD_TURNSTILE_SITE_KEY"),
            var("CONNGUARD_TURNSTILE_SECRET_KEY"),
        ) {
            (None, None) => Ok(None),
            (Some(site_key), Some(secret)) => {
                Self::new(VERIFY_URL.into(), site_key, secret).map(Some)
            }
            _ => Err(
                "set both CONNGUARD_TURNSTILE_SITE_KEY and CONNGUARD_TURNSTILE_SECRET_KEY".into(),
            ),
        }
    }

    pub(crate) fn new(url: String, site_key: String, secret: String) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            // Below the page's own limit for the request it waits in.
            .timeout(Duration::from_secs(6))
            .build()
            .map_err(|e| format!("Turnstile client: {e}"))?;
        Ok(Self {
            client,
            url,
            site_key,
            secret,
        })
    }

    /// Whether `token` was issued for this very page: on `host`, with its
    /// nonce. Err: no answer, for a reason that is not the visitor's.
    pub(crate) async fn passed(&self, token: &str, host: &str, nonce: &str) -> Result<bool, ()> {
        let request = self
            .client
            .post(&self.url)
            .json(&serde_json::json!({"secret": self.secret, "response": token}));
        let outcome: Outcome = async { request.send().await?.json().await }
            .await
            .map_err(|e| eprintln!("Turnstile: no answer from Cloudflare: {e:?}"))?;
        // About the token; the other codes name a wrong secret or their own fault.
        let visitors = [
            "missing-input-response",
            "invalid-input-response",
            "timeout-or-duplicate",
        ];
        if let Some(error) = outcome
            .errors
            .iter()
            .find(|e| !visitors.contains(&e.as_str()))
        {
            eprintln!("Turnstile: Cloudflare answers {error}");
            return Err(());
        }
        Ok(outcome.success
            && outcome
                .hostname
                .is_some_and(|name| name.eq_ignore_ascii_case(host))
            && outcome.action.as_deref() == Some(ACTION)
            && outcome.cdata.as_deref() == Some(nonce))
    }
}
