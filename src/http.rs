//! One shared HTTP client. No trace headers go to third parties: the trace ID stays in our
//! logs and database, since broker sites have no use for it and it would only fingerprint us.
//!
//! TLS everywhere (HTTP here, IMAP, and lettre's SMTP through its `webpki-roots` feature)
//! trusts the Mozilla root set compiled in from `webpki-roots`, not the system store, so the
//! binary behaves the same in a systemd unit, a Nix build sandbox and an SSH session.

use std::time::Duration;

use color_eyre::eyre::{Context as _, Result};

use crate::config::Config;

#[derive(Clone)]
pub struct Http {
    pub client: reqwest::Client,
}

#[derive(Debug)]
pub struct Page {
    pub status: u16,
    pub final_url: url::Url,
    pub body: String,
    /// The response looks like a bot challenge (Cloudflare, PerimeterX, Incapsula, a CAPTCHA)
    /// rather than the page asked for.
    pub challenge: bool,
}

const CHALLENGE_MARKERS: &[&str] = &[
    "cf-chl",
    "challenge-platform",
    "just a moment...",
    "px-captcha",
    "_incapsula_",
    "g-recaptcha",
    "h-captcha",
    "attention required! | cloudflare",
];

pub fn looks_like_challenge(status: u16, body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    let marker = CHALLENGE_MARKERS.iter().any(|m| lower.contains(m));
    marker || status == 403 || status == 429
}

/// rustls client config: ring provider (see main.rs on why ring) and the Mozilla roots.
pub fn tls_config() -> std::sync::Arc<rustls::ClientConfig> {
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    #[allow(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    std::sync::Arc::new(cfg)
}

impl Http {
    pub fn new(cfg: &Config) -> Result<Self> {
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured((*tls_config()).clone())
            .user_agent(&cfg.scan.user_agent)
            .timeout(Duration::from_secs(cfg.scan.http_timeout_secs))
            .redirect(reqwest::redirect::Policy::limited(8))
            .build()
            .wrap_err("building HTTP client")?;
        Ok(Self { client })
    }

    /// GET an HTML page. Only the host is logged: paths carry names and cities.
    #[tracing::instrument(skip_all, err, fields(peer = peer, host = %host_of(url), status = tracing::field::Empty, bytes = tracing::field::Empty))]
    pub async fn page(&self, url: &str, peer: &'static str) -> Result<Page> {
        let started = std::time::Instant::now();
        let resp = self
            .client
            .get(url)
            .header("Accept", "text/html,application/xhtml+xml")
            .header("Accept-Language", "en-US,en;q=0.9")
            .send()
            .await
            .wrap_err_with(|| format!("GET {}", host_of(url)))?;
        let status = resp.status().as_u16();
        let final_url = resp.url().clone();
        let body = resp.text().await.wrap_err("reading body")?;
        let span = tracing::Span::current();
        span.record("status", status);
        span.record("bytes", body.len());
        let challenge = looks_like_challenge(status, &body);
        if challenge {
            tracing::warn!(status, elapsed_ms = started.elapsed().as_millis() as u64, "response is a bot challenge, not results; treating the source as blocked");
        } else {
            tracing::debug!(status, elapsed_ms = started.elapsed().as_millis() as u64, final_host = %final_url.host_str().unwrap_or(""), "page fetched");
        }
        Ok(Page { status, final_url, body, challenge })
    }
}

pub fn host_of(url: &str) -> String {
    url::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_else(|| "?".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_detection() {
        assert!(looks_like_challenge(403, "<html>anything</html>"));
        assert!(looks_like_challenge(200, "<title>Just a moment...</title>"));
        assert!(!looks_like_challenge(200, "<div role=\"listitem\">Jordan Example</div>"));
    }
}
