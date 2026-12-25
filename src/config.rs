//! Non-secret settings, from `$UNLISTED_CONFIG` or `~/.config/unlisted/config.toml`.
//!
//! Profiles and credentials live in a separate file (`profile_file`) that sops-nix renders,
//! so this file can sit in the Nix store.

use std::path::{Path, PathBuf};

use color_eyre::eyre::{Context as _, Result};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// The sops-rendered TOML with `[[profile]]` entries and `[secrets]`.
    pub profile_file: PathBuf,
    /// A broker catalog to use instead of the compiled-in one.
    pub catalog_file: Option<PathBuf>,
    /// SQLite database. Default `~/.local/state/unlisted/unlisted.db`.
    pub db_file: Option<PathBuf>,
    pub scan: Scan,
    pub mail: Mail,
    pub search: Search,
    pub hibp: Hibp,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Scan {
    /// Pause between requests to broker sites.
    pub broker_delay_secs: u64,
    /// Corroborating fields (city, phone, relative, age…) besides the name that a match needs
    /// before a request goes out without you confirming it in the TUI.
    pub auto_min_fields: usize,
    /// Days after a request before the listing is checked again and followed up.
    pub followup_after_days: i64,
    /// Days after you mark a blocked broker "checked, not listed" before it asks again.
    pub recheck_after_days: i64,
    /// Addresses (distinct city and state) searched per broker, current address first.
    pub max_addresses: usize,
    pub user_agent: String,
    pub http_timeout_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Mail {
    pub enabled: bool,
    /// The alias mailbox address requests are sent from and replies arrive at.
    pub address: String,
    pub smtp_host: String,
    pub smtp_port: u16,
    /// `implicit` (port 465) or `starttls` (port 587).
    pub smtp_tls: SmtpTls,
    pub imap_host: String,
    pub imap_port: u16,
    pub imap_mailbox: String,
    /// Login name for both servers. Defaults to `address`.
    pub username: Option<String>,
    /// Follow confirmation links that pass the link policy (see `mail::links`).
    pub follow_links: bool,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SmtpTls {
    Implicit,
    Starttls,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Search {
    pub enabled: bool,
    /// Results per query, at most 20 for Brave.
    pub count: u8,
    /// Hard cap on queries per scan, so a bug can't spend the month's credit.
    pub max_queries_per_scan: usize,
    pub delay_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Hibp {
    pub enabled: bool,
    /// HIBP's smallest plan allows 10 requests a minute.
    pub delay_ms: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            profile_file: PathBuf::from("/run/secrets/rendered/unlisted-profile.toml"),
            catalog_file: None,
            db_file: None,
            scan: Scan::default(),
            mail: Mail::default(),
            search: Search::default(),
            hibp: Hibp::default(),
        }
    }
}

impl Default for Scan {
    fn default() -> Self {
        Self {
            broker_delay_secs: 3,
            auto_min_fields: 2,
            followup_after_days: 30,
            recheck_after_days: 30,
            max_addresses: 3,
            user_agent: concat!("unlisted/", env!("CARGO_PKG_VERSION"), " (personal opt-out checker)").into(),
            http_timeout_secs: 20,
        }
    }
}

impl Default for Mail {
    fn default() -> Self {
        Self {
            enabled: false,
            address: String::new(),
            smtp_host: String::new(),
            smtp_port: 465,
            smtp_tls: SmtpTls::Implicit,
            imap_host: String::new(),
            imap_port: 993,
            imap_mailbox: "INBOX".into(),
            username: None,
            follow_links: true,
        }
    }
}

impl Default for Search {
    fn default() -> Self {
        Self { enabled: false, count: 20, max_queries_per_scan: 60, delay_ms: 1100 }
    }
}

impl Default for Hibp {
    fn default() -> Self {
        Self { enabled: false, delay_ms: 6500 }
    }
}

impl Mail {
    pub fn login(&self) -> &str {
        self.username.as_deref().unwrap_or(&self.address)
    }
}

impl Config {
    pub fn path() -> PathBuf {
        std::env::var_os("UNLISTED_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|| dirs::config_dir().unwrap_or_else(|| PathBuf::from("~/.config")).join("unlisted/config.toml"))
    }

    #[tracing::instrument(err)]
    pub fn load() -> Result<Self> {
        let path = Self::path();
        Self::load_from(&path)
    }

    #[tracing::instrument(err, fields(path = %path.display()))]
    pub fn load_from(path: &Path) -> Result<Self> {
        if !path.exists() {
            tracing::warn!(path = %path.display(), "no config file; using defaults (mail, search and HIBP off)");
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path).wrap_err_with(|| format!("reading {}", path.display()))?;
        let cfg: Self = toml::from_str(&text).wrap_err_with(|| format!("parsing {}", path.display()))?;
        tracing::info!(
            mail = cfg.mail.enabled,
            search = cfg.search.enabled,
            hibp = cfg.hibp.enabled,
            catalog_override = cfg.catalog_file.is_some(),
            auto_min_fields = cfg.scan.auto_min_fields,
            "config loaded"
        );
        Ok(cfg)
    }

    pub fn db_path(&self) -> PathBuf {
        self.db_file.clone().unwrap_or_else(|| crate::telemetry::state_dir().join("unlisted.db"))
    }
}
