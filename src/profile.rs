//! The people being tracked, and the credentials, from the sops-rendered profile file.
//!
//! `Debug` on every type here prints counts, never values, so a stray `?profile` in a log
//! line can't leak anything.

use std::{fmt, path::Path};

use color_eyre::eyre::{Context as _, Result, bail};
use serde::Deserialize;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileFile {
    #[serde(rename = "profile")]
    pub profiles: Vec<Profile>,
    #[serde(default)]
    pub secrets: Secrets,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Short stable key, e.g. "me". Rows in the database are keyed on it.
    pub id: String,
    pub first: String,
    pub last: String,
    #[serde(default)]
    pub middle: Option<String>,
    /// Other full names you've been listed under (maiden name, nickname).
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub birth_year: Option<i32>,
    #[serde(default)]
    pub addresses: Vec<Address>,
    #[serde(default)]
    pub phones: Vec<String>,
    #[serde(default)]
    pub emails: Vec<String>,
    /// Full names of relatives; people-search listings show them next to yours.
    #[serde(default)]
    pub relatives: Vec<String>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Address {
    #[serde(default)]
    pub street: Option<String>,
    pub city: String,
    /// Two-letter postal code, e.g. "WI".
    pub state: String,
    #[serde(default)]
    pub zip: Option<String>,
    #[serde(default)]
    pub current: bool,
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Secrets {
    pub smtp_password: Option<String>,
    pub brave_api_key: Option<String>,
    pub hibp_api_key: Option<String>,
}

impl fmt::Debug for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Profile")
            .field("id", &self.id)
            .field("aliases", &self.aliases.len())
            .field("birth_year", &self.birth_year.is_some())
            .field("addresses", &self.addresses.len())
            .field("phones", &self.phones.len())
            .field("emails", &self.emails.len())
            .field("relatives", &self.relatives.len())
            .finish()
    }
}

impl fmt::Debug for Secrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secrets")
            .field("smtp_password", &self.smtp_password.is_some())
            .field("brave_api_key", &self.brave_api_key.is_some())
            .field("hibp_api_key", &self.hibp_api_key.is_some())
            .finish()
    }
}

impl fmt::Debug for ProfileFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileFile").field("profiles", &self.profiles).field("secrets", &self.secrets).finish()
    }
}

impl ProfileFile {
    #[tracing::instrument(err, fields(path = %path.display()))]
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).wrap_err_with(|| {
            format!("reading the profile file {} (rendered by sops-nix; see README)", path.display())
        })?;
        let file: Self = toml::from_str(&text).wrap_err_with(|| format!("parsing {}", path.display()))?;
        if file.profiles.is_empty() {
            bail!("{} has no [[profile]] entries", path.display());
        }
        for p in &file.profiles {
            if p.addresses.iter().any(|a| a.state.len() != 2) {
                bail!("profile {:?}: address state must be a two-letter code", p.id);
            }
        }
        tracing::info!(profiles = file.profiles.len(), secrets = ?file.secrets, "profile file loaded");
        for p in &file.profiles {
            tracing::debug!(profile = ?p, "profile shape");
        }
        Ok(file)
    }
}

impl Profile {
    pub fn full_name(&self) -> String {
        format!("{} {}", self.first, self.last)
    }

    /// Addresses with a distinct city and state, current first, at most `max`.
    pub fn search_addresses(&self, max: usize) -> Vec<&Address> {
        let mut out: Vec<&Address> = Vec::new();
        let mut sorted: Vec<&Address> = self.addresses.iter().collect();
        sorted.sort_by_key(|a| !a.current);
        for a in sorted {
            let dup = out.iter().any(|o| o.city.eq_ignore_ascii_case(&a.city) && o.state.eq_ignore_ascii_case(&a.state));
            if !dup {
                out.push(a);
            }
            if out.len() >= max {
                break;
            }
        }
        out
    }
}

/// Full state name for a two-letter code, for URL templates that spell it out.
pub fn state_name(code: &str) -> Option<&'static str> {
    const STATES: &[(&str, &str)] = &[
        ("AL", "Alabama"), ("AK", "Alaska"), ("AZ", "Arizona"), ("AR", "Arkansas"), ("CA", "California"),
        ("CO", "Colorado"), ("CT", "Connecticut"), ("DE", "Delaware"), ("DC", "District of Columbia"),
        ("FL", "Florida"), ("GA", "Georgia"), ("HI", "Hawaii"), ("ID", "Idaho"), ("IL", "Illinois"),
        ("IN", "Indiana"), ("IA", "Iowa"), ("KS", "Kansas"), ("KY", "Kentucky"), ("LA", "Louisiana"),
        ("ME", "Maine"), ("MD", "Maryland"), ("MA", "Massachusetts"), ("MI", "Michigan"), ("MN", "Minnesota"),
        ("MS", "Mississippi"), ("MO", "Missouri"), ("MT", "Montana"), ("NE", "Nebraska"), ("NV", "Nevada"),
        ("NH", "New Hampshire"), ("NJ", "New Jersey"), ("NM", "New Mexico"), ("NY", "New York"),
        ("NC", "North Carolina"), ("ND", "North Dakota"), ("OH", "Ohio"), ("OK", "Oklahoma"), ("OR", "Oregon"),
        ("PA", "Pennsylvania"), ("RI", "Rhode Island"), ("SC", "South Carolina"), ("SD", "South Dakota"),
        ("TN", "Tennessee"), ("TX", "Texas"), ("UT", "Utah"), ("VT", "Vermont"), ("VA", "Virginia"),
        ("WA", "Washington"), ("WV", "West Virginia"), ("WI", "Wisconsin"), ("WY", "Wyoming"),
    ];
    STATES.iter().find(|(c, _)| c.eq_ignore_ascii_case(code)).map(|(_, n)| *n)
}

#[cfg(test)]
pub fn test_profile() -> Profile {
    Profile {
        id: "me".into(),
        first: "Jordan".into(),
        last: "Example".into(),
        middle: Some("Lee".into()),
        aliases: vec!["Jordan Sample".into()],
        birth_year: Some(1990),
        addresses: vec![
            Address { street: Some("123 Maple St".into()), city: "Eau Claire".into(), state: "WI".into(), zip: Some("54701".into()), current: true },
            Address { street: None, city: "Madison".into(), state: "WI".into(), zip: None, current: false },
        ],
        phones: vec!["(715) 555-0142".into()],
        emails: vec!["jordan@example.org".into()],
        relatives: vec!["Casey Example".into()],
    }
}
