//! The broker catalog: `brokers.toml`, compiled in, or `catalog_file` from the config.

use std::path::Path;

use color_eyre::eyre::{Context as _, Result, bail};
use serde::Deserialize;

use crate::profile::{Address, Profile, state_name};

const BUILTIN: &str = include_str!("../brokers.toml");

#[derive(Debug, Clone, Deserialize)]
pub struct Catalog {
    #[serde(rename = "broker")]
    pub brokers: Vec<Broker>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Broker {
    pub id: String,
    pub name: String,
    pub domain: String,
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub case: Case,
    #[serde(default = "default_space")]
    pub space: String,
    #[serde(default)]
    pub result_selector: Option<String>,
    #[serde(default)]
    pub link_selector: Option<String>,
    #[serde(default = "yes")]
    pub index_search: bool,
    pub optout: OptOut,
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default)]
    pub reply_domains: Vec<String>,
    #[serde(default)]
    pub preemptive: bool,
    #[serde(default)]
    pub probe: Option<String>,
    #[serde(default)]
    pub catalog_source: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptOut {
    pub method: Method,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub via: Option<String>,
    #[serde(default)]
    pub fallback_email: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Method {
    Email,
    Form,
    Via,
    None,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Case {
    Lower,
    Title,
    #[default]
    Keep,
}

fn default_space() -> String {
    "-".into()
}
fn yes() -> bool {
    true
}

impl Catalog {
    #[tracing::instrument(err)]
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let (text, origin) = match path {
            Some(p) => (std::fs::read_to_string(p).wrap_err_with(|| format!("reading {}", p.display()))?, p.display().to_string()),
            None => (BUILTIN.to_string(), "built-in".to_string()),
        };
        let cat: Catalog = toml::from_str(&text).wrap_err_with(|| format!("parsing broker catalog ({origin})"))?;
        cat.validate()?;
        tracing::info!(
            origin,
            brokers = cat.brokers.len(),
            direct = cat.brokers.iter().filter(|b| b.search.is_some()).count(),
            email = cat.brokers.iter().filter(|b| b.optout.method == Method::Email).count(),
            "broker catalog loaded"
        );
        Ok(cat)
    }

    fn validate(&self) -> Result<()> {
        let mut seen = std::collections::HashSet::new();
        for b in &self.brokers {
            if !seen.insert(b.id.as_str()) {
                bail!("broker id {:?} appears twice", b.id);
            }
            match b.optout.method {
                Method::Email if b.optout.email.is_none() => bail!("broker {:?}: method email needs optout.email", b.id),
                Method::Form if b.optout.url.is_none() => bail!("broker {:?}: method form needs optout.url", b.id),
                Method::Via => {
                    let Some(v) = &b.optout.via else { bail!("broker {:?}: method via needs optout.via", b.id) };
                    match self.get(v) {
                        None => bail!("broker {:?}: via {:?} is not in the catalog", b.id, v),
                        Some(p) if p.optout.method == Method::Via => bail!("broker {:?}: via chains are not supported", b.id),
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&Broker> {
        self.brokers.iter().find(|b| b.id == id)
    }

    /// The broker whose opt-out handles `b`'s listings (itself, or its `via` parent).
    pub fn optout_owner<'a>(&'a self, b: &'a Broker) -> &'a Broker {
        match (&b.optout.method, &b.optout.via) {
            (Method::Via, Some(v)) => self.get(v).unwrap_or(b),
            _ => b,
        }
    }

    /// The broker a host belongs to, by domain or subdomain.
    pub fn by_host(&self, host: &str) -> Option<&Broker> {
        let host = host.trim_start_matches("www.").to_ascii_lowercase();
        self.brokers.iter().find(|b| host_matches(&host, &b.domain))
    }
}

/// `host` is `domain` or a subdomain of it.
pub fn host_matches(host: &str, domain: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let domain = domain.to_ascii_lowercase();
    host == domain || host.ends_with(&format!(".{domain}"))
}

impl Broker {
    /// Domains whose mail and links count as this broker's.
    pub fn mail_domains(&self) -> Vec<&str> {
        std::iter::once(self.domain.as_str()).chain(self.reply_domains.iter().map(String::as_str)).collect()
    }

    /// The search URL for one person at one address, or None if the template needs a value
    /// the profile doesn't have.
    pub fn search_url(&self, p: &Profile, a: &Address) -> Option<String> {
        let tpl = self.search.as_ref()?;
        let state_full = state_name(&a.state)?;
        // The two-letter code stays upper case unless the template is all lower case.
        let state = if self.case == Case::Lower { a.state.to_lowercase() } else { a.state.to_uppercase() };
        let mut out = tpl.replace("{state}", &state);
        for (key, val) in [("{first}", p.first.as_str()), ("{last}", p.last.as_str()), ("{city}", a.city.as_str()), ("{state_name}", state_full)] {
            out = out.replace(key, &self.slug(val));
        }
        Some(out)
    }

    fn slug(&self, v: &str) -> String {
        let words: Vec<String> = v
            .split_whitespace()
            .map(|w| {
                let w: String = w.chars().filter(|c| c.is_alphanumeric() || *c == '-').collect();
                match self.case {
                    Case::Lower => w.to_lowercase(),
                    Case::Title => {
                        let mut cs = w.chars();
                        match cs.next() {
                            Some(f) => f.to_uppercase().collect::<String>() + &cs.as_str().to_lowercase(),
                            None => String::new(),
                        }
                    }
                    Case::Keep => w,
                }
            })
            .filter(|w| !w.is_empty())
            .collect();
        words.join(&self.space)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::test_profile;

    #[test]
    fn builtin_catalog_parses_and_validates() {
        let c = Catalog::load(None).unwrap();
        assert!(c.brokers.len() > 30);
        let tf = c.get("truthfinder").unwrap();
        assert_eq!(c.optout_owner(tf).id, "intelius");
    }

    #[test]
    fn search_url_templates() {
        let c = Catalog::load(None).unwrap();
        let p = test_profile();
        let a = &p.addresses[0];
        assert_eq!(
            c.get("spokeo").unwrap().search_url(&p, a).unwrap(),
            "https://www.spokeo.com/Jordan-Example/Wisconsin/Eau-Claire"
        );
        assert_eq!(
            c.get("zabasearch").unwrap().search_url(&p, a).unwrap(),
            "https://www.zabasearch.com/people/jordan+example/wisconsin/"
        );
        assert_eq!(
            c.get("truepeoplesearch").unwrap().search_url(&p, a).unwrap(),
            "https://www.truepeoplesearch.com/results?name=Jordan%20Example&citystatezip=Eau%20Claire,%20WI"
        );
    }

    #[test]
    fn hosts_map_to_brokers() {
        let c = Catalog::load(None).unwrap();
        assert_eq!(c.by_host("www.spokeo.com").unwrap().id, "spokeo");
        assert_eq!(c.by_host("members.searchquarry.com").unwrap().id, "searchquarry");
        assert!(c.by_host("notspokeo.com").is_none());
    }
}
