//! Brave Search API: `site:` lookups for brokers that block direct requests, and general web
//! queries for the profile's name, phone numbers and emails.
//!
//! API: GET https://api.search.brave.com/res/v1/web/search?q=…&count=…, header
//! `X-Subscription-Token`. Docs: https://api-dashboard.search.brave.com/app/documentation

use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::Datelike;
use color_eyre::eyre::{Context as _, Result, bail};
use serde::Deserialize;

use super::{Candidate, clean_text};
use crate::{http::Http, matcher, model::Via, profile::Profile};

#[derive(Deserialize)]
struct Resp {
    #[serde(default)]
    web: Option<Web>,
}
#[derive(Deserialize)]
struct Web {
    #[serde(default)]
    results: Vec<Hit>,
}
#[derive(Deserialize, Debug, Clone)]
pub struct Hit {
    pub url: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
}

pub struct Brave {
    http: Http,
    key: String,
    count: u8,
    budget: usize,
    used: AtomicUsize,
    delay: std::time::Duration,
}

impl Brave {
    pub fn new(http: Http, key: String, count: u8, budget: usize, delay_ms: u64) -> Self {
        Self { http, key, count: count.min(20), budget, used: AtomicUsize::new(0), delay: std::time::Duration::from_millis(delay_ms) }
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    /// One query. The query text holds profile values, so only its `kind` is logged.
    #[tracing::instrument(skip(self, q), err, fields(peer = "brave", n = tracing::field::Empty))]
    pub async fn query(&self, kind: &str, q: &str) -> Result<Vec<Hit>> {
        let n = self.used.fetch_add(1, Ordering::Relaxed);
        if n >= self.budget {
            bail!("search budget of {} queries for this scan is spent", self.budget);
        }
        if n > 0 {
            tokio::time::sleep(self.delay).await;
        }
        let resp = self
            .http
            .client
            .get("https://api.search.brave.com/res/v1/web/search")
            .query(&[("q", q), ("count", &self.count.to_string())])
            .header("X-Subscription-Token", &self.key)
            .header("Accept", "application/json")
            .send()
            .await
            .wrap_err("Brave search request")?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            bail!("Brave search returned HTTP {status}: {}", clean_text(&body, 200));
        }
        let parsed: Resp = resp.json().await.wrap_err("decoding Brave response")?;
        let hits: Vec<Hit> = parsed
            .web
            .map(|w| w.results)
            .unwrap_or_default()
            .into_iter()
            .map(|mut h| {
                h.title = strip_tags(&h.title);
                h.description = strip_tags(&h.description);
                h
            })
            .collect();
        tracing::Span::current().record("n", hits.len());
        tracing::debug!(query_no = n + 1, budget = self.budget, "search query done");
        Ok(hits)
    }

    /// `site:` lookup for one broker domain. Hits that name the profile become candidates.
    #[tracing::instrument(skip(self, p), err, fields(profile = %p.id))]
    pub async fn site(&self, domain: &str, p: &Profile) -> Result<Vec<Candidate>> {
        let q = format!("\"{}\" site:{domain}", p.full_name());
        let hits = self.query("site", &q).await?;
        Ok(to_candidates(&hits, p, Via::Index, &[], |m| m.name))
    }

    /// General queries: name with each searched city, each phone, each email. A hit counts if
    /// it names the profile, or carries the exact phone or email searched for.
    #[tracing::instrument(skip(self, p), err, fields(profile = %p.id))]
    pub async fn web(&self, p: &Profile, max_addresses: usize) -> Result<Vec<Candidate>> {
        // (kind, field the query supplies, query)
        let mut queries: Vec<(&str, &str, String)> = p
            .search_addresses(max_addresses)
            .iter()
            .map(|a| ("name_city", "city", format!("\"{}\" \"{}\"", p.full_name(), a.city)))
            .collect();
        queries.extend(p.phones.iter().map(|ph| ("phone", "phone", format!("\"{ph}\""))));
        queries.extend(p.emails.iter().map(|e| ("email", "email", format!("\"{e}\""))));
        let mut out: Vec<Candidate> = Vec::new();
        for (kind, scoped, q) in queries {
            let hits = match self.query(kind, &q).await {
                Ok(h) => h,
                Err(e) => {
                    tracing::warn!(kind, error = %e, "web query failed; continuing with the rest");
                    continue;
                }
            };
            for c in to_candidates(&hits, p, Via::Web, &[scoped], |m| m.name || m.has("phone") || m.has("email")) {
                if !out.iter().any(|x| x.url == c.url) {
                    out.push(c);
                }
            }
        }
        tracing::info!(candidates = out.len(), queries = self.used(), "web queries done");
        Ok(out)
    }
}

fn to_candidates(hits: &[Hit], p: &Profile, via: Via, scoped: &[&str], keep: impl Fn(&matcher::Match) -> bool) -> Vec<Candidate> {
    let year = chrono::Utc::now().year();
    hits.iter()
        .filter_map(|h| {
            let mut m = matcher::score(&format!("{} {}", h.title, h.description), p, year);
            m.scoped = scoped.iter().map(|s| s.to_string()).collect();
            keep(&m).then(|| Candidate {
                url: h.url.clone(),
                title: clean_text(&h.title, 120),
                snippet: clean_text(&h.description, 600),
                via,
                matched: m,
            })
        })
        .collect()
}

fn strip_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            c if !in_tag => out.push(c),
            _ => {}
        }
    }
    out.replace("&amp;", "&").replace("&#x27;", "'").replace("&quot;", "\"").replace("&lt;", "<").replace("&gt;", ">")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::test_profile;

    #[test]
    fn site_hits_become_candidates() {
        let hits = vec![
            Hit { url: "https://www.fastpeoplesearch.com/jordan-example_id_X1".into(), title: "<strong>Jordan Example</strong>, Age 36 - Eau Claire, WI".into(), description: "Phone (715) 555-0142".into() },
            Hit { url: "https://www.fastpeoplesearch.com/other".into(), title: "Jordana Example".into(), description: "".into() },
        ];
        let hits: Vec<Hit> = hits.into_iter().map(|mut h| { h.title = strip_tags(&h.title); h }).collect();
        let c = to_candidates(&hits, &test_profile(), Via::Index, &[], |m| m.name);
        assert_eq!(c.len(), 1);
        assert!(c[0].matched.has("phone") && c[0].matched.has("city"));
    }
}
