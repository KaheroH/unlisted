//! Parse a broker reply and decide what to do with each link in it.
//!
//! A link is followed automatically only when all of these hold, and every decision is logged
//! with the rule that settled it:
//! 1. the reply is matched to a broker (by thread, or by sender domain);
//! 2. the topmost `Authentication-Results` header (the one our own mail provider added) shows
//!    `dkim=pass` for a domain of that broker;
//! 3. the link is https and its host is that broker's domain or a subdomain;
//! 4. the link's URL or text has a confirmation keyword and isn't an unsubscribe link.
//!
//! Links that pass 4 but fail 1–3 become manual tasks; the rest are recorded as ignored.

use std::sync::LazyLock;

use regex::Regex;
use scraper::{Html, Selector};

use crate::catalog::host_matches;

#[derive(Debug, Clone)]
pub struct Reply {
    pub from_addr: String,
    pub from_domain: String,
    pub subject: String,
    /// In-Reply-To and References, angle brackets kept, to match our Message-IDs.
    pub thread_ids: Vec<String>,
    /// Domains with `dkim=pass` in the topmost Authentication-Results header.
    pub dkim_pass: Vec<String>,
    pub links: Vec<Link>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub url: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Follow,
    Manual(String),
    Ignore(String),
}

impl Decision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Decision::Follow => "followed",
            Decision::Manual(_) => "manual",
            Decision::Ignore(_) => "ignored",
        }
    }
    pub fn reason(&self) -> &str {
        match self {
            Decision::Follow => "dkim pass, broker host, confirm keyword",
            Decision::Manual(r) | Decision::Ignore(r) => r,
        }
    }
}

static URL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"https?://[^\s<>"')\]]+"#).unwrap());
static DKIM_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bdkim=pass\b[^;]*?\bheader\.(?:d|i)=@?([A-Za-z0-9.\-]+)").unwrap());
const KEYWORDS: &[&str] = &["confirm", "verify", "verif", "validate", "opt-out", "optout", "opt_out", "remove", "removal", "suppress", "delete"];

fn bracket(id: &str) -> String {
    let id = id.trim();
    if id.starts_with('<') { id.to_string() } else { format!("<{id}>") }
}

pub fn parse(raw: &[u8]) -> Option<Reply> {
    let msg = mail_parser::MessageParser::default().parse(raw)?;
    let from_addr = msg.from().and_then(|a| a.first()).and_then(|a| a.address()).unwrap_or("").to_lowercase();
    let from_domain = from_addr.rsplit_once('@').map(|(_, d)| d.to_string()).unwrap_or_default();
    let subject = msg.subject().unwrap_or("").to_string();

    let mut thread_ids = Vec::new();
    for hv in [msg.in_reply_to(), msg.references()] {
        if let Some(list) = hv.as_text_list() {
            thread_ids.extend(list.iter().map(|s| bracket(s)));
        } else if let Some(t) = hv.as_text() {
            thread_ids.extend(t.split_whitespace().map(bracket));
        }
    }

    let dkim_pass = msg
        .header_values("Authentication-Results")
        .next()
        .and_then(|h| h.as_text())
        .map(|t| DKIM_RE.captures_iter(t).map(|c| c[1].to_lowercase()).collect())
        .unwrap_or_default();

    let mut links: Vec<Link> = Vec::new();
    let mut push = |url: String, text: String| {
        let url = url.trim_end_matches(['.', ',', ';']).to_string();
        if !links.iter().any(|l| l.url == url) {
            links.push(Link { url, text });
        }
    };
    let a = Selector::parse("a[href]").unwrap();
    let mut i = 0;
    while let Some(html) = msg.body_html(i) {
        let doc = Html::parse_document(&html);
        for el in doc.select(&a) {
            if let Some(h) = el.value().attr("href")
                && h.starts_with("http") {
                    push(h.to_string(), el.text().collect::<String>().split_whitespace().collect::<Vec<_>>().join(" "));
                }
        }
        i += 1;
    }
    let mut i = 0;
    while let Some(text) = msg.body_text(i) {
        for m in URL_RE.find_iter(&text) {
            push(m.as_str().to_string(), String::new());
        }
        i += 1;
    }
    Some(Reply { from_addr, from_domain, subject, thread_ids, dkim_pass, links })
}

/// Apply the policy in the module docs. `domains` are the matched broker's mail domains, or
/// empty when the reply matched no broker.
pub fn decide(link: &Link, reply: &Reply, domains: &[&str]) -> Decision {
    let lower_url = link.url.to_lowercase();
    let lower_text = link.text.to_lowercase();
    if lower_url.contains("unsubscribe") || lower_text.contains("unsubscribe") {
        return Decision::Ignore("unsubscribe link".into());
    }
    let keyword = KEYWORDS.iter().find(|k| lower_url.contains(*k) || lower_text.contains(*k));
    let Some(keyword) = keyword else {
        return Decision::Ignore("no confirmation keyword".into());
    };
    let Ok(u) = url::Url::parse(&link.url) else {
        return Decision::Manual("unparseable URL".into());
    };
    let host = u.host_str().unwrap_or("").to_lowercase();
    if domains.is_empty() {
        return Decision::Manual(format!("keyword {keyword:?}, but the reply matched no broker"));
    }
    if u.scheme() != "https" {
        return Decision::Manual(format!("keyword {keyword:?}, but the link is not https"));
    }
    if !domains.iter().any(|d| host_matches(&host, d)) {
        return Decision::Manual(format!("keyword {keyword:?}, but host {host} is not the broker's"));
    }
    if !reply.dkim_pass.iter().any(|dk| domains.iter().any(|d| host_matches(dk, d))) {
        return Decision::Manual(format!("keyword {keyword:?}, but no dkim=pass for the broker's domain (saw {:?})", reply.dkim_pass));
    }
    Decision::Follow
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAW: &str = "Authentication-Results: mx.alias.example; dkim=pass header.d=spokeo.com header.s=s1; spf=pass\r\n\
Authentication-Results: forged; dkim=pass header.d=evil.example\r\n\
From: Spokeo <privacy@spokeo.com>\r\n\
To: optout@alias.example\r\n\
Subject: Confirm your opt-out\r\n\
In-Reply-To: <abc@alias.example>\r\n\
Content-Type: text/html; charset=utf-8\r\n\
\r\n\
<html><body><a href=\"https://www.spokeo.com/optout/confirm?t=XYZ\">Confirm removal</a>\
<a href=\"https://www.spokeo.com/unsubscribe?t=1\">Unsubscribe</a>\
<a href=\"https://track.example.net/c?u=1\">Verify here</a>\
<a href=\"https://www.spokeo.com/plans\">See plans</a></body></html>\r\n";

    #[test]
    fn parses_reply() {
        let r = parse(RAW.as_bytes()).unwrap();
        assert_eq!(r.from_domain, "spokeo.com");
        assert_eq!(r.thread_ids, vec!["<abc@alias.example>"]);
        assert_eq!(r.dkim_pass, vec!["spokeo.com"], "only the topmost Authentication-Results header counts");
        assert_eq!(r.links.len(), 4);
    }

    #[test]
    fn policy() {
        let r = parse(RAW.as_bytes()).unwrap();
        let d = ["spokeo.com"];
        let ds: Vec<Decision> = r.links.iter().map(|l| decide(l, &r, &d)).collect();
        assert_eq!(ds[0], Decision::Follow);
        assert!(matches!(ds[1], Decision::Ignore(_)), "unsubscribe");
        assert!(matches!(&ds[2], Decision::Manual(m) if m.contains("track.example.net")));
        assert!(matches!(ds[3], Decision::Ignore(_)), "no keyword");

        let mut no_dkim = r.clone();
        no_dkim.dkim_pass.clear();
        assert!(matches!(decide(&r.links[0], &no_dkim, &d), Decision::Manual(_)));
        assert!(matches!(decide(&r.links[0], &r, &[]), Decision::Manual(_)));
    }
}
