//! Does a piece of text (a result card, a search snippet) describe this profile, and which
//! fields does it share with it?
//!
//! Text and profile values are both reduced to lowercase alphanumeric tokens, so "Eau-Claire,"
//! and "eau claire" compare equal. A name matches as first + last, optionally with one token
//! between them (a middle name or initial), or as any alias.

use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::profile::Profile;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Match {
    pub name: bool,
    /// Fields found, by name only: city, street, zip, phone, email, relative, age.
    pub fields: Vec<String>,
    /// Fields the query itself supplied (a city-scoped search page says "Resided in <city>" on
    /// every card), so finding them corroborates nothing.
    #[serde(default)]
    pub scoped: Vec<String>,
}

impl Match {
    /// Found fields that the query didn't supply.
    pub fn corroborating(&self) -> usize {
        self.fields.iter().filter(|f| !self.scoped.contains(f)).count()
    }
    pub fn has(&self, f: &str) -> bool {
        self.fields.iter().any(|x| x == f)
    }
}

fn tokens(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_alphanumeric()).filter(|t| !t.is_empty()).map(str::to_lowercase).collect()
}

fn contains_phrase(hay: &[String], phrase: &[String]) -> bool {
    !phrase.is_empty() && hay.windows(phrase.len()).any(|w| w == phrase)
}

fn digits(s: &str) -> String {
    s.chars().filter(char::is_ascii_digit).collect()
}

static PHONE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\(?\b\d{3}\)?[\s.\-]?\d{3}[\s.\-]?\d{4}\b").unwrap());
static AGE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bage[:\s]+(\d{2,3})\b|\b(\d{2,3})\s+years?\s+old\b").unwrap());

fn name_in(hay: &[String], first: &str, last: &str) -> bool {
    let (f, l) = (tokens(first), tokens(last));
    if f.is_empty() || l.is_empty() {
        return false;
    }
    for i in 0..hay.len() {
        if hay[i..].starts_with(&f) {
            let rest = &hay[i + f.len()..];
            if rest.starts_with(&l) || (rest.len() > 1 && rest[1..].starts_with(&l)) {
                return true;
            }
        }
    }
    false
}

/// Score `text` against `p`. `this_year` is passed in so tests are stable.
#[tracing::instrument(level = "trace", skip_all, ret)]
pub fn score(text: &str, p: &Profile, this_year: i32) -> Match {
    let hay = tokens(text);
    let mut m = Match {
        name: name_in(&hay, &p.first, &p.last)
            || p.middle.as_ref().is_some_and(|m| contains_phrase(&hay, &tokens(&format!("{} {m} {}", p.first, p.last))))
            || p.aliases.iter().any(|a| contains_phrase(&hay, &tokens(a))),
        fields: Vec::new(),
        scoped: Vec::new(),
    };
    let mut add = |f: &str| {
        if !m.fields.iter().any(|x| x == f) {
            m.fields.push(f.to_string());
        }
    };

    if p.addresses.iter().any(|a| contains_phrase(&hay, &tokens(&a.city))) {
        add("city");
    }
    if p.addresses.iter().filter_map(|a| a.street.as_deref()).any(|s| {
        // House number plus the first word of the street name: "123 maple", which survives
        // "St" vs "Street" vs "St.".
        let t = tokens(s);
        t.len() >= 2 && contains_phrase(&hay, &t[..2])
    }) {
        add("street");
    }
    if p.addresses.iter().filter_map(|a| a.zip.as_deref()).any(|z| hay.iter().any(|t| t == z)) {
        add("zip");
    }
    let found_phones: Vec<String> = PHONE.find_iter(text).map(|m| digits(m.as_str())).collect();
    if p.phones.iter().map(|ph| digits(ph)).any(|d| {
        let d = if d.len() == 11 && d.starts_with('1') { d[1..].to_string() } else { d };
        found_phones.contains(&d)
    }) {
        add("phone");
    }
    let lower = text.to_lowercase();
    if p.emails.iter().any(|e| lower.contains(&e.to_lowercase())) {
        add("email");
    }
    if p.relatives.iter().any(|r| contains_phrase(&hay, &tokens(r))) {
        add("relative");
    }
    if let Some(by) = p.birth_year {
        let expect = this_year - by;
        let ages = AGE.captures_iter(text).filter_map(|c| c.get(1).or(c.get(2))).filter_map(|g| g.as_str().parse::<i32>().ok());
        if ages.into_iter().any(|a| (a - expect).abs() <= 1) {
            add("age");
        }
    }
    m
}

/// The profile values behind `fields`, for a removal request that should quote only what the
/// listing already shows. Returned as (label, value) pairs.
pub fn quoted_values(p: &Profile, fields: &[String]) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    for f in fields {
        match f.as_str() {
            "city" => {
                let cities: Vec<String> = p.addresses.iter().map(|a| format!("{}, {}", a.city, a.state)).collect();
                out.push(("Location", cities.join("; ")));
            }
            "street" => {
                if let Some(a) = p.addresses.iter().find(|a| a.street.is_some()) {
                    out.push(("Address", format!("{}, {}, {}", a.street.as_deref().unwrap_or(""), a.city, a.state)));
                }
            }
            "phone" => out.push(("Phone", p.phones.join(", "))),
            "email" => out.push(("Email", p.emails.join(", "))),
            "age" => {
                if let Some(by) = p.birth_year {
                    out.push(("Birth year", by.to_string()));
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::test_profile;

    #[test]
    fn spokeo_style_card() {
        let p = test_profile();
        let card = "Jordan L Example, Age 36 Resided in Eau Claire, WI Locations: Madison WI \
                    Relatives: Casey Example, Pat Other Phone (715) 555-0142";
        let m = score(card, &p, 2026);
        assert!(m.name);
        for f in ["city", "relative", "phone", "age"] {
            assert!(m.has(f), "missing {f}: {m:?}");
        }
        assert!(!m.has("email"));
    }

    #[test]
    fn different_person_same_surname() {
        let p = test_profile();
        let m = score("Jordana Example, Age 71, Phoenix AZ", &p, 2026);
        assert!(!m.name, "Jordana is not Jordan");
        assert_eq!(m.corroborating(), 0);
    }

    #[test]
    fn alias_and_wrong_age() {
        let p = test_profile();
        let m = score("Jordan Sample, 52 years old, Madison", &p, 2026);
        assert!(m.name);
        assert!(m.has("city"));
        assert!(!m.has("age"));
    }

    #[test]
    fn quoting_only_matched_fields() {
        let p = test_profile();
        let q = quoted_values(&p, &["phone".into()]);
        assert_eq!(q, vec![("Phone", "(715) 555-0142".to_string())]);
    }
}
