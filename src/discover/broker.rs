//! Fetch a broker's own search page and pull out result cards that name the profile.

use chrono::Datelike;
use color_eyre::eyre::Result;
use scraper::{Html, Selector};

use super::{Candidate, clean_text};
use crate::{catalog::Broker, http::Http, matcher, model::Via, profile::Profile};

#[derive(Debug)]
pub enum Direct {
    /// The page loaded; these cards name the profile (possibly none).
    Results { candidates: Vec<Candidate>, cards: usize },
    /// A bot challenge or a 403/429 came back instead of results.
    Blocked { status: u16 },
    /// The page loaded, but the catalog has no `result_selector` for it, and a whole page
    /// always echoes the query ("We found <name> in <city>"), so it proves nothing.
    Unparsed { status: u16 },
    /// The broker has no search template, or the profile lacks a value it needs.
    NoTemplate,
}

/// Search each of the profile's addresses (up to `max_addresses`). Blocked on the first
/// address means blocked: there is no point asking again from the same IP.
#[tracing::instrument(skip_all, err, fields(broker = %b.id, profile = %p.id))]
pub async fn scan(http: &Http, b: &Broker, p: &Profile, max_addresses: usize, delay: std::time::Duration) -> Result<Direct> {
    let urls: Vec<String> = p.search_addresses(max_addresses).into_iter().filter_map(|a| b.search_url(p, a)).collect();
    if urls.is_empty() {
        tracing::debug!(has_template = b.search.is_some(), "no direct search: no template, or no address it can fill");
        return Ok(Direct::NoTemplate);
    }
    let mut all = Vec::new();
    let mut cards = 0;
    for (i, url) in urls.iter().enumerate() {
        if i > 0 {
            tokio::time::sleep(delay).await;
        }
        let page = http.page(url, "broker sites").await?;
        if page.challenge {
            return Ok(Direct::Blocked { status: page.status });
        }
        if b.result_selector.is_none() {
            tracing::info!(status = page.status, "page reachable but the catalog has no card selector; not parsed");
            return Ok(Direct::Unparsed { status: page.status });
        }
        if page.status == 404 {
            tracing::debug!(address = i, "404 from the search page; read as no results for this address");
            continue;
        }
        let (found, n) = parse(&page.body, &page.final_url, b, p);
        cards += n;
        for c in found {
            if !all.iter().any(|x: &Candidate| x.url == c.url) {
                all.push(c);
            }
        }
    }
    tracing::info!(addresses = urls.len(), cards, named = all.len(), "direct search done");
    Ok(Direct::Results { candidates: all, cards })
}

/// Cards on one results page that name the profile, and the number of cards seen.
pub fn parse(html: &str, base: &url::Url, b: &Broker, p: &Profile) -> (Vec<Candidate>, usize) {
    let doc = Html::parse_document(html);
    let year = chrono::Utc::now().year();
    let link_sel = Selector::parse(b.link_selector.as_deref().unwrap_or("a[href]")).ok();
    let mut out = Vec::new();

    let Some(sel) = b.result_selector.as_deref().and_then(|s| Selector::parse(s).ok()) else {
        tracing::warn!(broker = %b.id, "no valid result_selector; nothing parsed");
        return (Vec::new(), 0);
    };
    let cards: Vec<scraper::ElementRef<'_>> = doc.select(&sel).collect();
    // Values the search URL carried; every card repeats them.
    let tpl = b.search.as_deref().unwrap_or("");
    let scoped: Vec<String> = [("{city}", "city")].iter().filter(|(k, _)| tpl.contains(k)).map(|(_, f)| f.to_string()).collect();
    for card in &cards {
        let text = card.text().collect::<Vec<_>>().join(" ");
        let mut m = matcher::score(&text, p, year);
        if !m.name {
            continue;
        }
        m.scoped = scoped.clone();
        let link = link_sel.as_ref().and_then(|s| card.select(s).next());
        let (url, title) = match link {
            Some(a) => {
                let href = a.value().attr("href").unwrap_or("");
                let abs = base.join(href).map(|u| u.to_string()).unwrap_or_else(|_| base.to_string());
                (abs, clean_text(&a.text().collect::<String>(), 120))
            }
            None => (base.to_string(), b.name.clone()),
        };
        out.push(Candidate { url, title, snippet: clean_text(&text, 600), via: Via::Direct, matched: m });
    }
    tracing::debug!(broker = %b.id, cards = cards.len(), named = out.len(), "results page parsed");
    (out, cards.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{catalog::Catalog, profile::test_profile};

    #[test]
    fn spokeo_cards() {
        let cat = Catalog::load(None).unwrap();
        let b = cat.get("spokeo").unwrap();
        let html = r#"<html><body><div role="list">
          <div role="listitem"><h3><a href="/Jordan-Example/Wisconsin/Eau-Claire/p123">Jordan Example, Age 36</a></h3>
            <div>Resided in Eau Claire, WI</div> Relatives: <a href="/Casey-Example">Casey Example</a></div>
          <div role="listitem"><h3><a href="/Jordan-Example/Texas/Austin/p999">Jordan Example, Age 70</a></h3>
            <div>Resided in Austin, TX</div></div>
          <div role="listitem"><h3><a href="/Pat-Other/p5">Pat Other, Age 40</a></h3></div>
        </div></body></html>"#;
        let base = url::Url::parse("https://www.spokeo.com/Jordan-Example/Wisconsin/Eau-Claire").unwrap();
        let (found, cards) = parse(html, &base, b, &test_profile());
        assert_eq!(cards, 3);
        assert_eq!(found.len(), 2, "both Jordan Examples name the profile; the matcher scores them");
        assert_eq!(found[0].url, "https://www.spokeo.com/Jordan-Example/Wisconsin/Eau-Claire/p123");
        assert!(found[0].matched.has("city") && found[0].matched.has("relative") && found[0].matched.has("age"));
        assert_eq!(found[1].matched.corroborating(), 0);
        assert_eq!(found[0].matched.corroborating(), 2, "city came from the search URL, so only relative and age count");
    }
}
