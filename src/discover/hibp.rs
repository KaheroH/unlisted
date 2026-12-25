//! Have I Been Pwned: which breaches include each of the profile's email addresses.
//!
//! API: GET https://haveibeenpwned.com/api/v3/breachedaccount/{account}?truncateResponse=false
//! with `hibp-api-key` and a user agent. 404 means no breaches. Docs: https://haveibeenpwned.com/API/v3
//! Breach data is CC BY 4.0, attributed to haveibeenpwned.com in the TUI's source name.

use color_eyre::eyre::{Context as _, Result, bail};
use serde::Deserialize;

use crate::{http::Http, profile::Profile};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Breach {
    pub name: String,
    pub title: String,
    #[serde(default)]
    pub domain: String,
    pub breach_date: String,
    #[serde(default)]
    pub data_classes: Vec<String>,
    #[serde(default)]
    pub is_verified: bool,
}

/// (email index, breach) pairs. The email itself is not logged; its index in the profile is.
#[tracing::instrument(skip_all, err, fields(profile = %p.id, emails = p.emails.len()))]
pub async fn check(http: &Http, key: &str, p: &Profile, delay_ms: u64) -> Result<Vec<(usize, Breach)>> {
    let mut out = Vec::new();
    for (i, email) in p.emails.iter().enumerate() {
        if i > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
        }
        out.extend(account(http, key, email, i).await?.into_iter().map(|b| (i, b)));
    }
    tracing::info!(breaches = out.len(), "breach check done");
    Ok(out)
}

#[tracing::instrument(skip(http, key, email), err, fields(peer = "hibp", email_index = idx, status = tracing::field::Empty))]
async fn account(http: &Http, key: &str, email: &str, idx: usize) -> Result<Vec<Breach>> {
    let url = format!(
        "https://haveibeenpwned.com/api/v3/breachedaccount/{}?truncateResponse=false",
        url::form_urlencoded::byte_serialize(email.as_bytes()).collect::<String>()
    );
    let resp = http.client.get(url).header("hibp-api-key", key).send().await.wrap_err("HIBP request")?;
    let status = resp.status().as_u16();
    tracing::Span::current().record("status", status);
    match status {
        404 => {
            tracing::debug!("no breaches for this address");
            Ok(Vec::new())
        }
        200 => Ok(resp.json().await.wrap_err("decoding HIBP response")?),
        401 => bail!("HIBP rejected the API key (401)"),
        429 => bail!("HIBP rate limit hit (429); retry-after {:?}", resp.headers().get("retry-after")),
        s => bail!("HIBP returned HTTP {s}"),
    }
}
