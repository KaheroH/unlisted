//! Compose and send a removal request. No law is cited (Wisconsin has none that applies), and
//! the request quotes only the profile fields the listing already shows.

use color_eyre::eyre::{Context as _, Result, eyre};
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, header::ContentType},
    transport::smtp::authentication::Credentials,
};

use crate::{
    catalog::Broker,
    config::{Mail, SmtpTls},
    db::Finding,
    matcher::quoted_values,
    profile::Profile,
};

pub struct Outgoing {
    pub to: String,
    pub subject: String,
    pub body: String,
    pub message_id: String,
}

/// Build the request for `owner` (the broker whose opt-out handles these listings) covering
/// every listing in `findings`. `attempt` 1 is the first request, 2 and up are follow-ups.
pub fn compose(cfg: &Mail, owner: &Broker, p: &Profile, findings: &[&Finding], attempt: i64, first_sent: Option<chrono::DateTime<chrono::Utc>>) -> Result<Outgoing> {
    let to = owner.optout.email.clone().ok_or_else(|| eyre!("broker {} has no opt-out email", owner.id))?;
    let domain = cfg.address.rsplit_once('@').map(|(_, d)| d).unwrap_or("localhost");
    let message_id = format!("<{}@{domain}>", uuid::Uuid::new_v4().simple());

    let mut fields: Vec<String> = Vec::new();
    for f in findings {
        for x in &f.matched.fields {
            if !fields.contains(x) {
                fields.push(x.clone());
            }
        }
    }
    let quoted = quoted_values(p, &fields);
    let mut body = String::new();
    body.push_str("Hello,\n\n");
    match (attempt, first_sent) {
        (1, _) | (_, None) => body.push_str(&format!(
            "I am asking {} to remove my personal information from its website and records, and to stop selling or sharing it.\n\n",
            owner.name
        )),
        (_, Some(when)) => body.push_str(&format!(
            "I asked {} on {} to remove my personal information from its website and records. The listing below is still available, so I am repeating the request.\n\n",
            owner.name,
            when.format("%B %-d, %Y")
        )),
    }
    body.push_str(if findings.len() == 1 { "The listing:\n" } else { "The listings:\n" });
    for f in findings {
        body.push_str(&format!("  {}\n", f.url));
    }
    body.push_str(&format!("\nTo identify the record, it shows:\n  Name: {}\n", p.full_name()));
    for (label, value) in &quoted {
        body.push_str(&format!("  {label}: {value}\n"));
    }
    body.push_str("\nPlease reply to confirm once the information has been removed.\n\nThank you,\n");
    body.push_str(&p.full_name());
    body.push('\n');

    let subject = if attempt > 1 { "Follow-up: request to remove my personal information" } else { "Request to remove my personal information" };
    Ok(Outgoing { to, subject: subject.into(), body, message_id })
}

#[tracing::instrument(skip_all, err, fields(peer = "smtp", broker = %owner_id, to = %out.to, host = %cfg.smtp_host, message_id = %out.message_id))]
pub async fn send(cfg: &Mail, password: &str, p: &Profile, owner_id: &str, out: &Outgoing) -> Result<()> {
    let from: Mailbox = format!("{} <{}>", p.full_name(), cfg.address).parse().wrap_err("parsing the From address")?;
    let to: Mailbox = out.to.parse().wrap_err("parsing the broker's address")?;
    let msg = Message::builder()
        .from(from.clone())
        .reply_to(from)
        .to(to)
        .subject(&out.subject)
        .message_id(Some(out.message_id.clone()))
        .header(ContentType::TEXT_PLAIN)
        .body(out.body.clone())
        .wrap_err("building the message")?;
    let builder = match cfg.smtp_tls {
        SmtpTls::Implicit => AsyncSmtpTransport::<Tokio1Executor>::relay(&cfg.smtp_host),
        SmtpTls::Starttls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.smtp_host),
    }
    .wrap_err("setting up the SMTP transport")?;
    let mailer = builder.port(cfg.smtp_port).credentials(Credentials::new(cfg.login().to_string(), password.to_string())).build();
    let resp = mailer.send(msg).await.wrap_err("sending over SMTP")?;
    tracing::info!(code = %resp.code(), "request accepted by the SMTP server");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{catalog::Catalog, matcher::Match, model::*, profile::test_profile};

    fn finding(url: &str, fields: &[&str]) -> Finding {
        let now = chrono::Utc::now();
        Finding {
            id: 1,
            profile_id: "me".into(),
            source_id: "intelius".into(),
            kind: Kind::Listing,
            via: Via::Index,
            url: url.into(),
            title: String::new(),
            snippet: String::new(),
            matched: Match { name: true, fields: fields.iter().map(|s| s.to_string()).collect(), ..Default::default() },
            status: Status::Queued,
            first_seen: now,
            last_seen: now,
            status_at: now,
            next_action_at: None,
            attempts: 0,
            relisted: 0,
            removed_at: None,
            misses: 0,
        }
    }

    #[test]
    fn request_quotes_only_matched_fields() {
        let cat = Catalog::load(None).unwrap();
        let owner = cat.get("intelius").unwrap();
        let cfg = Mail { address: "optout@alias.example".into(), ..Mail::default() };
        let f1 = finding("https://www.truthfinder.com/p/1", &["city"]);
        let f2 = finding("https://www.intelius.com/p/2", &["age"]);
        let out = compose(&cfg, owner, &test_profile(), &[&f1, &f2], 1, None).unwrap();
        assert_eq!(out.to, "support@mailer.intelius.com");
        assert!(out.message_id.ends_with("@alias.example>"));
        assert!(out.body.contains("The listings:\n  https://www.truthfinder.com/p/1\n  https://www.intelius.com/p/2\n"));
        assert!(out.body.contains("Location: Eau Claire, WI; Madison, WI"));
        assert!(out.body.contains("Birth year: 1990"));
        assert!(!out.body.contains("555-0142"), "phone wasn't on the listing, so it isn't quoted");
        assert!(!out.body.to_lowercase().contains("ccpa"));
    }
}
