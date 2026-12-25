//! Fetch messages that arrived in the alias mailbox since the last scan.

use color_eyre::eyre::{Context as _, Result, eyre};
use futures::TryStreamExt;
use rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

use crate::{config::Mail, db::Db};

pub struct Fetched {
    pub uid: u32,
    pub raw: Vec<u8>,
}

/// New messages, oldest first, and the mailbox's UIDVALIDITY. The caller stores the last UID
/// it finished processing, so a crash part-way re-reads only what it hadn't handled.
#[tracing::instrument(skip_all, err, fields(peer = "imap", host = %cfg.imap_host, mailbox = %cfg.imap_mailbox, new = tracing::field::Empty))]
pub async fn fetch_new(cfg: &Mail, password: &str, db: &Db) -> Result<(u32, Vec<Fetched>)> {
    let mut session = connect(cfg, password).await?;
    let mbox = session.select(&cfg.imap_mailbox).await.wrap_err("selecting the mailbox")?;
    let validity = mbox.uid_validity.unwrap_or(0);
    let last = db.imap_last_uid(&cfg.imap_mailbox, validity)?;
    let mut uids: Vec<u32> = session
        .uid_search(format!("UID {}:*", last + 1))
        .await
        .wrap_err("searching for new UIDs")?
        .into_iter()
        // `n:*` always returns the newest message, even when it's older than n.
        .filter(|u| *u > last)
        .collect();
    uids.sort_unstable();
    tracing::Span::current().record("new", uids.len());
    let mut out = Vec::new();
    if !uids.is_empty() {
        let set = uids.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
        let fetches: Vec<_> = session.uid_fetch(set, "(UID RFC822)").await.wrap_err("fetching messages")?.try_collect().await.wrap_err("reading fetched messages")?;
        for f in fetches {
            if let (Some(uid), Some(body)) = (f.uid, f.body()) {
                out.push(Fetched { uid, raw: body.to_vec() });
            }
        }
        out.sort_by_key(|f| f.uid);
    }
    if let Err(e) = session.logout().await {
        tracing::debug!(error = %e, "IMAP logout failed; the connection is dropped anyway");
    }
    tracing::info!(last_uid = last, fetched = out.len(), uidvalidity = validity, "mailbox read");
    Ok((validity, out))
}

/// Log in and report how many messages the mailbox holds, for `unlisted check --mail`.
#[tracing::instrument(skip_all, err, fields(peer = "imap", host = %cfg.imap_host))]
pub async fn login_check(cfg: &Mail, password: &str) -> Result<u32> {
    let mut session = connect(cfg, password).await?;
    let mbox = session.select(&cfg.imap_mailbox).await.wrap_err("selecting the mailbox")?;
    let _ = session.logout().await;
    Ok(mbox.exists)
}

type Session = async_imap::Session<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>;

async fn connect(cfg: &Mail, password: &str) -> Result<Session> {
    let tcp = tokio::net::TcpStream::connect((cfg.imap_host.as_str(), cfg.imap_port))
        .await
        .wrap_err_with(|| format!("connecting to {}:{}", cfg.imap_host, cfg.imap_port))?;
    let name = ServerName::try_from(cfg.imap_host.clone()).wrap_err("IMAP host is not a valid server name")?;
    let tls = TlsConnector::from(crate::http::tls_config()).connect(name, tcp).await.wrap_err("TLS handshake with the IMAP server")?;
    let mut client = async_imap::Client::new(tls);
    client.read_response().await.wrap_err("reading IMAP greeting")?.ok_or_else(|| eyre!("IMAP server closed before its greeting"))?;
    let session = client.login(cfg.login(), password).await.map_err(|(e, _)| e).wrap_err("IMAP login")?;
    tracing::debug!("IMAP login ok");
    Ok(session)
}
