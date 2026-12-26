//! SQLite store, shared by the scan process and the TUI (WAL mode, so the TUI can read while a
//! scan writes). Every state change appends an `events` row with the trace ID that caused it.

use std::path::Path;

use chrono::{DateTime, Utc};
use color_eyre::eyre::{Context as _, Result};
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::{
    catalog::Catalog,
    matcher::Match,
    model::{Kind, Status, Via},
    telemetry::current_trace_id,
};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS sources (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    domain TEXT NOT NULL,
    kind TEXT NOT NULL,             -- broker | web | hibp
    last_scan_at TEXT,
    last_status TEXT,               -- ok | blocked | error | skipped | index
    last_detail TEXT,
    last_trace_id TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    profile_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    via TEXT NOT NULL,
    url TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    snippet TEXT NOT NULL DEFAULT '',
    matched TEXT NOT NULL DEFAULT '{"name":false,"fields":[]}',
    status TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    status_at TEXT NOT NULL,
    next_action_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    relisted INTEGER NOT NULL DEFAULT 0,
    removed_at TEXT,
    misses INTEGER NOT NULL DEFAULT 0,  -- consecutive scans the listing was absent from
    UNIQUE(profile_id, source_id, url)
);
CREATE INDEX IF NOT EXISTS findings_status ON findings(status);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    finding_id INTEGER,
    source_id TEXT,
    actor TEXT NOT NULL,            -- scan | tui
    kind TEXT NOT NULL,
    detail TEXT NOT NULL,
    trace_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_finding ON events(finding_id);
CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL,
    channel TEXT NOT NULL,          -- email
    to_addr TEXT NOT NULL,
    message_id TEXT NOT NULL,
    sent_at TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    trace_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS requests_mid ON requests(message_id);
CREATE TABLE IF NOT EXISTS mail (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    uid INTEGER NOT NULL,
    from_addr TEXT NOT NULL,
    subject TEXT NOT NULL,
    source_id TEXT,
    finding_id INTEGER,
    matched_by TEXT NOT NULL,       -- thread | domain | none
    dkim_domains TEXT NOT NULL,
    trace_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS links (
    id INTEGER PRIMARY KEY,
    mail_id INTEGER NOT NULL,
    finding_id INTEGER,
    url TEXT NOT NULL,
    decision TEXT NOT NULL,         -- followed | manual | ignored
    reason TEXT NOT NULL,
    http_status INTEGER,
    at TEXT NOT NULL,
    trace_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY,
    trace_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    ok INTEGER,
    summary TEXT
);
CREATE TABLE IF NOT EXISTS scan_requests (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    claimed_at TEXT
);
CREATE TABLE IF NOT EXISTS imap_state (
    mailbox TEXT PRIMARY KEY,
    uidvalidity INTEGER NOT NULL,
    last_uid INTEGER NOT NULL
);
"#;

#[derive(Debug, Clone)]
pub struct Finding {
    pub id: i64,
    pub profile_id: String,
    pub source_id: String,
    pub kind: Kind,
    pub via: Via,
    pub url: String,
    pub title: String,
    pub snippet: String,
    pub matched: Match,
    pub status: Status,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub status_at: DateTime<Utc>,
    pub next_action_at: Option<DateTime<Utc>>,
    pub attempts: i64,
    pub relisted: i64,
    pub removed_at: Option<DateTime<Utc>>,
    pub misses: i64,
}

#[derive(Debug, Clone)]
pub struct NewFinding<'a> {
    pub profile_id: &'a str,
    pub source_id: &'a str,
    pub kind: Kind,
    pub via: Via,
    pub url: &'a str,
    pub title: &'a str,
    pub snippet: &'a str,
    pub matched: &'a Match,
    pub status: Status,
}

#[derive(Debug, Clone)]
pub struct Event {
    pub at: DateTime<Utc>,
    pub actor: String,
    pub kind: String,
    pub detail: String,
    pub trace_id: String,
}

#[derive(Debug, Clone)]
pub struct Request {
    pub finding_id: i64,
    pub to_addr: String,
    pub message_id: String,
    pub sent_at: DateTime<Utc>,
    pub attempt: i64,
    pub trace_id: String,
}

#[derive(Debug, Clone)]
pub struct LinkRow {
    pub at: DateTime<Utc>,
    pub url: String,
    pub decision: String,
    pub reason: String,
    pub http_status: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct SourceRow {
    pub id: String,
    pub name: String,
    pub domain: String,
    pub kind: String,
    pub last_scan_at: Option<DateTime<Utc>>,
    pub last_status: Option<String>,
    pub last_detail: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ScanRow {
    pub trace_id: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub ok: Option<bool>,
    pub summary: Option<String>,
}

pub struct Db {
    conn: Connection,
    actor: &'static str,
}

fn ts(t: DateTime<Utc>) -> String {
    t.to_rfc3339()
}
fn parse_ts(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).map(|d| d.with_timezone(&Utc)).unwrap_or_default()
}
fn opt_ts(s: Option<String>) -> Option<DateTime<Utc>> {
    s.as_deref().map(parse_ts)
}

const FINDING_COLS: &str = "id, profile_id, source_id, kind, via, url, title, snippet, matched, status, first_seen, last_seen, status_at, next_action_at, attempts, relisted, removed_at, misses";

fn finding_row(r: &Row<'_>) -> rusqlite::Result<Finding> {
    let matched: String = r.get(8)?;
    Ok(Finding {
        id: r.get(0)?,
        profile_id: r.get(1)?,
        source_id: r.get(2)?,
        kind: Kind::parse(&r.get::<_, String>(3)?).unwrap_or(Kind::Listing),
        via: Via::parse(&r.get::<_, String>(4)?).unwrap_or(Via::Direct),
        url: r.get(5)?,
        title: r.get(6)?,
        snippet: r.get(7)?,
        matched: serde_json::from_str(&matched).unwrap_or_default(),
        status: Status::parse(&r.get::<_, String>(9)?).unwrap_or(Status::Review),
        first_seen: parse_ts(&r.get::<_, String>(10)?),
        last_seen: parse_ts(&r.get::<_, String>(11)?),
        status_at: parse_ts(&r.get::<_, String>(12)?),
        next_action_at: opt_ts(r.get(13)?),
        attempts: r.get(14)?,
        relisted: r.get(15)?,
        removed_at: opt_ts(r.get(16)?),
        misses: r.get(17)?,
    })
}

impl Db {
    /// `actor` is recorded on every event this handle writes: "scan" or "tui".
    #[tracing::instrument(err, fields(path = %path.display(), peer = "sqlite"))]
    pub fn open(path: &Path, actor: &'static str) -> Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).wrap_err_with(|| format!("creating {}", dir.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // The database holds the profile's values in listing snippets: owner only.
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        let conn = Connection::open(path).wrap_err_with(|| format!("opening {}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        conn.execute_batch(SCHEMA).wrap_err("applying schema")?;
        tracing::debug!(actor, "database open, WAL mode, schema applied");
        Ok(Self { conn, actor })
    }

    #[cfg(test)]
    pub fn memory(actor: &'static str) -> Self {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        Self { conn, actor }
    }

    // ---- sources ---------------------------------------------------------------------------

    #[tracing::instrument(skip_all, err, fields(brokers = catalog.brokers.len()))]
    pub fn sync_sources(&self, catalog: &Catalog) -> Result<()> {
        let mut stmt = self.conn.prepare(
            "INSERT INTO sources (id, name, domain, kind) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET name = excluded.name, domain = excluded.domain, kind = excluded.kind",
        )?;
        for b in &catalog.brokers {
            stmt.execute(params![b.id, b.name, b.domain, "broker"])?;
        }
        stmt.execute(params!["web", "Web search", "", "web"])?;
        stmt.execute(params!["hibp", "Have I Been Pwned", "haveibeenpwned.com", "hibp"])?;
        Ok(())
    }

    #[tracing::instrument(skip(self), err)]
    pub fn set_source_status(&self, id: &str, status: &str, detail: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE sources SET last_scan_at = ?2, last_status = ?3, last_detail = ?4, last_trace_id = ?5 WHERE id = ?1",
            params![id, ts(Utc::now()), status, detail, current_trace_id()],
        )?;
        Ok(())
    }

    pub fn sources(&self) -> Result<Vec<SourceRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, domain, kind, last_scan_at, last_status, last_detail FROM sources
             ORDER BY CASE kind WHEN 'broker' THEN 0 WHEN 'web' THEN 1 ELSE 2 END, name COLLATE NOCASE",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(SourceRow {
                id: r.get(0)?,
                name: r.get(1)?,
                domain: r.get(2)?,
                kind: r.get(3)?,
                last_scan_at: opt_ts(r.get(4)?),
                last_status: r.get(5)?,
                last_detail: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ---- scans -----------------------------------------------------------------------------

    /// Takes the oldest unclaimed scan request (written by the TUI), returning its trace ID so
    /// the scan continues the TUI action's trace.
    #[tracing::instrument(skip(self), err, ret)]
    pub fn claim_scan_request(&self) -> Result<Option<String>> {
        let row: Option<(i64, String)> = self
            .conn
            .query_row("SELECT id, trace_id FROM scan_requests WHERE claimed_at IS NULL ORDER BY id LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        if let Some((id, _)) = &row {
            // One scan covers every request waiting; it continues the oldest one's trace.
            let n = self.conn.execute("UPDATE scan_requests SET claimed_at = ?1 WHERE claimed_at IS NULL", params![ts(Utc::now())])?;
            tracing::debug!(first_request = id, claimed = n, "scan requests claimed");
        }
        Ok(row.map(|(_, t)| t))
    }

    #[tracing::instrument(skip(self), err)]
    pub fn request_scan(&self) -> Result<()> {
        self.conn.execute("INSERT INTO scan_requests (at, trace_id) VALUES (?1, ?2)", params![ts(Utc::now()), current_trace_id()])?;
        Ok(())
    }

    pub fn begin_scan(&self) -> Result<i64> {
        self.conn.execute("INSERT INTO scans (trace_id, started_at) VALUES (?1, ?2)", params![current_trace_id(), ts(Utc::now())])?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn finish_scan(&self, id: i64, ok: bool, summary: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE scans SET finished_at = ?2, ok = ?3, summary = ?4 WHERE id = ?1",
            params![id, ts(Utc::now()), ok, summary],
        )?;
        Ok(())
    }

    pub fn last_scan(&self) -> Result<Option<ScanRow>> {
        Ok(self
            .conn
            .query_row("SELECT trace_id, started_at, finished_at, ok, summary FROM scans ORDER BY id DESC LIMIT 1", [], |r| {
                Ok(ScanRow {
                    trace_id: r.get(0)?,
                    started_at: parse_ts(&r.get::<_, String>(1)?),
                    finished_at: opt_ts(r.get(2)?),
                    ok: r.get(3)?,
                    summary: r.get(4)?,
                })
            })
            .optional()?)
    }

    // ---- findings --------------------------------------------------------------------------

    pub fn find(&self, profile: &str, source: &str, url: &str) -> Result<Option<Finding>> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {FINDING_COLS} FROM findings WHERE profile_id = ?1 AND source_id = ?2 AND url = ?3"),
                params![profile, source, url],
                finding_row,
            )
            .optional()?)
    }

    pub fn get(&self, id: i64) -> Result<Option<Finding>> {
        Ok(self.conn.query_row(&format!("SELECT {FINDING_COLS} FROM findings WHERE id = ?1"), [id], finding_row).optional()?)
    }

    #[tracing::instrument(skip_all, err, fields(source = n.source_id, kind = %n.kind, via = %n.via, status = %n.status, fields = ?n.matched.fields))]
    pub fn insert(&self, n: &NewFinding<'_>) -> Result<i64> {
        let now = ts(Utc::now());
        self.conn.execute(
            "INSERT INTO findings (profile_id, source_id, kind, via, url, title, snippet, matched, status, first_seen, last_seen, status_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, ?10)",
            params![
                n.profile_id,
                n.source_id,
                n.kind.as_str(),
                n.via.as_str(),
                n.url,
                n.title,
                n.snippet,
                serde_json::to_string(n.matched)?,
                n.status.as_str(),
                now
            ],
        )?;
        let id = self.conn.last_insert_rowid();
        self.event(
            Some(id),
            Some(n.source_id),
            "found",
            &format!("via {}; name {}; fields [{}]; status {}", n.via, n.matched.name, n.matched.fields.join(", "), n.status),
        )?;
        tracing::info!(finding = id, "new finding stored");
        Ok(id)
    }

    /// The listing was seen again: refresh what it shows.
    pub fn touch(&self, id: i64, title: &str, snippet: &str, matched: &Match) -> Result<()> {
        self.conn.execute(
            "UPDATE findings SET last_seen = ?2, title = ?3, snippet = ?4, matched = ?5, misses = 0 WHERE id = ?1",
            params![id, ts(Utc::now()), title, snippet, serde_json::to_string(matched)?],
        )?;
        Ok(())
    }

    /// Move a finding to `to`, with an event saying why. `next` is when the cycle should look
    /// at it again.
    #[tracing::instrument(skip(self), err)]
    pub fn transition(&self, id: i64, to: Status, next: Option<DateTime<Utc>>, why: &str) -> Result<()> {
        let prev = self.get(id)?.map(|f| f.status);
        let now = Utc::now();
        let removed = if to == Status::Removed { Some(ts(now)) } else { None };
        self.conn.execute(
            "UPDATE findings SET status = ?2, status_at = ?3, next_action_at = ?4, removed_at = ?5 WHERE id = ?1",
            params![id, to.as_str(), ts(now), next.map(ts), removed],
        )?;
        let from = prev.map(|s| s.as_str()).unwrap_or("?");
        self.event(Some(id), None, "status", &format!("{from} → {to}: {why}"))?;
        tracing::info!(finding = id, from, to = %to, why, "status changed");
        Ok(())
    }

    /// The listing was absent from a scan that could have seen it. Returns the new count.
    pub fn miss(&self, id: i64) -> Result<i64> {
        self.conn.execute("UPDATE findings SET misses = misses + 1 WHERE id = ?1", [id])?;
        Ok(self.conn.query_row("SELECT misses FROM findings WHERE id = ?1", [id], |r| r.get(0))?)
    }

    pub fn bump_relisted(&self, id: i64) -> Result<()> {
        self.conn.execute("UPDATE findings SET relisted = relisted + 1, attempts = 0 WHERE id = ?1", [id])?;
        Ok(())
    }

    pub fn bump_attempts(&self, id: i64) -> Result<i64> {
        self.conn.execute("UPDATE findings SET attempts = attempts + 1 WHERE id = ?1", [id])?;
        Ok(self.conn.query_row("SELECT attempts FROM findings WHERE id = ?1", [id], |r| r.get(0))?)
    }

    pub fn findings_for(&self, profile: &str, source: &str) -> Result<Vec<Finding>> {
        let mut stmt = self.conn.prepare(&format!("SELECT {FINDING_COLS} FROM findings WHERE profile_id = ?1 AND source_id = ?2"))?;
        let rows = stmt.query_map(params![profile, source], finding_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn with_status(&self, profile: &str, status: Status) -> Result<Vec<Finding>> {
        let mut stmt = self.conn.prepare(&format!("SELECT {FINDING_COLS} FROM findings WHERE profile_id = ?1 AND status = ?2 ORDER BY id"))?;
        let rows = stmt.query_map(params![profile, status.as_str()], finding_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// For the TUI: every finding, or one source's, newest status change first.
    pub fn findings(&self, source: Option<&str>) -> Result<Vec<Finding>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {FINDING_COLS} FROM findings WHERE (?1 IS NULL OR source_id = ?1) ORDER BY status_at DESC, id DESC"
        ))?;
        let rows = stmt.query_map([source], finding_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ---- events, requests, mail ------------------------------------------------------------

    pub fn event(&self, finding: Option<i64>, source: Option<&str>, kind: &str, detail: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO events (at, finding_id, source_id, actor, kind, detail, trace_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![ts(Utc::now()), finding, source, self.actor, kind, detail, current_trace_id()],
        )?;
        Ok(())
    }

    pub fn events(&self, finding: i64) -> Result<Vec<Event>> {
        let mut stmt = self.conn.prepare("SELECT at, actor, kind, detail, trace_id FROM events WHERE finding_id = ?1 ORDER BY id DESC")?;
        let rows = stmt.query_map([finding], |r| {
            Ok(Event { at: parse_ts(&r.get::<_, String>(0)?), actor: r.get(1)?, kind: r.get(2)?, detail: r.get(3)?, trace_id: r.get(4)? })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn add_request(&self, finding: i64, to: &str, message_id: &str, attempt: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO requests (finding_id, channel, to_addr, message_id, sent_at, attempt, trace_id) VALUES (?1, 'email', ?2, ?3, ?4, ?5, ?6)",
            params![finding, to, message_id, ts(Utc::now()), attempt, current_trace_id()],
        )?;
        Ok(())
    }

    fn request_row(r: &Row<'_>) -> rusqlite::Result<Request> {
        Ok(Request {
            finding_id: r.get(1)?,
            to_addr: r.get(2)?,
            message_id: r.get(3)?,
            sent_at: parse_ts(&r.get::<_, String>(4)?),
            attempt: r.get(5)?,
            trace_id: r.get(6)?,
        })
    }

    /// Every request whose Message-ID is one of `ids` (a reply's In-Reply-To and References).
    pub fn requests_by_message_ids(&self, ids: &[String]) -> Result<Vec<Request>> {
        let mut out = Vec::new();
        let mut stmt = self.conn.prepare("SELECT id, finding_id, to_addr, message_id, sent_at, attempt, trace_id FROM requests WHERE message_id = ?1")?;
        for id in ids {
            out.extend(stmt.query_map([id], Self::request_row)?.collect::<rusqlite::Result<Vec<_>>>()?);
        }
        Ok(out)
    }

    /// Requests sent to brokers in `sources`, newest first.
    pub fn requests_for_sources(&self, sources: &[&str]) -> Result<Vec<Request>> {
        let mut out = Vec::new();
        let mut stmt = self.conn.prepare(
            "SELECT r.id, r.finding_id, r.to_addr, r.message_id, r.sent_at, r.attempt, r.trace_id
             FROM requests r JOIN findings f ON f.id = r.finding_id WHERE f.source_id = ?1",
        )?;
        for s in sources {
            out.extend(stmt.query_map([s], Self::request_row)?.collect::<rusqlite::Result<Vec<_>>>()?);
        }
        out.sort_by_key(|r| std::cmp::Reverse(r.sent_at));
        Ok(out)
    }

    pub fn requests(&self, finding: i64) -> Result<Vec<Request>> {
        let mut stmt = self.conn.prepare("SELECT id, finding_id, to_addr, message_id, sent_at, attempt, trace_id FROM requests WHERE finding_id = ?1 ORDER BY id DESC")?;
        Ok(stmt.query_map([finding], Self::request_row)?.collect::<rusqlite::Result<_>>()?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_mail(&self, uid: u32, from: &str, subject: &str, source: Option<&str>, finding: Option<i64>, matched_by: &str, dkim: &[String]) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO mail (at, uid, from_addr, subject, source_id, finding_id, matched_by, dkim_domains, trace_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![ts(Utc::now()), uid, from, subject, source, finding, matched_by, dkim.join(","), current_trace_id()],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn add_link(&self, mail: i64, finding: Option<i64>, url: &str, decision: &str, reason: &str, http_status: Option<u16>) -> Result<()> {
        self.conn.execute(
            "INSERT INTO links (mail_id, finding_id, url, decision, reason, http_status, at, trace_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![mail, finding, url, decision, reason, http_status, ts(Utc::now()), current_trace_id()],
        )?;
        Ok(())
    }

    pub fn links(&self, finding: i64) -> Result<Vec<LinkRow>> {
        let mut stmt = self.conn.prepare("SELECT at, url, decision, reason, http_status FROM links WHERE finding_id = ?1 AND decision != 'ignored' ORDER BY id DESC")?;
        let rows = stmt.query_map([finding], |r| {
            Ok(LinkRow { at: parse_ts(&r.get::<_, String>(0)?), url: r.get(1)?, decision: r.get(2)?, reason: r.get(3)?, http_status: r.get(4)? })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Last UID seen in `mailbox`, reset to 0 when the server's UIDVALIDITY changes.
    pub fn imap_last_uid(&self, mailbox: &str, uidvalidity: u32) -> Result<u32> {
        let row: Option<(u32, u32)> = self
            .conn
            .query_row("SELECT uidvalidity, last_uid FROM imap_state WHERE mailbox = ?1", [mailbox], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        Ok(match row {
            Some((v, uid)) if v == uidvalidity => uid,
            Some((v, _)) => {
                tracing::warn!(mailbox, old = v, new = uidvalidity, "UIDVALIDITY changed; reading the mailbox from the start");
                0
            }
            None => 0,
        })
    }

    pub fn set_imap_last_uid(&self, mailbox: &str, uidvalidity: u32, uid: u32) -> Result<()> {
        self.conn.execute(
            "INSERT INTO imap_state (mailbox, uidvalidity, last_uid) VALUES (?1, ?2, ?3)
             ON CONFLICT(mailbox) DO UPDATE SET uidvalidity = excluded.uidvalidity, last_uid = excluded.last_uid",
            params![mailbox, uidvalidity, uid],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_transition_and_events() {
        let db = Db::memory("scan");
        let m = Match { name: true, fields: vec!["city".into()], ..Default::default() };
        let id = db
            .insert(&NewFinding {
                profile_id: "me",
                source_id: "spokeo",
                kind: Kind::Listing,
                via: Via::Direct,
                url: "https://www.spokeo.com/x/p1",
                title: "t",
                snippet: "s",
                matched: &m,
                status: Status::Review,
            })
            .unwrap();
        db.transition(id, Status::Removed, None, "absent from results").unwrap();
        let f = db.get(id).unwrap().unwrap();
        assert_eq!(f.status, Status::Removed);
        assert!(f.removed_at.is_some());
        assert_eq!(f.matched, m);
        let ev = db.events(id).unwrap();
        assert_eq!(ev.len(), 2);
        assert!(ev[0].detail.starts_with("review → removed"));
        db.transition(id, Status::FormTask, None, "relisted").unwrap();
        assert!(db.get(id).unwrap().unwrap().removed_at.is_none(), "leaving removed clears removed_at");
    }

    #[test]
    fn scan_requests_are_claimed_once() {
        let db = Db::memory("tui");
        db.request_scan().unwrap();
        db.request_scan().unwrap();
        assert_eq!(db.claim_scan_request().unwrap().as_deref(), Some("untraced"));
        assert_eq!(db.claim_scan_request().unwrap(), None, "both requests are covered by one scan");
    }
}
