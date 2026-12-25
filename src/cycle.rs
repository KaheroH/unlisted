//! One scan cycle, run by the systemd timer (`unlisted scan`):
//!
//! 1. general web queries (Brave), split into hits on catalog brokers and everything else;
//! 2. each broker: its own search page, or a `site:` lookup when that is blocked or absent;
//! 3. reconcile results with stored findings: new, seen again, absent, relisted, due;
//! 4. breach exposure (HIBP);
//! 5. send queued removal requests;
//! 6. read replies and apply the link policy.
//!
//! Listing lifecycle:
//! - found → `queued` (email opt-out) or `form_task` (web form) when the match has at least
//!   `auto_min_fields` corroborating fields, else `review`. Web hits always start in `review`.
//! - `queued` → `requested` once mailed. 30 days on, still listed → follow-up (`followed_up`);
//!   30 more days, still listed → `unresolved`.
//! - `form_task` → `form_done` when you mark it in the TUI. 30 days on, still listed →
//!   `form_task` again; after the second round, `unresolved`.
//! - absent from two consecutive scans that could have seen it → `removed`.
//!   Seen again after that → back to the start, with `relisted` counted.
//! - A broker that is blocked and has no index results gets a `check_manually` task.

use std::{collections::HashMap, time::Duration};

use chrono::{Duration as Days, Utc};
use color_eyre::eyre::Result;

use crate::{
    catalog::{Broker, Catalog, Method},
    config::Config,
    db::{Db, Finding, NewFinding},
    discover::{Candidate, broker, hibp, search::Brave},
    http::{Http, host_of},
    mail::{imap, links, smtp},
    matcher::Match,
    model::{Kind, Status, Via},
    profile::{Profile, ProfileFile},
    telemetry::current_trace_id,
};

/// Absent from this many consecutive scans before a listing counts as removed.
const MISSES_FOR_REMOVAL: i64 = 2;
/// Requests (initial plus follow-ups) before a still-listed finding is `unresolved`.
const MAX_ATTEMPTS: i64 = 2;

pub struct Ctx {
    pub cfg: Config,
    pub catalog: Catalog,
    pub file: ProfileFile,
    pub db: Db,
    pub http: Http,
    /// Discover and reconcile, but send no mail and follow no links.
    pub dry_run: bool,
}

#[derive(Debug, Default)]
pub struct Summary {
    pub sources_ok: usize,
    pub blocked: usize,
    pub errors: usize,
    pub new_findings: usize,
    pub removed: usize,
    pub relisted: usize,
    pub requests_sent: usize,
    pub links_followed: usize,
    pub links_manual: usize,
    pub mail_read: usize,
    pub search_queries: usize,
    pub breaches: usize,
}

impl std::fmt::Display for Summary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} ok, {} blocked, {} errors; {} new, {} removed, {} relisted; {} requests sent; mail {} read, {} links followed, {} manual; {} search queries; {} breaches",
            self.sources_ok,
            self.blocked,
            self.errors,
            self.new_findings,
            self.removed,
            self.relisted,
            self.requests_sent,
            self.mail_read,
            self.links_followed,
            self.links_manual,
            self.search_queries,
            self.breaches
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Email,
    Form,
    Manual,
}

impl Ctx {
    fn mail_ready(&self) -> bool {
        self.cfg.mail.enabled && self.file.secrets.smtp_password.is_some() && !self.cfg.mail.address.is_empty()
    }

    /// How a listing on `b` gets removed, given the catalog and whether mail is set up.
    pub fn channel(&self, b: &Broker) -> Channel {
        let owner = self.catalog.optout_owner(b);
        match owner.optout.method {
            Method::Email if self.mail_ready() && owner.optout.email.is_some() => Channel::Email,
            Method::Email | Method::Form if owner.optout.url.is_some() => Channel::Form,
            _ => Channel::Manual,
        }
    }

    fn initial_status(&self, b: Option<&Broker>, kind: Kind, m: &Match) -> Status {
        let Some(b) = b else { return Status::Review };
        if kind == Kind::Web || m.corroborating() < self.cfg.scan.auto_min_fields {
            return Status::Review;
        }
        match self.channel(b) {
            Channel::Email => Status::Queued,
            Channel::Form | Channel::Manual => Status::FormTask,
        }
    }

    fn followup_at(&self) -> chrono::DateTime<Utc> {
        Utc::now() + Days::days(self.cfg.scan.followup_after_days)
    }
}

#[tracing::instrument(name = "cycle", skip_all, err, fields(trace_id = %current_trace_id(), dry_run = ctx.dry_run, profiles = ctx.file.profiles.len()))]
pub async fn run(ctx: &Ctx) -> Result<Summary> {
    ctx.db.sync_sources(&ctx.catalog)?;
    let scan_id = ctx.db.begin_scan()?;
    let mut s = Summary::default();
    let res = run_inner(ctx, &mut s).await;
    ctx.db.finish_scan(scan_id, res.is_ok(), &s.to_string())?;
    match &res {
        Ok(()) => tracing::info!(summary = %s, "cycle finished"),
        Err(e) => tracing::error!(error = ?e, summary = %s, "cycle failed"),
    }
    res.map(|_| s)
}

/// The hourly part: send whatever is queued and read replies, so confirmation links (which
/// some brokers expire within days) don't wait for the weekly scan.
#[tracing::instrument(name = "mail_cycle", skip_all, err, fields(trace_id = %current_trace_id(), dry_run = ctx.dry_run))]
pub async fn run_mail(ctx: &Ctx) -> Result<Summary> {
    let mut s = Summary::default();
    if !ctx.mail_ready() {
        tracing::info!(mail_enabled = ctx.cfg.mail.enabled, "mail not set up; nothing to do");
        return Ok(s);
    }
    for p in &ctx.file.profiles {
        send_queued(ctx, &mut s, p).await?;
    }
    if !ctx.cfg.mail.imap_host.is_empty() {
        read_replies(ctx, &mut s).await?;
    }
    tracing::info!(summary = %s, "mail cycle finished");
    Ok(s)
}

async fn run_inner(ctx: &Ctx, s: &mut Summary) -> Result<()> {
    let brave = match (&ctx.file.secrets.brave_api_key, ctx.cfg.search.enabled) {
        (Some(k), true) => Some(Brave::new(ctx.http.clone(), k.clone(), ctx.cfg.search.count, ctx.cfg.search.max_queries_per_scan, ctx.cfg.search.delay_ms)),
        (None, true) => {
            tracing::warn!("search is enabled but brave_api_key is missing; index lookups and web queries skipped");
            None
        }
        _ => {
            tracing::info!("search disabled in config; blocked brokers become manual checks");
            None
        }
    };
    let delay = Duration::from_secs(ctx.cfg.scan.broker_delay_secs);

    for p in &ctx.file.profiles {
        // 1. General web queries. Hits on catalog domains go to that broker as index results.
        let mut extra: HashMap<String, Vec<Candidate>> = HashMap::new();
        if let Some(br) = &brave {
            match br.web(p, ctx.cfg.scan.max_addresses).await {
                Ok(cands) => {
                    let mut web = Vec::new();
                    for mut c in cands {
                        match ctx.catalog.by_host(&host_of(&c.url)) {
                            Some(b) => {
                                c.via = Via::Index;
                                extra.entry(b.id.clone()).or_default().push(c);
                            }
                            None => web.push(c),
                        }
                    }
                    tracing::info!(web = web.len(), on_brokers = extra.values().map(Vec::len).sum::<usize>(), "web hits split by catalog domain");
                    reconcile(ctx, s, p, None, "web", &web, |via| via == Via::Web)?;
                    ctx.db.set_source_status("web", "ok", &format!("{} results name you", web.len()))?;
                }
                Err(e) => {
                    s.errors += 1;
                    tracing::warn!(error = %e, "web queries failed");
                    ctx.db.set_source_status("web", "error", &e.to_string())?;
                }
            }
        }

        // 2–3. Brokers.
        for (i, b) in ctx.catalog.brokers.iter().enumerate() {
            if b.preemptive {
                ensure_preemptive(ctx, s, p, b)?;
                continue;
            }
            if i > 0 && b.search.is_some() {
                tokio::time::sleep(delay).await;
            }
            if let Err(e) = scan_broker(ctx, s, p, b, brave.as_ref(), extra.remove(&b.id).unwrap_or_default()).await {
                s.errors += 1;
                tracing::warn!(broker = %b.id, error = ?e, "broker scan failed; continuing with the next broker");
                ctx.db.set_source_status(&b.id, "error", &format!("{e:#}"))?;
            }
        }

        // 4. Breaches.
        match (&ctx.file.secrets.hibp_api_key, ctx.cfg.hibp.enabled) {
            (Some(key), true) => match hibp::check(&ctx.http, key, p, ctx.cfg.hibp.delay_ms).await {
                Ok(list) => {
                    for (idx, br) in &list {
                        let url = format!("hibp:{}", br.name);
                        if ctx.db.find(&p.id, "hibp", &url)?.is_none() {
                            let m = Match { name: false, fields: vec!["email".into()], ..Default::default() };
                            let snippet = format!(
                                "Breach date {} · {} · email #{} in your profile{} · source: haveibeenpwned.com",
                                br.breach_date,
                                br.data_classes.join(", "),
                                idx + 1,
                                if br.is_verified { "" } else { " · unverified breach" }
                            );
                            let title = if br.domain.is_empty() { br.title.clone() } else { format!("{} ({})", br.title, br.domain) };
                            ctx.db.insert(&NewFinding {
                                profile_id: &p.id,
                                source_id: "hibp",
                                kind: Kind::Breach,
                                via: Via::Hibp,
                                url: &url,
                                title: &title,
                                snippet: &snippet,
                                matched: &m,
                                status: Status::Exposed,
                            })?;
                            s.new_findings += 1;
                        }
                    }
                    s.breaches += list.len();
                    ctx.db.set_source_status("hibp", "ok", &format!("{} breaches across {} addresses", list.len(), p.emails.len()))?;
                }
                Err(e) => {
                    s.errors += 1;
                    tracing::warn!(error = %e, "breach check failed");
                    ctx.db.set_source_status("hibp", "error", &e.to_string())?;
                }
            },
            (None, true) => ctx.db.set_source_status("hibp", "skipped", "hibp_api_key missing")?,
            _ => ctx.db.set_source_status("hibp", "skipped", "disabled in config")?,
        }

        // 5. Requests.
        send_queued(ctx, s, p).await?;
    }
    s.search_queries = brave.as_ref().map(Brave::used).unwrap_or(0);

    // 6. Replies.
    if ctx.mail_ready() && !ctx.cfg.mail.imap_host.is_empty() {
        if let Err(e) = read_replies(ctx, s).await {
            s.errors += 1;
            tracing::warn!(error = ?e, "reading replies failed; the next scan retries from the last processed UID");
        }
    } else {
        tracing::info!(mail_enabled = ctx.cfg.mail.enabled, "mail not set up; replies not read");
    }
    Ok(())
}

#[tracing::instrument(skip_all, err, fields(broker = %b.id, profile = %p.id, extra = extra.len()))]
async fn scan_broker(ctx: &Ctx, s: &mut Summary, p: &Profile, b: &Broker, brave: Option<&Brave>, extra: Vec<Candidate>) -> Result<()> {
    let mut cands: Vec<Candidate> = Vec::new();
    let mut direct_ok = false;
    let mut index_ok = false;
    let (mut status, mut detail) = match broker::scan(&ctx.http, b, p, ctx.cfg.scan.max_addresses, Duration::from_secs(ctx.cfg.scan.broker_delay_secs)).await {
        Ok(broker::Direct::Results { candidates, cards }) => {
            direct_ok = true;
            let d = format!("direct: {cards} result cards, {} name you", candidates.len());
            cands.extend(candidates);
            ("ok", d)
        }
        Ok(broker::Direct::Blocked { status }) => {
            s.blocked += 1;
            ("blocked", format!("direct: HTTP {status} bot challenge"))
        }
        Ok(broker::Direct::Unparsed { status }) => ("unparsed", format!("direct: HTTP {status}, reachable, but the catalog has no card selector")),
        Ok(broker::Direct::NoTemplate) => ("manual", "no direct search".to_string()),
        Err(e) => {
            s.errors += 1;
            ("error", format!("direct: {e:#}"))
        }
    };
    if !direct_ok && b.index_search {
        match brave {
            Some(br) => match br.site(&b.domain, p).await {
                Ok(c) => {
                    index_ok = true;
                    detail.push_str(&format!("; index: {} results name you", c.len()));
                    cands.extend(c);
                }
                Err(e) => detail.push_str(&format!("; index error: {e:#}")),
            },
            None => detail.push_str("; index: search not set up"),
        }
    }
    for c in extra {
        if !cands.iter().any(|x| x.url == c.url) {
            cands.push(c);
        }
    }
    if direct_ok || index_ok {
        s.sources_ok += 1;
    }
    if index_ok && !direct_ok {
        status = "index";
    }
    tracing::info!(status, direct_ok, index_ok, candidates = cands.len(), "broker checked");
    ctx.db.set_source_status(&b.id, status, &detail)?;

    reconcile(ctx, s, p, Some(b), &b.id, &cands, |via| match via {
        Via::Direct => direct_ok,
        Via::Index => index_ok,
        _ => false,
    })?;

    // A manual check stands in for scanning when neither route worked.
    let check = ctx.db.findings_for(&p.id, &b.id)?.into_iter().find(|f| f.kind == Kind::Check);
    let scanned = direct_ok || index_ok;
    match (check, scanned) {
        (None, false) => {
            let url = p.search_addresses(1).first().and_then(|a| b.search_url(p, a)).unwrap_or_else(|| format!("https://{}", b.domain));
            ctx.db.insert(&NewFinding {
                profile_id: &p.id,
                source_id: &b.id,
                kind: Kind::Check,
                via: Via::Catalog,
                url: &url,
                title: &format!("Check {} by hand", b.name),
                snippet: &detail,
                matched: &Match::default(),
                status: Status::CheckManually,
            })?;
        }
        (Some(f), false) if f.status == Status::Checked => {
            let age = (Utc::now() - f.status_at).num_days();
            if age >= ctx.cfg.scan.recheck_after_days {
                ctx.db.transition(f.id, Status::CheckManually, None, &format!("{age} days since you checked; still not scannable ({detail})"))?;
            }
        }
        (Some(f), true) if f.status == Status::CheckManually => {
            ctx.db.transition(f.id, Status::Checked, None, &format!("scanned automatically this cycle ({detail})"))?;
        }
        _ => {}
    }
    Ok(())
}

/// Merge one source's candidates into the store. `judges(via)` says whether this scan could
/// have seen a listing first found that way, so absence only counts when it could.
fn reconcile(ctx: &Ctx, s: &mut Summary, p: &Profile, b: Option<&Broker>, source: &str, cands: &[Candidate], judges: impl Fn(Via) -> bool) -> Result<()> {
    let kind = if b.is_some() { Kind::Listing } else { Kind::Web };
    for c in cands {
        match ctx.db.find(&p.id, source, &c.url)? {
            Some(f) => {
                ctx.db.touch(f.id, &c.title, &c.snippet, &c.matched)?;
                if f.status == Status::Removed {
                    s.relisted += 1;
                    ctx.db.bump_relisted(f.id)?;
                    let to = ctx.initial_status(b, kind, &c.matched);
                    let gone = f.removed_at.map(|r| (Utc::now() - r).num_days()).unwrap_or(0);
                    ctx.db.transition(f.id, to, None, &format!("listed again {gone} days after removal (via {})", c.via))?;
                } else {
                    due(ctx, b, &f)?;
                }
            }
            None => {
                let status = ctx.initial_status(b, kind, &c.matched);
                ctx.db.insert(&NewFinding {
                    profile_id: &p.id,
                    source_id: source,
                    kind,
                    via: c.via,
                    url: &c.url,
                    title: &c.title,
                    snippet: &c.snippet,
                    matched: &c.matched,
                    status,
                })?;
                s.new_findings += 1;
                tracing::info!(
                    source,
                    via = %c.via,
                    fields = ?c.matched.fields,
                    status = %status,
                    "new finding; status chosen because it has {} corroborating fields against a threshold of {}",
                    c.matched.corroborating(),
                    ctx.cfg.scan.auto_min_fields
                );
            }
        }
    }
    for f in ctx.db.findings_for(&p.id, source)? {
        if f.kind != kind || !f.status.active() || cands.iter().any(|c| c.url == f.url) {
            continue;
        }
        if !judges(f.via) {
            tracing::debug!(finding = f.id, via = %f.via, "absent, but this scan couldn't have seen it; not counted");
            continue;
        }
        let misses = ctx.db.miss(f.id)?;
        if misses >= MISSES_FOR_REMOVAL {
            s.removed += 1;
            ctx.db.transition(f.id, Status::Removed, None, &format!("absent from {misses} consecutive scans (via {})", f.via))?;
        } else {
            ctx.db.event(Some(f.id), None, "absent", &format!("absent from this scan ({misses}/{MISSES_FOR_REMOVAL} before it counts as removed)"))?;
        }
    }
    Ok(())
}

/// A finding still listed: is a follow-up due?
fn due(ctx: &Ctx, b: Option<&Broker>, f: &Finding) -> Result<()> {
    let Some(next) = f.next_action_at else { return Ok(()) };
    if next > Utc::now() {
        return Ok(());
    }
    let days = ctx.cfg.scan.followup_after_days;
    match f.status {
        Status::Requested if f.attempts < MAX_ATTEMPTS && b.map(|b| ctx.channel(b)) == Some(Channel::Email) => {
            ctx.db.transition(f.id, Status::Queued, None, &format!("still listed {days} days after the request; follow-up queued"))?;
        }
        Status::Requested | Status::FollowedUp => {
            ctx.db.transition(f.id, Status::Unresolved, None, &format!("still listed {days} days after attempt {}", f.attempts))?;
        }
        Status::FormDone if f.attempts < MAX_ATTEMPTS => {
            ctx.db.transition(f.id, Status::FormTask, None, &format!("still listed {days} days after the form was sent; submit it again"))?;
        }
        Status::FormDone => {
            ctx.db.transition(f.id, Status::Unresolved, None, &format!("still listed after {} form submissions", f.attempts))?;
        }
        _ => {}
    }
    Ok(())
}

fn ensure_preemptive(ctx: &Ctx, s: &mut Summary, p: &Profile, b: &Broker) -> Result<()> {
    if ctx.db.findings_for(&p.id, &b.id)?.iter().any(|f| f.kind == Kind::Preemptive) {
        return Ok(());
    }
    let url = b.optout.url.clone().unwrap_or_else(|| format!("https://{}", b.domain));
    ctx.db.insert(&NewFinding {
        profile_id: &p.id,
        source_id: &b.id,
        kind: Kind::Preemptive,
        via: Via::Catalog,
        url: &url,
        title: &format!("Opt out of {} (no public search)", b.name),
        snippet: b.optout.note.as_deref().unwrap_or(""),
        matched: &Match::default(),
        status: Status::FormTask,
    })?;
    s.new_findings += 1;
    ctx.db.set_source_status(&b.id, "preemptive", "one-time opt-out task")?;
    Ok(())
}

/// Mail every queued finding, one message per opt-out owner.
#[tracing::instrument(skip_all, err, fields(profile = %p.id))]
async fn send_queued(ctx: &Ctx, s: &mut Summary, p: &Profile) -> Result<()> {
    let queued = ctx.db.with_status(&p.id, Status::Queued)?;
    if queued.is_empty() {
        return Ok(());
    }
    let mut groups: HashMap<String, Vec<Finding>> = HashMap::new();
    for f in queued {
        let owner = ctx.catalog.get(&f.source_id).map(|b| ctx.catalog.optout_owner(b).id.clone()).unwrap_or(f.source_id.clone());
        groups.entry(owner).or_default().push(f);
    }
    for (owner_id, fs) in groups {
        let Some(owner) = ctx.catalog.get(&owner_id) else {
            tracing::warn!(source = %owner_id, "queued findings for a source not in the catalog; moving them to manual");
            for f in &fs {
                ctx.db.transition(f.id, Status::FormTask, None, "source is not in the catalog any more")?;
            }
            continue;
        };
        if ctx.channel(owner) != Channel::Email {
            for f in &fs {
                ctx.db.transition(f.id, Status::FormTask, None, "mail isn't set up or the broker has no opt-out address; use the form")?;
            }
            continue;
        }
        let attempt = fs.iter().map(|f| f.attempts).max().unwrap_or(0) + 1;
        let first = ctx.db.requests_for_sources(&fs.iter().map(|f| f.source_id.as_str()).collect::<Vec<_>>())?.last().map(|r| r.sent_at);
        let refs: Vec<&Finding> = fs.iter().collect();
        let out = smtp::compose(&ctx.cfg.mail, owner, p, &refs, attempt, first)?;
        if ctx.dry_run {
            tracing::info!(broker = %owner.id, to = %out.to, listings = fs.len(), attempt, "dry run: would send this request");
            continue;
        }
        let password = ctx.file.secrets.smtp_password.as_deref().unwrap_or_default();
        match smtp::send(&ctx.cfg.mail, password, p, &owner.id, &out).await {
            Ok(()) => {
                s.requests_sent += 1;
                let to = if attempt >= MAX_ATTEMPTS { Status::FollowedUp } else { Status::Requested };
                for f in &fs {
                    ctx.db.bump_attempts(f.id)?;
                    ctx.db.add_request(f.id, &out.to, &out.message_id, attempt)?;
                    ctx.db.transition(f.id, to, Some(ctx.followup_at()), &format!("request {attempt} emailed to {}", out.to))?;
                }
            }
            Err(e) => {
                s.errors += 1;
                tracing::warn!(broker = %owner.id, error = ?e, "send failed; findings stay queued for the next scan");
                for f in &fs {
                    ctx.db.event(Some(f.id), None, "send_failed", &format!("{e:#}"))?;
                }
            }
        }
    }
    Ok(())
}

#[tracing::instrument(skip_all, err)]
async fn read_replies(ctx: &Ctx, s: &mut Summary) -> Result<()> {
    let password = ctx.file.secrets.smtp_password.as_deref().unwrap_or_default();
    let (validity, msgs) = imap::fetch_new(&ctx.cfg.mail, password, &ctx.db).await?;
    for m in msgs {
        s.mail_read += 1;
        handle_reply(ctx, s, m.uid, &m.raw).await?;
        ctx.db.set_imap_last_uid(&ctx.cfg.mail.imap_mailbox, validity, m.uid)?;
    }
    Ok(())
}

#[tracing::instrument(skip_all, err, fields(uid))]
async fn handle_reply(ctx: &Ctx, s: &mut Summary, uid: u32, raw: &[u8]) -> Result<()> {
    let Some(reply) = links::parse(raw) else {
        tracing::warn!(uid, bytes = raw.len(), "message didn't parse; skipped");
        return Ok(());
    };
    // Match by thread first, then by sender domain to the newest active finding of that broker
    // (which covers confirmation mail for forms you submitted with the alias address).
    let by_thread = ctx.db.requests_by_message_ids(&reply.thread_ids)?;
    let (finding, matched_by): (Option<Finding>, &str) = if let Some(r) = by_thread.first() {
        (ctx.db.get(r.finding_id)?, "thread")
    } else if let Some(b) = ctx.catalog.brokers.iter().find(|b| b.mail_domains().iter().any(|d| crate::catalog::host_matches(&reply.from_domain, d))) {
        let owner = ctx.catalog.optout_owner(b);
        let f = ctx
            .db
            .findings(None)?
            .into_iter()
            .filter(|f| ctx.catalog.get(&f.source_id).map(|x| ctx.catalog.optout_owner(x).id == owner.id).unwrap_or(false))
            .filter(|f| matches!(f.status, Status::Requested | Status::FollowedUp | Status::FormDone | Status::FormTask | Status::ConfirmLink))
            .max_by_key(|f| f.status_at);
        (f, "domain")
    } else {
        (None, "none")
    };
    let broker = finding.as_ref().and_then(|f| ctx.catalog.get(&f.source_id)).map(|b| ctx.catalog.optout_owner(b));
    let domains: Vec<&str> = broker.map(|b| b.mail_domains()).unwrap_or_default();
    tracing::info!(
        uid,
        from_domain = %reply.from_domain,
        matched_by,
        finding = ?finding.as_ref().map(|f| f.id),
        broker = ?broker.map(|b| &b.id),
        dkim_pass = ?reply.dkim_pass,
        links = reply.links.len(),
        "reply matched"
    );
    let mail_id = ctx.db.add_mail(uid, &reply.from_addr, &reply.subject, broker.map(|b| b.id.as_str()), finding.as_ref().map(|f| f.id), matched_by, &reply.dkim_pass)?;
    if let Some(f) = &finding {
        ctx.db.event(Some(f.id), None, "mail", &format!("reply from {} ({matched_by}): {}", reply.from_addr, reply.subject))?;
    }

    let mut manual = 0;
    for link in &reply.links {
        let d = links::decide(link, &reply, &domains);
        let host = host_of(&link.url);
        let fid = finding.as_ref().map(|f| f.id);
        match &d {
            links::Decision::Follow if ctx.cfg.mail.follow_links && !ctx.dry_run => {
                let res = ctx.http.client.get(&link.url).send().await;
                let status = res.as_ref().ok().map(|r| r.status().as_u16());
                let has_form = match res {
                    Ok(r) => r.text().await.map(|t| t.to_lowercase().contains("<form")).unwrap_or(false),
                    Err(e) => {
                        tracing::warn!(host = %host, error = %e, "following confirmation link failed");
                        false
                    }
                };
                tracing::info!(host = %host, status = ?status, has_form, "confirmation link followed: {}", d.reason());
                ctx.db.add_link(mail_id, fid, &link.url, d.as_str(), d.reason(), status)?;
                s.links_followed += 1;
                if let Some(f) = &finding {
                    let note = format!("confirmation link on {host} followed: HTTP {}{}", status.map(|x| x.to_string()).unwrap_or("error".into()), if has_form { "; the page has a form, it may need a click" } else { "" });
                    ctx.db.event(Some(f.id), None, "link", &note)?;
                    if f.status == Status::ConfirmLink && status.is_some_and(|x| x < 400) && !has_form {
                        ctx.db.transition(f.id, Status::Requested, Some(ctx.followup_at()), "confirmation link followed")?;
                    }
                }
            }
            links::Decision::Follow => {
                tracing::info!(host = %host, follow_links = ctx.cfg.mail.follow_links, dry_run = ctx.dry_run, "link passes the policy but following is off; recorded as manual");
                ctx.db.add_link(mail_id, fid, &link.url, "manual", "passes policy; following disabled or dry run", None)?;
                manual += 1;
            }
            links::Decision::Manual(why) => {
                tracing::info!(host = %host, why, "link needs you");
                ctx.db.add_link(mail_id, fid, &link.url, d.as_str(), why, None)?;
                manual += 1;
            }
            links::Decision::Ignore(why) => {
                tracing::trace!(host = %host, why, "link ignored");
                ctx.db.add_link(mail_id, fid, &link.url, d.as_str(), why, None)?;
            }
        }
    }
    s.links_manual += manual;
    if manual > 0
        && let Some(f) = &finding
            && matches!(f.status, Status::Requested | Status::FollowedUp | Status::FormDone) {
                ctx.db.transition(f.id, Status::ConfirmLink, f.next_action_at, &format!("{manual} link(s) in a reply need you"))?;
            }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::test_profile;

    fn ctx(mail: bool) -> Ctx {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut cfg = Config::default();
        cfg.mail.enabled = mail;
        cfg.mail.address = "optout@alias.example".into();
        let file = ProfileFile {
            profiles: vec![test_profile()],
            secrets: crate::profile::Secrets { smtp_password: mail.then(|| "x".into()), ..Default::default() },
        };
        let catalog = Catalog::load(None).unwrap();
        let db = Db::memory("scan");
        db.sync_sources(&catalog).unwrap();
        Ctx { http: Http::new(&cfg).unwrap(), cfg, catalog, file, db, dry_run: true }
    }

    fn cand(url: &str, fields: &[&str], via: Via) -> Candidate {
        Candidate { url: url.into(), title: "t".into(), snippet: "s".into(), via, matched: Match { name: true, fields: fields.iter().map(|s| s.to_string()).collect(), scoped: vec![] } }
    }

    #[test]
    fn statuses_from_threshold_and_channel() {
        let c = ctx(true);
        let p = test_profile();
        let mut s = Summary::default();
        let spokeo = c.catalog.get("spokeo").unwrap();
        let tf = c.catalog.get("truthfinder").unwrap();
        reconcile(&c, &mut s, &p, Some(spokeo), "spokeo", &[cand("https://spokeo.com/a", &["city", "age"], Via::Direct), cand("https://spokeo.com/b", &["city"], Via::Direct)], |_| true).unwrap();
        reconcile(&c, &mut s, &p, Some(tf), "truthfinder", &[cand("https://truthfinder.com/a", &["city", "relative"], Via::Index)], |_| true).unwrap();
        let get = |src: &str, url: &str| c.db.find("me", src, url).unwrap().unwrap().status;
        assert_eq!(get("spokeo", "https://spokeo.com/a"), Status::FormTask, "strong match, form broker");
        assert_eq!(get("spokeo", "https://spokeo.com/b"), Status::Review, "one field is under the threshold");
        assert_eq!(get("truthfinder", "https://truthfinder.com/a"), Status::Queued, "via Intelius, which takes email");
        assert_eq!(s.new_findings, 3);

        let c2 = ctx(false);
        assert_eq!(c2.channel(tf), Channel::Form, "without mail, the Intelius form URL is the fallback");
    }

    #[test]
    fn removal_needs_two_misses_and_relisting_restarts() {
        let c = ctx(true);
        let p = test_profile();
        let mut s = Summary::default();
        let b = c.catalog.get("spokeo").unwrap();
        let a = cand("https://spokeo.com/a", &["city", "age"], Via::Direct);
        reconcile(&c, &mut s, &p, Some(b), "spokeo", std::slice::from_ref(&a), |_| true).unwrap();
        // Blocked scan: absence doesn't count.
        reconcile(&c, &mut s, &p, Some(b), "spokeo", &[], |_| false).unwrap();
        assert_eq!(c.db.find("me", "spokeo", &a.url).unwrap().unwrap().misses, 0);
        reconcile(&c, &mut s, &p, Some(b), "spokeo", &[], |_| true).unwrap();
        assert_eq!(c.db.find("me", "spokeo", &a.url).unwrap().unwrap().status, Status::FormTask, "one miss");
        reconcile(&c, &mut s, &p, Some(b), "spokeo", &[], |_| true).unwrap();
        assert_eq!(c.db.find("me", "spokeo", &a.url).unwrap().unwrap().status, Status::Removed);
        reconcile(&c, &mut s, &p, Some(b), "spokeo", std::slice::from_ref(&a), |_| true).unwrap();
        let f = c.db.find("me", "spokeo", &a.url).unwrap().unwrap();
        assert_eq!((f.status, f.relisted), (Status::FormTask, 1));
    }

    #[test]
    fn follow_ups_at_thirty_days() {
        let c = ctx(true);
        let p = test_profile();
        let mut s = Summary::default();
        let b = c.catalog.get("intelius").unwrap();
        let a = cand("https://intelius.com/a", &["city", "age"], Via::Index);
        reconcile(&c, &mut s, &p, Some(b), "intelius", std::slice::from_ref(&a), |_| true).unwrap();
        let id = c.db.find("me", "intelius", &a.url).unwrap().unwrap().id;
        // Pretend request 1 went out 31 days ago.
        c.db.bump_attempts(id).unwrap();
        c.db.transition(id, Status::Requested, Some(Utc::now() - Days::days(1)), "test").unwrap();
        reconcile(&c, &mut s, &p, Some(b), "intelius", std::slice::from_ref(&a), |_| true).unwrap();
        assert_eq!(c.db.get(id).unwrap().unwrap().status, Status::Queued, "follow-up queued");
        c.db.bump_attempts(id).unwrap();
        c.db.transition(id, Status::FollowedUp, Some(Utc::now() - Days::days(1)), "test").unwrap();
        reconcile(&c, &mut s, &p, Some(b), "intelius", &[a], |_| true).unwrap();
        assert_eq!(c.db.get(id).unwrap().unwrap().status, Status::Unresolved);
    }
}
