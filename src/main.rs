//! unlisted: finds where your personal information is listed online, asks the sites to remove
//! it, and tracks the results in a TUI.

mod catalog;
mod config;
mod cycle;
mod db;
mod discover;
mod http;
mod mail;
mod matcher;
mod model;
mod profile;
mod telemetry;
mod tui;

use std::time::Duration;

use color_eyre::eyre::{Context as _, Result, bail};
use crossterm::event::{Event, EventStream, KeyCode, KeyEventKind};
use futures::StreamExt;

use crate::{
    catalog::Catalog,
    config::Config,
    cycle::Ctx,
    db::Db,
    http::Http,
    profile::ProfileFile,
    telemetry::{new_trace_id, with_trace},
};

const USAGE: &str = "usage:
  unlisted [tui]                 the TUI (F for its data flow view)
  unlisted scan [--dry-run] [--flow] [--outcome]
                                 one scan cycle; --dry-run sends no mail and follows no links;
                                 --flow shows the data flow view while it runs; --outcome prints
                                 a tend outcome (JSON, with a follow-up per finding that needs
                                 you) instead of the summary
  unlisted mail [--dry-run] [--outcome]
                                 send queued requests and read replies only (the hourly timer)
  unlisted catalog               the broker catalog as a table
  unlisted check [--mail]        load config, profile file and catalog; --mail also logs in to
                                 the SMTP and IMAP servers";

enum Cmd {
    Tui,
    Scan { dry_run: bool, flow: bool, outcome: bool },
    Mail { dry_run: bool, outcome: bool },
    Catalog,
    Check { mail: bool },
}

fn parse_cli() -> std::result::Result<Cmd, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |f: &str| args.iter().any(|a| a == f);
    let cmd = match args.first().map(String::as_str) {
        None | Some("tui") => Cmd::Tui,
        Some("scan") => Cmd::Scan { dry_run: flag("--dry-run"), flow: flag("--flow"), outcome: flag("--outcome") },
        Some("mail") => Cmd::Mail { dry_run: flag("--dry-run"), outcome: flag("--outcome") },
        Some("catalog") => Cmd::Catalog,
        Some("check") => Cmd::Check { mail: flag("--mail") },
        Some("-h" | "--help") => return Err(USAGE.into()),
        Some(o) => return Err(format!("unknown command {o:?}\n{USAGE}")),
    };
    let known = ["tui", "scan", "mail", "catalog", "check", "--dry-run", "--flow", "--mail", "--outcome"];
    if let Some(bad) = args.iter().find(|a| !known.contains(&a.as_str())) {
        return Err(format!("unknown argument {bad:?}\n{USAGE}"));
    }
    Ok(cmd)
}

#[tokio::main]
async fn main() -> Result<()> {
    let cmd = match parse_cli() {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(2);
        }
    };
    color_eyre::install()?;
    let mode = match cmd {
        Cmd::Tui => "tui",
        Cmd::Scan { .. } | Cmd::Mail { .. } => "scan",
        Cmd::Catalog | Cmd::Check { .. } => "cli",
    };
    let tel = telemetry::init(mode)?;
    // ring keeps the build free of cmake (aws-lc-rs needs it). rustls deprecates ring only for
    // lacking post-quantum key exchange; arrtui makes the same trade. Installed once for
    // reqwest, lettre and the IMAP connector alike.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    if provider.install_default().is_err() {
        tracing::warn!("a rustls crypto provider was already installed");
    }
    let cfg = Config::load()?;
    let catalog = Catalog::load(cfg.catalog_file.as_deref())?;

    let res = match cmd {
        Cmd::Tui => {
            let _theme = palette::watch().ok();
            tui::run(cfg, catalog, tel.flow.clone()).await
        }
        Cmd::Scan { dry_run, flow, outcome } => scan(cfg, catalog, dry_run, flow.then(|| tel.flow.clone()), outcome).await,
        Cmd::Mail { dry_run, outcome } => mail_only(cfg, catalog, dry_run, outcome).await,
        Cmd::Catalog => {
            print_catalog(&catalog);
            Ok(())
        }
        Cmd::Check { mail } => check(&cfg, &catalog, mail, &tel.dir).await,
    };
    if let Err(e) = &res {
        tracing::error!(error = ?e, mode, "exited with error");
    } else {
        tracing::info!(mode, "exited");
    }
    res
}

/// One scan cycle. If the TUI asked for this scan, its trace ID is adopted, so the TUI's
/// keypress and everything the scan did share one trace.
async fn scan(cfg: Config, catalog: Catalog, dry_run: bool, flow: Option<flowmap::Flow>, outcome: bool) -> Result<()> {
    let file = ProfileFile::load(&cfg.profile_file)?;
    let db = Db::open(&cfg.db_path(), "scan")?;
    let adopted = db.claim_scan_request()?;
    let from_tend = tend::protocol::trace_from_env();
    let trace_id = adopted.clone().or(from_tend.clone()).unwrap_or_else(new_trace_id);
    tracing::info!(trace_id, adopted = adopted.is_some(), from_tend = from_tend.is_some(), "scan trace chosen: a waiting TUI request's, else the tend dispatcher's TEND_TRACE_ID, else new");
    let http = Http::new(&cfg)?;
    let ctx = Ctx { cfg, catalog, file, db, http, dry_run };
    let cycle = with_trace(trace_id, cycle::run(&ctx));

    let Some(flow) = flow else {
        let s = cycle.await?;
        report(&ctx.db, &s, outcome)?;
        return Ok(());
    };

    // --flow: the cycle and the view share one task, so nothing here needs to be Send.
    let _theme = palette::watch().ok();
    let mut view = flowmap::FlowView::new(flow);
    let mut terminal = ratatui::init();
    let mut events = EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    tokio::pin!(cycle);
    let mut outcome_res: Option<Result<cycle::Summary>> = None;
    let res: Result<()> = async {
        loop {
            terminal.draw(|f| view.render(f, f.area())).wrap_err("drawing the flow view")?;
            tokio::select! {
                r = &mut cycle, if outcome_res.is_none() => outcome_res = Some(r),
                ev = events.next() => match ev {
                    Some(Ok(Event::Key(k))) if k.kind == KeyEventKind::Press => {
                        if !view.handle_key(k) && matches!(k.code, KeyCode::Char('q') | KeyCode::Esc) {
                            if outcome_res.is_some() {
                                break;
                            }
                            tracing::info!("q pressed while the cycle runs; it keeps running and the view closes when it ends");
                        }
                    }
                    Some(Err(e)) => return Err(e).wrap_err("reading terminal events"),
                    _ => {}
                },
                _ = tick.tick() => {}
            }
        }
        Ok(())
    }
    .await;
    ratatui::restore();
    res?;
    match outcome_res {
        Some(Ok(s)) => report(&ctx.db, &s, outcome),
        Some(Err(e)) => Err(e),
        None => bail!("view closed before the cycle finished"),
    }
}

async fn mail_only(cfg: Config, catalog: Catalog, dry_run: bool, outcome: bool) -> Result<()> {
    let file = ProfileFile::load(&cfg.profile_file)?;
    let db = Db::open(&cfg.db_path(), "scan")?;
    let http = Http::new(&cfg)?;
    let ctx = Ctx { cfg, catalog, file, db, http, dry_run };
    let trace_id = tend::protocol::trace_from_env().unwrap_or_else(new_trace_id);
    let s = with_trace(trace_id, cycle::run_mail(&ctx)).await?;
    report(&ctx.db, &s, outcome)
}

/// The type tend gives follow-ups from unlisted (declared `on = "none"` in the registry).
const FOLLOWUP_TYPE: &str = "unlisted.attention";

/// Print the run's summary, or with `--outcome` a tend outcome: done, with one follow-up per
/// finding waiting on you. The key holds the finding id and status, so a status change settles
/// the old task and opens a new one. Descriptions name the broker and status only, never a
/// profile value (the privacy rule in telemetry.rs applies to Taskwarrior too).
fn report(db: &Db, s: &cycle::Summary, outcome: bool) -> Result<()> {
    if !outcome {
        println!("{s}");
        return Ok(());
    }
    let waiting: Vec<_> = db.findings(None)?.into_iter().filter(|f| f.status.needs_me()).collect();
    let mut o = tend::Outcome::new(tend::State::Done, s.to_string());
    o.followups = waiting
        .iter()
        .map(|f| tend::Followup {
            key: format!("unlisted:finding:{}:{}", f.id, f.status),
            description: format!("unlisted: {} on {} ({})", f.status.label(), f.source_id, f.profile_id),
            ty: Some(FOLLOWUP_TYPE.into()),
            project: Some("life.actions.unlisted".into()),
            annotation: None,
            due: f.next_action_at.map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string()),
        })
        .collect();
    o.settles = vec![FOLLOWUP_TYPE.into()];
    tracing::info!(followups = o.followups.len(), "outcome for tend: one follow-up per finding that needs you");
    o.emit();
    Ok(())
}

fn print_catalog(c: &Catalog) {
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    let mut rows = vec![format!("{:<22} {:<26} {:<16} {:<6} {:<8} {:<20} PROBE", "ID", "DOMAIN", "OPTOUT", "DIRECT", "INDEX", "REQUIRES")];
    for b in &c.brokers {
        let owner = c.optout_owner(b);
        let method = if owner.id != b.id { format!("via {}", owner.id) } else { format!("{:?}", b.optout.method).to_lowercase() };
        rows.push(format!(
            "{:<22} {:<26} {:<16} {:<6} {:<8} {:<20} {}",
            b.id,
            b.domain,
            method,
            if b.search.is_some() { "yes" } else { "-" },
            if b.preemptive { "preempt" } else if b.index_search { "yes" } else { "-" },
            owner.requires.join(","),
            b.probe.as_deref().unwrap_or("")
        ));
    }
    for r in rows {
        // A closed pipe (`| head`) ends the listing quietly.
        if writeln!(out, "{r}").is_err() {
            return;
        }
    }
}

async fn check(cfg: &Config, catalog: &Catalog, mail: bool, log_dir: &std::path::Path) -> Result<()> {
    println!("config      {}", Config::path().display());
    println!("catalog     {} brokers", catalog.brokers.len());
    println!("database    {}", cfg.db_path().display());
    println!("logs        {}", log_dir.display());
    let file = ProfileFile::load(&cfg.profile_file)?;
    for p in &file.profiles {
        println!(
            "profile     {}: {} aliases, {} addresses, {} phones, {} emails, {} relatives, birth year {}",
            p.id,
            p.aliases.len(),
            p.addresses.len(),
            p.phones.len(),
            p.emails.len(),
            p.relatives.len(),
            if p.birth_year.is_some() { "set" } else { "unset" }
        );
    }
    let s = &file.secrets;
    println!("secrets     smtp_password {} · brave_api_key {} · hibp_api_key {}", s.smtp_password.is_some(), s.brave_api_key.is_some(), s.hibp_api_key.is_some());
    println!("enabled     mail {} · search {} · hibp {}", cfg.mail.enabled, cfg.search.enabled, cfg.hibp.enabled);
    if mail {
        let pw = s.smtp_password.as_deref().ok_or_else(|| color_eyre::eyre::eyre!("smtp_password is missing from the profile file"))?;
        let n = mail::imap::login_check(&cfg.mail, pw).await?;
        println!("imap        login ok, {} holds {n} messages", cfg.mail.imap_mailbox);
        let ok = mail_smtp_check(&cfg.mail, pw).await?;
        println!("smtp        connection test {}", if ok { "ok" } else { "failed" });
    }
    Ok(())
}

#[tracing::instrument(skip_all, err, fields(peer = "smtp", host = %cfg.smtp_host))]
async fn mail_smtp_check(cfg: &config::Mail, pw: &str) -> Result<bool> {
    use lettre::{AsyncSmtpTransport, Tokio1Executor, transport::smtp::authentication::Credentials};
    let b = match cfg.smtp_tls {
        config::SmtpTls::Implicit => AsyncSmtpTransport::<Tokio1Executor>::relay(&cfg.smtp_host)?,
        config::SmtpTls::Starttls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.smtp_host)?,
    };
    let t: AsyncSmtpTransport<Tokio1Executor> = b.port(cfg.smtp_port).credentials(Credentials::new(cfg.login().into(), pw.into())).build();
    Ok(t.test_connection().await?)
}
