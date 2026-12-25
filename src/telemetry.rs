//! Logging: JSON lines to a daily rolling file per mode (`scan`, `tui`), never stdout.
//!
//! Every user action and every scan cycle runs inside a span carrying a `trace_id`. The ID is
//! kept in a task-local so code deep in the call tree can stamp it on database rows, which is
//! how it crosses the process boundary: the TUI writes a scan request row with its trace ID and
//! the scan process adopts it, and every finding event records the trace that changed it.
//!
//! Privacy rule for every log line in this crate: profile values (names, addresses, phones,
//! emails), search URLs with those values in them, page snippets and mail bodies are never
//! logged. Log broker ids, hosts, status codes, counts, field *names* and row ids instead.

use std::{future::Future, path::PathBuf};

use color_eyre::eyre::{Context as _, Result};
use tracing::Instrument;
use tracing_appender::{
    non_blocking::WorkerGuard,
    rolling::{RollingFileAppender, Rotation},
};
use tracing_subscriber::{EnvFilter, Layer, prelude::*};

tokio::task_local! {
    static TRACE_ID: String;
}

/// The trace ID of the action or cycle the current task belongs to.
pub fn current_trace_id() -> String {
    TRACE_ID.try_with(|t| t.clone()).unwrap_or_else(|_| "untraced".into())
}

pub fn new_trace_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..16].to_string()
}

/// Run `fut` with `trace_id` set for everything it awaits.
pub async fn with_trace<F: Future>(trace_id: String, fut: F) -> F::Output {
    TRACE_ID.scope(trace_id, fut).await
}

/// Spawn `fut` as one user action: a fresh trace ID, an `action` span, and the task-local set.
pub fn spawn_action<F>(action: &'static str, fut: F) -> String
where
    F: Future<Output = ()> + Send + 'static,
{
    let trace_id = new_trace_id();
    let span = tracing::info_span!("action", action, trace_id = %trace_id);
    span.in_scope(|| tracing::debug!("action started"));
    tokio::spawn(TRACE_ID.scope(trace_id.clone(), fut.instrument(span)));
    trace_id
}

/// Run a synchronous user action (a TUI keypress that writes to the store) under its own
/// trace ID and `action` span, so every event row it writes carries that ID.
pub fn in_action<R>(action: &'static str, f: impl FnOnce() -> R) -> R {
    let trace_id = new_trace_id();
    let span = tracing::info_span!("action", action, trace_id = %trace_id);
    let _g = span.enter();
    tracing::debug!("action started");
    TRACE_ID.sync_scope(trace_id, f)
}

pub fn state_dir() -> PathBuf {
    dirs::state_dir().unwrap_or_else(|| PathBuf::from("/tmp")).join("unlisted")
}

pub struct Telemetry {
    pub _guard: WorkerGuard,
    pub flow: flowmap::Flow,
    pub dir: PathBuf,
}

/// `mode` names the log file (`unlisted-scan.<date>.jsonl`), so the timer's scans and an open
/// TUI never interleave lines in one file. Filter from `UNLISTED_LOG`, default `info,unlisted=debug`.
pub fn init(mode: &str) -> Result<Telemetry> {
    let dir = state_dir().join("logs");
    std::fs::create_dir_all(&dir).wrap_err_with(|| format!("creating log dir {}", dir.display()))?;
    let appender = RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix(format!("unlisted-{mode}"))
        .filename_suffix("jsonl")
        .max_log_files(30)
        .build(&dir)
        .wrap_err("building rolling file appender")?;
    let (writer, guard) = tracing_appender::non_blocking(appender);

    let directives = || EnvFilter::try_from_env("UNLISTED_LOG").unwrap_or_else(|_| EnvFilter::new("info,unlisted=debug"));
    let (flow_layer, flow) = flowmap::layer(&topology());

    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_current_span(true)
                .with_span_list(true)
                .with_writer(writer)
                .with_filter(directives()),
        )
        // Same directives as the file, so the flow view shows exactly what the log file has.
        .with(flow_layer.with_filter(directives()))
        .with(tracing_error::ErrorLayer::default())
        .init();

    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        tracing::error!(panic = %info, trace_id = %current_trace_id(), "panic");
        prev(info);
    }));

    tracing::info!(mode, log_dir = %dir.display(), version = env!("CARGO_PKG_VERSION"), "telemetry initialised");
    Ok(Telemetry { _guard: guard, flow, dir })
}

/// unlisted's components, left to right in the direction data flows: the TUI or the timer
/// starts a cycle, the cycle drives discovery and mail, both go through HTTP or mail
/// transports, and results land in the store. Spans with a `peer` field (broker sites, Brave,
/// HIBP, the SMTP and IMAP servers, SQLite, systemd, the theme file) land in Systems.
pub fn topology() -> flowmap::Topology {
    flowmap::Topology::new("unlisted")
        .column("Start")
        .node("tui", "TUI", &["unlisted::tui"])
        .node("main", "main", &["unlisted"])
        .node("actions", "actions", &["unlisted::telemetry"])
        .node("palette", "theme", &["palette"])
        .column("Cycle")
        .node("cycle", "scan cycle", &["unlisted::cycle"])
        .column("Work")
        .node("brokers", "broker scan", &["unlisted::discover::broker"])
        .node("search", "search index", &["unlisted::discover::search"])
        .node("hibp", "breach check", &["unlisted::discover::hibp"])
        .node("matcher", "matcher", &["unlisted::matcher"])
        .node("smtp", "requests out", &["unlisted::mail::smtp"])
        .node("imap", "replies in", &["unlisted::mail::imap"])
        .node("links", "link policy", &["unlisted::mail::links"])
        .column("Transport")
        .node("http", "HTTP", &["unlisted::http"])
        .node("db", "store", &["unlisted::db"])
        .node("config", "config", &["unlisted::config", "unlisted::catalog", "unlisted::profile"])
        .externals("Systems")
}

#[cfg(test)]
mod tests {
    use ratatui::{Terminal, backend::TestBackend};
    use tracing_subscriber::prelude::*;

    /// Spans on unlisted's real targets land on the declared nodes, and peers become Systems.
    #[test]
    fn topology_places_real_targets() {
        let (layer, flow) = flowmap::layer(&super::topology());
        let sub = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(sub, || {
            let cycle = tracing::info_span!(target: "unlisted::cycle", "cycle", trace_id = "0123456789abcdef");
            let _c = cycle.enter();
            let scan = tracing::info_span!(target: "unlisted::discover::broker", "scan_direct", broker = "spokeo");
            let _s = scan.enter();
            let http = tracing::info_span!(target: "unlisted::http", "fetch", peer = "broker sites", host = "www.spokeo.com");
            let _h = http.enter();
            tracing::warn!(target: "unlisted::http", status = 403, "challenge page");
        });
        let mut view = flowmap::FlowView::new(flow.clone());
        let mut term = Terminal::new(TestBackend::new(150, 44)).unwrap();
        term.draw(|f| view.render(f, f.area())).unwrap();
        let buf = term.backend().buffer();
        let screen: String = (0..buf.area.height)
            .map(|y| (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect::<String>() + "\n")
            .collect();
        for want in ["scan cycle", "broker scan", "HTTP", "broker sites", "Systems"] {
            assert!(screen.contains(want), "missing {want}\n{screen}");
        }
        assert_eq!(flow.health_counts().1, 1, "the HTTP node has one warning");
    }
}
