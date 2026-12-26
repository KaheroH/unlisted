//! TUI state and actions. The scan runs in another process; the TUI re-reads the store every
//! two seconds and writes only the changes you make (each under its own trace ID).

use std::collections::HashMap;

use chrono::{Duration as Days, Utc};
use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use tokio::sync::mpsc::UnboundedSender;

use crate::{
    catalog::{Catalog, Method},
    config::Config,
    db::{Db, Event as DbEvent, Finding, LinkRow, NewFinding, Request, ScanRow, SourceRow},
    matcher::Match,
    model::{Kind, Status, Via},
    telemetry::{in_action, spawn_action},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pane {
    Sources,
    Findings,
    Detail,
}

impl Pane {
    pub fn idx(self) -> usize {
        self as usize
    }
    fn left(self) -> Self {
        match self {
            Pane::Detail => Pane::Findings,
            _ => Pane::Sources,
        }
    }
    fn right(self) -> Self {
        match self {
            Pane::Sources => Pane::Findings,
            _ => Pane::Detail,
        }
    }
}

/// One row of the sources pane. `row: None` is the "All sources" row at the top.
pub struct SourceView {
    pub row: Option<SourceRow>,
    pub total: usize,
    pub active: usize,
    pub needs: usize,
    pub removed: usize,
}

pub struct Detail {
    pub finding: Finding,
    pub events: Vec<DbEvent>,
    pub requests: Vec<Request>,
    pub links: Vec<LinkRow>,
}

pub enum Msg {
    Status(String, bool),
}

pub enum Prompt {
    AddUrl { source: String, text: String },
}

pub struct App {
    pub db: Db,
    pub cfg: Config,
    pub catalog: Catalog,
    pub tx: UnboundedSender<Msg>,
    pub sources: Vec<SourceView>,
    pub findings: Vec<Finding>,
    pub detail: Option<Detail>,
    pub detail_len: usize,
    pub last_scan: Option<ScanRow>,
    pub focus: Pane,
    pub cursor: [usize; 3],
    /// First visible row per pane, kept between frames for `flowmap::scroll::offset`.
    pub offset: [usize; 3],
    pub needs_me: bool,
    pub flow: flowmap::FlowView,
    pub show_flow: bool,
    pub help: bool,
    pub prompt: Option<Prompt>,
    pub status: Option<(std::time::Instant, String, bool)>,
    pub osc52: Option<String>,
    pub quit: bool,
}

impl App {
    pub fn new(db: Db, cfg: Config, catalog: Catalog, tx: UnboundedSender<Msg>, flow: flowmap::Flow) -> Self {
        let mut app = Self {
            db,
            cfg,
            catalog,
            tx,
            sources: Vec::new(),
            findings: Vec::new(),
            detail: None,
            detail_len: 0,
            last_scan: None,
            focus: Pane::Findings,
            cursor: [0; 3],
            offset: [0; 3],
            needs_me: false,
            flow: flowmap::FlowView::new(flow),
            show_flow: false,
            help: false,
            prompt: None,
            status: None,
            osc52: None,
            quit: false,
        };
        app.refresh();
        app
    }

    pub fn selected_source(&self) -> Option<&SourceRow> {
        self.sources.get(self.cursor[0]).and_then(|s| s.row.as_ref())
    }

    pub fn selected(&self) -> Option<&Finding> {
        self.findings.get(self.cursor[1])
    }

    pub fn source_name(&self, id: &str) -> String {
        self.sources.iter().filter_map(|s| s.row.as_ref()).find(|r| r.id == id).map(|r| r.name.clone()).unwrap_or_else(|| id.to_string())
    }

    /// Re-read everything, keeping the selected source and finding by id.
    #[tracing::instrument(level = "trace", skip(self))]
    pub fn refresh(&mut self) {
        if let Err(e) = self.try_refresh() {
            tracing::error!(error = ?e, "refresh from the store failed");
            self.flash(format!("store read failed: {e}"), true);
        }
    }

    fn try_refresh(&mut self) -> color_eyre::Result<()> {
        let keep_source = self.selected_source().map(|s| s.id.clone());
        let keep_finding = self.selected().map(|f| f.id);
        let all = self.db.findings(None)?;

        let mut counts: HashMap<&str, (usize, usize, usize, usize)> = HashMap::new();
        for f in &all {
            let c = counts.entry(f.source_id.as_str()).or_default();
            c.0 += 1;
            c.1 += f.status.active() as usize;
            c.2 += f.status.needs_me() as usize;
            c.3 += (f.status == Status::Removed) as usize;
        }
        let tot = all.iter().fold((0, 0, 0, 0), |a, f| {
            (a.0 + 1, a.1 + f.status.active() as usize, a.2 + f.status.needs_me() as usize, a.3 + (f.status == Status::Removed) as usize)
        });
        let mut sources = vec![SourceView { row: None, total: tot.0, active: tot.1, needs: tot.2, removed: tot.3 }];
        for r in self.db.sources()? {
            let c = counts.get(r.id.as_str()).copied().unwrap_or_default();
            sources.push(SourceView { row: Some(r), total: c.0, active: c.1, needs: c.2, removed: c.3 });
        }
        self.sources = sources;
        if let Some(id) = keep_source
            && let Some(i) = self.sources.iter().position(|s| s.row.as_ref().is_some_and(|r| r.id == id)) {
                self.cursor[0] = i;
            }
        self.cursor[0] = self.cursor[0].min(self.sources.len().saturating_sub(1));

        let scope = self.selected_source().map(|s| s.id.clone());
        let mut fs: Vec<Finding> = all
            .into_iter()
            .filter(|f| scope.as_deref().is_none_or(|s| f.source_id == s))
            .filter(|f| !self.needs_me || f.status.needs_me())
            .collect();
        fs.sort_by(|a, b| b.status.needs_me().cmp(&a.status.needs_me()).then(b.status_at.cmp(&a.status_at)));
        self.findings = fs;
        if let Some(id) = keep_finding
            && let Some(i) = self.findings.iter().position(|f| f.id == id) {
                self.cursor[1] = i;
            }
        self.cursor[1] = self.cursor[1].min(self.findings.len().saturating_sub(1));
        self.load_detail()?;
        self.last_scan = self.db.last_scan()?;
        Ok(())
    }

    fn load_detail(&mut self) -> color_eyre::Result<()> {
        let prev = self.detail.as_ref().map(|d| d.finding.id);
        self.detail = match self.selected().cloned() {
            Some(f) => {
                let id = f.id;
                Some(Detail { events: self.db.events(id)?, requests: self.db.requests(id)?, links: self.db.links(id)?, finding: f })
            }
            None => None,
        };
        if self.detail.as_ref().map(|d| d.finding.id) != prev {
            self.cursor[2] = 0;
            self.offset[2] = 0;
        }
        Ok(())
    }

    pub fn flash(&mut self, msg: impl Into<String>, err: bool) {
        self.status = Some((std::time::Instant::now(), msg.into(), err));
    }

    pub fn on_msg(&mut self, m: Msg) {
        match m {
            Msg::Status(s, err) => self.flash(s, err),
        }
        self.refresh();
    }

    fn len(&self, p: Pane) -> usize {
        match p {
            Pane::Sources => self.sources.len(),
            Pane::Findings => self.findings.len(),
            Pane::Detail => self.detail_len,
        }
    }

    fn move_cursor(&mut self, delta: isize) {
        let p = self.focus;
        let len = self.len(p);
        if len == 0 {
            return;
        }
        let c = self.cursor[p.idx()] as isize + delta;
        self.cursor[p.idx()] = c.clamp(0, len as isize - 1) as usize;
        match p {
            Pane::Sources => {
                self.cursor[1] = 0;
                self.offset[1] = 0;
                self.refresh();
            }
            Pane::Findings => {
                let _ = self.load_detail();
            }
            Pane::Detail => {}
        }
    }

    pub fn on_event(&mut self, ev: Event) {
        let Event::Key(key) = ev else { return };
        if key.kind != KeyEventKind::Press {
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        if self.show_flow {
            if !self.flow.handle_key(key) && matches!(key.code, KeyCode::Esc | KeyCode::Char('F') | KeyCode::Char('q')) {
                self.show_flow = false;
            }
            return;
        }
        if self.prompt.is_some() {
            self.on_prompt_key(key);
            return;
        }
        if self.help {
            self.help = false;
            return;
        }
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('?') => self.help = true,
            KeyCode::Char('F') => self.show_flow = true,
            // Classic Colemak: h n e i are left, down, up and right.
            KeyCode::Down | KeyCode::Char('n') => self.move_cursor(1),
            KeyCode::Up | KeyCode::Char('e') => self.move_cursor(-1),
            KeyCode::PageDown | KeyCode::Char('N') => self.move_cursor(10),
            KeyCode::PageUp | KeyCode::Char('E') => self.move_cursor(-10),
            KeyCode::Char('g') | KeyCode::Home => self.move_cursor(isize::MIN / 2),
            KeyCode::Char('G') | KeyCode::End => self.move_cursor(isize::MAX / 2),
            KeyCode::Left | KeyCode::Char('h') => self.focus = self.focus.left(),
            KeyCode::Right | KeyCode::Char('i') | KeyCode::Enter => self.focus = self.focus.right(),
            KeyCode::Tab => self.focus = match self.focus {
                Pane::Sources => Pane::Findings,
                Pane::Findings => Pane::Detail,
                Pane::Detail => Pane::Sources,
            },
            KeyCode::Char('t') => {
                self.needs_me = !self.needs_me;
                self.cursor[1] = 0;
                self.offset[1] = 0;
                tracing::debug!(needs_me = self.needs_me, "filter toggled");
                self.refresh();
            }
            KeyCode::Char('y') => self.act_confirm(),
            KeyCode::Char('x') => self.act_set("not_me", Status::NotMe, None, "you marked it as not you"),
            KeyCode::Char('d') => self.act_done(),
            KeyCode::Char('u') => self.act_set("reopen", Status::Review, None, "you reopened it"),
            KeyCode::Char('R') => self.act_set("mark_removed", Status::Removed, None, "you checked by hand: removed"),
            KeyCode::Char('c') => {
                if let Some(f) = self.selected() {
                    let url = f.url.clone();
                    self.copy(url, "listing URL");
                }
            }
            KeyCode::Char('o') => self.copy_optout(),
            KeyCode::Char('L') => match self.selected_source() {
                Some(s) if s.kind == "broker" => self.prompt = Some(Prompt::AddUrl { source: s.id.clone(), text: String::new() }),
                _ => self.flash("select a broker in the sources pane first", true),
            },
            KeyCode::Char('r') => self.act_scan_now(),
            _ => {}
        }
    }

    fn on_prompt_key(&mut self, key: KeyEvent) {
        let Some(Prompt::AddUrl { source, text }) = &mut self.prompt else { return };
        match key.code {
            KeyCode::Esc => self.prompt = None,
            KeyCode::Backspace => {
                text.pop();
            }
            KeyCode::Char(c) => text.push(c),
            KeyCode::Enter => {
                let (source, url) = (source.clone(), text.trim().to_string());
                self.prompt = None;
                self.act_add_url(&source, &url);
            }
            _ => {}
        }
    }

    fn copy(&mut self, text: String, what: &str) {
        use base64::Engine as _;
        self.osc52 = Some(format!("\x1b]52;c;{}\x07", base64::engine::general_purpose::STANDARD.encode(text.as_bytes())));
        tracing::debug!(what, "copied to the clipboard over OSC 52");
        self.flash(format!("{what} copied (OSC 52)"), false);
    }

    fn copy_optout(&mut self) {
        let Some(f) = self.selected() else { return };
        let Some(b) = self.catalog.get(&f.source_id) else {
            self.flash("no opt-out on record for this source", true);
            return;
        };
        let owner = self.catalog.optout_owner(b);
        let target = match owner.optout.method {
            Method::Email => owner.optout.email.clone().or(owner.optout.url.clone()),
            _ => owner.optout.url.clone().or(owner.optout.fallback_email.clone()),
        };
        match target {
            Some(t) => self.copy(t, "opt-out"),
            None => self.flash("no opt-out on record for this source", true),
        }
    }

    fn act_set(&mut self, action: &'static str, to: Status, next: Option<chrono::DateTime<Utc>>, why: &str) {
        let Some(f) = self.selected().cloned() else { return };
        let r = in_action(action, || self.db.transition(f.id, to, next, why));
        match r {
            Ok(()) => self.flash(format!("#{} → {}", f.id, to.label()), false),
            Err(e) => {
                tracing::error!(finding = f.id, error = ?e, "status change failed");
                self.flash(format!("failed: {e}"), true);
            }
        }
        self.refresh();
    }

    /// "Yes, this is me": into the removal flow for its broker.
    fn act_confirm(&mut self) {
        let Some(f) = self.selected().cloned() else { return };
        if !matches!(f.status, Status::Review | Status::NotMe) {
            self.flash(format!("y confirms findings in review; this one is {}", f.status.label()), true);
            return;
        }
        let to = match self.catalog.get(&f.source_id) {
            Some(b) => {
                let owner = self.catalog.optout_owner(b);
                let mail_ready = self.cfg.mail.enabled && !self.cfg.mail.address.is_empty();
                if owner.optout.method == Method::Email && mail_ready { Status::Queued } else { Status::FormTask }
            }
            None => Status::FormTask,
        };
        let why = if to == Status::Queued { "you confirmed it's you; the next scan emails the request" } else { "you confirmed it's you; remove it by hand" };
        self.act_set("confirm", to, None, why);
    }

    /// "I did the manual part."
    fn act_done(&mut self) {
        let Some(f) = self.selected().cloned() else { return };
        let follow = Utc::now() + Days::days(self.cfg.scan.followup_after_days);
        let (to, next, why) = match f.status {
            Status::FormTask | Status::Unresolved => (Status::FormDone, Some(follow), "you submitted the opt-out; checked again in 30 days"),
            Status::CheckManually => (Status::Checked, None, "you checked by hand: not listed"),
            Status::ConfirmLink => (Status::Requested, f.next_action_at.or(Some(follow)), "you opened the confirmation link"),
            s => {
                self.flash(format!("d applies to form tasks, checks and confirm links; this one is {}", s.label()), true);
                return;
            }
        };
        if to == Status::FormDone
            && let Err(e) = in_action("form_done", || self.db.bump_attempts(f.id)) {
                tracing::error!(finding = f.id, error = ?e, "counting the attempt failed");
            }
        self.act_set("done", to, next, why);
    }

    fn act_add_url(&mut self, source: &str, url: &str) {
        if url::Url::parse(url).is_err() {
            self.flash("not a URL", true);
            return;
        }
        let profile = self.findings.first().map(|f| f.profile_id.clone()).unwrap_or_else(|| "me".into());
        let r = in_action("add_url", || {
            self.db.insert(&NewFinding {
                profile_id: &profile,
                source_id: source,
                kind: Kind::Listing,
                via: Via::Manual,
                url,
                title: "added by hand",
                snippet: "",
                matched: &Match { name: true, ..Default::default() },
                status: Status::Review,
            })
        });
        match r {
            Ok(id) => self.flash(format!("#{id} added to {source}; y to start its removal"), false),
            Err(e) => self.flash(format!("add failed: {e}"), true),
        }
        self.refresh();
    }

    /// Ask for a scan: a request row carries this action's trace ID into the scan process.
    fn act_scan_now(&mut self) {
        if let Err(e) = in_action("scan_now", || self.db.request_scan()) {
            self.flash(format!("couldn't record the scan request: {e}"), true);
            return;
        }
        let tx = self.tx.clone();
        spawn_action("start_scan_unit", async move {
            let out = tokio::process::Command::new("systemctl").args(["--user", "start", "--no-block", "unlisted-scan.service"]).output().await;
            let msg = match out {
                Ok(o) if o.status.success() => {
                    tracing::info!(peer = "systemd", "scan unit started");
                    ("scan started (unlisted-scan.service)".to_string(), false)
                }
                Ok(o) => {
                    let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                    tracing::warn!(peer = "systemd", status = %o.status, stderr = %err, "systemctl refused to start the scan unit");
                    (format!("systemctl: {err}"), true)
                }
                Err(e) => {
                    tracing::warn!(peer = "systemd", error = %e, "couldn't run systemctl");
                    (format!("couldn't run systemctl: {e}"), true)
                }
            };
            let _ = tx.send(Msg::Status(msg.0, msg.1));
        });
    }
}
