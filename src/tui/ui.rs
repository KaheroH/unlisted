//! Three views of the same data, along the hierarchy's depth, left to right: sources (with
//! counts), the selected source's findings (or every finding, on the "All sources" row), and
//! the selected finding (fields, requests, links and its timeline). Narrower terminals show
//! two or one of them, always the focused pane and its child; h/i moves along the depth.

use chrono::{DateTime, Local, Utc};
use flowmap::scroll;
use palette::tui::{accent, bg, error, fg, fg_bright, highlight, info, muted, ok, selection, subtle, surface, warn};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Clear, Paragraph, Row, Table, TableState},
};
use unicode_width::UnicodeWidthStr;

use super::app::{App, Pane, Prompt};
use crate::model::Status;

const WIDE: u16 = 150;
const MEDIUM: u16 = 100;

pub fn status_color(s: Status) -> Color {
    match s {
        Status::Review | Status::ConfirmLink | Status::FormTask | Status::CheckManually => warn(),
        Status::Queued | Status::Requested | Status::FormDone | Status::FollowedUp => info(),
        Status::Unresolved => error(),
        Status::Removed => ok(),
        Status::NotMe => muted(),
        Status::Exposed => highlight(),
        Status::Checked => subtle(),
    }
}

fn source_color(status: Option<&str>) -> Color {
    match status {
        Some("ok") => ok(),
        Some("index") => info(),
        Some("blocked") => warn(),
        Some("error") => error(),
        Some("preemptive") => subtle(),
        _ => muted(),
    }
}

pub fn ago(t: DateTime<Utc>) -> String {
    let d = Utc::now() - t;
    let (n, u) = if d.num_days().abs() >= 1 {
        (d.num_days(), "d")
    } else if d.num_hours().abs() >= 1 {
        (d.num_hours(), "h")
    } else {
        (d.num_minutes(), "m")
    };
    if n < 0 { format!("in {}{u}", -n) } else { format!("{n}{u}") }
}

fn local(t: DateTime<Utc>) -> String {
    t.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string()
}

/// One letter per field: upper case when found, lower case when found but supplied by the
/// query itself (so it doesn't corroborate), a dot when absent.
fn field_letters(m: &crate::matcher::Match) -> String {
    let mut s = String::new();
    for (name, c) in [("city", 'C'), ("street", 'S'), ("zip", 'Z'), ("phone", 'P'), ("email", 'E'), ("relative", 'R'), ("age", 'A')] {
        s.push(match (m.has(name), m.scoped.iter().any(|f| f == name)) {
            (true, false) => c,
            (true, true) => c.to_ascii_lowercase(),
            _ => '·',
        });
    }
    s
}

fn block(title: String, focused: bool) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(if focused { BorderType::Thick } else { BorderType::Plain })
        .border_style(Style::default().fg(if focused { accent() } else { muted() }))
        .title(Span::styled(format!(" {title} "), Style::default().fg(if focused { fg_bright() } else { subtle() })))
}

fn hl() -> Style {
    Style::default().bg(selection()).fg(fg_bright()).add_modifier(Modifier::BOLD)
}

fn visible(focus: Pane, width: u16) -> Vec<Pane> {
    if width >= WIDE {
        vec![Pane::Sources, Pane::Findings, Pane::Detail]
    } else if width >= MEDIUM {
        match focus {
            Pane::Sources => vec![Pane::Sources, Pane::Findings],
            _ => vec![Pane::Findings, Pane::Detail],
        }
    } else {
        vec![focus]
    }
}

pub fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();
    f.render_widget(Block::default().style(Style::default().bg(bg()).fg(fg())), area);
    if app.show_flow {
        app.flow.render(f, area);
        return;
    }
    let [header, body, footer] = Layout::vertical([Constraint::Length(1), Constraint::Fill(1), Constraint::Length(1)]).areas(area);
    draw_header(f, header, app);

    let panes = visible(app.focus, body.width);
    let cons: Vec<Constraint> = panes
        .iter()
        .map(|p| match p {
            Pane::Sources if panes.len() > 1 => Constraint::Length(40),
            Pane::Findings if panes.len() > 1 => Constraint::Fill(3),
            Pane::Detail if panes.len() > 1 => Constraint::Fill(2),
            _ => Constraint::Fill(1),
        })
        .collect();
    let rects = Layout::horizontal(cons).split(body);
    for (p, r) in panes.iter().zip(rects.iter()) {
        match p {
            Pane::Sources => draw_sources(f, *r, app),
            Pane::Findings => draw_findings(f, *r, app),
            Pane::Detail => draw_detail(f, *r, app),
        }
    }
    draw_footer(f, footer, app);
    if app.help {
        draw_help(f, area);
    }
}

fn draw_header(f: &mut Frame, area: Rect, app: &App) {
    let all = &app.sources[0];
    let mut spans = vec![
        Span::styled(" unlisted ", Style::default().fg(bg()).bg(accent()).add_modifier(Modifier::BOLD)),
        Span::raw("  "),
        Span::styled(format!("{} need you", all.needs), Style::default().fg(if all.needs > 0 { warn() } else { subtle() })),
        Span::styled(format!(" · {} active · {} removed · {} total", all.active, all.removed, all.total), Style::default().fg(subtle())),
    ];
    match &app.last_scan {
        Some(s) => {
            let (txt, col) = match (s.finished_at, s.ok) {
                (None, _) => (format!("scan running since {}", local(s.started_at)), info()),
                (Some(t), Some(true)) => (format!("last scan {} ({} ago)", local(t), ago(t)), subtle()),
                (Some(t), _) => (format!("last scan {} FAILED", local(t)), error()),
            };
            spans.push(Span::styled(format!("  ·  {txt}"), Style::default().fg(col)));
            spans.push(Span::styled(format!(" trace {}", s.trace_id), Style::default().fg(muted())));
            if let Some(sum) = &s.summary {
                spans.push(Span::styled(format!("  ·  {sum}"), Style::default().fg(muted())));
            }
        }
        None => spans.push(Span::styled("  ·  no scan yet (r to start one)", Style::default().fg(warn()))),
    }
    if app.needs_me {
        spans.push(Span::styled("  ·  filter: needs you", Style::default().fg(highlight())));
    }
    f.render_widget(Paragraph::new(Line::from(spans)).style(Style::default().bg(surface())), area);
}

fn draw_sources(f: &mut Frame, area: Rect, app: &mut App) {
    let focused = app.focus == Pane::Sources;
    let inner_h = area.height.saturating_sub(3) as usize; // borders + header row
    let first = scroll::offset(app.offset[0], app.cursor[0], app.sources.len(), inner_h);
    app.offset[0] = first;
    let rows: Vec<Row> = app
        .sources
        .iter()
        .map(|s| {
            let (mark, name, col) = match &s.row {
                None => ("∑".to_string(), "All sources".to_string(), accent()),
                Some(r) => ("●".to_string(), r.name.clone(), source_color(r.last_status.as_deref())),
            };
            Row::new(vec![
                Span::styled(mark, Style::default().fg(col)),
                Span::raw(name),
                Span::styled(s.needs.to_string(), Style::default().fg(if s.needs > 0 { warn() } else { muted() })),
                Span::styled(s.active.to_string(), Style::default().fg(if s.active > 0 { info() } else { muted() })),
                Span::styled(s.removed.to_string(), Style::default().fg(if s.removed > 0 { ok() } else { muted() })),
            ])
        })
        .collect();
    let header = Row::new(["", "source", "need", "act", "rm"]).style(Style::default().fg(subtle()).add_modifier(Modifier::BOLD));
    let t = Table::new(rows, [Constraint::Length(1), Constraint::Fill(1), Constraint::Length(4), Constraint::Length(3), Constraint::Length(3)])
        .header(header)
        .row_highlight_style(hl())
        .block(block(format!("Sources {}", app.sources.len() - 1), focused));
    let mut st = TableState::default().with_selected(Some(app.cursor[0]));
    *st.offset_mut() = first;
    f.render_stateful_widget(t, area, &mut st);
}

fn draw_findings(f: &mut Frame, area: Rect, app: &mut App) {
    let focused = app.focus == Pane::Findings;
    let scope_all = app.selected_source().is_none();
    let inner_h = area.height.saturating_sub(3) as usize;
    let first = scroll::offset(app.offset[1], app.cursor[1], app.findings.len(), inner_h);
    app.offset[1] = first;
    let rows: Vec<Row> = app
        .findings
        .iter()
        .map(|x| {
            let mut cells = vec![Span::styled(x.status.label(), Style::default().fg(status_color(x.status)))];
            if scope_all {
                cells.push(Span::raw(app.source_name(&x.source_id)));
            }
            cells.push(Span::styled(x.via.as_str(), Style::default().fg(subtle())));
            cells.push(Span::styled(field_letters(&x.matched), Style::default().fg(info())));
            let label = if x.title.is_empty() || x.title == "added by hand" { x.url.clone() } else { x.title.clone() };
            cells.push(Span::raw(label));
            cells.push(Span::styled(ago(x.last_seen), Style::default().fg(subtle())));
            Row::new(cells)
        })
        .collect();
    let mut head = vec!["status"];
    let mut widths = vec![Constraint::Length(12)];
    if scope_all {
        head.push("source");
        widths.push(Constraint::Length(18));
    }
    head.extend(["via", "CSZPERA", "listing", "seen"]);
    widths.extend([Constraint::Length(7), Constraint::Length(7), Constraint::Fill(1), Constraint::Length(5)]);

    let title = match app.selected_source() {
        Some(s) => format!("{} · {} findings", s.name, app.findings.len()),
        None => format!("All findings · {}", app.findings.len()),
    };
    let mut b = block(title, focused);
    if let Some(s) = app.selected_source() {
        let txt = format!(
            " {} {} · {} ",
            s.last_status.as_deref().unwrap_or("not scanned"),
            s.last_scan_at.map(|t| format!("{} ago", ago(t))).unwrap_or_default(),
            s.last_detail.as_deref().unwrap_or("")
        );
        b = b.title_bottom(Span::styled(txt, Style::default().fg(source_color(s.last_status.as_deref()))));
    }
    let t = Table::new(rows, widths)
        .header(Row::new(head).style(Style::default().fg(subtle()).add_modifier(Modifier::BOLD)))
        .row_highlight_style(hl())
        .block(b);
    let mut st = TableState::default().with_selected((!app.findings.is_empty()).then_some(app.cursor[1]));
    *st.offset_mut() = first;
    f.render_stateful_widget(t, area, &mut st);
    if app.findings.is_empty() {
        let msg = if app.needs_me { "nothing needs you here" } else { "no findings" };
        let r = Rect { x: area.x + 2, y: area.y + 2, width: area.width.saturating_sub(4), height: 1 };
        f.render_widget(Paragraph::new(msg).style(Style::default().fg(muted())), r);
    }
}

fn wrap(text: &str, width: usize, indent: &str) -> Vec<String> {
    let width = width.max(indent.len() + 10);
    let mut out = Vec::new();
    let mut line = indent.to_string();
    for w in text.split_whitespace() {
        if line.width() + w.width() + 1 > width && !line.trim().is_empty() {
            out.push(std::mem::replace(&mut line, indent.to_string()));
        }
        if !line.trim().is_empty() {
            line.push(' ');
        }
        line.push_str(w);
    }
    if !line.trim().is_empty() {
        out.push(line);
    }
    out
}

/// A labelled value, wrapped to `w` columns with continuation lines indented under the value.
fn kv(w: usize, k: &str, v: impl Into<String>, col: Color) -> Vec<Line<'static>> {
    let v: String = v.into();
    let width = w.saturating_sub(11).max(10);
    // URLs have no spaces to wrap at, so split them by width instead.
    let chunks: Vec<String> = if !v.contains(' ') && v.width() > width {
        v.chars().collect::<Vec<_>>().chunks(width).map(|c| c.iter().collect()).collect()
    } else {
        wrap(&v, width, "")
    };
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, c)| {
            let label = if i == 0 { format!("{k:<11}") } else { " ".repeat(11) };
            Line::from(vec![Span::styled(label, Style::default().fg(subtle())), Span::styled(c, Style::default().fg(col))])
        })
        .collect()
}

fn section(t: &str) -> Line<'static> {
    Line::from(Span::styled(t.to_string(), Style::default().fg(accent()).add_modifier(Modifier::BOLD)))
}

fn draw_detail(f: &mut Frame, area: Rect, app: &mut App) {
    let focused = app.focus == Pane::Detail;
    let w = area.width.saturating_sub(2) as usize;
    let mut lines: Vec<Line<'static>> = Vec::new();
    let title;
    match &app.detail {
        None => {
            title = "Finding".to_string();
            lines.push(Line::from(Span::styled("nothing selected", Style::default().fg(muted()))));
        }
        Some(d) => {
            let x = &d.finding;
            title = format!("Finding #{}", x.id);
            lines.push(Line::from(vec![
                Span::styled(x.status.label().to_string(), Style::default().fg(status_color(x.status)).add_modifier(Modifier::BOLD)),
                Span::styled(format!("  since {} ({} ago)", local(x.status_at), ago(x.status_at)), Style::default().fg(subtle())),
            ]));
            let src = app.catalog.get(&x.source_id);
            let domain = app.sources.iter().filter_map(|s| s.row.as_ref()).find(|r| r.id == x.source_id).map(|r| r.domain.clone()).unwrap_or_default();
            lines.extend(kv(w, "Source", format!("{} ({domain})", app.source_name(&x.source_id)), fg()));
            lines.extend(kv(w, "Kind", format!("{} via {}", x.kind, x.via), fg()));
            lines.extend(kv(w, "Profile", x.profile_id.clone(), fg()));
            lines.extend(kv(w, "URL", x.url.clone(), info()));
            if !x.title.is_empty() {
                lines.extend(kv(w, "Title", x.title.clone(), fg()));
            }
            let fields = if x.matched.fields.is_empty() {
                "none".to_string()
            } else {
                x.matched.fields.iter().map(|f| if x.matched.scoped.contains(f) { format!("{f} (from the query)") } else { f.clone() }).collect::<Vec<_>>().join(", ")
            };
            lines.extend(kv(w, "Matched", format!("name {}; {} · {} corroborating", if x.matched.name { "yes" } else { "no" }, fields, x.matched.corroborating()), fg()));
            lines.extend(kv(w, "Seen", format!("first {} · last {} ({} ago)", local(x.first_seen), local(x.last_seen), ago(x.last_seen)), fg()));
            if let Some(n) = x.next_action_at {
                lines.extend(kv(w, "Next check", format!("{} ({})", local(n), ago(n)), fg()));
            }
            lines.extend(kv(w, "Counts", format!("attempts {} · relisted {} · misses {}", x.attempts, x.relisted, x.misses), fg()));
            if let Some(r) = x.removed_at {
                lines.extend(kv(w, "Removed", local(r), ok()));
            }
            if let Some(b) = src {
                let owner = app.catalog.optout_owner(b);
                let via = if owner.id != b.id { format!(" (handled by {})", owner.name) } else { String::new() };
                let target = owner.optout.email.clone().or(owner.optout.url.clone()).unwrap_or_else(|| "none on record".into());
                lines.extend(kv(w, "Opt-out", format!("{:?}{via}: {target}", owner.optout.method).to_lowercase(), fg()));
                if !owner.requires.is_empty() {
                    lines.extend(kv(w, "Requires", owner.requires.join(", "), warn()));
                }
                if let Some(n) = &owner.optout.note {
                    lines.extend(kv(w, "Note", n.clone(), subtle()));
                }
                if let Some(e) = &owner.optout.fallback_email {
                    lines.extend(kv(w, "Fallback", e.clone(), subtle()));
                }
                let origin = match b.catalog_source.as_deref() {
                    Some("unlisted") => "added to unlisted by hand, not in BADBOOL",
                    _ => "BADBOOL (CC BY-NC-SA 4.0)",
                };
                lines.extend(kv(w, "Catalog", origin, subtle()));
                if let Some(pr) = &b.probe {
                    lines.extend(kv(w, "Probe", pr.clone(), subtle()));
                }
            }
            if !x.snippet.is_empty() {
                lines.push(Line::raw(""));
                lines.push(section("Listing text"));
                for l in wrap(&x.snippet, w, "  ") {
                    lines.push(Line::from(Span::styled(l, Style::default().fg(fg()))));
                }
            }
            if !d.requests.is_empty() {
                lines.push(Line::raw(""));
                lines.push(section(&format!("Requests {}", d.requests.len())));
                for r in &d.requests {
                    lines.push(Line::from(vec![
                        Span::styled(format!("  {} ", local(r.sent_at)), Style::default().fg(subtle())),
                        Span::raw(format!("#{} → {} ", r.attempt, r.to_addr)),
                        Span::styled(format!("{} trace {}", r.message_id, r.trace_id), Style::default().fg(muted())),
                    ]));
                }
            }
            if !d.links.is_empty() {
                lines.push(Line::raw(""));
                lines.push(section(&format!("Links from replies {}", d.links.len())));
                for l in &d.links {
                    let col = if l.decision == "followed" { ok() } else { warn() };
                    let status = l.http_status.map(|s| format!(" HTTP {s}")).unwrap_or_default();
                    lines.push(Line::from(vec![
                        Span::styled(format!("  {} ", local(l.at)), Style::default().fg(subtle())),
                        Span::styled(format!("{}{status} ", l.decision), Style::default().fg(col)),
                        Span::styled(l.reason.clone(), Style::default().fg(subtle())),
                    ]));
                    for u in wrap(&l.url, w, "    ") {
                        lines.push(Line::from(Span::styled(u, Style::default().fg(info()))));
                    }
                }
            }
            lines.push(Line::raw(""));
            lines.push(section(&format!("Timeline {}", d.events.len())));
            for e in &d.events {
                lines.push(Line::from(vec![
                    Span::styled(format!("  {} ", local(e.at)), Style::default().fg(subtle())),
                    Span::styled(format!("{:<4} ", e.actor), Style::default().fg(highlight())),
                    Span::styled(format!("{} ", e.kind), Style::default().fg(accent())),
                    Span::styled(format!("trace {}", e.trace_id), Style::default().fg(muted())),
                ]));
                for l in wrap(&e.detail, w, "    ") {
                    lines.push(Line::raw(l));
                }
            }
        }
    }
    app.detail_len = lines.len();
    app.cursor[2] = app.cursor[2].min(lines.len().saturating_sub(1));
    let inner_h = area.height.saturating_sub(2) as usize;
    let first = scroll::offset(app.offset[2], app.cursor[2], lines.len(), inner_h);
    app.offset[2] = first;
    let shown: Vec<Line> = lines
        .into_iter()
        .enumerate()
        .skip(first)
        .take(inner_h)
        .map(|(i, l)| if focused && i == app.cursor[2] { l.style(Style::default().bg(selection())) } else { l })
        .collect();
    f.render_widget(Paragraph::new(shown).block(block(title, focused)), area);
}

fn draw_footer(f: &mut Frame, area: Rect, app: &App) {
    let line = if let Some(Prompt::AddUrl { source, text }) = &app.prompt {
        Line::from(vec![
            Span::styled(format!(" listing URL for {source}: "), Style::default().fg(accent())),
            Span::raw(text.clone()),
            Span::styled("█", Style::default().fg(accent())),
            Span::styled("  Enter add · Esc cancel", Style::default().fg(muted())),
        ])
    } else if let Some((at, msg, err)) = app.status.as_ref().filter(|(at, _, _)| at.elapsed().as_secs() < 6) {
        let _ = at;
        Line::from(Span::styled(format!(" {msg}"), Style::default().fg(if *err { error() } else { ok() })))
    } else {
        Line::from(Span::styled(
            " n/e move · h/i pane · t needs-you · y it's me · x not me · d done · u reopen · R removed · c copy URL · o copy opt-out · L add URL · r scan · F flow · ? help · q quit",
            Style::default().fg(subtle()),
        ))
    };
    f.render_widget(Paragraph::new(line).style(Style::default().bg(surface())), area);
}

fn draw_help(f: &mut Frame, area: Rect) {
    let text = [
        ("n/e ↑/↓ N/E PgUp/PgDn g/G", "move in the focused pane"),
        ("h/i ←/→ Enter Tab", "move focus along sources › findings › finding"),
        ("t", "only findings that need you"),
        ("y", "it's me: review → queued (email) or form task"),
        ("x", "not me"),
        ("d", "done: form sent / checked by hand / link opened"),
        ("u", "reopen into review"),
        ("R", "mark removed (checked by hand)"),
        ("c / o", "copy listing URL / opt-out URL or address (OSC 52)"),
        ("L", "add a listing URL to the selected broker"),
        ("r", "start a scan now (unlisted-scan.service)"),
        ("F", "data flow view (Esc to return)"),
        ("CSZPERA", "matched: city street zip phone email relative age; lower case = from the query"),
    ];
    let w = 76.min(area.width);
    let h = (text.len() as u16 + 2).min(area.height);
    let r = Rect { x: area.x + (area.width - w) / 2, y: area.y + (area.height - h) / 2, width: w, height: h };
    let lines: Vec<Line> = text
        .iter()
        .map(|(k, v)| Line::from(vec![Span::styled(format!(" {k:<24}"), Style::default().fg(accent())), Span::styled(v.to_string(), Style::default().fg(fg()))]))
        .collect();
    f.render_widget(Clear, r);
    f.render_widget(Paragraph::new(lines).style(Style::default().bg(surface())).block(block("Keys".into(), true)), r);
}

#[cfg(test)]
mod tests {
    use ratatui::{Terminal, backend::TestBackend};

    use super::*;
    use crate::{
        catalog::Catalog,
        config::Config,
        db::{Db, NewFinding},
        matcher::Match,
        model::{Kind, Via},
        tui::app::App,
    };

    fn screen(term: &Terminal<TestBackend>) -> String {
        let buf = term.backend().buffer();
        (0..buf.area.height).map(|y| (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect::<String>() + "\n").collect()
    }

    fn app() -> App {
        let catalog = Catalog::load(None).unwrap();
        let db = Db::memory("tui");
        db.sync_sources(&catalog).unwrap();
        let m = Match { name: true, fields: vec!["city".into(), "relative".into(), "age".into()], scoped: vec!["city".into()] };
        for (src, url, status) in [
            ("spokeo", "https://www.spokeo.com/Jordan-Example/Wisconsin/Eau-Claire/p1", Status::FormTask),
            ("intelius", "https://www.intelius.com/people/jordan-example/2", Status::Requested),
            ("radaris", "https://radaris.com/~Jordan-Example/3", Status::Removed),
        ] {
            db.insert(&NewFinding { profile_id: "me", source_id: src, kind: Kind::Listing, via: Via::Direct, url, title: "Jordan Example, Age 36", snippet: "Resided in Eau Claire, WI. Relatives: Casey Example", matched: &m, status }).unwrap();
        }
        db.set_source_status("spokeo", "ok", "direct: 3 result cards, 1 name you").unwrap();
        db.set_source_status("whitepages", "blocked", "direct: HTTP 403 bot challenge").unwrap();
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let (_layer, flow) = flowmap::layer(&crate::telemetry::topology());
        App::new(db, Config::default(), catalog, tx, flow)
    }

    /// Classic Colemak: n/e move, i/h move the focus along the depth; j/k/l do nothing.
    #[test]
    fn keys_are_colemak() {
        use crate::tui::app::Pane;
        use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
        let mut a = app();
        let press = |a: &mut App, c: char| a.on_event(Event::Key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE)));
        // It opens on the findings; h goes back to the sources.
        assert_eq!(a.focus, Pane::Findings);
        press(&mut a, 'h');
        assert_eq!(a.focus, Pane::Sources);
        press(&mut a, 'n');
        press(&mut a, 'n');
        press(&mut a, 'e');
        assert_eq!(a.cursor[0], 1);
        press(&mut a, 'j');
        press(&mut a, 'l');
        assert_eq!((a.cursor[0], a.focus), (1, Pane::Sources), "j and l no longer move");
        press(&mut a, 'i');
        assert_eq!(a.focus, Pane::Findings);
        press(&mut a, 'h');
        assert_eq!(a.focus, Pane::Sources);
    }

    #[test]
    fn three_views_when_wide_one_when_narrow() {
        let mut a = app();
        let mut term = Terminal::new(TestBackend::new(170, 32)).unwrap();
        term.draw(|f| draw(f, &mut a)).unwrap();
        let s = screen(&term);
        println!("{s}");
        for want in ["Sources 40", "All sources", "All findings · 3", "Finding #", "form task", "requested", "removed", "c····RA", "2 corroborating", "Timeline"] {
            assert!(s.contains(want), "missing {want:?}");
        }

        let mut term = Terminal::new(TestBackend::new(90, 24)).unwrap();
        term.draw(|f| draw(f, &mut a)).unwrap();
        let s = screen(&term);
        println!("{s}");
        assert!(s.contains("All findings") && !s.contains("Sources 40") && !s.contains("Timeline"), "narrow: only the focused pane");
    }
}
