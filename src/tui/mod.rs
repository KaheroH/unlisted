//! The terminal UI: `unlisted` or `unlisted tui`.

pub mod app;
pub mod ui;

use std::{io::Write as _, time::Duration};

use color_eyre::eyre::{Context as _, Result};
use crossterm::event::EventStream;
use futures::StreamExt;

use crate::{catalog::Catalog, config::Config, db::Db};

#[tracing::instrument(skip_all, err)]
pub async fn run(cfg: Config, catalog: Catalog, flow: flowmap::Flow) -> Result<()> {
    let db = Db::open(&cfg.db_path(), "tui")?;
    db.sync_sources(&catalog)?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut app = app::App::new(db, cfg, catalog, tx, flow);
    let mut terminal = ratatui::init();
    let mut events = EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    tracing::info!("TUI started; re-reading the store every 2 s");
    let res: Result<()> = async {
        loop {
            terminal.draw(|f| ui::draw(f, &mut app)).wrap_err("drawing frame")?;
            if let Some(seq) = app.osc52.take() {
                terminal.backend_mut().write_all(seq.as_bytes()).wrap_err("writing OSC 52")?;
                terminal.backend_mut().flush().wrap_err("flushing OSC 52")?;
            }
            tokio::select! {
                ev = events.next() => match ev {
                    Some(Ok(ev)) => app.on_event(ev),
                    Some(Err(e)) => return Err(e).wrap_err("reading terminal events"),
                    None => break,
                },
                Some(m) = rx.recv() => app.on_msg(m),
                _ = tick.tick() => app.refresh(),
            }
            if app.quit {
                break;
            }
        }
        Ok(())
    }
    .await;
    ratatui::restore();
    res
}
