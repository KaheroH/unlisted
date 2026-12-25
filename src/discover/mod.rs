//! Discovery: broker search pages, the search index (Brave), and breach exposure (HIBP).

pub mod broker;
pub mod hibp;
pub mod search;

use crate::{matcher::Match, model::Via};

/// One result that names the profile.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub url: String,
    pub title: String,
    pub snippet: String,
    pub via: Via,
    pub matched: Match,
}

/// Collapse whitespace and cap the length, for snippets stored and shown in the TUI.
pub fn clean_text(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max));
    for w in s.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(w);
        if out.len() >= max {
            let mut cut = max;
            while !out.is_char_boundary(cut) {
                cut -= 1;
            }
            out.truncate(cut);
            out.push('…');
            break;
        }
    }
    out
}
