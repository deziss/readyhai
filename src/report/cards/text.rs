//! Shared one-line text helpers and budgets for the triage-card board.

/// Most cards on the board; the rest are counted and left to the JSON/SARIF report.
pub const CARDS_MAX: usize = 50;
/// Most rules listed in the P0 band; the remainder is counted.
pub const P0_MAX: usize = 20;
/// Locations printed per card before the remainder is counted.
pub const LOC_SHOW: usize = 3;
/// EPSS probability at or above which a finding counts as likely exploitable.
pub const EPSS_HOT: f64 = 0.5;
/// Text budgets in characters: `Do:` / risk line, title, identifiers inside code spans.
pub const DO_MAX: usize = 120;
pub const TITLE_MAX: usize = 100;
pub const ID_MAX: usize = 80;

/// One-line text. Nothing is escaped (Markdown output, same convention as `pr.rs`); control
/// characters and backticks become spaces so a code span survives whatever the target contains.
pub fn text(s: &str) -> String {
    s.chars()
        .map(|c| if c == '`' || c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn code(s: &str) -> String {
    let one = text(s);
    if one.is_empty() {
        return "-".into();
    }
    clip(&one, ID_MAX)
}

pub fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let head: String = s.chars().take(max.saturating_sub(1)).collect();
    format!("{}\u{2026}", head.trim_end())
}

pub fn first_sentence(s: &str) -> Option<String> {
    let one = text(s);
    if one.is_empty() {
        return None;
    }
    let ch: Vec<char> = one.chars().collect();
    let end = ch
        .iter()
        .enumerate()
        .find(|(i, c)| {
            matches!(c, '.' | '!' | '?') && ch.get(i + 1).is_none_or(|nx| nx.is_whitespace())
        })
        .map_or(ch.len(), |(i, _)| i + 1);
    Some(clip(&ch[..end].iter().collect::<String>(), DO_MAX))
}
