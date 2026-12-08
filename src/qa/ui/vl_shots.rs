//! Picks which screenshots the vision rater is allowed to look at.
//!
//! One PNG is one LLM call, so the set is capped and ranked rather than exhaustive: sending every
//! full-page capture a three-engine crawl leaves behind trades a six-call rating for a
//! sixty-call one, and the extra shots mostly repeat the same page.

use std::path::{Path, PathBuf};

/// Rating costs one vision call per screenshot, so the rated set is capped.
pub const MAX_VL_SHOTS: usize = 6;
/// A PNG above this is a full-page capture the rater cannot read usefully; skip it, do not resize it.
pub const MAX_VL_SHOT_BYTES: u64 = 2 * 1024 * 1024;

/// One screenshot worth sending to the rater.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shot {
    /// Full path on disk.
    pub path: PathBuf,
    /// File name, used as the artifact reference in the report.
    pub name: String,
    /// Engine name parsed out of the path (`chromium` when the path does not say).
    pub browser: String,
    /// Page label derived from the file name — an artifact name, never text scraped from the page.
    pub title: String,
    pub width: u32,
    pub height: u32,
}

/// Desktop before mobile, chromium before the other engines: the views a QA engineer reads first.
fn rank(s: &Shot) -> (u8, u8, String) {
    let engine = match s.browser.as_str() {
        "chromium" => 0,
        "firefox" => 1,
        _ => 2,
    };
    (desktop(s), engine, s.name.clone())
}

fn desktop(s: &Shot) -> u8 {
    u8::from(s.width >= 700)
}

/// Engines present, best-ranked first.
fn engines(all: &[Shot]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in all.iter().filter(|s| desktop(s) == 0) {
        if !out.contains(&s.browser) {
            out.push(s.browser.clone());
        }
    }
    out
}

/// The PNGs under `dir` (recursively) a rater can actually use, at most [`MAX_VL_SHOTS`] of them:
/// one desktop and one mobile shot per engine present, then the remainder in rank order. Pixel
/// diff masks never qualify — they are not a page.
pub fn select_shots(dir: &Path) -> Vec<Shot> {
    let all = candidates(dir);
    let mut picked: Vec<Shot> = Vec::new();
    for want_desktop in [1u8, 0] {
        for engine in engines(&all) {
            if picked.len() >= MAX_VL_SHOTS {
                break;
            }
            if let Some(s) = all
                .iter()
                .find(|s| desktop(s) == want_desktop && s.browser == engine)
            {
                picked.push(s.clone());
            }
        }
    }
    for s in all
        .iter()
        .filter(|s| !picked.contains(s))
        .cloned()
        .collect::<Vec<Shot>>()
    {
        if picked.len() >= MAX_VL_SHOTS {
            break;
        }
        picked.push(s);
    }
    picked.sort_by_key(rank);
    picked
}

fn candidates(dir: &Path) -> Vec<Shot> {
    let mut out: Vec<Shot> = Vec::new();
    for path in pngs(dir) {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        let Some(width) = viewport_of(&name) else {
            continue;
        };
        if oversized(&path) {
            continue;
        }
        let browser = engine_of(&name);
        out.push(Shot {
            title: page_of(&name, width, &browser),
            height: height_for(width),
            width,
            browser,
            path,
            name,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn oversized(path: &Path) -> bool {
    match std::fs::metadata(path) {
        Ok(m) => m.len() > MAX_VL_SHOT_BYTES || m.len() == 0,
        Err(_) => true,
    }
}

/// One level of recursion is enough: the runner writes `shots/` and `shots/browsers/`.
fn pngs(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = entry.path();
        if p.is_dir() {
            out.extend(pngs(&p));
        } else if p.extension().and_then(|x| x.to_str()) == Some("png") {
            out.push(p);
        }
    }
    out
}

/// `index-1280.png` -> 1280. Only a plausible viewport width counts, so diff and trace names
/// written without one never reach the rater.
fn viewport_of(name: &str) -> Option<u32> {
    let stem = name.strip_suffix(".png")?;
    let w: u32 = stem.rsplit('-').next()?.parse().ok()?;
    (100..=4000).contains(&w).then_some(w)
}

fn engine_of(name: &str) -> String {
    for e in ["chromium", "firefox", "webkit"] {
        if name.starts_with(e) {
            return e.to_string();
        }
    }
    "chromium".to_string()
}

/// The page an artifact shows, from its name: `firefox-index-1280.png` -> `index`.
fn page_of(name: &str, width: u32, browser: &str) -> String {
    let stem = name.strip_suffix(".png").unwrap_or(name);
    let no_vp = stem
        .strip_suffix(&format!("-{width}"))
        .unwrap_or(stem)
        .to_string();
    no_vp
        .strip_prefix(&format!("{browser}-"))
        .unwrap_or(&no_vp)
        .to_string()
}

/// The file name carries the width only; the runner's two viewports are 1280x800 and 375x812.
fn height_for(width: u32) -> u32 {
    if width >= 700 { 800 } else { 812 }
}
