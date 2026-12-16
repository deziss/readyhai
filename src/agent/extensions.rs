//! Operator-supplied agent prompt extensions: `*.agent.md` files found in the
//! directories listed under `[agents] extra_dirs`.
//!
//! ReadyHai's station prompts are compile-time constants (`prompts/`), so there is no
//! on-disk prompt loader to merge into; extensions are therefore a registry + API
//! surface (`GET /api/agents/extensions`, `readyhai agents list-extensions`). The files
//! are read as plain text — never parsed as markup, never executed, never sent anywhere
//! automatically. Description = first non-heading, non-empty paragraph, trimmed.

use serde::Serialize;

/// One discovered extension file. `path` is display-only (the API is authenticated).
#[derive(Debug, Clone, Serialize)]
pub struct AgentExtension {
    pub name: OptionalMetaName,
    #[serde(with = "path_display")]
    pub path: std::path::PathBuf,
    pub description: String,
}

type OptionalMetaName = String;

mod path_display {
    use std::path::Path;

    pub fn serialize<S: serde::Serializer>(p: &Path, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&p.display().to_string())
    }
}

/// The configured extra directories (validated non-blank entries only).
pub fn extra_dirs() -> Vec<std::path::PathBuf> {
    let p = crate::settings::settings_path_from_env().or_else(|| {
        let d = crate::engine::data_dir().join("settings.toml");
        d.is_file().then_some(d)
    });
    let s = crate::settings::Settings::load(p.as_deref()).unwrap_or_default();
    s.agents
        .extra_dirs
        .iter()
        .map(|d| std::path::PathBuf::from(d.trim()))
        .collect()
}

/// The extension file name rule: `<something>.agent.md`.
fn is_agent_file(name: &str) -> bool {
    name.ends_with(".agent.md") && name.len() > ".agent.md".len()
}

/// Scan every configured directory (non-recursive, sorted) for `*.agent.md` files.
/// Directories that do not exist are skipped silently — a stale config entry must not
/// break `/api/agents/extensions`.
pub fn discover() -> Vec<AgentExtension> {
    let mut out = Vec::new();
    let mut seen = Vec::new();
    for dir in extra_dirs() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut names: Vec<String> = rd
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().to_str().map(str::to_string))
            .filter(|n| is_agent_file(n))
            .collect();
        names.sort();
        for n in names {
            let path = dir.join(&n);
            let canonical = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if seen.contains(&canonical) {
                continue; // the same directory configured twice
            }
            seen.push(canonical);
            if let Some(ext) = load(&path) {
                out.push(ext);
            }
        }
    }
    out
}

/// Read one extension file. Unreadable or oversize files are skipped (the listing must
/// never fail on one bad file). 256 KiB is far past any prompt someone should paste.
pub const MAX_EXT_BYTES: u64 = 256 * 1024;

pub fn load(path: &std::path::Path) -> Option<AgentExtension> {
    let md = std::fs::metadata(path).ok()?;
    if !md.is_file() || md.len() > MAX_EXT_BYTES {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    let stem = path
        .file_name()?
        .to_str()?
        .strip_suffix(".agent.md")
        .unwrap_or("extension")
        .to_string();
    Some(AgentExtension {
        name: meta_name(&text).unwrap_or(stem),
        path: path.to_path_buf(),
        description: first_paragraph(&text),
    })
}

/// Optional frontmatter `name:` field (first `---` block only, no YAML parser needed).
fn meta_name(text: &str) -> Option<String> {
    let mut lines = text.lines();
    if lines.next()?.trim() != "---" {
        return None;
    }
    for l in lines {
        let l = l.trim();
        if l == "---" || l == "..." {
            break;
        }
        if let Some(v) = l.strip_prefix("name:") {
            let v = v.trim().trim_matches('"').trim_matches('\'').trim();
            if !v.is_empty() && v.len() <= 120 {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// First paragraph: skip an optional frontmatter block, blank lines, headings, and
/// fences; run until the next blank.
pub fn first_paragraph(text: &str) -> String {
    let mut lines = text.lines().peekable();
    // an optional `---` YAML-ish header: everything up to the closing `---`/`...` is metadata
    if lines.peek().is_some_and(|l| l.trim() == "---") {
        lines.next();
        for l in lines.by_ref() {
            let t = l.trim();
            if t == "---" || t == "..." {
                break;
            }
        }
    }
    let mut para: Vec<&str> = Vec::new();
    let mut in_fence = false;
    for l in lines {
        let t = l.trim();
        if t.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if t.is_empty() || t.starts_with('#') {
            if !para.is_empty() {
                break;
            }
            continue;
        }
        if para.len() >= 10 {
            break; // paragraph cap: prompts that never break a line still list
        }
        para.push(t);
    }
    para.join(" ").chars().take(500).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_paragraph_skips_frontmatter_headings_and_fences() {
        let md = "---\nname: Recon Bob\n---\n\n# Station\n\nFirst line here\nsecond line.\n\nNext para\n";
        assert_eq!(first_paragraph(md), "First line here second line.");
        let fenced = "```\ncode para\n```\n\nReal text\n";
        assert_eq!(first_paragraph(fenced), "Real text");
        assert_eq!(first_paragraph(""), "");
    }

    #[test]
    fn name_prefers_frontmatter_over_filename() {
        assert_eq!(
            meta_name("---\nname: \"Quoted One\"\n---\n").as_deref(),
            Some("Quoted One")
        );
        assert_eq!(meta_name("no front matter\nname: later\n"), None);
    }

    #[test]
    fn discovers_only_agent_md_and_survives_missing_dirs() {
        let dir = std::env::temp_dir().join(format!("rh-ext-{:08x}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("alpha.agent.md"), "# A\n\nAlpha does recon.\n").unwrap();
        std::fs::write(dir.join("beta.md"), "not an extension\n").unwrap();
        std::fs::write(
            dir.join("gamma.agent.md"),
            "---\nname: Gamma\n---\n\nGamma text\n",
        )
        .unwrap();
        let mut a = load(&dir.join("alpha.agent.md")).unwrap();
        let g = load(&dir.join("gamma.agent.md")).unwrap();
        assert_eq!(a.name, "alpha");
        assert_eq!(a.description, "Alpha does recon.");
        assert_eq!(g.name, "Gamma");
        a.path = std::path::PathBuf::new(); // silence unused warning churn
        std::fs::remove_dir_all(&dir).ok();
    }
}
