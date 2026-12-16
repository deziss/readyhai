//! The toolbox registry: what a source is, which kinds exist, and the URL/id rules a
//! source must pass before anything touches `git`.
//!
//! The registry is inert metadata. Adding a source never clones, builds, or runs
//! anything — installation is a separate, explicit, guarded operation
//! (see [`crate::toolbox::installer`]).

use serde::{Deserialize, Serialize};

/// Upper bound for a source id; ids double as directory names under `toolbox/repos/`.
pub const MAX_ID_LEN: usize = 64;

/// What a curated source is good for. Kept coarse on purpose: the kind drives grouping
/// in the UI, the tags carry the nuance. `gdb-plugin`-style tools are `Exploitation`
/// with a `gdb-plugin` tag so the eight kinds stay a closed, serialisable set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    Exploitation,
    Recon,
    Payloads,
    Kernel,
    Mobile,
    Appliance,
    Reference,
    Apple,
}

impl SourceKind {
    pub const ALL: [SourceKind; 8] = [
        SourceKind::Exploitation,
        SourceKind::Recon,
        SourceKind::Payloads,
        SourceKind::Kernel,
        SourceKind::Mobile,
        SourceKind::Appliance,
        SourceKind::Reference,
        SourceKind::Apple,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Exploitation => "exploitation",
            Self::Recon => "recon",
            Self::Payloads => "payloads",
            Self::Kernel => "kernel",
            Self::Mobile => "mobile",
            Self::Appliance => "appliance",
            Self::Reference => "reference",
            Self::Apple => "apple",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let r = raw.trim().to_ascii_lowercase();
        SourceKind::ALL.into_iter().find(|k| k.as_str() == r)
    }
}

impl std::fmt::Display for SourceKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a source came from: the built-in curated catalog (read-only, pinned) or an
/// operator-added custom source (persisted, removable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceOrigin {
    Builtin,
    Custom,
}

/// One installable third-party repository. `ref_or_commit` is the pin: a branch or tag
/// name. Built-in sources always carry one (a floating default branch is not a pin an
/// audit can reason about); a custom source without one falls back to the remote default
/// and the installer says so loudly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSource {
    pub id: String,
    pub name: String,
    pub description: String,
    pub url: String,
    /// Branch or tag name to check out (`master`, `v6.4.0`, ...).
    #[serde(rename = "ref", alias = "ref_or_commit")]
    pub ref_or_commit: String,
    pub kind: SourceKind,
    /// SPDX id when confidently known, `"unknown"` when not — never a guess.
    pub license: String,
    pub tags: Vec<String>,
    /// Binary or module hint (e.g. `msfconsole`), informational only. ReadyHai never
    /// runs it, and nothing here resolves it against `$PATH`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmd: Option<String>,
}

/// True when a git ref/component name is safe to pass to `git`: no control characters,
/// no leading `-` (a ref must never look like an option), no `..`, no `~^:?*[`, no space.
pub fn valid_ref_name(r: &str) -> bool {
    !r.is_empty()
        && r.len() <= 200
        && !r.starts_with('-')
        && !r.contains("..")
        && !r.contains(['@', '{', '}', '\\', ' ', ':', '?', '*', '[', '^', '~'])
        && r.split('/').all(|seg| {
            !seg.is_empty()
                && !seg.starts_with('.')
                && !seg.ends_with(".lock")
                && seg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        })
}

/// Ids double as directory names, so they are path-safe by construction:
/// `[a-z0-9][a-z0-9._-]*`, never starting with `.`, no separators, no `..`.
pub fn valid_tool_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && !id.starts_with('.')
        && !id.starts_with('-')
        && !id.contains('/')
        && !id.contains('\\')
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

/// The URL grammar a user-supplied source may use:
/// `https://github.com/<owner>/<repo>` or `https://gitlab.com/<owner>/<repo>`
/// (optional `.git`), exactly two path segments, no credentials, query or fragment.
/// Plain local paths are refused; the installer's test-only constructor accepts a
/// `file://` URL instead, which still goes through `protocol.file.allow` handling.
pub fn valid_source_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    if rest.contains(['@', '?', '#']) {
        return false;
    }
    let Some((host, path)) = rest.split_once('/') else {
        return false;
    };
    if !matches!(host, "github.com" | "gitlab.com") {
        return false;
    }
    let path = path.strip_suffix(".git").unwrap_or(path);
    let mut segs = path.split('/');
    let (Some(owner), Some(repo), None) = (segs.next(), segs.next(), segs.next()) else {
        return false;
    };
    two_segment_owner_repo(owner, repo)
}

fn two_segment_owner_repo(owner: &str, repo: &str) -> bool {
    let ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && !s.starts_with('.')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    };
    ok(owner) && ok(repo)
}

/// Schemes the installer may hand to `git`. `file://` is only reachable through the
/// test-only constructor, and it is listed here so `install_at`-style callers can
/// re-check the scheme they were given.
pub fn valid_clone_url(url: &str) -> bool {
    if !(url.starts_with("https://") || url.starts_with("file://")) {
        // `git@host:owner/repo` carries the credentials/host in one blob; accept it only
        // in its plain form (no path traversal characters, no options).
        return url.starts_with("git@")
            && url.contains(':')
            && !url.contains([' ', '/', '?', '#', '-'])
            || (url.starts_with("ssh://")
                && !url.contains('?')
                && !url.contains('#')
                && !url.contains("://"));
    }
    if url.starts_with("https://") {
        return valid_source_url(url);
    }
    // file:// — absolute only, no query/fragment, and never `file://host/...`
    let Some(path) = url.strip_prefix("file://") else {
        return false;
    };
    !url.contains("file://*")
        && !path.contains(['?', '#'])
        && path.starts_with('/')
        && std::path::Path::new(path).is_absolute()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_directory_safe() {
        for ok in ["metasploit-framework", "a", "x_1.2", "k8tools"] {
            assert!(valid_tool_id(ok), "{ok}");
        }
        for bad in [
            "",
            "..",
            "-x",
            ".hidden",
            "a/b",
            "A",
            "x y",
            "x\0",
            "../evil",
            &"a".repeat(65),
        ] {
            assert!(!valid_tool_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn refs_cannot_become_options_or_paths() {
        for ok in ["master", "v6.4.0", "release-6.4", "feat+1"] {
            assert!(valid_ref_name(ok), "{ok}");
        }
        for bad in [
            "", "-b", "a..b", "a b", "a^{", "a/", "a/.lock", "a:',", "?a", ".tag",
        ] {
            assert!(!valid_ref_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn sources_are_github_or_gitlab_two_segment_https() {
        for ok in [
            "https://github.com/rapid7/metasploit-framework",
            "https://gitlab.com/owner/repo.git",
        ] {
            assert!(valid_source_url(ok), "{ok}");
        }
        for bad in [
            "http://github.com/a/b",
            "https://github.com/a",
            "https://github.com/a/b/c",
            "https://github.com/a/b?token=1",
            "https://evil.example/a/b",
            "https://github.com/@evil/a",
            "https://githb.com/a/b",
            "file:///tmp/x",
            "/tmp/x",
            "https://evil.example/#@github.com/a/b",
            "",
        ] {
            assert!(!valid_source_url(bad), "{bad:?}");
        }
    }

    #[test]
    fn clone_urls_are_scheme_whitelisted() {
        assert!(valid_clone_url("https://github.com/a/b"));
        assert!(valid_clone_url("file:///tmp/rh-fixture/x"));
        // A local path without a scheme is never a clone URL.
        assert!(!valid_clone_url("/tmp/x"));
        assert!(!valid_clone_url("file://relative"));
        assert!(!valid_clone_url("https://evil.example/a/b"));
    }

    #[test]
    fn kinds_round_trip() {
        for k in SourceKind::ALL {
            assert_eq!(SourceKind::parse(k.as_str()), Some(k));
            assert_eq!(k.to_string(), k.as_str());
        }
        assert_eq!(SourceKind::parse("gdb-plugin"), None);
        assert_eq!(SourceKind::parse(""), None);
    }
}
