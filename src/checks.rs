//! Check registry ("mods"). Built-in modules contribute `checks()`; external
//! plugins (plugins/<name>/plugin.toml) are loaded by `tools::plugin_checks`.
//! The engine filters by target kind and profile.
use crate::ctx::Ctx;
use crate::model::{CheckOutput, Profile, TargetKind};

pub type RunFn = Box<dyn Fn(&Ctx) -> anyhow::Result<CheckOutput> + Send + Sync>;

pub struct Check {
    pub id: String,
    pub title: String,
    pub kinds: Vec<TargetKind>,
    pub min_profile: Profile,
    /// Container-backed tool name (reported; check is skipped when docker is absent).
    pub tool: Option<String>,
    /// Intrusive checks need `--profile deep` and a nonprod host: a public host not marked
    /// `env = "prod"` in scope.toml, or an entry listed `env = "nonprod"`.
    pub intrusive: bool,
    /// Senior-QA check: runs only under `readyhai qa`.
    pub qa: bool,
    pub run: RunFn,
}

impl Check {
    pub fn new(
        id: &str,
        title: &str,
        kinds: &[TargetKind],
        min_profile: Profile,
        run: impl Fn(&Ctx) -> anyhow::Result<CheckOutput> + Send + Sync + 'static,
    ) -> Self {
        Check {
            id: id.into(),
            title: title.into(),
            kinds: kinds.to_vec(),
            min_profile,
            tool: None,
            intrusive: false,
            qa: false,
            run: Box::new(run),
        }
    }
    pub fn tool(mut self, tool: &str) -> Self {
        self.tool = Some(tool.into());
        self
    }
    #[allow(dead_code)]
    pub fn qa(mut self) -> Self {
        self.qa = true;
        self
    }
    pub fn intrusive(mut self) -> Self {
        self.intrusive = true;
        self
    }
}

pub fn all(plugin_dir: Option<&std::path::Path>) -> Vec<Check> {
    let mut v = crate::rules::checks();
    v.extend(crate::code_audit::checks());
    v.extend(crate::tools::checks());
    v.extend(crate::web::checks());
    v.extend(crate::host::checks());
    v.extend(crate::android::checks());
    v.extend(crate::qa::checks());
    v.extend(crate::supply::checks());
    v.extend(crate::exploits::ai_agent::checks());
    if let Some(d) = plugin_dir {
        v.extend(crate::tools::plugin_checks(d));
    }
    v
}

#[cfg(test)]
mod doc_parity_tests {
    use super::*;

    /// The registry is the only source of truth for "how many checks ship", and three docs
    /// quoted a hand-copied number. Those numbers had drifted (they said 47 / 46 built-ins and
    /// two intrusive checks; the registry prints 71 and three, `qa.pentest.jwt_tamper` having
    /// joined since they were written), which is exactly the class of claim a reader cannot
    /// check. So the counts and the intrusive list in the prose are pinned here against
    /// `all()`: change a check, and the doc line has to be updated in the same commit.
    #[test]
    fn the_check_catalog_doc_matches_the_registry() {
        let all = all(None);
        let ids: Vec<&str> = all.iter().map(|c| c.id.as_str()).collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            sorted.len(),
            ids.len(),
            "two checks share an id, so `readyhai checks` cannot be counted"
        );
        let intrusive: Vec<&str> = all
            .iter()
            .filter(|c| c.intrusive)
            .map(|c| c.id.as_str())
            .collect();

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let md = std::fs::read_to_string(root.join("docs/checks.md"))
            .expect("docs/checks.md must exist");
        let want = format!(
            "{} built-in checks ({} `[intrusive]`",
            ids.len(),
            intrusive.len()
        );
        assert!(
            md.contains(&want),
            "docs/checks.md does not state the registry's own numbers; it must contain              {want:?} (registry: {} checks, intrusive = {:?})",
            ids.len(),
            intrusive
        );
        for id in &intrusive {
            assert!(
                md.contains(id),
                "intrusive check `{id}` must be named in docs/checks.md — an operator                  choosing `--profile deep` has to be able to see what will be sent"
            );
        }

        // Every id the CLI prints must be written down somewhere. The QA families
        // (`qa.pentest.*`, `qa.data.*`, `qa.design.*`) are catalogued in docs/qa.md rather
        // than the scan index, so either file satisfies this; what it forbids is a shipped
        // check that appears in no documentation at all.
        let qa = std::fs::read_to_string(root.join("docs/qa.md")).expect("docs/qa.md must exist");
        let undocumented: Vec<&str> = ids
            .iter()
            .copied()
            .filter(|id| !md.contains(id) && !qa.contains(id))
            .collect();
        assert!(
            undocumented.is_empty(),
            "checks with no documentation anywhere: {undocumented:?}"
        );
    }
}
