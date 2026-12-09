//! Autonomous LLM Observe-Decide-Act browser agent runner (`runners/playwright/browser_agent.mjs`).
//!
//! Supports both in-app Playwright engines and attaching to the operator's host Chromium-family
//! browser over CDP (`READYHAI_CDP_URL` / `READYHAI_USE_USER_BROWSER`).

#![allow(dead_code)]

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use super::browsers::cdp_url_for_container;
use super::browsers::reuse::{self, Reuse};
use super::image::{HINT, container_base, is_local, is_missing_image, playwright_image};
use crate::ctx::Ctx;
use crate::llm::{ApiKey, LlmConfig, container_loopback_to_host};
use crate::tools::ToolSpec;

/// Default reasoning model when no model is explicitly configured.
pub const DEFAULT_REASONING_MODEL: &str = "qwen3.8-flash-next";

/// Which browser backend drives the autonomous reasoning loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserEngineMode {
    /// Launch a fresh headless browser inside the Playwright runner container.
    #[default]
    Playwright,
    /// Attach to an existing Chromium-family browser on the host over CDP.
    HostCdp,
}

impl BrowserEngineMode {
    pub fn from_reuse(reuse: &Reuse) -> Self {
        match reuse {
            Reuse::Attached(_) => Self::HostCdp,
            Reuse::Off | Reuse::RequestedNotFound => Self::Playwright,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Playwright => "playwright",
            Self::HostCdp => "host_cdp",
        }
    }
}

/// Configuration for one autonomous browser reasoning run.
#[derive(Debug, Clone)]
pub struct ReasoningBrowserRequest {
    pub base_url: String,
    pub goal: String,
    pub engine_mode: BrowserEngineMode,
    pub browser: String,
    pub cdp_url: Option<String>,
    pub cdp_browser: Option<String>,
    pub cdp_default_profile: bool,
    pub reuse_existing_page: bool,
    pub max_steps: usize,
    pub nonprod: bool,
    pub vision: bool,
    pub deadline_ms: u64,
    pub llm_url: Option<String>,
    pub llm_model: String,
    pub llm_models: Vec<String>,
    pub llm_thinking: bool,
    pub llm_api_key: Option<ApiKey>,
}

impl ReasoningBrowserRequest {
    /// Builds a request from `LlmConfig::from_env()` and `super::browsers::reuse::detect`.
    /// Falls back cleanly to deterministic defaults if no LLM endpoint is configured.
    pub fn from_env(base_url: impl Into<String>, goal: impl Into<String>, nonprod: bool) -> Self {
        let reuse = reuse::detect(std::env::var("READYHAI_CDP_URL").ok());
        let mut req = Self {
            base_url: base_url.into(),
            goal: goal.into(),
            engine_mode: BrowserEngineMode::from_reuse(&reuse),
            browser: "chromium".into(),
            cdp_url: None,
            cdp_browser: None,
            cdp_default_profile: false,
            reuse_existing_page: false,
            max_steps: 12,
            nonprod,
            vision: false,
            deadline_ms: 180_000,
            llm_url: None,
            llm_model: DEFAULT_REASONING_MODEL.into(),
            llm_models: vec![DEFAULT_REASONING_MODEL.into()],
            llm_thinking: true,
            llm_api_key: None,
        };
        req = req.with_reuse(&reuse);
        if let Ok(cfg) = LlmConfig::from_env() {
            req = req.with_llm_config(&cfg);
        }
        req
    }

    /// Applies an existing `Reuse` detection result to this request.
    pub fn with_reuse(mut self, reuse: &Reuse) -> Self {
        self.engine_mode = BrowserEngineMode::from_reuse(reuse);
        if let Some(ep) = reuse.endpoint() {
            self.cdp_url = Some(ep.url.clone());
            self.cdp_browser = Some(ep.label());
            self.cdp_default_profile = ep.default_profile;
        } else {
            self.cdp_url = None;
            self.cdp_browser = None;
            self.cdp_default_profile = false;
        }
        self
    }

    /// Applies LLM endpoint, primary model, and `model_chain()` fallback list from `LlmConfig`.
    pub fn with_llm_config(mut self, cfg: &LlmConfig) -> Self {
        if let Ok(url) = cfg.base_url() {
            self.llm_url = Some(url);
        }
        self.llm_model = cfg.model.clone();
        self.llm_models = cfg.model_chain().into_iter().map(str::to_string).collect();
        self.llm_thinking = cfg.thinking;
        let resolved_key = cfg.api_key.clone().or_else(|| {
            cfg.provider.api_key_env.and_then(|env_name| {
                std::env::var(env_name)
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
                    .map(ApiKey::new)
            })
        });
        self.llm_api_key = resolved_key;
        self
    }

    /// Serializes the container input JSON for `browser_agent.mjs` (never writes API keys to disk).
    pub fn container_input(&self, cbase: &str, attach_cdp: Option<&str>) -> serde_json::Value {
        let llm_url = self.llm_url.as_deref().map(container_loopback_to_host);
        serde_json::json!({
            "base_url": cbase,
            "attach_base_url": self.base_url,
            "goal": self.goal,
            "engine_mode": self.engine_mode.as_str(),
            "browser": self.browser,
            "cdp_url": attach_cdp,
            "cdp_browser": self.cdp_browser,
            "cdp_default_profile": self.cdp_default_profile,
            "reuse_existing_page": self.reuse_existing_page,
            "max_steps": self.max_steps,
            "nonprod": self.nonprod,
            "vision": self.vision,
            "deadline_ms": self.deadline_ms,
            "llm_url": llm_url,
            "llm_model": self.llm_model,
            "llm_models": self.llm_models,
            "llm_thinking": self.llm_thinking,
            "out_dir": "/out",
        })
    }

    /// Builds the sandboxed `ToolSpec` executing `node /runner/browser_agent.mjs`.
    pub fn build_tool_spec(&self, host_gateway: bool) -> ToolSpec {
        let mut ts = ToolSpec::new(
            "playwright",
            &[
                "node",
                "/runner/browser_agent.mjs",
                "/out/browser-agent-input.json",
            ],
        );
        ts.image = Some(playwright_image());
        ts.network = true;
        ts.host_gateway = host_gateway;
        ts.memory = "2g".into();
        ts.timeout_secs = (self.deadline_ms / 1000).saturating_add(45).max(60);
        ts.tmpfs = vec!["/home/pwuser:rw,size=256m,mode=1777".into()];
        ts.env = vec![("PLAYWRIGHT_BROWSERS_PATH".into(), "/ms-playwright".into())];
        if let Some(key) = &self.llm_api_key {
            ts.env
                .push(("READYHAI_LLM_API_KEY".into(), key.expose().to_string()));
        }
        ts
    }
}

/// One Observe-Decide-Act step recorded by `browser_agent.mjs`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BrowserAgentStep {
    pub step: usize,
    pub url: String,
    /// `"llm"` when decided by the reasoning model, `"fallback"` when deterministic.
    pub source: String,
    pub model: Option<String>,
    pub thought: String,
    pub action: String,
    #[serde(rename = "ref")]
    pub ref_id: Option<String>,
    pub selector: Option<String>,
    pub value: Option<String>,
    pub target: String,
    pub ok: bool,
    pub error: Option<String>,
    pub observation_diff: Vec<String>,
    pub verification_verdict: String,
    pub console_errors_delta: usize,
    pub page_errors_delta: usize,
    pub failed_requests_delta: usize,
}

/// One HTTP >= 400 response observed during the agent run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FailedRequestRecord {
    pub url: String,
    pub status: u16,
}

/// Structured output written to `/out/browser-agent.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReasoningBrowserReport {
    pub base_url: String,
    pub goal: String,
    pub engine_mode: BrowserEngineMode,
    pub attached: bool,
    pub cdp_browser: Option<String>,
    pub model: String,
    pub source: String,
    pub verdict: String,
    pub summary: String,
    pub steps: Vec<BrowserAgentStep>,
    pub visited_urls: Vec<String>,
    pub console_errors: Vec<String>,
    pub page_errors: Vec<String>,
    pub failed_requests: Vec<FailedRequestRecord>,
    pub notes: Vec<String>,
}

/// Executes `browser_agent.mjs` inside the Playwright runner container and returns its parsed report.
pub fn run_reasoning_browser_agent(
    ctx: &Ctx,
    req: &ReasoningBrowserRequest,
) -> Result<ReasoningBrowserReport> {
    if !ctx.docker.available {
        bail!("docker not available for reasoning browser agent");
    }
    let out = ctx.out_dir();
    std::fs::create_dir_all(&out)?;

    let (cbase, base_gw) = container_base(&req.base_url);
    let attach_local = req.cdp_url.as_deref().is_some_and(is_local);
    let llm_local = req.llm_url.as_deref().is_some_and(is_local);
    let gw = base_gw || attach_local || llm_local;
    let attach_cdp = req
        .cdp_url
        .as_deref()
        .map(|u| cdp_url_for_container(u, attach_local));

    let input = req.container_input(&cbase, attach_cdp.as_deref());
    let _ = std::fs::remove_file(out.join("browser-agent.json"));
    std::fs::write(
        out.join("browser-agent-input.json"),
        serde_json::to_vec_pretty(&input)?,
    )?;

    let ts = req.build_tool_spec(gw);
    let run = match ctx.docker.run(ctx, &ts) {
        Ok(r) => r,
        Err(e) if is_missing_image(&e.to_string()) => {
            bail!("{HINT}");
        }
        Err(e) => return Err(e),
    };

    let text = match std::fs::read_to_string(out.join("browser-agent.json")) {
        Ok(t) => t,
        Err(_) if is_missing_image(&run.stderr_tail) => bail!("{HINT}"),
        Err(_) => bail!(
            "browser_agent.mjs produced no report (exit {}): {}",
            run.exit_code,
            run.stderr_tail.chars().take(300).collect::<String>()
        ),
    };

    serde_json::from_str::<ReasoningBrowserReport>(&text).context("parse browser-agent.json")
}

#[cfg(test)]
mod tests {
    use super::super::browsers::reuse::CdpEndpoint;
    use super::*;
    use crate::llm::provider;

    #[test]
    fn engine_mode_tracks_reuse_state() {
        assert_eq!(
            BrowserEngineMode::from_reuse(&Reuse::Off),
            BrowserEngineMode::Playwright
        );
        assert_eq!(
            BrowserEngineMode::from_reuse(&Reuse::RequestedNotFound),
            BrowserEngineMode::Playwright
        );
        let ep = CdpEndpoint::explicit("http://localhost:9222");
        assert_eq!(
            BrowserEngineMode::from_reuse(&Reuse::Attached(ep)),
            BrowserEngineMode::HostCdp
        );
    }

    #[test]
    fn request_uses_llm_config_model_chain_and_redacts_key() {
        let mut cfg = LlmConfig::resolve(Some("vllm"), None, false)
            .expect("vllm resolve")
            .with_base_url("http://localhost:8000/v1")
            .expect("localhost base_url")
            .with_thinking(true, "high", 4096);
        cfg.models = vec!["qwen3.8-flash-next".into(), "qwen3-32b".into()];
        cfg.api_key = Some(ApiKey::new("super-secret-token"));

        let req = ReasoningBrowserRequest::from_env("http://localhost:3000", "Check login", true)
            .with_llm_config(&cfg);

        assert_eq!(req.llm_model, "qwen3.8-flash-next");
        assert_eq!(req.llm_models, vec!["qwen3.8-flash-next", "qwen3-32b"]);
        assert_eq!(req.llm_url.as_deref(), Some("http://localhost:8000/v1"));
        assert!(req.llm_thinking);
        assert!(!format!("{req:?}").contains("super-secret-token"));

        let input = req.container_input(
            "http://host.docker.internal:3000",
            Some("http://host.docker.internal:9222"),
        );
        assert_eq!(input["llm_url"], "http://host.docker.internal:8000/v1");
        assert_eq!(input["cdp_url"], "http://host.docker.internal:9222");
        assert!(input.get("llm_api_key").is_none());

        let ts = req.build_tool_spec(true);
        assert!(ts.host_gateway);
        assert_eq!(
            ts.args,
            vec![
                "node",
                "/runner/browser_agent.mjs",
                "/out/browser-agent-input.json"
            ]
        );
        assert!(
            ts.env
                .iter()
                .any(|(k, v)| k == "READYHAI_LLM_API_KEY" && v == "super-secret-token")
        );
        assert_eq!(
            provider("vllm").unwrap().default_model,
            "qwen3.8-flash-next"
        );
    }

    #[test]
    fn report_deserializes_steps_and_failures() {
        let raw = r#"{
          "base_url": "http://localhost:3000",
          "goal": "Inspect dashboard",
          "engine_mode": "host_cdp",
          "attached": true,
          "cdp_browser": "Chrome 141.0.0.0",
          "model": "qwen3.8-flash-next",
          "source": "llm",
          "verdict": "issues_found",
          "summary": "Found 500 error on Broken Action button.",
          "steps": [
            {
              "step": 1,
              "url": "http://localhost:3000/",
              "source": "llm",
              "model": "qwen3.8-flash-next",
              "thought": "Click primary CTA",
              "action": "click",
              "ref": "e3",
              "target": "e3:button(Broken Action)",
              "ok": false,
              "error": "HTTP 500",
              "observation_diff": ["text_changed"],
              "verification_verdict": "error_triggered",
              "console_errors_delta": 1,
              "page_errors_delta": 0,
              "failed_requests_delta": 1
            }
          ],
          "visited_urls": ["http://localhost:3000/"],
          "console_errors": ["Failed to load resource: 500"],
          "page_errors": [],
          "failed_requests": [{"url": "http://localhost:3000/api/broken", "status": 500}],
          "notes": []
        }"#;

        let rep: ReasoningBrowserReport = serde_json::from_str(raw).expect("parse report");
        assert_eq!(rep.engine_mode, BrowserEngineMode::HostCdp);
        assert!(rep.attached);
        assert_eq!(rep.verdict, "issues_found");
        assert_eq!(rep.steps.len(), 1);
        assert_eq!(rep.steps[0].ref_id.as_deref(), Some("e3"));
        assert_eq!(rep.failed_requests[0].status, 500);
    }
}
