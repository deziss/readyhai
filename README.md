<div align="center">

<img src="docs/assets/icon.svg" alt="ReadyHai Logo" width="100" height="100" />

# ReadyHai 🛡️

**Ready hai?** *(रेड्डी है? / "Is it ready?")* — Self-hosted security scanner, autonomous pentest & QA agent, and production-readiness gate.

[![License](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-3.15.0-brightgreen.svg)](VERSION)
[![Rust](https://img.shields.io/badge/rust-2024%20edition-orange.svg)](Cargo.toml)
[![Tests](https://img.shields.io/badge/tests-1167%20Rust%20%7C%20564%20Vitest-informational.svg)](#testing)
[![Author](https://img.shields.io/badge/maintainer-Anshu%20Kushawaha-blueviolet.svg)](mailto:kushwahaanshu8858@gmail.com)

Point ReadyHai at a codebase, a container image, an API/web app, an SSH host, or an Android APK.  
It executes hardened, sandboxed checks and outputs a definitive verdict: **PASS**, **WARN**, or **FAIL**.

[Quick Start](#quick-start) • [Features](#key-capabilities) • [CLI Commands](#command-reference) • [Eval](#evaluation-harness) • [Version Management](#single-source-of-truth-versioning) • [Security & Secrets](#secrets-and-sensitive-data-policy) • [Feature guides](docs/features/README.md) • [Documentation](docs/README.md) • [Changelog](CHANGELOG.md)

---

</div>

## Overview

Modern deployments often rely on dozens of disparate tools (`trivy`, `semgrep`, `gitleaks`, `hadolint`, `zap`, `playwright`, `k6`) glued together with shell scripts that mask errors or produce overwhelming, unprioritized alerts. 

**ReadyHai** unifies static analysis, dynamic security, end-to-end QA, and host hardening into a single high-performance binary:
- **One Clear Verdict:** Returns exit codes designed for CI pipelines: `readyhai scan` exits `0` PASS, `1` WARN, `2` FAIL; `readyhai qa` and `readyhai agent` exit `0` Go, `1` Conditional Go, `2` No-Go or not evaluated; `3` is always an error (bad input, unreadable scope file, I/O).
- **Zero-Noise Baselines:** Accept existing technical debt once (`.readyhai/baseline.json`). The gate strictly evaluates **new** defects introduced in PRs.
- **Throwaway Container Sandboxes:** Scanners run non-root, read-only, network-isolated, and capability-dropped (`--cap-drop ALL`).
- **Deterministic and honest:** verdicts come from code, never from an LLM. Anything that could not be measured is "not evaluated" or `null`, never a default score. A failure must reproduce under the verifier before it counts as a defect.
- **Measured against seeded bugs:** `readyhai eval` scores the QA engine and the agent on fixtures with known defects (recall, false positives, pass^k) and gates CI on it.
- **Vulnerability database:** every warn/fail finding is remembered across targets in one local JSONL (fingerprint dedupe, re-observation counted). Triage with `readyhai vulns`, `readyhai vulns accept|forget <fp>`, the REST API or the Vulns view; `accepted`/`forgotten` decisions survive re-scans (acceptance resets only when the severity changes). On by default; `[vulndb] enabled = false` turns recording off.
- **Exploitation verification (opt-in):** recorded findings that can be re-checked safely get a second, honest look — `src/exploits` ships deterministic read-only PoC templates (env-file read, `.git/HEAD` exposure, backup-file read, open admin panel, live TLS posture, reachability probe) auto-matched to a finding by kind/rule/title. Only the finding's own URL (or its origin's `/.env` / `/.git/HEAD`) is ever requested; every probe passes the scope egress guard in intrusive mode (prod refused), the whole engine is off until `[exploits] enabled = true`, and a verdict never changes triage status. Evidence excerpts are redacted; a check that cannot honestly prove its case reports `inconclusive` rather than faking a `verified`.
- **WireGuard config audit:** a built-in repo check (`wireguard`) flags committed `PrivateKey`/`PresharedKey` values (redacted), key reuse across peers/files, `AllowedIPs = 0.0.0.0/0` overreach, weak key material, `[Interface]` sections without `Address=`, duplicate `ListenPort`s and NAT peers without `PersistentKeepalive`.
- **AI-agent attack surface (GitLost-class):** the `ai_agent` repo check statically reads `.github/workflows/*.yml` for LLM-agent actions triggered by stranger-submitted content, wide/unset `permissions`, foreign PATs and public-write exfiltration channels — `readyhai ai-audit ./repo`. `readyhai ai-audit https://...` adds a bounded GET injection-canary corpus against one operator-named endpoint, off until `[ai_agent] enabled = true` and scope-guarded in intrusive mode; a probe is `verified` only when a random token surfaces outside the echoed request.
- **AI Agent Native:** Built-in Model Context Protocol (MCP) server over stdio for Claude Code and autonomous agents.

---

## Key Capabilities

| Target | What ReadyHai Checks |
|---|---|
| **Repository (`repo`)** | Dependencies/SBOM, CVEs with OSV call-graph + AST import reachability, native Tree-sitter AST & cross-file taint/auth-guard audit (`security.code_audit`), Opengrep intra-file taint (`tool.opengrep`), Semgrep SAST, secret leak detection, IaC misconfigurations, Dockerfile anti-patterns, WireGuard config audit (`wireguard`, committed keys / key reuse / default-route overreach), AI-agent workflow attack surface (`ai_agent` / `readyhai ai-audit`, GitLost-class prompt-injection exposure), test coverage, migration safety, native readiness rules. |
| **Container Image (`image`)** | Distro SBOM, package CVEs, CIS benchmarks via Dockle, non-root execution, healthchecks, layer sizes. |
| **Web & APIs (`web`)** | Smoke status, TLS chain/expiry/protocol inspection, security headers & weak CSP, cookie security, CORS policy, Schemathesis fuzzing, Nuclei template scanner, OWASP ZAP baseline & active nonprod scan, Playwright crawler (including client storage secrets, HttpOnly cookies, source maps, postMessage handlers). |
| **Host over SSH (`ssh://`)** | OS hardening, Lynis audit, kernel patches, listening ports, failed systemd units, journal errors, package CVEs (Linux, macOS, Windows). |
| **Android APK (`android:`)** | MobSF static analysis, dangerous permissions, hardcoded secrets, crash and ANR extraction from connected ADB devices/emulators. |
| **QA Test Suite (`qa`)** | Synthetic OpenAPI 3.1 test generation, native GraphQL schema fuzzer, RBAC authorization matrix, k6 load testing, resilience & chaos testing, axe-core a11y, Markov state-graph dead-end detection, self-healing Playwright locators, multi-persona synchronized sessions, W3C trace injection (`traceparent`), visual diffs, vision-LLM UI/UX rating, cross-browser (Chromium/Firefox/WebKit) page tests, Lighthouse lab audits, console/network/Web-Vitals capture over CDP, and QA inside your own logged-in browser, suite and release quality, safe OWASP WSTG pentest probes (headers, JWT, session, rate limits, CORS, cookie flags, injection markers), fixture data-quality checks, spec-driven BVA/equivalence/pairwise/decision-table case generation with an operation × technique coverage matrix, WSTG / API Top 10 / ASVS traceability, and a computed Go / Conditional Go / No-Go / Inconclusive recommendation. |
| **Super Agent (`agent`)** | Autonomous adversarial security & QA of an HTTP target: shared QA API checks, deep-security attack probes (JWT tampering, BFLA, ACL/path bypass, BOPLA, blind SQLi/CMDi, SSTI, OAST SSRF, TOCTOU, GraphQL/HPP), Playwright `BrowserSecurity` (DOM XSS, sinks, storage leaks), white-box `--repo` AST source-sink correlation, adaptive ReAct follow-up waves, independent verifier, per-target memory, and a deterministic four-pillar Evidence Ledger with a GO / CONDITIONAL_GO / NO_GO gate. |
| **GenAI Evaluator (`eval-ai`)** | Universal GenAI & Agent Evaluator: offline RAG Quality Triad (Context Relevance, Faithfulness / Hallucination extraction, Answer Relevance), agent tool-call trajectory loop detection, prompt injection and sensitive credential leak red-teaming. |
| **Agentic Fixer (`fix`)** | AST-grounded vulnerability & defect remediation (sibling auth guard injection, SQL injection parameterization, path traversal sanitization, command execution vectorization, CORS, secrets), local test-before-PR verification sandbox (`cargo test`, `npm test`, `pytest`, `go test`), safe rollback, and automated Pull Request bot. |
| **Mutation Testing (`mutate`)** | Autonomous source code mutation testing (conditional inversion, boolean flips, auth bypass, return flips, arithmetic): computes test oracle Mutation Score and synthesizes actionable negative test assertions for survived mutants. |
| **Eval (`eval`)** | Scores the QA engine and the agent across 34 suites of seeded-defect fixtures (`security-deep`, `whitebox-exploit`, `agent-api`, `agent-spa*`, `graphql`, `cache`, `race`/`race-clean`, `xxe`/`xxe-clean`, `cve-2021-43798`/`-clean`, `browser-storage`/`-clean`, `qa-api`, `qa-repo`, etc.): recall, false positives, pass^k, verdict stability, request and time budgets. Measured on v3.14.2 (`--k 2`, release build, one `--suite all` run over all 18 suites): 18/18 pass with recall 1.00 (mean and worst run), 4,318 requests summed, 0 false positives in sixteen suites, and the two that report one at their declared ceilings — [details](docs/eval.md#measured-results-2026-12-28). One correction published and then resolved since: `security-deep` briefly measured 0.917 (missing `business-logic-negative-qty`, 288 requests) on this tree rather than the 1.00/284 of that table; the evicting probes are now tagged `new-class` breadth and it measures **1.00** (12 of 12, nothing missed) at 293 requests, `--k 2` — cause, bisect and paired before/after numbers in [eval.md](docs/eval.md#security-deep-recall-drift-2026-12-30). Beyond the fixtures, CVE-2021-43798 is additionally reproduced on the *real product* (Grafana 8.0.4 leaks / 8.0.7 refuses — verified by raw curl and by an agent run triaging the product's own `/etc/passwd` as evidence), with the per-shape differential in [the fixture's `EXPECTED.md`](tests/fixtures/cve-2021-43798/EXPECTED.md). |

---

## Super Agent Suite

The agent (`readyhai agent`, `POST /api/agent/run`, MCP `readyhai_agent_swarm`) is an autonomous **6-Station Software Factory StateGraph** operating with deep LLM reasoning and deterministic verification guardrails:

- **Station 1: Recon & Dynamic Directives Engine (`src/agent/recon/`).** Performs target fingerprinting (TLS, security headers, cookies, server tokens) and uses the LLM to dynamically synthesize **Agent Directives** (`SynthesizedDirectives`: Rules of Engagement, canary tokens, and high-priority threat vectors like BOLA, IDOR, session leaks, prompt injection). Removes manual prompt engineering from the Command Center (`Composer.tsx`). Endpoint: `POST /api/agent/directives/synthesize`.
- **Station 2: Surface Discovery & Semantic Routes (`src/agent/discover/`).** Combines same-host crawling, OpenAPI parsing, and headless XHR capture with LLM-assisted **Semantic Route & Parameter Prediction** (`src/agent/discover/semantic.rs`) to infer hidden administrative, internal, and debug endpoints.
- **Station 3: Planning & Attack DAG Synthesis (`src/agent/plan/`).** Compiles baseline spec checks, deep-security attacks, and synthesizes a structured **Attack DAG (Dependency Graph)** (`src/agent/plan/dag.rs`) mapping multi-step stateful exploit sequences (e.g. User Setup $\to$ Role Escalation $\to$ Cross-Tenant Exfiltration) guided by dynamic directives.
- **Station 4: Execution & Adaptive ReAct Loop (`src/agent/react.rs`).** Area workers execute tests across concurrent waves. When responses reveal anomalies (500 stack traces, 403 permission leaks, 422 schema validation errors, blind boolean/time deltas, an out-of-band callback), the ReAct loop labels them and triggers a follow-up wave built to answer that label. A confirmed callback is named as a callback, not re-labelled from the body; a blind signal is answered with the *differential* the class needs — equal-length `1 AND 1=1`/`1 AND 1=2` (boolean), `SLEEP(3)`/`SLEEP(0)` (time), or a re-issue carrying this run's callback token. A 5xx with no SQL, template, auth or schema vocabulary is `error_disclosure`, not `sql_leak`, and an unexplained deviation gets an input-dependence *control* probe rather than a blind `' OR '1'='1--`; see [the changelog](CHANGELOG.md#fixed).
- **Station 5: Verification & Contextual Taint Juror (`src/agent/verify/juror.rs`).** Replays failing cases independently up to $k$ times (`READYHAI_VERIFY_K`). An LLM-powered **Juror** inspects Source-to-Sink taint reflection to eliminate false positives and automatically synthesizes unified diff remediation patches (`remediation_patch`) onto confirmed defects.
- **Station 6: Readiness Gate & Software Factory Attestation (`src/agent/pipeline/gate.rs`).** Records the **Software Factory Attestation** (`SoftwareFactoryAttestation`): release readiness score (0–100, `null` when nothing was evaluated), an observed-findings breakdown shaped like OWASP ASVS areas V2–V14 (each area reports `pass | fail | partial | not_evaluated` with the case ids that tested it), release directives, and an unkeyed SHA-256 integrity digest over that substance. It never claims ASVS compliance or certification, and a run that evaluated nothing reports `NOT_EVALUATED` with no score and no approval.

### Quad-Engineering Disciplines

ReadyHai unifies four foundational agentic engineering disciplines into a production-grade autonomous verification lifecycle:

1. **Loop Engineering (OODA Adaptive Control)**
   - Closed-loop *Observe-Orient-Decide-Act* control system implemented in `src/agent/react.rs`.
   - Continuous anomaly detection observing HTTP responses for runtime errors, leaked stack traces, SQL syntax fragments, and schema validation failures.
   - Dynamic mutation probe synthesis with oscillation damping (`OscillationDamper`) to prevent repetitive probe cycles.
   - Bounded execution waves strictly respecting global wall-clock, request count, and LLM budget constraints.

2. **Graph Engineering (StateGraph & Attack DAGs)**
   - Type-safe `StateGraph` pipeline execution engine (`src/agent/pipeline/graph.rs`) with dynamic conditional routing (`RoutingCondition::NormalProgression`, `AnomalyDetected`, `ReplayRequired`, `BudgetExhausted`).
   - Directed Acyclic Graph (Attack DAG) dependency model in `src/agent/plan/dag.rs` supporting topological sorting, cycle rejection and prerequisite guards (`execute_guarded`, which marks a node's whole downstream subtree `SKIPPED (prerequisite failed)` rather than letting a dependent probe report a finding its prerequisite never enabled). Stated precisely because the distinction matters: the DAG is **compiled before execution and is not re-decided at runtime**. `synthesize_attack_dag` builds it from LLM output, `to_planned_case`/`to_stateful_steps` lower it into one `stateful` case, and the runtime that then executes that case is the stateful scenario engine (`src/agent/stateful/scenario.rs`). `execute_guarded` is the primitive that gives prerequisite-skipping its semantics and is pinned by a test, but the agent pipeline does not currently call it — so a *learned* graph whose edges are decided by verified runtime primitives is **not implemented**, and no claim here depends on it being implemented. Chaining that does run today is the stateful engine's (it harvests `id` / `token` / `tenant_id` from a step body and substitutes them downstream), reached by the deterministic `attacks/{bopla,logic}.rs` chains and `plan/openapi.rs`, not by the DAG.
   - Execution graph telemetry (`GraphTelemetry`) capturing node transition counts, routing events, and loop bound limits for end-to-end auditability.

3. **Prompt Engineering (Adversarial Defense & Role Specialization)**
   - Centralized prompt templates in `src/agent/prompts/` specialized across all 6 pipeline stations: Recon, Discovery, Plan, Execute, Verify, and Gate.
   - Untrusted target boundary protection using XML fences (`<target_untrusted_content>`) and proactive sanitization (`neutralise_target_tags`) preventing prompt injection attacks from adversarial payloads or reflected server inputs.
   - Strict JSON schema constraints and deterministic fallback mechanisms ensuring LLM outputs never corrupt pipeline state.

4. **Software Factory Engineering (Station Quality Gates & Release Attestation)**
   - Rigorous entrance and exit quality gates (`src/agent/pipeline/gates.rs`) governing transition boundaries between all 6 stations.
   - Release attestation (`SoftwareFactoryAttestation`) computing risk scores (0–100), observed-findings breakdowns across the ASVS-shaped areas V2–V14, and stamped with a canonical, deterministic SHA-256 **integrity digest** over its substance (verdict, scores, per-area status and case ids, directives, defect identity, evidence paths). The digest is unkeyed: key-based signing (e.g. minisign or Sigstore) is not implemented, so anyone with the same content can recompute it — it detects accidental drift, it does not authenticate an issuer.
   - Fully auditable evidence ledger recording claims, case ids and stored evidence files for every observed vulnerability and verified defect.
- **Shared QA checks.** With an OpenAPI spec the agent reuses the QA engine's case generator, response validator, error-leak catalog and latency limit (`src/qa/api`), reads the ids of existing records from collection endpoints and validates each one against the spec. On the eval fixture it finds 7 of 7 seeded bugs.
- **Modular deep-security attacks (`src/agent/attacks/`).** Dedicated probe generators for JWT tampering (`alg:none`, stripped signatures, claim escalation, `kid` traversal), BFLA, reverse-proxy/header ACL bypasses (`/.`, `..;/`, `X-Forwarded-For`, `X-Original-URL`, `X-Rewrite-URL`), BOPLA excessive exposure & mass assignment, parameter-targeted Open Redirect / SSTI / multi-encoded path traversal / blind boolean & time-delay SQLi / command injection, OAST-backed blind SSRF, TOCTOU concurrency races, HTTP parameter pollution, and GraphQL introspection.
- **In-process OAST & BrowserSecurity.** An ephemeral loopback HTTP listener (`src/agent/oast.rs`) correlates out-of-band `__OAST_URL__` SSRF callbacks during execution and verification, while interactive Playwright (`src/agent/browser_sec.rs`, `runners/playwright/agent_browser.mjs`) verifies DOM XSS, DOM sinks, storage/cookie hygiene, exposed source maps, and clickjacking without storing raw secret values.
- **White-box AST bridge & ReAct follow-up.** `--repo DIR --diff-base REF` not only maps `git diff REF...HEAD` to changed operations, it also runs native Tree-sitter AST source/sink/guard analysis (`src/agent/whitebox.rs`, `src/code_audit.rs`) to target hidden handlers and annotate live defects with exact source locations (`file:line handler symbol`), followed by bounded adaptive ReAct exploration (`src/agent/react.rs`) under the run budget. An optional context retriever adds advisory notes.
- **Lead agent and area sub-agents.** The plan is split into `auth`, `contract`, `state` and `ui` areas; each area runs on its own worker (`READYHAI_AGENT_WORKERS`, default 4) with a slice of the run budget, then one deterministic wave 2 follows up. Results merge by case id, so one worker and eight give the same plan, defects and ledger. One per-host rate limit and one cancel flag are shared.
- **Memory across runs.** The agent remembers each target (known defects by fingerprint, flaky cases, coverage) in `<data>/memory/`, tests the reproduction of known defects first, and reports "Since last run": new, still open, fixed, regressed, not re-tested, known flaky, accepted. Deterministic, never written from LLM text, and it only reorders the plan. `readyhai agent-memory accept ... --expires` lets a known defect through the gate until a date, listed in every report. Each run is also preceded by an Intel stage that feeds the planner the Vulns DB (the host's open findings and verification stamps), opt-in safe re-verification (`[exploits]`, scope-guarded, never on a dry run) and available tooling — and after triage the run records its own confirmed findings back into the same database.
- **Extended Thinking.** A reasoning budget (1k to 32k tokens, clamped) and model tiers (`Low`, `Medium`, `High`, `Max`, `Max Pro`) when an LLM is configured. What is actually sent depends on the provider (OpenAI-compatible servers get `reasoning_effort` and a `max_tokens` cap; structured planning and verdict calls stay at a low temperature) and the run log says which.
- **Adaptive schema mutation, stateful chains, TOCTOU bursts.** Validation errors from FastAPI (Pydantic), Django REST Framework and Express (Zod) steer boundary mutations; multi-actor chains (Alice creates, Bob reads) audit BOLA/IDOR without counting prerequisite setup failures as breaches; barrier-synchronised bursts probe race conditions on spec-declared create operations. Reports render every multi-step case as an **Attack chains** section (`src/agent/report/chains.rs`): each step's identity, the path after variable substitution, the answer, and the identifier that step yielded for later steps, joined to the defect that cites it. It is a transcript of what the runner already recorded -- it infers no prerequisites and re-judges nothing, and it is omitted when a run had no multi-step case.
- **Cleanup and example remediation.** Everything the run creates is recorded, deleted at the end on a confirmed nonprod target and read back; leftovers are listed. Remediation output is generic guidance labelled "example - adapt to your code", not a verified fix.
- **Model Context Protocol (MCP) Server.** `readyhai_agent_swarm` returns a run id at once; `readyhai_agent_status` and `readyhai_agent_cancel` poll and stop it; `readyhai_agent_discover` maps a target. Swarms are dry runs unless the caller asks and the operator sets `READYHAI_MCP_ALLOW_WRITES=1` (and the target is nonprod).

---

## Quick Start

### 0. Quick Install (Single Binary or Docker)

#### Single-Binary Installer (Linux & macOS)
```bash
curl -fsSL https://raw.githubusercontent.com/deziss/readyhai/main/install.sh | bash
# Automatically configures ~/.local/bin/readyhai, ~/.config/readyhai/scope.toml, and ~/.config/readyhai/.env
```

#### Windows PowerShell Installer
```powershell
irm https://raw.githubusercontent.com/deziss/readyhai/main/install.ps1 | iex
# Automatically configures readyhai.exe, %APPDATA%\readyhai\scope.toml, and %APPDATA%\readyhai\.env
```

#### Docker Container (Multi-Arch)
```bash
# Pull container image
docker pull ghcr.io/deziss/readyhai:latest

# Verify provenance of an image or a release tarball
gh attestation verify oci://ghcr.io/deziss/readyhai:latest --repo deziss/readyhai
gh attestation verify readyhai-linux-x86_64.tar.gz --repo deziss/readyhai
```

### 1. Build from Source

ReadyHai is written in high-performance Rust (2024 edition):

```bash
# Clone the repository
git clone https://github.com/deziss/readyhai.git
cd readyhai

# Build debug binary (or make release)
make build

# Build optimized, stripped release binary
make release
sudo cp target/release/readyhai /usr/local/bin/
```

The Tree-sitter language grammars are cargo features (`grammar-python`, `grammar-javascript`, `grammar-typescript`, `grammar-go`, `grammar-php`, all on by default). Building with `--no-default-features` (or any subset) ships a ~20% smaller binary for deployments that only audit some languages; files whose grammar was compiled out are reported as skipped (`Partial` check with the exact languages named), never silently treated as clean.

### 2. Pull & Pin Tool Scanners

ReadyHai uses pinned container images for external scanners (Syft, Grype, Semgrep, Hadolint, Gitleaks, Checkov, Dockle):

```bash
# Pull scanner images and pin cryptographic sha256 digests
readyhai tools pull --lock tools.lock.toml

# Update local vulnerability databases & rule packs
readyhai tools update
```

### 3. Run Your First Scan

```bash
# Fast scan: native readiness rules only (zero container overhead)
readyhai scan . --no-tools

# Full static scan using sandboxed tools
readyhai scan .

# Run with custom profile and export multi-format reports
readyhai scan . --profile quick --format html,sarif,junit,json --out readyhai-report
```

### 4. Establish a Baseline

Prevent legacy debt from blocking active development:

```bash
# Accept baseline from a run id
readyhai baseline accept <run-id> --out .readyhai/baseline.json

# Commit .readyhai/baseline.json so CI checks only gate newly introduced findings
readyhai scan . --baseline .readyhai/baseline.json
```

### 5. Run the Server and the Studio with Docker

```bash
cp .env.example .env                # set READYHAI_TOKEN (16+ characters); never commit .env
cp scope.example.toml scope.toml    # rules of engagement; compose bind-mounts it, so it must exist BEFORE `up`
docker compose pull                 # ghcr.io/deziss/readyhai, readyhai-frontend (or: docker compose build)
docker compose up -d
curl http://127.0.0.1:8080/health   # {"status":"ok","version":"..."}
# Studio: http://127.0.0.1:3000 (compose attaches the token server-side; the backend API stays on 127.0.0.1:8080)
```

If `scope.toml` does not exist when you run `docker compose up`, Docker creates an empty directory of that name and `readyhai serve` refuses to start with a message that says how to fix it. Scan targets are mounted read-only from `./targets` (override with `TARGETS_DIR`) at `/targets`. See [docs/deployment.md](docs/deployment.md).

### 6. Test a Running App with the Agent

```bash
# Public hosts need no scope entry; internal hosts (localhost, RFC1918, host.docker.internal) must be listed in scope.toml
readyhai agent https://staging.example.com --spec https://staging.example.com/openapi.json --dry-run   # plan only, nothing is sent
export RH_ALICE_TOKEN=... RH_BOB_TOKEN=...      # test credentials, read only from the environment
readyhai agent https://staging.example.com --spec https://staging.example.com/openapi.json --max-steps 25
```

`--spec` takes an http(s) URL. Reports and the run's evidence are written under `<data>/agent-runs/<run id>/` (default data directory `~/.local/share/readyhai`).

### 7. Score ReadyHai Itself

```bash
cargo run -- eval                  # needs python3 and git; no docker, network or LLM
```

---

## Command Reference

### Scanning Targets

```bash
# 1. Codebase / Repository
readyhai scan ./services/user-api

# 2. Container Image
readyhai scan image:nginx:1.27

# 3. Web Service or API
readyhai scan https://staging.example.com --profile standard

# 4. Remote Host over SSH (Linux, macOS, Windows)
readyhai scan ssh://ops@10.0.0.5 --os linux --key ~/.ssh/id_ed25519

# 5. Android APK
readyhai scan android:./app-release.apk --device emulator-5554

# 6. Many targets at once: TOML/JSON list, one report per target, worst verdict exits
readyhai scan --batch batch.example.toml          # concurrency under [runtime] caps
# 7. Same list across machines: submit to a hub, let `readyhai worker` boxes claim it
export READYHAI_WORKER_TOKEN=…   # a `worker`-role key under RBAC; never in argv
readyhai worker --hub https://hub.internal:8787 --labels env=staging
```

Batch files and the hub/worker contract: [docs/distributed.md](docs/distributed.md), [docs/usage.md](docs/usage.md#batch-scanning).

### Senior QA Engine

Run automated contract testing, RBAC verification, load testing, and visual QA. The output is a QA test summary with a computed recommendation (Go, Conditional Go, No-Go or Inconclusive) next to the gate verdict:

```bash
readyhai qa https://api.staging.example \
  --repo ./services/api \
  --spec openapi.json \
  --roles roles.toml \
  --profile standard \
  --format html,pdf,md,jira \
  --out readyhai-qa-report
```

For QA engineers who also do functional security testing, the QA run includes safe WSTG
pentest probes (`qa.pentest.*`: headers, JWT, session handling, rate limits, CORS policy,
Set-Cookie attribute audit, injection markers — benign payloads only, never exploitation),
repo-side data-quality checks over
test fixtures (`qa.data.*`), and spec-driven test-design generation — boundary-value,
equivalence-partition, pairwise and decision-table cases plus an operation × technique
coverage matrix (`qa.design.*`). Every rule maps to OWASP WSTG v4.1, API Security Top 10
2023 and ASVS v4.2, and the report shows per-group coverage of what was actually executed.
See [docs/qa.md](docs/qa.md).

The UI phases see what a user sees, since 3.10.0:

- `--vl-ui` rates each page's screenshot with a local vision model (`READYHAI_VL_URL`,
  `READYHAI_VL_MODEL`) on task clarity, polish, hierarchy, content, friction and trust —
  with an evidence quote per score, and "skipped" rather than 0 when no endpoint is set.
- `--browsers chromium,firefox,webkit` drives every page in each engine, so a rendering
  difference becomes a finding instead of an assumption.
- `--lighthouse` lab-audits the key routes (performance, accessibility, SEO, best practices)
  with no third-party service and no API key.
- Console messages, failed subresources and Core Web Vitals are captured over the browser's
  DevTools protocol from pages the run already visits.
- `READYHAI_USE_USER_BROWSER` attaches to *your own* logged-in browser instead of launching one,
  which is how you test a session that exists only behind SSO or 2FA. A run that did not attach
  never claims it did.

### AI Agent Integration (MCP)

Run ReadyHai as an MCP server over stdio for Claude Code or other autonomous agents:

```bash
readyhai mcp
```

Tools: `readyhai_scan`, `readyhai_checks`, `readyhai_run`, `readyhai_findings`, and the agent tools `readyhai_agent_swarm`, `readyhai_agent_status`, `readyhai_agent_cancel`, `readyhai_agent_discover`. There is deliberately no baseline, suppression or config tool. See [docs/api.md](docs/api.md#mcp-server).

**Over HTTP (opt-in).** The same tools are served at `POST /mcp` with a bearer token from the environment:

```bash
export READYHAI_MCP_TOKEN="$(openssl rand -hex 24)"   # at least 16 printable characters
readyhai mcp --http                                    # listens on 127.0.0.1:8790 by default
readyhai mcp --http 127.0.0.1:9000                     # or pick another address
```

Without `READYHAI_MCP_TOKEN` (or with a short or known example value) the server does not start. Requests need `Authorization: Bearer <token>`; a request with an `Origin` header gets `403`; the body is limited to 1 MiB; more than four tool calls at once get `429`. Root confinement (`READYHAI_ALLOWED_ROOTS`), the scope file (`READYHAI_SCOPE`), the deep-profile switch (`READYHAI_MCP_ALLOW_DEEP`) and the write switch (`READYHAI_MCP_ALLOW_WRITES`) apply exactly as on stdio. Bind a non-loopback address only behind TLS, because the token is then the only protection. Check it with curl:

```bash
curl -s http://127.0.0.1:8790/mcp -H "Authorization: Bearer $READYHAI_MCP_TOKEN" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

### Autonomous Agentic AI QA & Production Gate

The agent runs a fixed pipeline: **Discovery -> Planner -> Explorer -> Verifier -> Cleanup -> Triager -> Readiness gate**. The Explorer stage is a lead agent that runs four area workers (`auth`, `contract`, `state`, `ui`). Verdicts are computed by deterministic code; an optional local reasoning model (vLLM / Ollama) only adds validated test cases and prose.

- **Planner:** boundary, negative, authorization, injection and state cases from the crawl and the OpenAPI spec; changed operations first when `--repo` / `--diff-base` are given; known defects first when memory exists.
- **Explorer:** sends the cases (one per-host rate limit, writes take turns), judges each response with the oracle, captures the reproduction curl (credentials as `${RH_<ROLE>_TOKEN}` placeholders) and a stored request/response evidence file.
- **Verifier:** replays every failure `READYHAI_VERIFY_K` times; only reproduced failures stay defects.
- **Triager:** clusters failures into defects with OWASP labels and severities from one table.
- **Readiness gate:** a four-pillar **Evidence Ledger** (*Value* 30, *Authority* 30, *Safety* 25, *Evidence* 15) and a deterministic **GO / CONDITIONAL_GO / NO_GO** verdict, or `NOT_EVALUATED` when nothing conclusive ran.

```bash
# Plan only: validate the scope and print what would run, send nothing
readyhai agent https://api.example.com --spec https://api.example.com/openapi.json --dry-run

# Run multi-agent QA via CLI (exit 0 GO, 1 CONDITIONAL_GO, 2 NO_GO or not evaluated)
readyhai agent https://api.example.com --spec https://api.example.com/openapi.json --max-steps 25

# Test what a PR changed
readyhai agent https://staging.example.com --spec https://staging.example.com/openapi.json \
  --repo . --diff-base origin/main

# What the agent remembers about a target; let a known defect through until a date
readyhai agent-memory show https://api.example.com
readyhai agent-memory accept https://api.example.com <fingerprint> --reason "tracked in OPS-1" --expires 2026-12-31

# 1. Start the ReadyHai backend engine (port 8080). READYHAI_TOKEN is required (16+ characters);
#    there is no fallback token, and every route except /health needs it.
export READYHAI_TOKEN=$(openssl rand -hex 24)
readyhai serve --bind 127.0.0.1:8080

# 2. Start the dedicated Next.js 16 frontend (port 3000; node 24, see frontend/README.md)
cd frontend && npm run dev -- -p 3000
# Open http://127.0.0.1:3000, click the key icon and paste the same token

# Or launch both together via Docker Compose (one-time setup: .env AND scope.toml must exist
# before the first `docker compose up`):
cp .env.example .env && cp scope.example.toml scope.toml
docker compose up -d
```

The agent sends write requests and attack payloads. A host listed `env = "prod"` in `scope.toml` is refused; public hosts and listed nonprod hosts are tested in full. See [Scope](#scopetoml-network--host-boundaries).

### Exploitation Loop (`src/agent/exploit/`)

Finding candidates is most of a scan's work, and the part that is easy to automate: a route that 401s, a parameter reflected in SQL error text, a role that should not reach an endpoint. What is *not* easy is turning a candidate into something a reviewer can act on: forming discriminating hypotheses, not fooling yourself when the victim is a 200 OK, and knowing when to stop.

`src/agent/exploit/` runs that part as an explicit loop after first-shot execution, bounded and auditable rather than free-running. Its output is delivered the same way as anything the plan named: a confirmed case is appended to the run's executed results and triaged by stage 4 (`triager`), which is what mints defect ids — the loop never invents one, so one report cannot disagree with itself. Unproven work is delivered as ledger rows, tally classes and notes, never as a finding:

```text
Plan       hypotheses ranked by belief and by how much they would cost to test
Execute    a small batch of cases, from a closed vocabulary, through the same exec path
Record     what happened, with its proof (or its absence); update the ledger
Re-plan    re-read the ledger before the model speaks again: evidence raises beliefs,
           refutations and dead ends lower them and close angles
```

- **Thinking** (`think.rs`). The model may attach a 0-100 `confidence` to a hypothesis, and it is treated as a claim, not a measurement: `agents.rs` caps it at 95, scales it by 0.6 and clamps the result into `0.05..=0.6` before it is used as a *prior*. What the reader sees is recomputed by code as `prior + evidence_boost + seen_bonus`, clamped to `0.05..=0.95` (`think.rs`), where the boost comes from how trustworthy each piece of evidence was (verified observation, target text, model claim).
- **Ledger** (`ledger.rs`). Every outcome lives in one place and is the single source of belief. What is enforced: `angle_seen()` refuses a hypothesis whose angle shape was already worked, and a recorded dead end costs a later similar hypothesis up to `DEAD_END_PENALTY = 0.35` of its belief (`min(similarity × 0.35, 0.35)`, applied only at or above the dead end's `similarity_gate`, which the loop sets to 0.6). A closure expires after `ttl_waves` (3), because refusing to forget is how a run hides a real finding. Each dead end also carries a `reopen_condition` — that is text printed in the report (`angle — reason (reopen: …)`), not a switch: nothing re-opens an angle automatically.
- **Skill selection** (`skills.rs`, `bandit.rs`). Playbooks with their own statistics. A Thompson sampler draws from each skill's `Beta(1 + confirmations, 1 + refutations)` posterior (`ledger.rs`, `skill_sample`) and the score is `sample × rule match × applicability × risk weight`, with an untried-on-this-target floor and a +35% bonus for a skill that already confirmed that class here (`bandit.rs`). What is *not* claimed: reproducibility. The sampling stream is seeded from the wall clock (`verify.rs`, `seed_from_clock`), and neither the per-skill scores nor the posterior counts are written to the report — the report carries the outcome tally, not the ranking. Skills are fixed text read at run time, so two runs differ in choice, never in what a playbook says.
- **Multi-agent** (`agents.rs`). Up to `MAX_LANES = 5` specialist lanes compete for slots and each gets its own budget slice. A lane backed by the model makes exactly one provider call; the critic makes one more, serial. The loop's whole provider-call allowance is capped at 6 (`llm_calls: budget.llm_calls_left().min(6)` in the stage slice). The critic can only refute, never confirm — and it cannot veto: an objecting critic is a round of reading, not a stop button. A `fatal` objection carrying a *settle test* is merged into the evidence the next round reads, so the loop goes and runs that test; the same objection with an empty settle test is dropped, because there is no way to act on it (`verify.rs`: `if o.settle_test.trim().is_empty() { continue; }`), and a non-model-backed critic lane's objections never reach that path at all. What does demote a hypothesis is arithmetic: after dead-end penalties are folded in, anything below `MIN_CONFIDENCE = 0.18` never gets a slot.
- **Proof** (`proof.rs` and `ProofKind` in `ledger.rs`). Nothing is reported Confirmed unless a machine-checkable class is satisfied: `canary_marker`, `oob_callback`, `evaluated_expression`, `baseline_differential`, `control_differential`, `identity_boundary`, `flow_state_reached`, `cleanup_diff` (`ProofKind::None` can never confirm). A 200 OK is not proof, and neither is a marker that only came back because we sent it: `judge` refuses `canary_marker`, `evaluated_expression`, `identity_boundary` and `flow_state_reached` when the marker is also in the request body that produced the response (a create-and-echo endpoint, a `400 Invalid value '<input>'`, a debug view rendering our query parameter, a log page replaying our own request) and reports `inconclusive` — a lead on how input is handled, not a disclosure. Nor may a marker class read a path that *is* one of the run's own baseline routes, since those routes name the marker in their URLs (`/readyhai-<canary>`); a 404 body echoing the requested path proves nothing. A marker arriving where we did not send it — in a log, a trace, or an object another identity should not see — still confirms, and the path case stays allowed because the loop names the objects it creates with the marker. Cleanup is checked, not assumed: after a case that created something, `cleanup_verify` (`verify.rs`) re-reads every artifact the run recorded for that case (the same `CreatedLedger` the main plan uses; the teardown DELETE itself belongs to stage 3b) — `confirm_deleted_resolved` (`src/agent/exec/delete.rs`) needs a 404/410 to call it gone, and anything else, including a 401/403 read-back, counts as not verified gone. Confirmed gone is the `reverted` class; a read-back that is not a 404/410 — the marker still resolving, a redirect, a 5xx, a transport error — is `left_artifact`, an incident carrying the reproduction curl of the probe that made it, never "cleaned up". A case with nothing recorded for it is not judged either way: cleanup is reported as never attempted, never as done.
- **Stopping** (`verify.rs`). `MAX_ITERATIONS = 6` rounds is the hard ceiling (`opts.max_iterations.clamp(1, MAX_ITERATIONS)`); the pipeline asks for 4 rounds in deep mode and 2 otherwise, so a normal run gets 2. The loop does not inherit the run's remaining budget: the stage hands it a slice of its own — 24 steps, requests `(max_requests / 3).clamp(6, 90)`, 40% of the wall clock left, `min(6)` provider calls — and `iterate` then works inside that slice with `LOOP_SHARE = 0.40` of *the slice's* request ceiling (`min`-clamped to what it has left) and 40% of its wall clock. What the slice does not spend belongs to verification, teardown and the report. Running out is reported as `explored-unproven`, `not-started` or `stopped` — never as a clean pass. So is a missing listener: a case that wanted out-of-band proof but got no callback because no collector was listening is tallied `not_evaluated` and the angle stays open for a later round or a later run (`verify.rs`, `oob_unavailable`) — no listener is never read as *not vulnerable*.

**The safety model, stated plainly.** The model chooses *what to ask about*; it never supplies bytes that go on the wire. Each capability is a fixed vocabulary plus its oracle in `probe.rs`, and the model only picks indices into those closed lists — an index outside the routes and parameters discovery actually found is refused before anything is built (`parse_surface_pick` records `surface_index=N is outside the N surfaces discovery grounded, nothing sent`), and the builder clamps defensively as well. Built cases go through `plan::validate_raw`, the same validator as the planner and ReAct paths, so scope, method, path and credential legitimacy are enforced before anything is sent and a skill can never widen them. There is no code execution from model output and no external callback service. Safety-critical decisions belong to `policy.rs`, which reads only operator-controllable sources — CLI flags, profile, env vars, and the classification of the target URL — never model-declared facts, so a hostile response cannot unlock a capability:

```text
mutations permitted = READYHAI_ALLOW_MUTATING_SKILLS, and dry-run off, and not production
risky skills allowed = READYHAI_ALLOW_RISKY_SKILLS, and not production
```

Mutating and risky skills are off by default because they are the only class that can leave a trace or take a service down: a write that is not cleaned up is a change to someone's system, and resource-abuse probes are self-inflicted denial of service. Both need an explicit opt-in *and* a non-production classification to pass. An environment the operator has not established is treated as production: the target counts as nonprod only if the scope says so (`env = "nonprod"` in `scope.toml`; a host absent from scope counts as nonprod only if it is not an internal address — `scope::decision` refuses unlisted internal hosts) *and* its name does not look like production (`localhost`, `127.*`, `10.*`, `192.168.*`, `172.16.*`, `*.local` are never production; a `.`/`-`/`_` label of `prod`, `production`, `prd`, `live`, `online`, `master`, `payments` or `billing`, or one beginning or ending with `prod`, is), and a `READYHAI_ENVIRONMENT` hint of `production`/`prod`/`live` vetoes writes even on a host named `staging`. Cross-identity classes (IDOR/BOLA, privilege boundaries) are counted, not guessed: `configured_identities()` counts `RH_<ROLE>_TOKEN` / `RH_<ROLE>_COOKIE` / `RH_<ROLE>_HEADER` roles, and below two the boundary skills are only down-weighted (score × 0.3, `bandit.rs` `applicability_score`) rather than denied — no gate refuses them, so the loop can still send one. What it then sends is not a cross-identity pair: a case built here carries no `role`, and the executor's fallback (`auth_for`, `src/agent/exec/auth.rs`) sends an `authz`-class case unauthenticated, so no second identity's request exists to compare against. An `identity_boundary` probe from this loop can still only confirm one way, by returning this run's canary in the body. A blocked skill is recorded in the report as blocked with its reason and zero requests spent.

Point ReadyHai at a machine you are allowed to change:

```bash
# 1. Declare the host testable. This is what makes an internal target usable at all.
cat > scope.toml <<'EOF'
[[hosts]]
host = "staging.internal"
env  = "nonprod"          # "prod" means read-only, and the loop respects it
EOF

# 2. State the environment instead of letting the gate infer it from a hostname.
#    With this unset, the host is judged from scope.toml plus a prod-sounding name.
export READYHAI_ENVIRONMENT=staging

# 3. Opt in to the capability you actually want, then run
export READYHAI_ALLOW_MUTATING_SKILLS=1   # skills that write, with mandatory cleanup
# export READYHAI_ALLOW_RISKY_SKILLS=1    # availability impact; usually not what you want
readyhai agent https://staging.internal --spec https://staging.internal/openapi.json
```

`--dry-run` plans and validates without sending anything; a mutating skill is then refused with the reason recorded, not silently skipped. Out-of-band proofs (`ssrf-oob-callback`, `insecure-deserialization`, `xxe-and-entity` — every skill whose shipped recipes are all `OracleKind::Oob`, which the `requires_oob` flag must agree with) need the callback listener reachable *from the target*: it binds `127.0.0.1:0` by default, so a target in a container or another namespace needs `READYHAI_OAST_BIND=0.0.0.0:9999` plus the matching `READYHAI_OAST_URL`, which is also how you point a target in another namespace at a collector you run yourself (both variables are in the table below). The listener is opened by the executor and by the replay/verification pass, and only when the cases they are running carry a callback oracle. Three failures are detected mechanically and leave the angle open as *not evaluated*: the listener never started (`exec/probe.rs` sets `oast_unavailable`; the oracle records an inconclusive `oast_callback` check reading `OAST callback listener unavailable during execution`), the callback token never made it into the request that was sent (`oast_placeholder_unsubstituted`, `OAST callback token never left this process`), or the listener is at an address the target cannot route to (`oast_unreachable`, see below). What silence from a listener means depends entirely on whether the target could reach it, and this used to be the one case that was *not* detected: with the default loopback bind, no remote target can dial the listener at all, the wait expired, and the oracle reported `no out-of-band callback received` as a `pass` — a remote blind SSRF was cleared on a measurement that could not have detected it. `OastCollector::target_can_reach` (`oast.rs`) compares the advertised host with the target host, `exec/probe.rs` records why and skips the wait — the request still goes out with a real token, because the response is evidence — and the oracle answers inconclusive. Deliberately conservative: it reports unreachable only when the advertised host is loopback and the target is not, so a real advertised host or an unparseable URL never suppresses a finding.

Inside the exploitation loop, whether out-of-band playbooks run at all is decided by whether a callback could physically come back (`stages.rs`, `oob_channel_reachable`): `READYHAI_OAST_URL` asserts an externally reachable collector, and with it unset the loopback collector only counts when the target runs on this machine (`localhost`, `::1`, `127.0.0.0/8`). Otherwise the two `requires_oob` skills are refused before a byte is sent — `not attempted — no out-of-band callback channel: <ids>` in `exploit_notes`, "needs an out-of-band callback channel and this run has none" in the ledger, and the stage mirrors up to four refusals into the report notes as `exploit loop refused: …` truncated to 90 characters (`stages.rs`) — because a class whose evidence is a server-side callback cannot be evidenced any other way, and a callback the target has no route to would be reported as an experiment that ran and came back empty. When `READYHAI_OAST_URL` is set, that URL is what the probes carry. When the operator has not named a collector, the loop plans the literal marker `{{readyhai:oob-token}}` (`verify.rs`, `OOB_TEMPLATE_MARKER`, `callback_value_for_plan`) and the executor swaps in a per-request token from the collector it owns (`exec/probe.rs`, `substitute_oast_spec`) — and reports a placeholder it could not substitute (`exec/probe.rs`, `oast_placeholder_unsubstituted`) so the oracle leaves the case inconclusive and the loop records `not_evaluated`. A listener that *did* start at an address the target cannot route to is now detected too: `target_can_reach` (`oast.rs`) answers it the same way, so `judge_for` (`verify.rs`), which is how the loop judges every case, reports `not_evaluated` where `proof::judge` alone reports `refuted` and an inline override used to be the only thing standing between them. That old `refuted` was a wrong negative, not a safe one. The loop itself never opens a listener: the executor (`src/agent/exec/dispatch.rs`) and the replay pass (`src/agent/verify/mod.rs`) each start one, and only when the cases they are running carry a callback oracle.

**What this means for a remote target, stated plainly.** Blind out-of-band classes against a non-local target need a callback listener the target can dial, and ReadyHai now ships one: `readyhai oast serve --bind <ADDR:PORT>` on any host between you and the target prints a URL and a poll secret, and a scan pointed at them with `READYHAI_OAST_URL` + `READYHAI_OAST_SECRET` issues its own correlation tokens, advertises URLs on that collector, and reads hits back over `GET /oast` (polling, so a callback that arrives mid-window is still found). That is a remote *channel*, not a claim of parity with hosted OAST platforms — see the note on interactsh below. Without any channel, those angles stay `not_evaluated`: ReadyHai will not claim either presence or absence. The eval numbers do not move, because every fixture there is reachable from loopback: this is a detection drop in a column that was previously lying, not a regression, and it is the difference between "we did not see it" and "we could not have seen it".

Three properties make that channel worth trusting rather than merely loud. **The secret is not optional** (`oast.rs`, `start_remote` refuses under 16 characters): the token travels inside a payload the *target* controls, so a channel anyone can read would let anything that observes a payload fabricate a confirmed SSRF. **Poll errors are never "no callback"** (`poll_collector` returns `Err` on a rejected secret, a non-2xx, or an unparseable body, and `channel_healthy()` probes with an impossible token): an unreadable collector sets `oast_unavailable` in `exec/probe.rs` and the angle is judged `not_evaluated`, exactly like a listener that never started. **A poll answer is trusted only for the token asked for** — hits whose `token` field differs from the one this request armed are dropped, so neither a confused nor a hostile collector can confirm a probe it was not asked about. A standalone collector answers every callback with `200 ok`, including unknown tokens, so the listener cannot be used as a confirm/deny oracle for guessed payloads.

Two honest limits, because the alternative is a README that oversells. **URL alone is weaker than URL + secret, and nothing detects that gap.** `READYHAI_OAST_URL` without a secret is the long-standing "this is my own listener, reachable by the target under another name" mode (`http://host.docker.internal:<port>`, port-forwards); it still works and still matches hits locally. Pointed at a *separate* collector instead, callbacks leave, land somewhere this process will never read, and silence then means nothing — a pinned test (`the_configured_channel_is_the_channel_a_scan_uses`) asserts exactly that so nobody mistakes the mode for safe. A report says which channel was live (`stages.rs`, `oob_channel_description`): a poll channel reads `hits are read back by this run`, a bare URL reads `not read back by this run … out-of-band results here are not evidence of absence`. **Interactsh is not supported.** The wire protocol is documented in [docs/oast.md](docs/oast.md) and was fully de-risked (RSA-OAEP-SHA256 with an *empty* label, AES-256-**CTR** with 128-bit big-endian increment, double-base64 SPKI registration, plaintext `extra`), but shipping it unverified against a real server would risk exactly the false "blind SSRF confirmed" this release campaign exists to prevent, so ReadyHai speaks to its own collector (or any listener given by URL) rather than to hosted `oast.*` domains.

Env vars related to the loop:

| Variable | Default | Effect |
|---|---|---|
| `READYHAI_SKILLS_DIR` | `agent-skills` under the working directory | Directory of `<id>/SKILL.md` playbooks read once per run and merged with the build-time pack. A skill with the same id as a shipped one replaces it (its `origin` becomes `dir:<id>/SKILL.md` instead of `bundled:agent-skills/<id>/SKILL.md`), other files are added, and the directory is re-read on every run — so overriding doctrine needs no rebuild. A missing directory is not an error. |
| `READYHAI_EXPLOIT_LOOP` | on | Turns the exploitation loop off (`off`, `0`, `false`, `no`). Its probes come from playbooks and live hypotheses, not from the plan, so an operator who wants the run limited to planned cases (plus the explorer's adaptive waves) pulls this lever. `--dry-run`, the `quick` profile, a cancellation, fewer than 3 requests or no wall clock left also skip it; `agent.stage_sources` then has no `exploit_loop` key at all. |
| `READYHAI_ENVIRONMENT` | `unknown` | Operator's statement about the target, lowercased. `staging`, `stage`, `qa`, `test`, `testing`, `dev`, `develop`, `development`, `sandbox`, `lab`, `nonprod`, `non-prod`, `nonproduction` ⇒ non-production; `production`, `prod`, `live` ⇒ production (writes refused). Any other value is not trusted: the host is then classified from `scope.toml` and a prod-sounding hostname. It appears in gate refusals as the run's environment. |
| `READYHAI_ALLOW_MUTATING_SKILLS` | unset (off) | Enables `risk: mutating` skills (`broken-flow-authorization`, `file-upload-handling`). On only when set to `1`, `true`, `yes` or `on`, never on a production target, and never under `--dry-run`. A mutating skill that declares `cleanup_required: false` is refused whatever this says. |
| `READYHAI_ALLOW_RISKY_SKILLS` | unset (off) | Enables `risk: risky` skills (`resource-abuse`: amplification, resource exhaustion, self-DoS) on a non-production target. A separate opt-in because the risk is availability, not data. Same four truthy values; the gate reads it and the skill selector applies the resulting permission. |
| `READYHAI_OAST_BIND` | `127.0.0.1:0` | Address:port the in-process out-of-band collector binds (e.g. `0.0.0.0:9999` when the target is elsewhere). It starts only when the cases actually carry a callback oracle, so an ordinary run opens no listener. |
| `READYHAI_OAST_URL` | `http://127.0.0.1:<bound port>` | Base URL advertised in `__OAST_URL__` probes for a target in another network namespace (e.g. `http://host.docker.internal:9999`). When it points back at the listener this process owns, inbound hits are still matched. With `READYHAI_OAST_SECRET` it instead selects a *poll* channel — see below. |
| `READYHAI_OAST_SECRET` | unset | Credential for reading callbacks back from a collector another process runs (printed by `readyhai oast serve`). With `READYHAI_OAST_URL` set, the scan attaches to that collector and polls it; set alone, or under 16 characters, it is reported as unusable rather than quietly ignored. |

`READYHAI_ENVIRONMENT` and the two flags are read only by `src/agent/exploit/policy.rs` (`env_flag`, `Gates::from_run`); `READYHAI_SKILLS_DIR` by `src/agent/exploit/skills.rs`; the OAST pair by `src/agent/oast.rs`. The selector in `bandit.rs` does not read the flags itself — it drops a mutating or risky skill on the permission the gates computed and quotes the variable's name in the refusal text. The two flags treat only `1`, `true`, `yes`, `on` as on (trimmed, case-insensitive) — `enable` or `y` leaves the gate shut.

**Extending playbooks.** `build.rs` walks `agent-skills/*/SKILL.md` and embeds every file into the binary at compile time (sorted by path, so builds are reproducible), which is why a released `readyhai` never needs its repo directory again. Skills are doctrine plus routing metadata — they teach the model and steer selection, they cannot grant a capability. To try a new playbook without rebuilding, drop it in a directory and point at it:

```bash
mkdir -p ~/my-skills/graphql-batching
$EDITOR ~/my-skills/graphql-batching/SKILL.md
READYHAI_SKILLS_DIR=~/my-skills readyhai agent https://staging.internal
```

To ship it, put the directory under `agent-skills/` and rebuild — `cargo build` warns with the number of embedded files, and a non-UTF-8 file is skipped with a warning rather than corrupting the pack. `READYHAI_SKILLS_DIR` is also how you *override* a shipped skill: same id wins, and a project can keep its own doctrine out of the binary. The prompts the loop thinks with are replaceable the same way (`exploit_thinker.md`, `exploit_critic.md` under the prompts directory named by `READYHAI_PROMPTS_DIR`). See [agent-skills/README.md](agent-skills/README.md) for the front-matter format, the per-skill limit `max_probes`, and the gate rules every skill inherits.

**Which classes the loop can actually pursue.** A defect carries a failure code from one table (`triage::rules`), doctrine is chosen by routing a rule to a playbook (`skills.rs`), and what may be sent comes from a recipe table keyed by playbook id (`probe.rs`). Those three vocabularies live in different files, so they drift — and when they do, nothing fails loudly: routing simply returns nothing, the loop sends no probe, and the run still reads as a clean pass. That is a worse outcome than a low score, so the mapping is declared in one place and re-checked at run time against the pack that will really run.

```bash
readyhai exploits coverage          # table, class owners, and any gap
readyhai exploits coverage --json   # the same for tooling
```

| Owner | Classes | What it means |
|---|---|---|
| `loop` | `authz`, `sensitive_exposure`, `oast_callback`, `oast_xxe_oob`, `blind_boolean_injection`, `ssti`, `business_logic`, `control_differential` | Doctrine routes to a playbook owning a probe **and** a proof class, so the loop can pursue, escalate and prove it |
| `first_shot` | `path_traversal`, `blind_time_injection`, `open_redirect`, `crlf_header_injection`, `default_shared_secret_bypass`, `ajp_include_file_read`, `cache_key_ignores_query`, `cors_credentialed`, `race_condition`, `mass_assignment`, `graphql_introspection`, `graphql_schema_disclosure`, `graphql_name_enumeration`, `graphql_field_authz_ordering_bypass`, `dom_xss`, `stored_xss`, `clickjacking`, `injection_reflection` | Tested by the deterministic attack generators, baseline cases or the browser checks. Covered — but the loop cannot escalate or chain from them |
| `observed` | `error_disclosure`, `excessive_data_exposure`, `client_secret_leak`, `sourcemap_exposure`, `cookie_hygiene`, `cacheable_session_exposure`, `cors`, `framing_ambiguous_message` | Judged from a response the run already fetched. There is no probe to plan, so routing doctrine at them is meaningless. `framing_ambiguous_message` needs its ceiling read with it: it reports a response two hops *may* frame differently, never a demonstrated desync, and a spec-compliant front end strips the conflict on the way through — so zero advisories is not coverage of smuggling, which this tool never probes (see [docs/competition-llm-agents.md](docs/competition-llm-agents.md)) |
| `contract` | `server_error`, `expected_status`, `expected_redirect`, `content_type`, `contract_fields`, `slow_response`, `undocumented_status`, `delete_not_effective` | Spec and hygiene signals, deliberately never the loop's job |

The table cannot flatter itself. `audit()` resolves every `loop` class by calling `SkillPack::route` exactly as `skill_for` does, so a class that leads to no playbook — or to a playbook owning no recipe — is reported *not pursuable*, with the reason, instead of as covered. Every code in the severity table must be claimed by exactly one owner or `ownership_problems()` refuses to print the table at all; the test that enforces it turns a new failure code into a decision rather than a silently untested angle. The same warnings, capped at four per run, are written into `report.json` notes as `exploit coverage: …`, so a run that structurally could not pursue a class says so rather than reading as clean.

One consequence is worth stating plainly: **a playbook is not capability.** Adding `agent-skills/foo/SKILL.md` teaches the model what to want; only a `Recipe` plus its `OracleKind` in `probe.rs` gives the loop hands. That is why `doctrine_without_probes` is treated as a gap and not as coverage, and why doctrine-with-no-recipe that happens to out-rank the playbook which *can* prove a class is reported as removing coverage (`coverage_audit_actually_detects_drift` builds exactly that state and asserts the hijacked class flips to not pursuable). Capability remains a Rust change with a proof class and a test — never a text edit.

**Reading the result honestly.** Every agent run — CLI, API or MCP — is written by the same code path to `<data>/agent-runs/<run id>/report.json` (`pipeline/mod.rs` → `store.rs`; the terminal prints the Run ID, not the path, and the API serves that same file). Three fields there come from this phase, and each distinguishes "not tested" from "nothing found":

- `loaded_skills` — ids of the playbooks the run actually had in hand. The stage fills it only inside the loop branch, so an empty list also means the loop never started (`READYHAI_EXPLOIT_LOOP=off`, `--dry-run`, quick depth, no budget, cancelled) — never that the skills were tried and found clean. `agent.stage_sources.exploit_loop` says `deterministic` or `llm+deterministic` when it ran and has no entry at all when the gate shut.
- `exploit_tally` — counts keyed by outcome class (`confirmed`, `refuted`, `inconclusive`, `contradicts`, `not_evaluated`, `blocked`, `error`, `reverted`, `left_artifact`) so stored runs can be aggregated without parsing prose; an empty map means no loop ran.
- `exploit_notes` — why the loop stopped or never started (`not started: the loop needs >=3 requests and >=1 LLM call; …`, `stopped at iteration N: …`, `explored, not proven — absence of confirmation is not evidence of absence`, `no probe could be sent: every hypothesis was refused, unbuildable, or out of budget`). Skills the gate shut are a separate line: the run's `notes` carry `exploit loop refused: <reason>: <skill ids>`, and step 3a2 reports the refusal count. Neither is ever recorded as a pass.

The loop's own verdict string is `confirmed`, `explored-unproven`, `not-started` or `stopped`. `explored-unproven` is the honest answer more often than any vendor will admit, and it is a better product decision than a number that implies coverage the run did not do.

**A quick profile says what it skipped.** At `--profile quick` the injection, auth/JWT/BFLA, BOPLA and business-logic generators each return nothing, and the adaptive ReAct waves, the exploitation loop and `--repo` white-box analysis do not run. That is correct — quick exists to be fast and cheap — but a report that stayed silent about it read as *tested and clean*, the same "silence read as absence" error again, one layer up: not a probe judging the unobservable, a whole profile. So a quick agent run carries a `notes` line naming every angle it declined and the flag that turns them on (`stages.rs`, `quick_depth_disclosure`, pinned by `quick_depth_declares_what_it_did_not_test`, so a later profile change that quietly drops an angle has to update the disclosure too). `standard` and `deep` emit nothing, since the disclaimer would be false for them. Quick is reachable on the agent path through `--profile quick` and `"profile": "quick"` in the REST run and `readyhai_agent_swarm`; the CLI `agent` command hardcodes `standard`.

### Evaluation Harness

`readyhai eval` scores the QA engine and the agent against fixtures with **known, seeded defects**: recall, false positives, pass^k, verdict stability, and request and time budgets. It needs only `python3` (the fixture servers are stdlib scripts) and `git`; no network, no docker, no LLM. CI runs it as the `eval` job.

```bash
readyhai eval                      # all suites in tests/eval, k = 2, report in ./eval-report/
readyhai eval --suite qa-api --k 3 # one suite, three runs
echo $?                            # 0 every threshold met, 1 a threshold missed, 3 harness error
```

Suites (26): `agent-api`, `agent-diff`, `agent-memory`, `agent-spa`, `agent-spa-clean`, `agent-spa-noauth`, `bfla-verb`, `bfla-verb-clean`, `cache`, `cve-2021-43798`, `cve-2021-43798-clean`, `default-secret`, `default-secret-clean`, `ghostcat`, `ghostcat-clean`, `graphql`, `graphql-authority`, `graphql-authority-clean`, `qa-api`, `qa-repo`, `race`, `race-clean`, `security-deep`, `whitebox-exploit`, `xxe`, `xxe-clean`. Details and the suite file format: [docs/eval.md](docs/eval.md). How this compares to the open-source LLM pentest agents (Strix, PentAGI, PentestGPT v2, CAI, Shannon/ARTEX, VulnBot, XBOW, Aardvark) — including why ReadyHai publishes no XBEN score: [docs/competition-llm-agents.md](docs/competition-llm-agents.md).

### Vulnerability Database

Every warn/fail finding from every scan is recorded in one local JSONL (fingerprint dedupe across targets and re-runs), so triage is durable instead of re-litigated per run. Recording is on by default (`[vulndb] enabled = false` in `settings.toml` turns it off) and never changes a verdict or exit code.

```bash
readyhai vulns                                   # open findings across all targets
readyhai vulns --json                            # machine-readable rows
readyhai vulns --status accepted --target https://staging.example.com
readyhai vulns accept 4f2a91c7d3                 # unique 6+ char fingerprint prefix
readyhai vulns forget 4f2a91c7d3
readyhai vulns --target https://app.example.com vex > app.openvex.json
```

Read-only: no scan, no Docker, no network. `accepted`/`forgotten` survive re-scans (an `accepted` row re-recorded at a different severity re-opens). Same rows via `GET/POST /api/vulns` (also filterable with `?verification=`) and the **Vulns** web view. Details: [docs/configuration.md](docs/configuration.md#vulnerability-database-vulndb).

The `vex` subcommand exports the same rows as an [OpenVEX](https://openvex.dev) v0.2.0 document, the exploitability companion to an SBOM that CISA's guidance recommends. It states `affected` only where an exploit template demonstrated the flaw; everything else is `under_investigation`, and it never claims `not_affected` or `fixed`, because ReadyHai has not made that determination. Findings without a CVE, GHSA or OSV id are counted in the document rather than silently dropped.

Each row also carries an evidence-grade **verification** stamp (`unverified`/`verified`/`not_reproducible`/`inconclusive`/`skipped`) set by the opt-in exploit-verification engine — `GET /api/exploits/templates`, `POST /api/exploits/run`, or the **Verify** button in the Vulns view. Verification never changes the triage status above, and nothing probes until `[exploits] enabled = true`.

### Tool Toolbox

A curated registry of third-party open-source pentest/exploitation repositories (Metasploit, pwntools, impacket, PayloadsAllTheThings, checkm8 tooling, …) with **safe installs**: an explicit per-tool `git clone --depth 1` of a pinned branch/tag under `<data>/toolbox/repos/<id>`, size-capped, submodule-less, hook-less. ReadyHai never builds, chmods, or runs an installed tool.

```bash
readyhai oast serve --bind 10.0.0.5:9999          # callback collector a remote target can dial
readyhai oast serve --bind 0.0.0.0:9999 --url http://oob.internal:9999   # behind a proxy/NAT
READYHAI_OAST_URL=http://10.0.0.5:9999 READYHAI_OAST_SECRET=<printed> \
  readyhai agent https://app.example.com --scope scope.toml              # scan that reads it back

readyhai toolbox list                             # catalog + install state
readyhai toolbox install pwntools                 # clone only, pinned to `dev`
readyhai toolbox update-check                     # compare installs against their pins
readyhai toolbox uninstall pwntools
readyhai toolbox add-source --url https://github.com/<owner>/<repo> --ref main --kind recon
readyhai agents list-extensions                   # *.agent.md files in [agents] extra_dirs
```

`oast serve` has **no default bind address**: the process answers requests from the system under test, so opening an interface is an operator decision, and bare `readyhai oast` prints usage instead of listening. It warns if you bind a reachable interface while advertising a loopback URL, which is the configuration that looks healthy and returns empty results for every remote target. Protocol and threat model: [docs/oast.md](docs/oast.md).

REST: `GET /api/toolbox/tools|sources`, `POST /api/toolbox/install|uninstall|update-check|sources/add`, `DELETE /api/toolbox/sources/{id}`, `GET /api/toolbox/tasks/{id}` (enqueue + poll; writes are Admin under RBAC). Settings: `[toolbox]` (`enabled`, `max_size_mb`, `allow_custom_sources`, `data_dir`) and `[agents] extra_dirs`. Module details: [src/toolbox/README.md](src/toolbox/README.md), API contract: [docs/api.md](docs/api.md#toolbox-api-apitoolbox).

### Web Interface (Port 3000)

The Next.js interface uses the **02-graphite-refined** dark/light design system (`rh-*` tokens, `IBM Plex Sans` & `JetBrains Mono`) with a 11-view navigation rail, full-width layouts, per-section persistent task queues, pagination, and `https://example.com` as the default target:

1. **Dashboard**: latest-only overview with **View more** drill-downs across recent runs and posture metrics.
2. **Agent studio**:
   - *Command center* (left): mode switch and header pinned at the top, **Run agent** pinned at the bottom, controls (target, OpenAPI spec, directives, profile, steps, model tier, reasoning budget, discovery and crawl) scroll in between. The token key button sits in the header.
   - *Six-stage pipeline stepper* (Recon, Discovery, Plan, Execute, Verify, Gate): click or keyboard a stage for its details; the layout never shifts. The Gate stage shows the backend's verdict.
   - *Workspace* (right): tabs for Scenarios and inspector (cURL, response, in-place retest), Discovered routes, Evidence ledger, Threat triage and unified **Agent History** summary cards, with the **Release gate** sign-off card (approve or block, recorded as the authenticated principal) and **Agent Master Control** across all 5 section queues.
3. **UI & UX**: dedicated studio to configure and launch Playwright cross-browser (`Chromium`, `Firefox`, `WebKit`), Lighthouse, interactive browser testing, and reasoning Browser Agent audits.
4. **Scans**: master-detail archive of static scans (repositories, images, hosts) with unified summary cards, verdict/kind/severity filters, a check execution grid, per-section queue, and report downloads (HTML, SARIF 2.1.0, JSON, JUnit).
5. **Network lab** (flakiness and intermittent-failure diagnostics): underline tabs and 6-6 layouts for **Regressive testing**, **Root-cause diagnosis** (`STABLE`, `TIMEOUT`, `5XX_FLAPPING`, `CONNECTION_RESET`, `HTTP_ERRORS`, `HIGH_JITTER`), **Deep audit** (six pillars), and a **cURL runner** with stage timings.
6. **Vulns** (cross-target vulnerability database): every warn/fail finding recorded on this server, with pagination, sticky action columns, multi-select header bulk triage (**Accept** / **Forget**), severity/status filters, debounced target search, and opt-in safe exploitation **Verify** (`POST /api/exploits/run`, admin role).
7. **Fleet** (and additional operational views in the 11-view rail incl. **Eval**, **Memory**, **Toolbox**, **Reports**): fleet trends and multi-target monitoring with pagination and sticky actions.
8. **Settings** (server tool integrations and access control): 2-column RBAC layout with tri-state (`auto`/`on`/`off`) controls for Tools, Plugins and Intrusive classes, searchable per-check toggle table, optimistic-concurrency Save/Discard/Reset, vulnerability-database status, **Exploitation** card, and read-only RBAC keyring panel. Saving writes `settings.toml` in the server's data directory.

The UI shows only what the backend reported; a missing verdict, score or measurement is "not evaluated", never a default.

### REST API & Web Dashboard

Launch the persistent ReadyHai daemon:

```bash
cp .env.example .env
# Edit READYHAI_TOKEN in .env (minimum 16 characters)
cp scope.example.toml scope.toml   # rules of engagement; compose bind-mounts it, so it must exist first
docker compose up -d

# Trigger scans via REST API
curl -H "Authorization: Bearer $READYHAI_TOKEN" \
     -X POST http://127.0.0.1:8080/runs \
     -H 'Content-Type: application/json' \
     -d '{"target":"/targets/my-app"}'
```

With `READYHAI_RBAC_FILE=rbac.toml` the API also speaks per-key roles (`viewer` / `worker` / `operator` / `admin`, template `rbac.example.toml`), and the same process becomes a scan **hub**: remote `readyhai worker` boxes claim `/api/jobs` work over the `worker`-role contract and enforce their own scope. See [docs/distributed.md](docs/distributed.md).

### Air-Gapped Environments

Export scanner tools and rule packs into an offline tarball:

```bash
# On an internet-connected machine:
readyhai bundle export --set core --out readyhai-bundle.tar

# On the air-gapped machine:
readyhai bundle import readyhai-bundle.tar
```

---

## Execution Profiles

| Profile | Checks Executed | Intended Environment |
|---|---|---|
| `quick` | Native readiness rules, Gitleaks, Syft + Grype, Semgrep, Hadolint, Checkov, Dockle, HTTP smoke. | PR checks, local pre-commit |
| `standard` | Everything in `quick` + target project test suite (`readyhai.toml`), Schemathesis API tests, OWASP ZAP baseline. | Staging CI/CD pipelines |
| `deep` | Everything in `standard` + intrusive checks: dependency fault injection (`qa.resilience`, `readyhai qa` only, compose services you allow-list), the Android monkey run, and plugins with `profile = "deep"`. Intrusive checks run only on hosts that `scope.toml` does not mark `prod` (a public host by default, or an entry with `env = "nonprod"`). | Nightly / Pre-release soak |

---

## Configuration

### `readyhai.toml` (Per-Project Rules)

Place `readyhai.toml` in your repository root to configure suppressions, test execution, or secret snapshots:

```toml
# Suppress a known accepted risk with an audit reason and expiration
[[suppress]]
rule = "readiness.compose.privileged"
path = "services/worker/**"
reason = "Sandbox worker requires isolated container execution"
expires = "2027-12-31"

# Withhold proprietary or sensitive files from snapshot copies
[snapshot]
deny = ["**/internal-certs/**", "**/*.pfx"]

# Custom test stage executed in standard profile
[test]
image = "python:3.12-slim"
command = "pytest -q --junitxml=/out/junit.xml"
```

### `scope.toml` (Network & Host Boundaries)

Rules of engagement for network targets. Copy `scope.example.toml` to `scope.toml` and edit it:

```toml
[[hosts]]
host = "staging.internal.net"   # exact host or "*.suffix"; "*" matches every host
env  = "nonprod"                # "nonprod" = full testing; "prod" = read-only

[[hosts]]
host = "app.example.com"
env  = "prod"                   # writes, attack payloads, load and fault injection are refused

[[hosts]]
host = "*"                      # the shipped default: everything not listed above is fully testable
env  = "nonprod"

[git]
hosts = ["*"]                   # git hosts allowed for clones (github/gitlab/etc. are built in)
```

How a target is decided:

- A **public** host needs no entry and gets **full testing** (it counts as `nonprod`): non-intrusive probes *and* intrusive actions (writes, attack payloads, load, fault injection, the agent swarm). Mark a host `env = "prod"` to keep it read-only.
- An **internal** host (loopback, RFC1918, link-local/metadata, CGNAT, unique-local v6, and the names `localhost`, `*.localhost`, `host.docker.internal`, `gateway.docker.internal`, `metadata.google.internal`, whatever DNS says) is **refused unless it is listed**, or matched by a `*` entry, which is you vouching that it is yours. A public name that resolves to any internal address counts as internal.
- An exact entry beats a wildcard, and `prod` beats `nonprod`, so a `prod` entry keeps its host read-only even next to `host = "*"`.
- Intrusive actions on an unlisted name that does not resolve are refused (it cannot be told apart from an internal host).
- A scope file that is configured (`--scope` / `READYHAI_SCOPE`) but missing, a directory or invalid is an **error**: the CLI and the server refuse to run rather than carry on without it. `readyhai serve` checks it at startup.

See [docs/configuration.md](docs/configuration.md#scopetoml).

---

## Secrets and Sensitive Data Policy

ReadyHai was designed from the ground up to **never leak credentials**:

1. **Filtered Snapshots:** Scanner containers never inspect raw repos directly. Sensitive files (`.env*` except `.example`, `*secret*.yaml`, `*.pem`, `*.key`, `id_rsa`, certificates) are stripped or replaced with 0-byte placeholders before tool execution.
2. **Path-Only Reporting:** If a secret file is tracked in git, ReadyHai reports the path and remediation instructions, but **never reads or displays its contents**.
3. **Redacted Findings:** Gitleaks runs with mandatory `--redact`. Snippet fields are scrubbed from raw SARIF and tool output JSONs.
4. **Placeholder Tokens:** QA and agent reproduction commands carry placeholders (`$RH_<ROLE>_TOKEN`, `${RH_<ROLE>_TOKEN}`), never real authorization headers. Test credentials are read only from `RH_<ROLE>_TOKEN` environment variables and are attached only to requests for the run's own target (same scheme, host and port), over a certificate-validating client, without following redirects.
5. **No Network Passthrough:** Static scan containers run without network connectivity, preventing exfiltration.
6. **Strict `.gitignore`:** The repository maintains comprehensive ignore rules preventing `.env*`, keys, certificates, build caches, and test artifacts from ever being committed or pushed.

---

## Single Source of Truth Versioning

Project versioning is governed strictly by the root `VERSION` file as the single source of truth:

```bash
# View current version
make version
# or: ./scripts/version.sh get

# Verify synchronization across Cargo.toml, Cargo.lock, and package.json
make version-check
# or: ./scripts/version.sh check

# Bump version semantically
make bump-patch     # 0.1.0 -> 0.1.1
make bump-minor     # 0.1.0 -> 0.2.0
make bump-major     # 0.1.0 -> 1.0.0

# Set explicit version
./scripts/version.sh set 0.2.0

# Create an annotated release tag
make tag
# or: ./scripts/version.sh tag
```

Release notes are in [CHANGELOG.md](CHANGELOG.md). Images are published only for the tag `v<VERSION>`.

The `./scripts/version.sh` utility guarantees atomic version propagation across:
- `VERSION` (single source of truth)
- `Cargo.toml`
- `Cargo.lock`
- `runners/playwright/package.json`
- `runners/playwright/package-lock.json`

---

## CI/CD Integration

### GitHub Actions

Add `.github/workflows/readyhai.yml` to your repositories:

```yaml
name: ReadyHai Production Gate

on:
  push:
    branches: [ main, master ]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install ReadyHai
        run: |
          curl -sSfL https://github.com/deziss/readyhai/releases/latest/download/readyhai-linux-x86_64.tar.gz | sudo tar xz -C /usr/local/bin

      - name: Run ReadyHai Gate
        run: |
          readyhai scan . --profile quick --format sarif,html,junit --out readyhai-report

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: readyhai-report/readyhai-report.sarif

      - name: Archive HTML Readiness Report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: readiness-report
          path: readyhai-report/
```

*Pre-built recipes for GitLab CI, Jenkins, and ArgoCD are located in the [`ci/`](ci/) directory.*

---

## Testing

ReadyHai has a large automated test suite: 1,858 Rust `#[test]` functions collected, of which **1,854 pass offline with no failures** (4 more are `#[ignore]`d; the ignored ones need python3 end-to-end fixtures or the Playwright Docker image). For several entries this paragraph carried a measured intermittent failure instead of smoothing it over: `tools::tests::a_sleeping_tool_is_unparsable_with_a_timeout_reason` failed in about 2 of 13 full-suite runs on this machine with `Text file busy (os error 26)`. Its mechanism is now resolved rather than assumed, by reproducing a mechanism deliberately -- one that fits every recorded fact, including the ones the earlier suspects could not explain: `Command::spawn()` on *any* thread forks, and between that child's `fork` and its `exec` it holds a copy of every descriptor open in the parent -- including a write handle on a probe script that another test is microseconds into `fs::write` of. In that window the kernel refuses `execve` on the same path in the parent with `ETXTBSY`, from an fd belonging to a *different* process. The window is microseconds wide, which is why the failure was rare rather than constant. A scratch check pinned the chain: open a file for writing, `fork()` a holder that has not exec'd, and `execve` of that path fails Errno 26 even after the writer closed its own copy; it succeeds the moment the holder goes away. Because every probe script gets a unique random name (`uniq_tool`), two tests could never touch the same path, which is why the previously recorded suspects -- an antivirus-class watcher, or the `sleep 30` grandchild -- were both dead ends. The probe now treats `ETXTBSY` as what it is -- an exec the kernel refused, so "was started and failed" was a false statement about a process that never existed -- and retries it (10 attempts spaced 10ms, ~100ms of a 10s probe budget) because it is the one refusal that lifts on its own; a refusal that will not lift (no exec bit, bad format) is still reported after a single attempt. What remains is stated narrowly: a handle held longer than the retry window would still red the test, this time with a truthful reason that names the busy file. Post-fix reproduction was not attempted -- at a rate of order 2-in-13 full runs, a green run would prove nothing, and the deterministic tests `a_tool_busy_on_another_writer_is_never_reported_as_started` and its three companions are what carry the claim. One test used to be listed as "red offline by design (needs a live LLM)"; that diagnosis was wrong -- the test is hermetic now and exercises the deterministic fallback, so nothing is red offline. What is genuinely *uncovered* offline is the live-LLM branch of the directive synthesizer, and that is stated here as a gap rather than counted as a red line, 564 frontend vitest tests across 46 test files (incl. the Vulns view, the dashboard derivation layer, the fleet-trends readers, the UI/UX rating tab, the localStorage cache contract), 18 Python tests for the context retriever (`1` skipped if `numpy` is absent), and 45 node tests for the Playwright runner (`runners/playwright`, `node --test` over 4 files; they cover the DevTools/CDP reader, the interaction recorder, navigation-failure classification and the storage-value credential classifier, including which provider prefixes are and are not secrets). On top of unit tests, `readyhai eval` scores detection against seeded defects across 34 suites (the list in [docs/eval.md](docs/eval.md) above) — measured results in [docs/eval.md](docs/eval.md#measured-results-2026-12-28). They cover golden fixtures, snapshotting, AST taint/auth auditing, OAST & browser security, policy evaluation, redaction, the scope guard, the oracle, verifier, lead and memory, contract testing, and tool parsers. The Rust counts are the ones printed by `cargo test --offline` on this tree; the frontend, Python and runner numbers come from the last run that executed them, and none of those suites is run by `cargo test`.

```bash
export PATH=$PATH:$HOME/.cargo/bin
cargo test -j 2                    # unit and integration tests; no Docker needed
cargo run -- eval                  # detection quality vs seeded bugs (python3 + git)

# frontend (node 24 is needed by vitest 5 and eslint 9; see frontend/README.md)
cd frontend && npm ci && npm run lint && npx tsc --noEmit && npm test

# context retriever
python3 -m unittest discover -s runners/context_retriever/tests -t . -v
```

CI (`.github/workflows/ci.yml`) runs version sync, `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`, a release build, the `eval` job, the frontend job, the Python job and, on pull requests, no-push builds of the three images. See [docs/ci.md](docs/ci.md).

---

## Roadmap & Enterprise Evolution

The full status is in [docs/roadmap.md](docs/roadmap.md). In short:

- **Done:** scan engine (71 built-in checks incl. Tree-sitter cross-file AST audit, Opengrep, Nuclei, active ZAP, WireGuard config audit), senior-QA engine, offline bundle, deep-security agent (modular attacks, in-process OAST, Playwright `BrowserSecurity`, white-box AST bridge, ReAct adaptive waves, independent verifier, lead and sub-agents, per-target memory), 10-suite eval harness and CI gate, Agent Studio and Network Lab, vuln database and Vulns view, opt-in exploitation verification (`src/exploits`, `GET /api/exploits/templates`, `POST /api/exploits/run`, Verify in the Vulns view), MCP swarm tools, signed multi-arch images.
- **Next:** multi-target trend dashboards, cross-service distributed taint/auth correlation, and verified PR patch synthesis.
- **Not implemented, and documented as such:**
  - A GitHub App / PR status check: `POST /api/github/pr-comment` only renders PR-comment markdown from data you supply; ReadyHai does not post to GitHub. Upload SARIF with the `upload-sarif` action instead.
  - Remote probe nodes for multi-region probing: `/api/network/multi-region` measures a single vantage point ("This host") and says so.

---

## Contributing & Security

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, CI verification gates, and pull request requirements.
- **Security Policy:** See [SECURITY.md](SECURITY.md) for supported versions, private vulnerability disclosure, and authorized testing scope boundaries.

---

## Author & Maintainer

**Anshu Kushawaha**  
Email: [kushwahaanshu8858@gmail.com](mailto:kushwahaanshu8858@gmail.com)  
GitHub: [@AnshuKushwaha](https://github.com/AnshuKushwaha)

---

## License

ReadyHai is licensed under the **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)**.

- If you modify ReadyHai and run it over a network (including hosted API/SaaS/UI deployments), Section 13 of AGPL-3.0 requires making the Corresponding Source of your modified version available to network users.
- See [`LICENSE`](LICENSE) (and [`frontend/LICENSE`](frontend/LICENSE)) for the complete license text.
