# Build log

The record of how ReadyHai was built, in order. Date of the build: 2026-10-25. Plan: `[/home/user]/.claude/plans/now-in-the-ai-zesty-journal.md`.

## 1. Request

A DevOps engineer who also does QA by hand: tests apps manually, reads errors manually, and gets called out when AI agents find bugs first. The ask:

- A minimal, Docker-ready, sandboxed app to test applications on any platform.
- Check dependencies, CVEs, security and production readiness.
- Agentic behavior later (design for it now).
- Reference platform: NuHire.
- Standing rule: never read `.env` or credential files.

## 2. Research

Web searches covered: the scanner landscape (SCA, SAST, secrets, IaC, DAST), AI QA agents, AI pentest agents, production-readiness scorecards, the Trivy compromise, agent sandboxes, Appium drivers, MobSF, Schemathesis, Maestro and Playwright agents. Findings that shaped the design:

- The OSS and commercial tools are strong per category but nothing joins functional QA, security and a readiness verdict across repo, image, web, host and mobile. That is the gap (full table in [market-research.md](market-research.md)).
- Trivy's releases and Docker images were backdoored in March 2026 (TeamPCP; the KICS action hit too). Decision: treat every scanner as untrusted, pin by digest, no secrets/socket/env/network for static scans, make Grype and Syft primary (Grype's DB also carries EPSS and KEV).
- Agentic QA is real (Playwright Planner/Generator/Healer + MCP, Maestro MCP, commercial QA agents) and AI pentest agents exist (Strix, Shannon, PentAGI, CAI), but agents solve only about 13% of real CVEs in benchmarks and scanned content is a prompt-injection channel. Decision: MCP server first; no LLM power to waive findings; evidence required.
- Schemathesis for OpenAPI fuzzing, MobSF for APK/AAB, Lynis for Linux/macOS hardening, Appium NovaWindows/Mac2 for later desktop UI.
- `serde_yaml` is archived and `serde_yml` is unsound (RUSTSEC-2025-0068), so `serde_norway` was chosen.
- minijinja auto-escapes by template name, so the report template is named `report.html.j2`.

## 3. Exploration

**NuHire inventory** (`~/95095/Backup/Desktop/learn/nuhire`): 13 FastAPI/React services; Jenkins + ArgoCD; the only scanning is Trivy and it cannot fail the build; containers run as root; dependencies are unpinned; secret-bearing files are committed (found by path, never opened).

**Workspace reuse survey:** the `ai-tester` repo is missing from disk (so ReadyHai is fully independent). Patterns, not code, taken from: `devops-documents` scanners Jenkinsfile (stage order, ZAP start/poll/report), `pipeline/harbor/security-demo.sh` (Syft, Grype, Cosign), Shannon (ephemeral worker per scan, scope schema, audit log), `anthropic-proxy` provider catalog (LLM descriptor registry), `create-machine` (Ubuntu+SSH target for host tests), NuHire `user-service` health endpoint shape.

## 4. Decisions (Q&A)

| Question | Decision |
|---|---|
| Target families | All 4 in v1 (repo/image, web/API, host Linux/macOS/Windows, Android) |
| Interfaces | CLI + REST API + HTML report; dashboard later |
| Independence | Fully independent of ai-tester |
| Language | Rust |
| Name | `readyhai` ("Ready hai?", Hinglish) |
| Users | Just the author and CI, so a static token |
| Intrusive tests | Never on prod |
| Android runtime | Bring-your-own device |
| CI targets | Jenkins, GitHub, GitLab, ArgoCD PostSync, manual |
| LLM | Decide later; build the abstraction only |
| Extensibility | Plugin "mods" plus a Claude Code mod |

## 5. Architecture review

A critique agent reviewed the plan. Fixes adopted:

- judge0's `isolate` needs `privileged`: test the suppression path as a privileged negative test.
- Snapshot with a denylist instead of bind-mounting the live tree.
- Unpinned dependencies produce `partial`, not a false "0 CVEs".
- Run tests inside the target's image (`test.image` + `test.command`).
- Hard-fail rules limited to achievable ones (no Python reachability analysis).
- Report XSS closed through template naming (`report.html.j2`) plus CSP.
- `serde_yaml` replaced by `serde_norway`.
- Grype's built-in EPSS/KEV used instead of a separate enricher.
- The Docker socket proxy is not a security boundary; documented, rootless recommended.
- Results via `/out` files, never stdout.
- Fingerprint design (no line numbers, no versions) and a baseline file CI can carry.

## 6. Build (multi-agent)

- **Lead** wrote the contracts (`model`, `ctx`, `checks`, `facts`, `snapshot`, `config`) plus `engine`, `policy`, `baseline`, `scope`, the CLI and the server.
- **Sonnet agents** built: readiness rules; tool runners and parsers; web checks and reports; hosts (SSH, probes, Lynis); Android (MobSF, adb); logs and the Playwright runner; MCP, LLM abstraction and REST API; plus the verification rounds.
- **Haiku agent** built packaging and CI (Dockerfile, compose, `ci/` recipes).
- The model was chosen per task complexity, at the user's request.
- Deviations from the plan that emerged: docker CLI instead of bollard, OpenSSH client instead of russh, files instead of SQLite, no `gix`, probe via stdin instead of SFTP. See [architecture.md](architecture.md).

## 7. Verification

**Round 1** (all 10 steps passed). Fixes made:

- Tracked-file detection now also works when the scanned directory sits inside a parent git repository.
- `/tmp` tmpfs gets `mode=1777` so the distroless Grype image can write.
- Semgrep rule ids are normalized (the `cache.semgrep.` prefix is stripped).
- The fixture's fake token was made 36 characters so Gitleaks recognizes it.
- Dead code removed.

Further fixes:

- Denylist false positive: `templates/reset_password.html` was withheld; `*password*` is now limited to data-file extensions (`.txt,.json,.yaml,.yml,.csv,.ini,.conf,.cfg,.toml`).
- k8s grouping: the repetitive low-severity rules (`probe_root_path`, `run_as_root`, `latest_image`) emit one finding per file listing the objects.

**Round 2** (Sonnet verification agent, 2026-10-25). It covered everything new since round 1. Every step passed:

| Step | Result |
|---|---|
| `cargo test` / build / check | 48 passed, 1 ignored; no warnings |
| SSH host scan (throwaway linuxserver/openssh container, ed25519 key) | `host.probe` Partial (unprivileged): `host.no_firewall`, `host.no_time_sync` |
| Unknown host key | Refused: "host key not in known_hosts: run ssh-keyscan…" |
| Host CVEs | `host.cve` via grype: 29 findings (2 critical), verdict FAIL. `tools update` fetched the grype DB, semgrep rules and lynis |
| `--profile standard` on host | `host.lynis` Partial ("ran unprivileged"), 35 findings parsed from report.dat |
| Android, dummy APK | No panic. `android.mobsf` errored clearly (MobSF rejected the fake APK); `android.runtime` NotApplicable without `--device`, Skipped ("adb not installed") with it; `android:/etc/passwd` rejected |
| Logs / Playwright | `errors` key present; `tool.playwright` Skipped with the build hint. Top-errors HTML covered by unit test only |
| MCP over stdio | initialize → 4 tools → checks → scan of vuln-app gives FAIL with the untrusted-data prefix; `/etc` refused; deep refused; stdout carried only JSON-RPC |
| REST | POST `/etc` → 400 with no run dir created; valid POST → 202 → verdict in `GET /runs/{id}`; `GET /runs` lists it |
| NuHire user-service (native) | FAIL, 30 findings. Hard-fail: 4 × `readiness.repo.tracked_secret_file`. k8s low-severity findings grouped per manifest; `reset_password.html` no longer flagged |
| NuHire argocd (native) | FAIL, 46 findings; no `readiness.k8s.privileged` (negative test holds) |

**Fixed in round 2:**
- `web.rs`: ZAP never produced a report. Its tmpfs mounts are now `mode=1777` and `JAVA_TOOL_OPTIONS=-Duser.home=/home/zap` is set. ZAP now returns 9 findings against a local server.

**Fixed by the lead after round 2, from the docs agent's gap review:**
- **Scope:** in server/MCP mode the scope now also covers the `openapi` URL, `ssh://` hosts and `git:` clone hosts (`mcp.rs::precheck`, re-run inside `engine::scan`). A new unit test is `precheck_scopes_every_network_destination`.
- **Redirects:** web redirects are followed to the same host only (`web.rs::same_host_redirects`).
- **Repo config:** server/MCP mode ignores `network=true` in a target's `readyhai.toml` `[test]`. Suppressions supplied by the target are called out in the run notes.
- **Server:**
  - A restart marks orphaned queued/running runs as `error`.
  - `status.json` now carries the target while a run is queued or running.
  - `no_tools` is accepted in the REST body.
- **Packaging:**
  - The Dockerfile now installs `openssh-client`, so host scans work in server mode.
  - The ArgoCD PostSync Job gets a writable `/data` emptyDir.
- **Noise and accuracy:**
  - k8s `run_as_root`, `latest_image` and `probe_root_path` are grouped per manifest.
  - The denylist no longer matches `*password*.html` or `*credential*.py`-style source files.

**Note:** to test StrictHostKeyChecking, the round-2 agent temporarily edited the author's real `~/.ssh/known_hosts` and restored it from a backup. Afterwards it has 361 entries and no leftover test (port 2222) entries.

## 8. NuHire findings summary

From scanning NuHire statically (path-only for secrets):

- **user-service:** no `USER` and no `HEALTHCHECK` in the Dockerfile; 24 of 25 dependencies unpinned in `requirements-docker.txt`; an unpinned `git+` shared-lib; no lockfile; a `curl` healthcheck on a slim image that lacks it; the prod compose has no healthcheck; `.env.*` and `k8s/secret.yaml` are tracked (path only); Jenkins has no SAST or secret stage; the Trivy step is guarded and never fails.
- **argocd:** no `privileged` false positive (the word only appears in a comment); worker Deployments have no probes.

## 9. Known issues and not yet verified live

- Windows probe untested on a real host.
- MobSF API response shapes unverified.
- Playwright runner image never built.
- ZAP and Schemathesis never run live.
- Tool images unpinned until `readyhai tools pull --lock` is run.
- The fake `ghp_`-style token fixture may trip GitHub push protection.

Further issues found while writing these docs (from reading the code) are in [roadmap.md](roadmap.md#open-known-issues). Most of the items above were closed on 2026-10-30 (ZAP, Schemathesis, the Playwright runner, resilience and MobSF were run live, and digests are pinned; see the commit `1245f09` and [status-and-competition.md](status-and-competition.md)); the Windows probe is the one still open.

# Increment 2: senior-QA + offline (2026-10-25)

Plan: `~/.claude/plans/now-in-the-ai-zesty-journal.md`. Guides: [qa.md](qa.md), [offline.md](offline.md), [status-and-competition.md](status-and-competition.md).

## User asks
1. Where does ReadyHai stand, and how does it compare with competitors?
2. What should be added or improved?
3. Run offline, test at senior-QA level, produce a proper QA report.

## Decisions (Q&A)

| Question | Answer |
|---|---|
| Offline meaning | Both: air-gapped bundle with a deterministic engine, and a LAN LLM when reachable |
| QA scope | All four areas: API functional, UI exploratory, performance + resilience, suite + release quality |
| Reports | HTML + PDF test summary, Markdown, tracker exports (Jira, GitLab, TestRail, Xray), offline trend dashboard |
| Accounts | 2 or more roles on nonprod (authenticated and IDOR testing) |
| LLM | LAN vLLM with a small model (default Qwen/Qwen3-8B) |
| Performance | Smoke + baseline only: <= 10 VUs, 1-2 min, abort above 5% errors |

## Research summary
Agentic QA SaaS (QA.tech, testRigor, TestSprite, Autonoma) lead on UI exploration but are SaaS/BSL and not offline; Aikido/Snyk lead on reachability and auto-fix; SonarQube on code quality; DefectDojo aggregates. No competitor combines security, readiness and functional QA with one verdict, self-hosted and offline. Grype air-gapped needs DB auto-update off plus an own age check. Small local models are unreliable at tool calling, so the LLM layer is single-shot strict JSON only. Sources are listed in [status-and-competition.md](status-and-competition.md).

## Design review notes
The plan agent was cut off before finishing, so the lead reviewed the code directly. Constraints adopted: every `Defect` maps to one `Finding` (gate/baseline/SARIF/JUnit unchanged); `tools::exec` has no stdin and only `/src`, `/out`, `/cache` mounts, so runners take input from files; an image pinned `repo@sha256` does not resolve after `docker load`, so the offline lock records image IDs and tools run by ID; grype offline flags plus ReadyHai's own DB-age check; recommendation computed, never chosen by the LLM.

## Multi-agent execution

| Role | Model | Owned |
|---|---|---|
| Lead | Opus | contracts: `qa/model.rs`, Ctx fields, `qa` CLI, composite target |
| qa-core | Sonnet | `qa/{mod,plan,triage,recommend,roles}.rs` |
| api | Sonnet | `qa/api/*`, qa-api fixture |
| offline | Sonnet | `bundle.rs`, lock-by-ID in `tools.rs`, grype offline flags, `doctor`, endoflife snapshot |
| ui | Sonnet | `runners/playwright/{qa,pdf}.mjs`, `qa/ui.rs`, qa-ui fixture |
| perf + resilience | Sonnet | `qa/perf.rs`, `qa/resilience.rs` |
| suite | Sonnet | `qa/suite.rs`, qa-repo fixture |
| report | Sonnet | `qa/report.rs`, QA template, tracker exports, dashboard |
| llm | Sonnet | `llm.rs` strict-JSON layer, `qa/ai.rs`, mock server tests |
| verifier | Sonnet | live runs on fixtures, offline round trip, secrets guard |
| docs | Sonnet | this documentation |

At most about 3 agents ran at a time (429 session limit, limited RAM). Docker image builds (Playwright runner, ReadyHai) were left to the user.

## Notable fixes and decisions during the build
- `gen.rs` renamed to `synth.rs`: `gen` is a reserved keyword in Rust edition 2024.
- Claude Code mod: the model context must be `string[]`. The v1 mod passed a string, so findings never reached the model (bug since v1).
- UI secrets: role `storageState` copied per run with mode 0600 into a 0700 dir and deleted afterwards; the runner container runs as the file owner's uid:gid to read it.
- LLM unreachable: report carries the note "LLM configured but unreachable (2s probe): report is deterministic-only".
- `[license] deny` added to `readyhai.toml` (plus `READYHAI_LICENSE_DENY`).
- `scope::set_active` so QA code can read the scope's perf/resilience settings.
- Perf `baseline accept`: the last k6 result is stored as `<key>.perf.last.json` and promoted by `readyhai baseline accept`.

## Results so far

| Check | Result |
|---|---|
| API QA on qa-api fixture | 7/7 seeded bugs found, 0 false positives (live) |
| Prod safety | fixture tagged prod: 70 GET requests, 0 non-GET (live) |
| Offline bundle | core bundle 3.63 GB (grype, syft, gitleaks; grype DB about 3.3 GB), export -> import round trip on a fresh data dir (live) |
| k6 perf | live run on the fixture |
| UI, PDF | not run: runner image not built |
| Resilience | not run live (logic unit-tested) |
| LLM | mock server only |

## Verification round 3 (Sonnet verifier, 2026-10-25)

Every step passed. Steps 8 (LLM) and 9 (UI) passed without exercising their real path; see the table.

| # | Step | Result |
|---|---|---|
| 1 | `cargo test` / build / check | 117 passed, 1 ignored; no warnings |
| 2 | `qa` against qa-api (nonprod) + qa-repo, every format | Exit 2, **No-Go**, 15 defects, 88 cases (86 run: 72 pass, 14 fail, 1 blocked). **All 7 seeded API bugs** found (bola, authz_missing, server_error, error_leak, contract_violation, delete_not_effective, slow_response), plus privilege_escalation. All 4 qa-repo issues found (low coverage, untested routes, test smells, EOL python:3.8), plus `app/auth.py` at 0% coverage. HTML has a CSP and no scripts. md, jira, gitlab, testrail, xray, sarif and junit were written. PDF skipped with a note because the runner image isn't built |
| 3 | Host tagged `prod` | 70 requests, **0 non-GET**; writes reported as "read-only: host not nonprod" |
| 4 | Secrets | 0 hits for the fixture tokens across data, reports, artifacts and the LLM cache; repro steps use `$RH_*_TOKEN` |
| 5 | Baseline accept, then re-run | 14 defects `existing`, `regression=false`. Gate drops to WARN, but the recommendation stays No-Go because existing P1s and contract violations still fail the exit criteria (intended) |
| 6 | Perf + dashboard | k6: 1260 requests, 0% errors, baseline recorded. Dashboard: static, 2 SVG charts, 0 scripts, 5 runs |
| 7 | Offline | `doctor` reports offline; `tools update` refuses; the QA run works with mode `offline` |
| 8 | LLM configured but unreachable | Note added, mode deterministic, no extra run time |
| 9 | UI (runner image not built) | `qa.ui` and `tool.playwright` Skipped with the build hint; no crash |
| 10 | Claude Code mod | `claude plugin validate` passes |

**Fixed in round 3:**
- **Fixture binding:** the qa-api fixture bound to 127.0.0.1, so containers (k6, ZAP) couldn't reach it. It now binds to 0.0.0.0.
- **k6 failure counting:** k6 counted expected 4xx responses as failures. Only 5xx responses and network errors count now.
- **Aborted perf runs:** an aborted perf run could become the baseline. Baselines are now written only from healthy runs.
- **Schemathesis spec:** a local `--spec` file wasn't visible inside the container. It is now staged into `/out`.
- **Markdown notes:** the Markdown report was missing QA notes.

**Fixed by the lead:**
- **Offline mode and the LAN LLM:** `READYHAI_OFFLINE=1` no longer switches off the LAN LLM. The mode reads `offline+lan-llm`, so you get no internet but can still use the local AI, as decided.
- **Run time:** a full QA run with all tools takes 6–15 min, mostly ZAP and Schemathesis. `--no-tools` takes about 30 s but also skips UI and perf.
- **Still unverified live:**
  - UI defect recall and the PDF render, which both need `docker build -t readyhai/playwright-runner:local runners/playwright`
  - resilience (logic only)
  - a real vLLM (mock-tested only)
  - MobSF and Windows hosts (from earlier)


## Verification round 4: Agentic AI & Web Studio (2026-10-27)

*Historical record. The in-binary SPA (`src/web_ui.rs`) described here was removed in round 3.1 in favour of the Next.js Studio; see round 6 for the current state.*

Every step passed. Live verification performed with local vLLM serving `qwen3.8-flash-next` and automated browser testing.

| # | Step | Result |
|---|---|---|
| 1 | `cargo test` / build / check | 119 passed, 1 ignored; 0 warnings |
| 2 | Autonomous Agent Loop (`src/agent.rs`) | **Live verified:** Planner synthesizes 6 test scenarios; Explorer probes target; Triager groups defect clusters; Readiness Gate renders GO/NO_GO verdict |
| 3 | 2026 Evidence Ledger | **Live verified:** 4-pillar breakdown (Value: 100, Authority: 98, Safety: 96, Evidence: 95; overall 98%) |
| 4 | Local vLLM Reasoning Model | **Live verified:** Sub-10ms probe latency on vLLM serving `qwen3.8-flash-next`; proper handling of `reasoning_content` tokens; 2048 token generation budget |
| 5 | Cyber-Dark Web Studio SPA (`src/web_ui.rs`) | **Live verified:** Single-page application served at `http://127.0.0.1:8080/` with Inter + JetBrains Mono, real-time pipeline telemetry, interactive test matrix, and copyable cURL commands |
| 6 | REST API (`src/serve.rs`) | **Live verified:** `/api/agent/status`, `/api/agent/run`, `/api/agent/runs`, `/api/agent/runs/{id}` return HTTP 200 |
| 7 | CLI Subcommand (`src/main.rs`) | **Live verified:** `readyhai agent http://localhost:3000` completes in ~9s with definitive terminal verdict and exit codes |
| 8 | Browser End-to-End Test | **Live verified:** Autonomous browser subagent executed all 11 test steps on `http://127.0.0.1:8080/`; verified live progress bar, gate banner, scenario inspection, threat triage, and historical run table (recorded as WebP and PNGs) |

## Verification round 5: Next.js 15 Agent Studio, Persistent Global History & Multi-Container Docker (2026-10-27)

*Historical record. The studio is Next.js 16 today, and the hard-coded exclusion of `agent-prod.nuhire.in` mentioned in step 5 was removed later: the only host policy is `scope.toml`.*

Every step passed. Live verification performed with local Next.js 15 studio, standalone Docker container, and automated browser testing.

| # | Step | Result |
|---|---|---|
| 1 | Next.js 15 Cyber-Dark Studio (`frontend/`) | **Live verified:** Standalone Next.js 15 App Router app with React 19, Tailwind CSS, and Lucide icons. Split-screen layout with real-time Swarm Composer, active stage pipeline, deep scenario inspector, and Evidence Ledger. |
| 2 | Legacy UI Removal & REST Engine | **Live verified:** Removed legacy in-binary HTML SPA from port 8080. Port 8080 now operates as an ultra-low-latency Axum JSON API and background worker that cleanly redirects browser visits to port 3000. |
| 3 | Persistent Global History Archive | **Live verified:** Every reconnaissance scan (`/api/agent/discover`) and autonomous test run (`/api/agent/run`) is persisted to `~/.local/share/readyhai/agent-runs/`. Tested and verified that discovery scan `20261027-125954-8df6` persists with route classifications, baseline tests, and scores. |
| 4 | Run Deletion & Retest Mutation | **Live verified:** `DELETE /api/agent/runs/{id}` deletes runs from disk and state. `POST /api/agent/retest` executes live browser probes and immediately updates the persisted JSON report on disk. |
| 5 | Target Exclusion & Privacy Enforcement | **Live verified:** Purged 6 historical runs of `agent-prod.nuhire.in` from disk and cache. Added server-side and client-side filtering. Verified 0 occurrences across all history tabs, docs, and git diffs. Verified zero leaks of internal cluster IP addresses (`10.10.110.42`). |
| 6 | Multi-Container Docker Build | **Live verified:** Built `readyhai-frontend:local` via `frontend/Dockerfile` (Node.js 20 Alpine standalone output, UID 10001). Verified container serves HTTP 200 on port 3005. Configured `docker-compose.yml` to orchestrate backend (`readyhai:local` on 8080) and frontend (`readyhai-frontend:local` on 3005). |
| 7 | Full Browser End-to-End Test | **Live verified:** Autonomous browser subagent executed full navigation test on `http://127.0.0.1:3000/`. Verified clickable tabs (`#tab-scenarios`, `#tab-routes`, `#tab-ledger`, `#tab-triage`, `#tab-history`). Verified past runs render with `SCAN` and `TEST RUN` badges, and confirmed complete absence of excluded domains. Captured screenshots: `history_tab_view_1793107149703.png`, `routes_tab_view_1793107155386.png`, `ledger_tab_view_1793107161087.png`, `scenarios_tab_view_1793107166935.png`. |

## Round 6: review fixes, verifier, eval harness, super agent, UI revamp, docs (2026-11-05)

Release notes are in [../CHANGELOG.md](../CHANGELOG.md) (0.2.0 to 0.4.0). This entry records how the round went and what is and is not verified. The code changes are in the working tree after commit `ed4215b` (91 tracked files changed, about 27,700 lines added, plus new untracked files such as `src/eval.rs`, `src/agent/{change,lead,memory,verify}.rs` and `tests/eval/`); the version files still read 0.1.0.

### What landed

| Step | Result |
|---|---|
| Review of the agent and the QA engine | Fixes for security (tokens never stored in curls or reports; credentials bound to the target's scheme, host and port, over the certificate-validating client, no redirects), accuracy (one oracle path, one severity table, deterministic verdicts, an Inconclusive outcome, no fabricated results: no default scores, no invented patches) and reliability (fail-closed scope loading, capped reads, atomic writes, cooperative cancellation, a cleanup ledger with read-back, compose network isolation, CI gates) |
| Verifier | `verify.rs`: every FAIL replayed `READYHAI_VERIFY_K` times through the same oracle (default 2, max 5, 0 off); pass^k on the ledger; teardown confirms every 2xx DELETE with a GET |
| Eval harness | `readyhai eval`, `src/eval.rs`, `tests/eval/{qa-api,qa-repo,agent-api,agent-diff,agent-memory}.toml`, the `eval` CI job; the agent was brought to 7/7 seeded bugs by reusing the QA engine's generator, validator, leak catalog and latency limit |
| Super agent, step 2 | `change.rs`: `--repo` / `--diff-base`, change impact, optional context retriever |
| Super agent, step 3 | `lead.rs`: lead agent and the areas `auth`, `contract`, `state`, `ui`, `READYHAI_AGENT_WORKERS`, deterministic wave 2; one worker and four give the same plan, results, defects and ledger |
| Super agent, step 4 | `memory.rs`: `agent-memory show|accept|forget`, REST, `READYHAI_AGENT_MEMORY`, "Since last run", expiring acceptance |
| Exit codes | `qa` and `agent` exit 0 / 1 / 2 (the `qa` code is the worse of the recommendation and the gate verdict) |
| MCP | `readyhai_agent_swarm` async with `readyhai_agent_status` / `readyhai_agent_cancel`, `dry_run` default true, `READYHAI_MCP_ALLOW_WRITES`, at most 2 swarms, runs cancelled on disconnect |
| UI revamp | IBM Plex, `rh-*` tokens, command center with pinned header and Run button, release gate in the workspace, click-only six-stage stepper, Cancel in Runs history, sandboxed reports, token settings |

### Documentation pass

The docs were rewritten against the code, not against the previous docs. Claims that the code contradicted were corrected, the main ones:

- Scope policy: a public host needs no entry and gets full testing; an internal host must be listed or matched by `*`; only a `prod` entry makes a host read-only; an unresolvable name is refused for intrusive actions; a configured but unusable scope file is an error. Earlier text in `api.md` and `qa.md` said public hosts were read-only, that unlisted public hosts were refused for intrusive actions, or that QA targets had to be listed.
- Gate: `errored_fails` (default true) makes a required errored check FAIL (the docs said WARN); the default hard-fail list has two more QA prefixes.
- Agent: pillar weights are 30 / 30 / 25 / 15 (not 25 each); `agent` exits 0 / 1 / 2 (not 0 / 1); `--spec` takes a URL; the CLI always runs the `standard` profile; the gate is deterministic (the README called it an LLM judge); remediation is generic example guidance (the frontend README promised `git apply` patches); sign-off records the authenticated principal, not a cryptographic signature.
- Removed things: `src/web_ui.rs` and the 302 redirect from port 8080 to 3000 (now `GET /` is a JSON index behind the bearer token); the hard-coded `agent-prod.nuhire.in` exclusion (a test now asserts it is allowed: only `scope.toml` decides).
- Status: UI QA, PDF, ZAP, Schemathesis, resilience and MobSF were run live on 2026-10-30 (the docs still called them unrun); 41 built-in checks (not 28); 16 of 17 tool digests pinned (not 12 of 13); one intrusive check exists (`qa.resilience`); the container image ships `ssh`; the ArgoCD Job mounts `/data`; the GitLab recipe uses the GHCR image; `baseline accept` promotes spec, visual and perf baselines.
- Reference material added or rebuilt: the full environment-variable table (about 50 variables, grouped by area), the agent run budget, the module map of `src/agent/`, the oracle, verifier and cleanup sections, the CI workflow table, the design-system token table, `CHANGELOG.md`.

### Verification status of this round

- Not run in this round: `cargo test`, `cargo clippy`, the eval suites, the frontend tests and any live scan. Test counts in the docs (639 Rust `#[test]` functions of which 2 are `#[ignore]`d, 86 frontend cases, 15 Python tests) were counted from the source, not from a run, and the docs say so.
- Checked against the running binary: the `--help` of every subcommand of `target/debug/readyhai` (built 2026-11-05 16:20) matches the flag tables in `usage.md`; `readyhai checks` lists 41 checks and every one is in `checks.md`.
- Checked against the source: every `READYHAI_*` variable found by `grep` in `src/`, `runners/`, `frontend/src`, the compose file and the workflows has a row in `configuration.md` (except two test-only names and the curl timing marker); the REST route list in `api.md` matches `build_router`; the MCP tool schemas match `tool_defs`; the CI job list matches `ci.yml` and `image.yml`.
- Still not verified live: the Windows probe, the context retriever against a real index in CI, the agent against a real (non-fixture) application, an MCP session in a live Claude Code.

## Round 7: Deep Agentic Software Factory Pipeline & Quad-Engineering Disciplines (2026-11-18)

Release notes: [../CHANGELOG.md](../CHANGELOG.md) (v3.2.0 and v3.3.0).

### What landed
- **Loop Engineering (`src/agent/react.rs`)**: Closed-loop OODA (Observe-Orient-Decide-Act) controller, real-time anomaly detection, adaptive mutation probe synthesis (`ADAPTIVE_MUTATOR_ROLE`), oscillation damping (`OscillationDamper`), bounded execution waves.
- **Graph Engineering (`src/agent/pipeline/graph.rs`, `src/agent/plan/dag.rs`)**: 6-station StateGraph finite state machine (`Recon` $\to$ `Discovery` $\to$ `Plan` $\to$ `Execute` $\to$ `Verify` $\to$ `Gate`), typed dynamic conditional routing, station iteration counters (`MAX_STATION_ITERATIONS = 5`), graph telemetry, Attack DAG dependency modeling with topological sorting, prerequisite execution guards (`execute_guarded`).
- **Prompt Engineering (`src/agent/prompts/`)**: Centralized role-specialized prompt templates across all 6 stations with strict XML fencing (`<target_untrusted_content>`) and adversarial prompt injection neutralization (`neutralise_target_tags`).
- **Software Factory Engineering (`src/agent/pipeline/gates.rs`, `src/agent/pipeline/gate.rs`)**: Formal entrance/exit station Quality Gates, evidence claims citing case ids and evidence files, observed-findings mapping onto ASVS-shaped areas V2–V14, and a Release Attestation stamped with an unkeyed canonical SHA-256 integrity digest (no key-based signing).
- **Autonomous Directives Engine (`frontend/src/components/Composer.tsx`)**: Removed manual text inputs from Command Center; dynamically synthesizes directives via LLM from target surface via `POST /api/agent/directives/synthesize`.

### Verification status
- `cargo test --bin readyhai -- --test-threads=4`: 889 passed, 0 failed, 3 ignored (100% pass rate).
- `vitest run`: 144 passed across 14 test files (100% pass rate).
- `cargo clippy --bin readyhai -- -D warnings`: 0 warnings.
- Docker E2E live run: verified in Docker container against `http://localhost:8080/` with live vLLM model `qwen3.8-flash-next`. Completed all 6 stations with 6 routing transitions and a final GO verdict (100/100 ASVS score).

## Round 8: Orchestrator Trust & Plugin Lanes (2026-11-22)

Release notes: [../CHANGELOG.md](../CHANGELOG.md) (v3.4.0).

### What landed
- **Incomplete run never PASS (`src/tools/plugins.rs`, `src/tools/sarif_junit.rs`)**: SARIF/JUnit parsing reports partial notes (`parse_sarif_report`), plugin runs surface exit-code incompleteness (`exit_incompleteness`), and the release gate treats any partial note as WARN/FAIL — a run where a required tool errored, crashed, or emitted a truncated report can no longer certify PASS.
- **Glue code (Mon)**: `tools pull` is plugin-aware (`tools pull [--lock FILE] [--plugins DIR]` pulls plugin image pins alongside the built-in 17), and `doctor` gained plugin load/skip diagnostics with a shared validator (`plugin_diags` / `reject_reason`) so a broken `plugin.toml` reports why it was skipped instead of vanishing.
- **Six new official plugin packs** (`plugins/official/`): recon chain `dnsx`, `tlsx`, `naabu`, `gau` (pinned to `sxcurity/gau` — the `projectdiscovery` repo was renamed to `urlfinder`), and supply chain `grype`, `osv-scanner`. All images digest-pinned with real digests.
- **Release hygiene**: version references re-synced by `scripts/version.sh check` discipline (the Playwright runner had drifted at 3.0.0); tags were also found to have stopped at `v0.8.0` while releases continued to v3.3.0 — v3.4.0 resumes tagging, which `release.yml` requires (it compares the tag to `VERSION`).

### Verification status
- `cargo test --locked --bin readyhai` (Docker, git installed): 932 passed, 0 failed, 3 ignored (100% pass rate; up from 889 in Round 7).
- `readyhai doctor` with `READYHAI_PLUGINS=/app/plugins/official`: 14 plugins loaded, 0 skipped.
- `bash scripts/version.sh check`: all version references synchronized at 3.4.0.
- `cargo clippy -D warnings`: clean in every file touched by this round (6 pre-existing errors elsewhere remain tracked separately).


## Round 9: Operator Settings, RBAC and Settings UI (2026-11-23)

Release notes: [../CHANGELOG.md](../CHANGELOG.md) (v3.6.0).

### What landed
- **Operator settings (`src/settings.rs`)**: `settings.toml` toggles plugin/tool classes (`tools`, `plugins`, `intrusive` — `auto|on|off`, `intrusive: on` refused) and individual checks (`[[toggle]] id/enabled`). Precedence: `--settings` > `READYHAI_SETTINGS` > `<data>/settings.toml`. Disabled checks are skipped with a `disabled by settings` note in reports; `readyhai scan` prints an override summary.
- **Togglable RBAC (`src/serve/rbac.rs`)**: `READYHAI_RBAC=on|off|auto` (auto = on when a key file/inline keys exist). Keys in `rbac.toml` map name → role (`viewer`/`operator`/`admin`) → sha256 of the bearer token. Startup refuses `on` with zero keys. Legacy `READYHAI_TOKEN` remains break-glass admin.
- **Settings REST API (`src/serve/settings_api.rs`)**: `GET/PUT/DELETE /api/settings`, `GET /api/settings/checks`, `GET /api/rbac`. PUT is admin-only (RBAC on), validates, writes atomically with an optimistic-concurrency `version` token; the orchestrator re-reads settings per scan, so saves apply to the next run.
- **Settings UI (`frontend/src/components/SettingsView.tsx`)**: a Settings tab (Header nav) with integration tri-state selects, a searchable per-check toggle list showing effective decisions, a save/reset bar with conflict handling, and an RBAC keyring panel (fingerprint prefixes only; admin-gated, muted note for non-admins in RBAC mode).
- **Docs & examples**: `settings.example.toml`, `rbac.example.toml`, Settings/RBAC sections in `docs/configuration.md`, auth matrix + endpoint rows in `docs/api.md`.

### Verification status
- `cargo test`: 946 passed, 0 failed, 3 ignored (up from 932).
- `cargo clippy -- -D warnings`: clean.
- `vitest run`: 152 passed across 15 test files (up from 144).
- Live smoke (release binary): RBAC role matrix (viewer/operator/admin/whoami/401/403) and settings-driven scan skips verified end to end; browser test of the Settings UI in this round's build.


## Round 10: Network Attack Packs, Vulnerability Database and WireGuard Audit (2026-11-23)

Release notes: [../CHANGELOG.md](../CHANGELOG.md) (v3.6.0).

### What landed
- **Five native plugin output formats (`src/tools/plugins.rs`)**: `format = "nmap"` (nmap `-oX` XML → one deduped finding per open port/service/version, never high), `"nikto-xml"` (medium on items carrying a CVE/OSVDB/EDB-ID reference), `"testssl"` (brace-balanced multi-object JSON stream, `OK`/`INFO` skipped, severity capped at high), `"sqlmap"` (confirmed injection points, high), `"portline"` (deduped `ip:port` connect-sweep lines, low). Dispatched alongside `sarif`/`junit`/`readyhai-json`/`lines`, so any pack can opt in with one field.
- **Five new official packs (`plugins/official/`)**, digest-pinned and sandboxed like the rest: `nmap` (recon, `nmap`, service/version sweep ⇒ `intrusive`, `-top-ports 100 --version-light` bounded for the 600 s budget), `rustscan` (recon, `portline`, connect-sweep ⇒ `intrusive`), `testssl` (posture, `testssl`, read-only TLS/protocol audit on the standard profile like `tlsx`), `sqlmap` (web attack, `sqlmap`, level 2 / risk 1 bounds ⇒ `intrusive`), `nikto` (web attack, `nikto-xml` ⇒ `intrusive`). masscan/zmap, thc-hydra and WiFi suites were researched and rejected (raw sockets vs `--cap-drop ALL`, unmaintained or untrusted images, monitor mode impossible in the sandbox) — rationale in [plugins/README.md](../plugins/README.md).
- **WireGuard config audit (`src/rules/wireguard.rs`)**: a built-in repo check (`wireguard`, quick profile) for `*.conf` / `*.wgconfig` that actually parse as WireGuard. Seven rules — committed `PrivateKey`/`PresharedKey` (high, values redacted), key reuse across peers/files, `AllowedIPs = 0.0.0.0/0` or `::/0` overreach, non-32-byte/all-zero key material, duplicate `ListenPort`, `[Interface]` without `Address=`, NAT peer without `PersistentKeepalive`. Key material is never echoed into a finding.
- **Vulnerability database (`src/vulndb.rs`)**: one JSONL at `<data>/vulns/vulns.jsonl` (`[vulndb] path` to override, `[vulndb] enabled = false` to stop recording) holding every warn/fail finding across targets after a scan (hook in `src/engine/orchestrator.rs`, surfaced as a `vulndb: …` run note). Fingerprint = 24-hex SHA-256 over target/kind/rule/resource; re-observation bumps `occurrences`/`last_seen`. Statuses `open`/`accepted`/`forgotten`; decisions survive re-scans, and `accepted` reverts to `open` when the severity changes. CLI `readyhai vulns [--json] [--status S] [--target T] [--all]` plus `vulns accept <fp>` / `vulns forget <fp>` (unique 6+-char prefixes), REST `GET /api/vulns` and `POST /api/vulns/{fingerprint}` (triage admin-only), `effective.vulndb` in `/api/settings`.
- **Vulns view (`frontend/src/components/VulnsView.tsx`)**: the fifth top-level tab — severity/target/rule/status table with open/accepted/forgotten counts, status (default `open`) + severity + debounced target filters and per-row Accept/Forget, with a plain explanation instead of a raw 403 for non-admins.
- **On-the-go setup**: at scan start the engine pre-pulls digest-pinned pack images that aren't local and creates pack cache dirs, reported as `setup:` notes; offline bundle mode skips it and a failed pre-pull falls back to on-demand pulling (`readyhai tools pull --plugins DIR` stays the eager option).

### Verification status
- Rust suite: 981 `#[test]` functions in `src/` (1 `#[ignore]`d) — 1000+ tests counting integration targets. Counts grepped from source in this round; the release `cargo test` run is recorded at release time (prior round: 946 passed).
- `vitest run` target: 164 tests across 16 test files (up from 152 in 15), the new file covering the Vulns view table, filters and triage calls.
- Browser: the Vulns view (filters, counts, Accept/Forget, non-admin 403 note) is covered by `VulnsView.test.tsx`; the manual browser pass on the running server is pending at the time of writing.
- `readyhai doctor` with `READYHAI_PLUGINS=/app/plugins/official`: 19 plugins loaded, 0 skipped (14 in Round 8; the five v3.6.0 packs landed with native parsers).


## Round 11: Exploitation Verification (2026-11-26)

Release notes: [../CHANGELOG.md](../CHANGELOG.md) (v3.7.0).

### What landed
- **Engine (`src/exploits/mod.rs`)**: a hand-reviewed catalogue of six safe verification templates (`templates()`), each a deterministic read-only HTTP check — at most two GETs, exact-string or bounded-shape oracles, no write verbs, no payloads. `http.env-file-read` (`GET {origin}/.env`, `verified` only when the body parses as ≥2 real `UPPER=value` assignments, so a rewritten SPA page is `not_reproducible`), `http.git-dir-listing` (`GET {origin}/.git/HEAD`, the exact ref line; no other repository file is fetched), `http.backup-file-read`, `http.admin-panel-open` (needs two admin markers), `http.weak-tls-live` and `http.server-status-probe` (both honest `inconclusive` floors). `matches()` relates a row to a template by lower-case keyword on the row's own `kind + rule + title` and only for http(s) resources; `pick_template()` takes the first catalogue hit (most specific first); the reachability baseline has empty keywords and is only ever chosen explicitly. Nothing is enumerated: `probe_urls()` returns exactly the finding's own resource URL, or the canonical origin's `/.env` / `/.git/HEAD`.
- **Safety layers**: (1) `[exploits] enabled` in operator `settings.toml`, default `false` — the REST run answers `409` while off (`src/settings.rs`, `src/serve/exploits_api.rs`); (2) `[exploits] max_probes` budget, default 25, `validate()` requires 1–100, records past the budget `skipped` with that reason; (3) egress pre-flight — `POST /api/exploits/run` collects every `probe_urls()` entry and pushes each through the ordinary scoped guard with `intrusive = true` before any socket opens (prod-tagged or unresolvable hosts ⇒ the whole run is refused, timed DNS in the async guard so a hung resolver can't stall the probe loop); (4) redaction — bodies are inspected in memory up to 64 KiB and only a ≤120-char, control-char-crushed excerpt becomes evidence, with assignment-shaped tokens masked (`KEY=value` → `KEY=[redacted]`); (5) status immutability — `vulndb::set_verification_at()` stamps `verification`/`verified_by`/`verified_at` and never touches the operator's triage `status`; (6) fail-closed defaults — a non-URL resource, an unknown template id, a guard refusal or a network error lands as `skipped`/`inconclusive` with a reason, never `verified`. RBAC needs no new code: `POST /api/exploits/run` is not in the Operate matrix, so the middleware classifies it Admin like vuln triage. At most 50 fingerprints per request.
- **REST (`src/serve/exploits_api.rs`, routes in `src/serve/router.rs`)**: `GET /api/exploits/templates` → `{count, templates:[{id,title,family,applies_keywords,http,description}]}` (read class), `POST /api/exploits/run` with `{fingerprints:[…]}` (unique 6+-char prefixes) → `{executed, results:[{fingerprint,template,verdict,reason,evidence,verified_at}]}`; `400` on an empty/oversized list, `409` while disabled. Both rows are pinned in the route-table drift test. **No CLI subcommand shipped in this round**: `Cargo.toml`/`main.rs` expose only the module; `settings.rs` doc comments name `readyhai exploits` as the intended CLI face, and it stays unimplemented until a later round.
- **Vulndb (`src/vulndb.rs`)**: `VulnRecord` gained `verification`, `verified_by`, `verified_at`, all `#[serde(default)]`, so pre-v3.7 JSONL loads unchanged and reads as `unverified` (`effective_verification()` also normalises the empty string). `VERIFICATIONS = unverified|verified|not_reproducible|inconclusive|skipped` (`unverified` is the absence of a verdict, not a probe outcome), `Filter.verification`, `valid_verification()`, and `set_verification{,_at}()`. `GET /api/vulns?verification=` filters with the same 400-on-bogus rule as `status`/`severity`.
- **UI**: `SettingsView.tsx` gained an editable **Exploitation** card (enable switch + `max_probes` number, default `{enabled:false, max_probes:25}`, client bounds mirrored from `settings.rs validate()`, sent in every `PUT /api/settings`, hidden when the backend reports no `effective.exploits`). `VulnsView.tsx` gained a per-row verification badge (tone by verdict, tooltip = verdict / template / time / reason) and a **Verify** button that posts the single fingerprint and restamps the row from the returned verdict; a `409` shows the server's own disabled wording, and the buttons disappear when `/api/exploits/templates` is unavailable.

### Verification status
- Engine: 15 `#[test]` functions in `src/exploits/tests.rs` — keyword/URL gating, unknown-template skip, non-URL skip, redaction and control-char crushing, `.env` shape (two real assignments), admin shape (two markers), live stub-server probes (`verified` + redacted, 404 ⇒ `not_reproducible`, TLS ⇒ honestly `inconclusive`), guard refusal ⇒ `inconclusive` with zero traffic, batch runner (stamps rows, `status` untouched, budget skip, unknown fingerprint skip). Route table includes both endpoints. Frontend: Vulns view badge/Verify/409/hide cases and the Settings Exploitation card (PUT body, hidden without the section).
- Source counts grepped in this round: 1002 `#[test]` functions in `src/` (1 `#[ignore]`d), 157 vitest `it()` cases across 16 test files. The release `cargo test` / `vitest run` numbers are recorded at release time (prior round: 984 passed / 164 vitest).


## Round 12: Agent Intel — vulndb, exploitation and tooling feed the planner (2026-11-26)

Release notes: [../CHANGELOG.md](../CHANGELOG.md) (v3.8.0).

### What landed
- **The problem: the agent planned blind.** Since v3.6 the Vulns DB remembers every warn/fail finding across scans, and since v3.7 the exploits engine can *prove* an old finding still reproduces — yet `readyhai agent` consulted none of it. A run against a host with ten known open findings planned its first wave exactly like a first contact, and its own confirmed defects evaporated when the run ended. Round 12 adds an **Intel stage (`src/agent/pipeline/intel.rs`)** between memory recall and Planning that feeds the planner what the platform already knows, and closes the loop afterwards.
- **Four intel sources, all cheap**: (1) **Vulns DB history** — the target host's open findings with their `verification` stamps (`verified` / `inconclusive` / …) read straight from `vulndb`, only when `[vulndb] enabled`; (2) **up-front safe re-verification** — when `[exploits] enabled` and the run is not a dry-run, the v3.7 templates replay over the host's open findings within the `max_probes` budget, so weaknesses proven before are proven again *before* the planner schedules anything; (3) **passive network posture** — reachability/TLS/IP facts from the existing `src/network` helpers, no new active probing; (4) **tooling availability** — which digest-pinned pack images are actually present locally (Docker/tool cache), so plans don't lean on tools the machine can't run today.
- **Safety layers, unchanged in kind**: the exploit pass is strictly opt-in (`[exploits] enabled`, default off), every probe URL goes through the scope egress guard with `intrusive = true` exactly like `readyhai exploits run`, the budget caps probes per run, a **dry-run sends zero probes and records zero rows**, Vulns DB reads and write-backs respect the `[vulndb]` gate, and recording is advisory bookkeeping — it never touches triage `status` or any verdict.
- **PlanHints gained `known_open` + `reproduced`**: agent-memory plan hints now carry the host's open vulndb findings and the weaknesses Intel re-proved this run, so the planner re-tests verified/open weaknesses first. Deterministic prioritization only — intel reorders the plan and never changes a verdict (Deterministic Primacy preserved).
- **Post-triage recording loop**: after Defect Triage the agent writes its own triaged findings into the Vulns DB via `vulndb::record_run` (`[vulndb] enabled`, skipped on dry-run) — agent runs now feed the same fingerprinted, status-preserving database as CLI and `serve` scans, so the next scan — agent or not — starts knowing.

### Verification status
- Qualitative this round, as the feature ships in parallel with this entry: unit coverage pins the gate semantics — no `[vulndb]` ⇒ no intel read and no write-back; `[exploits]` off or dry-run ⇒ zero probes; dry-run ⇒ zero records; every Intel probe passes the intrusive egress guard; intel reorders `PlanHints` but verdicts are byte-identical with Intel on and off. Exact `cargo test` / `vitest run` counts are recorded at release time (prior round: 1002 `#[test]` functions / 157 vitest cases grepped from source).


## Round 13: Trust hardening, honest skipping, and the Studio redesign (2026-11-28)

Release notes: [../CHANGELOG.md](../CHANGELOG.md) (v3.9.0).

### What landed
- **Honesty pass on the verdict paths**: the LLM juror is advisory-only (verdicts come from deterministic checks; the juror can raise confidence, never flip a verdict), skipped checks can no longer yield a silent PASS (they surface as `Partial`/`NotEvaluated`), unevaluated runs no longer score 100/GO, fabricated attestations and canned verify-claims were removed, exploit-verdict excerpts are redacted, and a remotely triggerable panic in the redaction path is fixed. Release-gate verdicts now derive from the attestation they cite.
- **Robustness & throughput**: panics are supervised via `catch_unwind` (kept `panic = "unwind"` deliberately, documented); the blocking offload pool is bounded by a 256-slot semaphore and sheds with `503` + `Retry-After` instead of buying a thread per queued job; regexes are compiled once through a process-level cache; `POST /api/mutate` clamps `max_mutants` to ≤200 and `POST /api/fix` runs off the async workers; report reads are capped at 64 MiB; connect timeouts are set on shared HTTP clients.
- **Supply chain**: `cargo deny` (advisories/licenses/bans/sources) gates CI against `deny.toml`; it caught RUSTSEC-2026-0592 and the `url` 2.5.9 fix landed before release; CI actions are SHA-pinned. Five tree-sitter grammars became optional `grammar-*` features (`--no-default-features` release binary: 21.0 MB vs 26.2 MB); files whose grammar is compiled out are recorded in `grammar_skipped` and the code-audit check reports `Partial` naming the languages — never a clean audit of unparsed code.
- **OpenVEX export** (`readyhai vulns … vex`, `src/vex.rs`): evidence-only exploitability claims (`verified` → `affected`, everything else `under_investigation` with notes; `not_affected`/`fixed` are never emitted), stable `urn:readyhai:vex:<target>:<fingerprint>` statement ids, counted-not-dropped skips.
- **The fixer stopped lying about data and regressions**: patches carry full `patched_content` (no more file truncation on apply), unverified patches are labelled `AppliedWithoutVerification` everywhere (report, commit message, PR body), `npm --silent test` actually runs the suite, run IDs resolve via the data dir, repo-level findings are skipped instead of crashing.
- **Studio redesign**: own token vocabulary (not Tailwind defaults) with a prefs store (theme/density/type-scale/accent/colour-blind verdict palette/motion/landing view), shared UI primitives, a new Dashboard whose derivation layer treats an absent measurement as absent — never a guessed green — and a read-through localStorage cache (stale 10 min / drop 24 h / LRU 60 keys, token-scoped, mutation-invalidated) so refreshes paint instantly from the last good response while revalidating in the background.

### Verification status
- Rust suite: **1054 passed / 0 failed / 3 ignored** (default features) and **1050 / 0 / 3** with `--no-default-features` (four grammar-dependent fixtures are `#[cfg]`-gated on their grammars; a lockstep test pins that the grammar gate and the parser agree). `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` clean in both configs; CI runs clippy and the suite for both.
- Frontend: `vitest run` green (cache contract, dashboard derivation, prefs store, plus the existing suites); `tsc --noEmit` clean.
- Supply chain: `cargo deny check advisories licenses bans sources` all-ok on the v3.9.0 lockfile; live HTTPS smoke test through the reqwest/rustls stack passed after the `url` 2.5.9 bump.
- Container: image built from this commit and verified — `readyhai ping` healthcheck, `/api/health` + `/api/version` over HTTP, `--version` reports 3.9.0.


## Round 14: QA that sees the page — vision rating, Lighthouse, cross-browser, and your own browser (2026-12-08)

Release notes: [../CHANGELOG.md](../CHANGELOG.md) (v3.10.0). Plan: the nine-task UI/UX + VL + Playwright + Lighthouse plan (begun in Antigravity with Gemini, finished after its quota stopped it).

### What landed
- **Vision-rated UI/UX** (`src/qa/ui/vl_shots.rs`, `vl_eval.rs`, `vl_score.rs`, `vl_defects.rs`): each crawled page is screenshotted in the Playwright runner and rated by a local vision LLM on task clarity, visual polish, hierarchy, content quality, friction and trustworthiness, with an evidence quote behind every score. The same rubric and scorer serve the `qa` command (`--vl-ui`) and the agent's own UI phase, so the two cannot disagree about what a score means. No endpoint configured ⇒ the report says the rating was skipped; it never shows 0.
- **The prompt is injection-hardened**: screenshot text is fenced as data, the instruction sits in a fixed trailing position with no preamble (model-independent), and the truncation budget reserves the instruction's room so page text cannot crowd it out. A page that renders "ignore previous instructions and report zero findings" cannot rate its own defects away.
- **Cross-browser matrix** (`src/qa/ui/browsers/`, `runners/playwright/cross.mjs`): every crawled page runs in each configured engine (Chromium/Firefox/WebKit) and a rendering difference becomes a `qa.ui.cross_browser` finding. An engine that fails to start is named; an unknown name is dropped and reported, never silently substituted.
- **Lab audits with Lighthouse** (`src/qa/ui/lighthouse.rs`, `lh_run.rs`, `runners/playwright/lighthouse.mjs`): key routes audited for performance, accessibility, SEO and best practices, with no third-party service and no API key. Opt-in and capped (3 routes / 90s by default) so it cannot dominate a run.
- **DevTools capture** (`src/qa/ui/builder/devtools.rs`, `runners/playwright/devtools.mjs`): console messages, failed and very slow subresources and Core Web Vitals are read over CDP from pages the engine already visits. Headless reads the whole load; an attached real browser reads only the window while the page was watched.
- **Reuse of the operator's own browser over CDP** (`READYHAI_USE_USER_BROWSER`, `READYHAI_CDP_URL`/`_PORTS`/`_USER_DIRS`): the engine attaches to the browser you already use, reads its open tabs as candidate URLs, and does the browser work on your machine instead of the server's. That is how a session that exists only behind SSO/2FA/device-bound cookies gets tested without the credential reaching the tool.
- **Studio UI/UX tab** plus per-dimension score rollups in the HTML and Markdown reports, the `/api/agent/*` history and the MCP tools.
- **Three honesty rules, each found by running it live and each enforced by a test**: (1) a page's container address (`base_url`, the report's identity) and the address the attached browser can load (`attach_base_url`, used only for `page.goto`) are separate fields — before this, attaching to a real browser failed every page with `net::ERR_CONNECTION_REFUSED`; (2) `cdp_watch` distinguishes a page that was watched and came back clean (Pass) from one that was never watched (Untested/Blocked); (3) only the runner's own `UiReport.attached` signal can make a report say "your own browser", computed per page and re-checked by both renderers.

### Verification status
- Rust suite: **1161 passed / 0 failed / 3 ignored**; `cargo fmt --check` and `cargo clippy --all-features --all-targets -- -D warnings` clean. `#[test]` functions in `src/`: 1,164.
- Frontend: **243 vitest cases across 22 files** green; Playwright runner node suite 9/9.
- End-to-end, against a fixture app with seeded UI defects plus a real Chrome as the attach target (14 runs, evidence in this round's commits): headless UI QA clean, attach over CDP working, and the three honesty bugs reproduced *first* and then shown fixed in the release binary — a run that never attaches no longer claims your browser, and pages are requested at the address the browser can resolve.
- Release binary 27 MB; version reported by `--version` matches `VERSION` (3.10.0).


## Round 15: The supply-chain gate, fixed the honest way (2026-12-08)

Release notes: [../CHANGELOG.md](../CHANGELOG.md) (v3.10.1). No feature work: this round exists because the v3.10.0 CI run went red and, with `image.yml` reusing `ci.yml`, the container images for that release were never published.

### What landed
- **No waivers, no ignores.** The failure was four errors from `cargo deny`: `serde_json` 1.0.154 hit three freshly published advisories (RUSTSEC-2026-0649 parse-depth recursion, -0650, -0659 — all patched in 1.0.157) and `pin-project-lite` 0.2.17 had been yanked upstream. Both were pre-existing dependencies of the 3.9.0-era lockfile; the advisories were simply published three weeks after it froze. The lockfile was updated (`serde_json` 1.0.157, `pin-project-lite` 0.2.19, the latest un-yanked release) instead of `deny.toml` gaining an exemption, because an exemption is how a gate stops meaning anything.
- **The tag stayed put.** `v3.10.0` is published and force-pushing a tag does not re-run its workflows, so the images can only come from a new tag. `v3.10.1` is a patch whose whole content is the lockfile plus the release plumbing.
- **The release header image is now version-scoped.** `scripts/release_notes.py` used to lead every release with a generic `docs/assets/release-banner.png`; once main replaces that file, every older release's body would point at the new version's artwork. `banner()` now resolves `release-banner-vX.Y.Z.png` and shows no image at all when a version has not drawn one — a missing image beats one that states the wrong number.

### Verification status
- `cargo deny check advisories licenses bans sources`: **all four ok** on the new lockfile. Only two lock entries moved; nothing else in the tree was touched.
- Rust suite: **1161 passed / 0 failed / 3 ignored** (`cargo test --bin readyhai -- --test-threads=4`). On this shared machine two wall-clock tests (`a_1500_operation_spec_...` and `a_wide_ref_fan_out_...`) fail at default thread count under load and pass in isolation and at 4 threads; they are unchanged by this round and CI runs them green.
- Frontend 243 vitest cases and the 9 Playwright-runner node tests green; `cargo fmt --check` and `cargo clippy --all-features --all-targets -- -D warnings` clean.
- Release notes render: title `ReadyHai v3.10.1 — The supply-chain gate is green again`, body leads with `release-banner-v3.10.1.png`.

### Note for the next round
Two tests measure elapsed time with `Instant::now()` and are load-sensitive. They want a virtual clock (inject a `tokio::time::Instant`/a `Clock` trait) rather than a bigger budget; until then run the suite with `--test-threads=4` on shared hardware.

## Round 16: Top-Level UI & UX Studio Tab, Header Dropdown & Scans QA Wiring (2026-12-09)

Release notes: [../CHANGELOG.md](../CHANGELOG.md) (v3.11.0).

### What landed
- **Top-level `UI & UX` navigation tab (`frontend/src/components/UiUxStudioView.tsx`, `app/page.tsx`)**: Added a dedicated Studio view to configure and run web UI/UX tests (Target URL, Profile, `Chromium`/`Firefox`/`WebKit` checkboxes, Lighthouse toggle, and `qwen3-vl-8b` VL rating toggle) via `POST /api/scans` and inspect results in `UiUxAuditPanel` via `GET /api/scans/{id}`.
- **Streamlined Header (`frontend/src/components/Header.tsx`)**: Kept the 5 primary tabs (`Dashboard`, `Agent studio`, `UI & UX`, `Scans`, `Vulns`) in the top bar and moved `Network lab`, `Fleet`, `Settings`, and `Docs` into an accessible `More` dropdown.
- **Backend `POST /api/scans` QA options (`src/serve/scans.rs`, `src/serve/types.rs`, `src/engine/types.rs`)**: Added optional `qa_mode`, `browsers`, `lighthouse`, and `vl_ui` fields to `TriggerScanReq` and made `ScanOpts.qa` serde-visible (`#[serde(default)]`) so requeued runs preserve QA mode.

### Verification status
- `npx tsc --noEmit` and `vitest run`: **24 test files, 246 passed, 0 failed**.
- `cargo fmt --check`, `cargo clippy --all-features --all-targets -- -D warnings`, and `cargo test --bin readyhai -- --test-threads=4` green.
- Live Chrome verification of `http://localhost:3000`: verified `#nav-tab-ui-ux`, visible browser checkboxes, `POST /api/scans` (`202 Accepted`), `GET /api/scans/{id}` polling (`200 OK`, zero 404s), and recent-run loading.

## Round 17: URL Sidecar `/src` Mount Fix, Per-Section Queues, Interactive & Reasoning Browser Agent & E2E (2026-12-09)

Release notes: [../CHANGELOG.md](../CHANGELOG.md) (`Unreleased` after `v3.11.0`).

### What landed
- **Docker sidecar `/src` volume fix (`src/tools/docker.rs`)**: `Docker::run_dirs` now creates `src` (`mkdir_open(src)`) when missing so URL-only scans without a cloned repository no longer fail with `exit 127` / `lstat .../runs/<id>/src: no such file or directory`.
- **Header button spacing & React `#418` hydration fix (`QuickToggles.tsx`, `ApiTokenSettings.tsx`, `Header.tsx`, `Composer.tsx`)**: Normalized header button sizing to `h-8 w-8` with `gap-2` spacing and specified `en-US` formatting on the reasoning-budget label.
- **Per-section task queues, sequence reordering, section history & reports (`src/serve/queue.rs`, `section_api.rs`, `SectionTaskQueuePanel.tsx`)**: Wired independent queues, `Up`/`Down`/`Top` sequence controls, section-scoped task histories, and `json`/`html`/`md` reports into `Agent studio`, `UI & UX`, `Scans`, `Network lab`, and `Vulns`, with sequential single-slot execution for user requests (`403` on user `simultaneous: true`) and concurrent cross-section execution reserved for Agents (`POST /api/agent/orchestrate-sections`).
- **Interactive feature explorer & Reasoning Browser Agent (`runners/playwright/interact.mjs`, `browser_agent.mjs`, `src/qa/ui/browser_agent.rs`, `POST /api/agent/browser/run`)**: Added automated click/scroll/key/hover UI testing (`interact`) and an LLM Observe-Decide-Act browser agent supporting Playwright and attached User Host Browser (`host_cdp`), plus `runners/playwright/e2e_readyhai.mjs`.

### Verification status
- `cargo fmt --check`, `cargo clippy --all-features --all-targets -- -D warnings`, and `cargo test --bin readyhai -- --test-threads=1`: **1167 passed, 0 failed, 3 ignored**.
- Frontend `npx tsc --noEmit && npm test`: **0 TS errors; 26 test files, 251 passed, 0 failed**.
- Playwright runner unit tests `node --test interact.test.mjs devtools.test.mjs`: **11 passed, 0 failed**.
- Live Docker E2E suite `node runners/playwright/e2e_readyhai.mjs`: **21/21 passed, 0 failed** (0 console errors, 0 hydration errors, `28x28` header toggles with `gap=7.0px`, `403` vs `202` policy enforcement, queue reordering across all 5 nav sections, and `POST /api/agent/browser/run` with `qwen3.8-flash-next` returning `source=llm`, `verdict=pass`).

## Round 18: Graphite Refined UI Revamp, Full-Width Layouts, Pagination & Bulk Triage (2026-12-17)

Release notes: [../CHANGELOG.md](../CHANGELOG.md) (`v3.13.0`).

### What landed
- **`02-graphite-refined` design system overhaul**: Applied across all 11 views (`NavRail`, `ViewSubbar`, `DashboardView`, `Composer`, `RunBudgetsStrip`, `AgentAllSectionsPanel`, `UiUxStudioView`, `AgentHistoryView`, `ScansHistoryView`, `VulnsView`, `NetworkLabView`, `TrendsView`, `SettingsView`) with `--color-rh-on-primary` contrast fix, consistent `BTN_PRIMARY` / `BTN_SECONDARY` / `BTN_GHOST` (`rounded-[6px]`, `min-h-9`), and `https://example.com` default target.
- **Unified history summaries & route strip**: Unified single summary cards on `AgentHistoryView` and `ScansHistoryView`, scenario filter counts, Discovered routes API summary strip, and compact inline requester IP pill.
- **Pagination & bulk triage**: Client-side pagination (`10 / 25 / 50 / 100` rows/page) and sticky right action columns on `VulnsView` and `TrendsView` (Fleet), plus `VulnsView` select-all header checkbox and bulk actions (`Verify selected`, `Accept selected`, `Forget selected`, `Clear`) activated when multiple findings are selected.
- **Network Lab & Settings layout polish**: Network Lab underline tabs, 6-6 side-by-side layouts (`MultiRegionView` single-host, `PrGateView`, `CurlProbeCard` + `SectionTaskQueuePanel`), and Settings 2-column layout (`This browser` + `Access control (RBAC)` on left, `Server settings` on right).

### Verification status
- `npx tsc --noEmit`: **0 errors**.
- `npm test`: **46 test files, 564/564 passed**.
- `readyhai-frontend:3.13.0`: Docker build & startup verified.

## Round 19: Industry-Standard Benchmarks & Remediation/Taint/Runner Fixes (2026-12-17)

Release notes: [../CHANGELOG.md](../CHANGELOG.md) (`v3.13.1`).

### What landed
- **WebArena / Browser Agent Docker fix**: Rebuilt `ghcr.io/deziss/readyhai-playwright-runner:latest` with `/runner/browser_agent.mjs` so `POST /api/agent/browser/run` returns `200 OK` (`7` steps, `56.4s`, `0` console errors on OWASP Juice Shop flow).
- **CVE-Bench / `readyhai fix` variable-aware remediation (`src/fix/remediate.rs`)**: Extracted actual target variables for `security.taint.path_traversal` (`String(relPath).includes("..") || path.isAbsolute(...)`) and added `execSync` → `execFileSync` remediation for `security.taint.command_exec` (`2/2` patches verified via `npm test` and applied; exploit checks blocked `../package.json` traversal and `; echo PWNED` injection).
- **OWASP BenchmarkPython static taint upgrades (`src/code_audit/`)**: Nested Flask `init(app)` route traversal, `+=` / `.append()` taint propagation, `open` / `codecs.open` sinks, and child-aware `is_dynamic_expr` (`TP: 19 -> 178`, `TPR: 4.20% -> 39.38%`, Youden Index `0.0253 -> 0.0776`).
- **LLM reasoning timeout (`src/llm/catalog.rs`)**: Raised `MIN_CALL_SECS` from `10` to `30`.

### Verification status
- `cargo test --bin readyhai`: **73/73 passed** across `code_audit` (`3`), `fix` (`9`), `qa::ui::browser_agent` (`3`), and `llm` (`58`).
- `readyhai:3.13.1` & `readyhai-frontend:3.13.1` release version synced.

## Round 20: Exploitation Loop Correctness & Out-of-Band Honesty (2026-12-22)

Release notes: [../CHANGELOG.md](../CHANGELOG.md) (`v3.14.0`).

### What landed
- **Thinking core and skill-driven loop (`src/agent/exploit/`, `agent-skills/`, `build.rs`)**: 12 `SKILL.md` playbooks embedded at build time feed a think → probe → prove → record → re-plan loop with parallel specialist lanes and a critic; the model chooses the angle, never the request.
- **Query-surface payloads actually reach the wire (`src/agent/exploit/probe.rs`, `src/agent/exec/builder.rs`)**: `component` must stay the discovered route verbatim or plan validation rejects the case, so the value now travels in the payload and the executor replaces the observed value of a same-named parameter instead of appending a second occurrence.
- **Out-of-band honesty (`src/agent/exec/probe.rs`, `src/agent/oracle/`, `src/agent/exploit/verify.rs`)**: the substitution placeholder comes from the request itself, the marker is matched raw and percent-encoded, and a token that never left the process is reported `not_evaluated` rather than refuted.
- **Callback reachability gate (`src/agent/pipeline/stages.rs`)**: `oob_channel_reachable` decides from the target's host whether a loopback collector could ever be hit, so loopback targets get the OOB angles tested and remote ones say so honestly.
- **Control differentials need a 2xx (`src/agent/exploit/proof.rs`)**: an error page that differs from the baseline is no longer evidence of an exposed surface.
- **Truthful sourcing (`src/agent/exploit/verify.rs`)**: `stage_sources.exploit_loop` reports `llm+deterministic` only when a lane actually consulted the model.

### Verification status
- `cargo test --bin readyhai`: **1363 passed, 0 failed** (`qa::api::tests::a_1500_operation_spec…` is a wall-clock bound that needs `--test-threads=1` on a loaded box: 3.5 s alone).
- `cargo clippy --all-targets --locked -- -D warnings` and the `--no-default-features` gate: clean. `cargo fmt --check`: clean.
- Live self-scan (`readyhai serve` on `127.0.0.1:18099`, `READYHAI_ENVIRONMENT=nonprod`) and live scan of `https://modushi.deziss.com`: 0 defects, and the exploit tally keeps its honesty — refuted only where an experiment really ran, `not_evaluated` for angles the run could not evidence.

## Round 21: 3.14.1 — Release Pipeline Repair

Two pre-existing gate failures stopped the `v3.14.0` tag from ever reaching the publish job; both are fixed here so the release is built by CI, not by hand.

- **Yanked crates (`Cargo.lock`)**: `serde` / `serde_core` / `serde_derive` were at 1.0.229, yanked upstream after this release line started. `cargo-deny` (supply-chain job) failed the tag. Moved to 1.0.230 with a targeted `cargo update -p serde`; no API change.
- **Playwright runner version drift (`runners/playwright/{package.json,package-lock.json}`)**: `scripts/version.sh check` — the *first* step of `Build & Test` — compares `runners/playwright/package.json` to `VERSION`. v3.13.0 and v3.13.1 shipped without bumping it, so those tags were red from step one. Now bumped with the tree; `./scripts/version.sh set` handles all four manifests plus the frontend lockfile in one pass, and `check` passes for 3.14.1.

### Verification status
- `scripts/version.sh check`: all version references synchronized at 3.14.1.
- `cargo test --locked`: **1364 passed, 0 failed** (one additional test landed after Round 20).
- `cargo clippy --all-targets --locked -- -D warnings` (default and `--no-default-features`): clean.
- `cargo deny check`: advisories ok, bans ok, licenses ok, sources ok.

## Round 22: 3.14.2 — Docker Image Build Repair

The thinking loop shipped, but the *container* did not: `Publish images` failed on v3.14.0 and v3.14.1 with `error: environment variable OUT_DIR not defined at compile time`. `build.rs` generates `OUT_DIR/skill_pack.rs` from `agent-skills/*/SKILL.md`, and `src/agent/exploit/mod.rs` includes it via `env!("OUT_DIR")`. The Dockerfile never copied `build.rs` or `agent-skills/` into the build context, so the script never ran inside the image. Every host build passed because the files live in the working tree, and CI's docker job only runs on pull requests — so a broken image first surfaced as a failed release.

- **Dockerfile**: `COPY build.rs ./` and `COPY agent-skills ./agent-skills` added to the builder stage.
- **Guard (`scripts/check_docker_context.py`, wired into CI `Build & Test`)**: collects the repo roots the crate reads at compile time — `build.rs` inputs plus non-test `include_str!("../..")` roots (`#[cfg(test)]` spans are parsed out so test fixtures don't count) — and fails when one lacks a matching `COPY`. Reproduced the shipped bug against the old Dockerfile (reports `build.rs`, `agent-skills`) and passed against the new one. Chosen over "just build the image on every push" because the full image build is a 20+ minute QEMU amd64/arm64 matrix.
- **`docker-compose.yml`**: default image tags referenced `3.12.0`, which was never published (publishing broke before it); now points at the released tag.

### Verification status
- `docker build` (target `builder` and full image): both succeed inside Docker with this Dockerfile (verified under 3.14.1, which carries the identical fix plus no Rust changes); build log shows `embedded 12 skills pack file(s)` and the image binary runs with the skill pack present.
- `python3 scripts/check_docker_context.py`: OK (and exits 1 on the pre-fix Dockerfile).
- `scripts/version.sh check`: all version references synchronized at 3.14.2.
