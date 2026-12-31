# ReadyHai documentation

ReadyHai ("Ready hai?" = "is it ready?") is a self-hosted security scanner, autonomous pentest & QA agent, and production-readiness gate written in Rust. You point it at a repo, a container image, a web app/API, a host (SSH) or an Android app. It runs native readiness rules plus pinned scanners in hardened throwaway containers, a senior-QA engine and an autonomous testing agent, and returns one verdict with reasons: `PASS` / `WARN` / `FAIL` for scans, Go / Conditional Go / No-Go / Inconclusive for `qa`, `GO` / `CONDITIONAL_GO` / `NO_GO` for the agent.

These docs describe what the code in `src/`, `frontend/`, `tests/eval/` and `.github/workflows/` does (current version: `VERSION` / `3.15.0`; changelog: [../CHANGELOG.md](../CHANGELOG.md)). Where the code differs from the original plan, the docs say so. If you find a mismatch, trust the code and check [build-log.md](build-log.md) for older context.

## Index

| Doc | What it covers |
|---|---|
| [features/README.md](features/README.md) | **Feature guides** — every feature explained: what it does, why it matters, how to use it, how to configure it ([scanning & targets](features/scanning-and-targets.md), [agent, QA & security intelligence](features/agent-qa-security.md)); also rendered in-app at the frontend `/docs` route |
| [architecture.md](architecture.md) | Components, data flow, the agent module map (pipeline, oracle, verifier, lead, memory, change, ledger), data model, run directory, design choices and trade-offs |
| [usage.md](usage.md) | Every CLI command and flag, target syntaxes, profiles, reports, exit codes, baseline workflow, agent workflows, examples |
| [configuration.md](configuration.md) | `readyhai.toml`, `policy.toml`, `scope.toml`, baseline JSON, `tools.lock.toml`, plugins, `settings.toml` (`[integrations]`, `[[toggle]]`, `[vulndb]`, `[exploits] enabled` / `max_probes`), every environment variable |
| [api.md](api.md) | REST endpoints (incl. `GET /api/exploits/templates` and `POST /api/exploits/run`, batch scans, hub jobs, the worker contract), the egress guard, the agent API, the network lab API, and the MCP stdio server |
| [distributed.md](distributed.md) | Hub + pull-mode workers: job submission, the claim/renew/complete contract, leases and retries, the trust boundary (workers enforce their own scope), batch vs hub, and the `[runtime]` governor |
| [security-model.md](security-model.md) | Threat model, controls with code locations, known residual risks |
| [qa.md](qa.md) | Senior-QA guide: `readyhai qa`, API/UI/perf/resilience/suite checks, roles.toml, safety model, recommendation logic, reports |
| [eval.md](eval.md) | `readyhai eval`: scores the QA engine and agent against seeded-defect fixtures (recall, false positives, pass^k), suite file format, how to add a suite, CI job |
| [checks.md](checks.md) | Full check catalog (71 built-in checks), every rule id, severities, hard-fail rules, status semantics |
| [attack-mapping.md](attack-mapping.md) | MITRE ATT&CK technique ids: conservative rule→technique mapping, `attack.tNNNN` SARIF tag ingestion, how to extend |
| [offline.md](offline.md) | Air-gapped bundle, `READYHAI_OFFLINE`, `doctor`, LAN-LLM mode |
| [deployment.md](deployment.md) | Docker compose, networks, published images, offline operation, sizing |
| [ci.md](ci.md) | ReadyHai's own workflows and the recipes for Jenkins, GitHub Actions, GitLab CI, ArgoCD PostSync, SARIF, baseline in CI |
| [claude-code-mod.md](claude-code-mod.md) | The `/readyhai` Claude Code mod |
| [development.md](development.md) | Repo layout, module map, adding checks/plugins/targets/parsers, tests, conventions |
| [status-and-competition.md](status-and-competition.md) | Where ReadyHai stands (live vs unit-only vs eval-gated), competitor table, sources |
| [roadmap.md](roadmap.md) | Phase status, what is done, what is next, known issues |
| [market-research.md](market-research.md) | OSS vs commercial landscape, the gap, sources |
| [superapp-orchestrator.md](superapp-orchestrator.md) | ReadyHai as the pentest super-app: plugin lanes, verified packs, sprint plan, Orchestrator 0.x backlog, BYO-licence policy |
| [data-sources.md](data-sources.md) | Feed cache (`scripts/fetch-feeds.sh`): OSV/GHSA/KEV/EPSS/wordlists/templates/rego — licenses, cadence, air-gap rules |
| [build-log.md](build-log.md) | What was done in this build, in order, round by round |
| [../frontend/README.md](../frontend/README.md) | The Next.js Agent Studio: design system, scripts, token handling, node version |
| [../CHANGELOG.md](../CHANGELOG.md) | Release notes (Keep a Changelog) |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | Contributor setup, CI verification gates, PR guidelines, AGPL-3.0 licensing |
| [../SECURITY.md](../SECURITY.md) | Supported versions, vulnerability disclosure policy, authorized testing scope |

## 60-second quick start

```bash
git clone https://github.com/deziss/readyhai.git
cd readyhai
export PATH=$PATH:$HOME/.cargo/bin          # if cargo is not yet on PATH
cargo build                                 # dev build; binary at target/debug/readyhai
R=target/debug/readyhai

$R scan tests/fixtures/vuln-app --no-tools  # native rules only, no Docker needed
echo "exit=$?"                              # 0 PASS, 1 WARN, 2 FAIL, 3 error
xdg-open readyhai-report/readyhai-report.html

# with scanners (needs Docker):
$R tools pull --lock tools.lock.toml        # pull scanner images and pin digests
$R tools update                             # grype DB + semgrep rules + lynis (only networked step)
$R scan ./my-service --profile quick

# accept today's findings so only NEW ones gate from now on
$R baseline accept <run-id> --out .readyhai/baseline.json
$R scan ./my-service --baseline .readyhai/baseline.json
```

Autonomous agent run (exit 0 GO, 1 CONDITIONAL_GO, 2 NO_GO or not evaluated):

```bash
$R agent https://staging.example.com --spec https://staging.example.com/openapi.json --dry-run   # plan only
$R agent https://staging.example.com --spec https://staging.example.com/openapi.json --max-steps 25
$R agent-memory show https://staging.example.com                                                # what it remembers
```

Score the detection logic against seeded bugs (needs `python3` and `git`; no docker, network or LLM):

```bash
$R eval                                     # report in ./eval-report/, exit 0 / 1 / 3
```

Server and Studio:

```bash
cp .env.example .env                        # set READYHAI_TOKEN (16+ chars)
cp scope.example.toml scope.toml            # must exist before `up` (it is bind-mounted)
docker compose up -d                        # API on 127.0.0.1:8080, Studio on 127.0.0.1:3000
```

Or without Docker: `export READYHAI_TOKEN=$(openssl rand -hex 24); $R serve --bind 127.0.0.1:8080`, then `cd frontend && npm run dev` (node 24; see [../frontend/README.md](../frontend/README.md)) and paste the same token under the key icon. See [api.md](api.md) and [deployment.md](deployment.md).

## Status at a glance

- Repo, image, web, host and Android scans: 71 built-in checks (including native Tree-sitter AST cross-file taint & auth-guard auditing `security.code_audit`, `tool.opengrep`, `tool.nuclei`, `tool.zap_active`, OSV AST import enrichment, and the `wireguard` wg-quick config audit); the web, UI, PDF, resilience and MobSF paths were run live on 2026-10-30. The Windows probe is the one path never run on a real host. Details: [status-and-competition.md](status-and-competition.md).
- Vulnerability database + exploitation verification (`src/vulndb.rs`, `src/exploits/`): every warn/fail finding is recorded across targets (`GET/POST /api/vulns`, `readyhai vulns`), and findings that can be re-checked safely carry an evidence-grade `verification` stamp from the six read-only templates in `GET /api/exploits/templates` / `POST /api/exploits/run` (Admin class; `409` while `[exploits] enabled = false`, the default; per-run `max_probes` budget 1–100, all probe URLs through the egress guard in intrusive mode; triage `status` is never changed). Settings UI Exploitation card, Vulns view badge + **Verify**. Details: [configuration.md](configuration.md), [api.md](api.md).
- Tool toolbox (`src/toolbox`): curated registry of 34 third-party pentest/exploitation repositories (Metasploit, pwntools, impacket, PayloadsAllTheThings, checkm8 tooling, …) with safe, explicit, size-capped installs (depth-1 pinned `git clone` only; submodules/hooks/symlinks disabled; installed tools are never built or run by ReadyHai). CLI `readyhai toolbox list|install|uninstall|update-check|add-source|remove-source`, REST `/api/toolbox/*` (enqueue + `GET /api/toolbox/tasks/{id}` polling), custom sources persisted, every mutating op audited. `[toolbox]` + `[agents]` settings; `GET /api/agents/extensions` lists operator `*.agent.md` prompt files (registry only). Details: [src/toolbox/README.md](../src/toolbox/README.md), [api.md](api.md#toolbox-api-apitoolbox).
- Senior-QA engine (`readyhai qa`): API path live-verified (7/7 seeded bugs, 0 false positives), UI QA found 6/6 seeded UI bugs, see [qa.md](qa.md).
- Agent (`readyhai agent`): autonomous 6-station Software Factory StateGraph (Recon, Discovery, Plan, Execute, Verify, Gate) governed by the Quad-Engineering disciplines (Loop, Graph, Prompt, and Software Factory Engineering). Features dynamic AI directives synthesis, modular deep-security attack probes, Attack DAG dependency workflows, closed-loop OODA ReAct mutations with oscillation damping, Contextual Taint Juror with unified diff patches, and a Software Factory Attestation stamped with an unkeyed SHA-256 integrity digest. Gated across 18 eval suites (`readyhai eval`): `agent-api` (7/7), `qa-api` (7/7), `agent-diff`, `agent-memory`, `agent-spa`, `agent-spa-clean`, `agent-spa-noauth`, `cache`, `graphql`, `qa-repo`, `race`, `race-clean`, `security-deep`, `whitebox-exploit`, `xxe`, `xxe-clean`, `cve-2021-43798`, `cve-2021-43798-clean` (a seeded-defect class reproduction of advisory GHSA-8pjx-jj86-j47p, not a CVE reproduction) ([eval.md](eval.md#measured-results-2026-12-28)).
- Next: cross-service distributed tracing / multi-target dashboards and PR auto-fix patch synthesis ([roadmap.md](roadmap.md)).
