# Where ReadyHai stands (2026-12-08, after 3.10.1)

Size: about 141,700 lines of Rust in `src/` (unit tests included; the QA engine is 31,558 lines, the agent 60,813 lines, the REST server 9,177), a Next.js Studio in `frontend/`, 1,164 Rust `#[test]` functions (**1,161 passing / 0 failed / 3 ignored** on a release run), **243 frontend vitest cases across 22 files**, 9 node tests for the Playwright runner, and 18 Python tests for the context retriever. 23 direct Rust dependencies plus 5 optional Tree-sitter grammar crates behind `grammar-*` features. This replaces the table from 0.9.0.

Since 0.9.0 the trust story got its own spine: the LLM juror is advisory-only (deterministic checks own verdicts), skipped or errored checks can no longer read as PASS, unevaluated runs cannot score 100/GO, release-gate verdicts derive from the attestation they cite, exploit excerpts are redacted, the fixer labels unverified patches and no longer truncates files, and a slim (`--no-default-features`) build reports grammars it cannot parse as `Partial` instead of auditing them as clean. `vulns … vex` exports evidence-only [OpenVEX](https://openvex.dev) documents, and CI runs `cargo deny` (which caught RUSTSEC-2026-0592 pre-release), clippy `--all-targets`, and both feature configs.

## How to read the evidence column

- **live**: run against real containers or servers (the date is given where the record is a commit or the build log).
- **eval-gated**: scored on every CI run by `readyhai eval` against fixtures with seeded defects (recall, false positives, pass^k). It is a regression gate, not proof about a real application.
- **unit**: only tests with recorded fixtures or mocks.

## Status by area

| Area | State | Evidence | Gap |
|---|---|---|---|
| Repo + image security and readiness | Strong | live, NuHire acceptance passed; `security.code_audit` (Tree-sitter cross-file taint & sibling auth guard audit) + `tool.opengrep` unit & `whitebox-exploit` eval-gated | NuHire check prints, it does not assert |
| Gate, baseline, suppressions | Solid | unit + live; a required check that errors fails the gate by default | - |
| Secret safety, sandbox, scope/SSRF | Solid | live secrets-guard test; scope fails closed; one egress guard for every server-initiated request | DNS is resolved at guard time, not pinned |
| **API QA** (`readyhai qa`, `qa.api.*`) | Strong | **live and eval-gated: 7/7 seeded bugs, 0 false positives; a prod-listed run sent 70 GET requests and no writes** | AI-proposed cases are notes only |
| **UI QA and PDF** (`qa.ui.*`) | Strong | **live (2026-10-30): 6/6 seeded UI bugs, valid PDF**; unit for the parsers. Since 3.10.0 it is browser-agnostic (Chromium/Firefox/WebKit), adds Lighthouse lab audits, console/network/vitals capture over CDP, vision-LLM UI/UX scoring, and can reuse the operator's own logged-in browser — verified against a real browser, including what the report must *not* claim when no attach happened | vision rating depends on a locally reachable vision model |
| **Perf (k6)** | Built | live on the fixture; baseline and regression logic unit-tested | fixture scale only |
| **Resilience** | Built | live against the compose fixture (2026-10-30): pause, detect, unpause, signal-safe | no real application stack |
| Web (ZAP, Schemathesis, Nuclei, `web.smoke`) | Built | live against the fixture API (2026-10-30: ZAP & Schemathesis); weak CSP + TLS protocol/expiry/chain checks, Nuclei, and active ZAP (`deep`+`nonprod`) unit-tested in `0.7.0` | Nuclei & active ZAP not run live in CI without containers |
| Hosts (SSH) | Linux verified live | round 2 | Windows untested, macOS partial |
| Android | MobSF live | InsecureBankv2 (2026-10-30) | adb runtime check unrun without a device; not in the container image |
| Supply chain (`tool.osv_reachability`, scorecard, spectral, oasdiff, mutation) | Built | OSV Go call-graph + AST import enrichment (`enrich_osv_with_ast`), unit on recorded outputs; ReadyHai's *own* tree is gated by `cargo deny` (advisories/licenses/bans/sources) in CI, actions SHA-pinned — the first live run caught RUSTSEC-2026-0592 (`url` stack-overflow DoS) before release | not exercised live against external GitHub API in CI |
| Offline bundle | Built | **live round trip: core bundle 3.63 GB, export -> import into a fresh data dir** | `full` set not exported end to end; manifest unsigned |
| Reports: HTML, MD, Jira/GitLab/TestRail/Xray, SARIF, JUnit, dashboard | Built | unit (shape, escaping, no secrets) | tracker imports not tried in real tools |
| **Agent** (`readyhai agent`) | **Strong on fixtures** | **eval-gated across 26 suites (was 18 at v3.14.2) (`security-deep` 12 loopholes, `whitebox-exploit` AST linkage, `agent-api` 7/7, `agent-diff`, `agent-memory`, `agent-spa*`, `xxe`/`xxe-clean` blind out-of-band XML intake, `graphql` three-config endpoint trio, `cache` six-shape cache discipline, `race`/`race-clean` concurrency-burst pair, `cve-2021-43798`/`-clean` unauthenticated local-file-read class with its containment control)**; includes Playwright `BrowserSecurity`, in-process OAST collector, white-box AST bridge, and adaptive ReAct waves | opt-in `bench_owasp.{sh,ps1}` harness for live Juice Shop / VAmPI not run in CI |
| Agent verifier and cleanup | Built | unit + eval (pass^k, verdict stability, timing/OAST/redirect replay); cleanup reads every 2xx DELETE back | write-method failures on real records stay `unverified` by design |
| Agent lead, change-aware planning, memory | Built | unit + eval; white-box `--repo` works with or without diff | context retriever advisory only, unrun in CI |
| MCP | Built | scripted-session tests, stdio isolation subprocess test; async swarm | no live Claude Code session |
| **Eval harness and CI gates** | **Done** | the `eval` job, fmt, clippy `-D warnings`, tests, frontend, Python, PR image builds | 26 suites gated on every CI run (CI runs `eval --suite all`, so a new suite is gated the moment it lands) |
| Vulnerability record & exchange (vulndb, `vulns … vex`) | Built | cross-scan JSONL DB with triage statuses surviving re-scans; OpenVEX v0.2.0 export whose only `affected` claim is an exploit-template reproduction (`verified`), everything else `under_investigation` with notes, never `not_affected`/`fixed`; 9 honesty tests | no VEX *ingestion* yet; no CSAF |
| Agent Studio | Built | vitest (**243 cases, 22 files**: run status, cancel, composer, ledger, verdict badge, network lab, stepper, API helpers, plus the dashboard derivation layer, the fleet-trends readers, the UI/UX rating tab, the localStorage cache contract and the prefs store); own design tokens, prefs (theme/density/accents/colour-blind palette), Dashboard that renders absent measurements as absent, Fleet trends tab, UI/UX tab with per-dimension score bars | no browser end-to-end test in CI |
| Ops | One scan worker, file store, bearer token (+RBAC matrix), static dashboard; hardened image (non-root, read-only rootfs, 239 MB) | bounded 1-in-flight worker, bounded offload pool shedding `503`/`Retry-After` under pressure, mutate/fix API budgets — live-tested in the released container | no multi-user mode, no persisted queue |

### Measured detection (2026-12-28, v3.14.2, `eval --k 2`, deterministic, no LLM, release build)

**18/18 suites pass their gates**, in one release `eval --suite all --k 2` run over the whole corpus
(4,318 requests summed over every run of every suite; debug and release agree field by field on all
18 suites, and the `cve-2021-43798` / `-clean` pair enters at exactly the cost it measures when run
alone (104 / 88 per run), perturbing nothing else graded; the earlier corpus-wide diff that admitted
the pair saw one other move — `xxe`'s verdict `NO_GO` → `CONDITIONAL_GO`, the `oast_xxe_oob` severity
split, documented in [eval.md](eval.md#measured-results-2026-12-28)).
Recall is 1.00 (mean and worst run) in all eighteen: `security-deep` lost 1.00 on this tree briefly
(0.917, measured and bisected) and was fixed the same day by tagging the Deep BFLA mutating-verb
axis `new-class` breadth — it now measures 1.00 (12 of 12, nothing missed) at 293 requests, `--k 2`;
see [eval.md](eval.md#security-deep-recall-drift-2026-12-30). pass^k and verdict stability hold
everywhere. False positives, worst run of two: **0 in sixteen suites**,
including all twelve gates that demand zero — `security-deep` (12 of 12 loopholes in 293 requests,
39.8s as re-measured on this tree at `--k 2` after that fix, `min_recall = 0.85` with room to spare;
the v3.14.2 run this paragraph was written against measured 12 of 12 in 284 requests, and the
one-case drift, its measured cause and its fix are in
[eval.md](eval.md#security-deep-recall-drift-2026-12-30)),
`whitebox-exploit` (recall 1.00 with `file:line` source linkage), `agent-diff` / `agent-spa-noauth`,
the `graphql` suite (187 requests, `min_recall = 1.0`), the `cache` suite (98 requests,
`min_recall = 1.0`), the `race` / `race-clean` pair (64 requests each, `race` at
`min_recall = 1.0` and `race-clean` graded on silence), the `xxe` / `xxe-clean` pair (59
requests each: blind out-of-band XXE found on a `expat`-parsed intake, and *not* found on the same
routes with resolution disabled) and the `cve-2021-43798` / `-clean` pair (104 / 88 requests:
the unauthenticated local-file-read class found on both file surfaces of the joining reader —
`path_traversal @ /` (query-carried) and the escaped plugin paths (path-carried) — and not found at
all on the contained one, where those same request targets are answered with the fixed 400) — with the remaining two at their declared
ceilings: 1 on the bug-free SPA (cap 1) and 2 on `qa-api` (cap 2). `agent-spa` measured 0
here; the v3.9.0 run measured 1. Full table with per-suite numbers:
[eval.md](eval.md#measured-results-2026-12-28).

The `xxe` pair was added to close a claim rather than to make one. The out-of-band XXE probe
shipped a URL inside an XML namespace declaration, which no conforming parser retrieves, so the
class had been answering "tested and clean" for every target in history; fixing the payload proved
nothing until something could score it. On the *same fixture with the same gates*, the tree before
the exploitation-loop fix scored recall **0.00** and the tree after scores **1.00**, and the gap is
not the payload: it was three stacked defects in the loop that made any spec-declared POST body
unreachable for exploitation. The pair carries a hardened sibling route that parses with resolution
off and still accepts a `callback_url`, which is where a probe firing on any URL-accepting input
would take its false positive.

The `graphql` suite exists to refute a claim rather than to flatter one. Its three endpoints differ
**only** in configuration — introspection on; introspection off with field suggestions still on;
both off — and the suite fails unless the middle one is reported as leaking names while the third
stays clean. Its FP gate is 0, and that zero's *vacuity* was tested: disabling the control's
sanitization makes `graphql_name_enumeration` fire on it and the suite fail. An FP count that cannot
rise is not evidence.

The `cache` suite is built the same way and for the same reason: it seeds ONE defect (a per-user
response whose `Cache-Control` invites a shared cache to store it) and five look-alikes that must
stay silent because they are correct behaviour — `private` + `Vary: Cookie`, an immutable static
asset, an `X-Cache-Hits: 0` counter that counts *misses*, six presence-only CDN headers beside
`no-store`, and a 403 that still sets a cookie. Its non-vacuity is asserted twice: a Rust test pins
every header shape in both fixture modes, and flipping the fixture (`RH_FIXTURE_CLEAN=1`) drops
recall to 0.00 while FP stays 0. The claim graded there is deliberately weaker than "cache
poisoning": confirming that needs writing through the cache, which this tool never does.

Verdict: a security and readiness scanner with a gate, a senior-QA layer whose API and UI paths are proven live, and a deep-security autonomous agent (AST white-box + OAST + Playwright browser checks + modular exploits) whose detection is measured across 14 eval suites gating CI. What is still unproven in CI: large real-world targets (outside opt-in `bench_owasp.*` runs) and the Windows SSH probe.

## Competitor comparison

| | ReadyHai (after) | Trivy / Grype | Snyk | Aikido | SonarQube | DefectDojo | QA.tech / testRigor / TestSprite | Autonoma | MobSF | Cortex / Port |
|---|---|---|---|---|---|---|---|---|---|---|
| Functional QA (API/UI flows) | **API yes (live); UI yes (live, fixture)** | - | - | - | - | - | **yes (AI, UI-first)** | **yes** | - | - |
| Security scanning breadth | **high** (orchestrates OSS) | high (SCA/IaC) | high | **highest** (CSPM, runtime) | SAST/quality | aggregates | - | - | mobile only | - |
| Readiness gate / scorecard | **yes** | partial (exit code) | partial | partial | quality gate | - | - | - | - | **yes** (metadata only) |
| Targets: repo/image/web/host/android | **all 5** | repo, image, k8s | repo, image, IaC | repo, image, cloud, web | repo | n/a | web (+mobile some) | web + mobile | android/iOS | n/a |
| Offline / air-gapped | **bundle (verified)** | yes (DB mirror) | limited | no (SaaS) | yes (self-host) | yes | **no** (SaaS) | self-host (BSL) | yes | no |
| Self-hosted, own data | **yes** | yes | partial | no | yes | yes | no | yes | yes | no |
| AI agent | **Autonomous agent with verifier, lead and sub-agents, per-target memory, PR-aware planning, MCP, Studio; detection eval-gated** | no | AI fix | AutoTriage | AI CodeFix | no | **core** | core | no | AI assist |
| QA test summary report (Go/No-Go) | **yes** | no | no | no | no | partial | partial | partial | PDF (security) | scorecards |
| Evidence integrity (can it lie?) | **machine-enforced: skipped/errored checks cannot PASS, unevaluated runs cannot score GO, LLM juror advisory-only, unverified patches labelled, compiled-out grammars report Partial, VEX `affected` only from a reproduction; own tree gated by cargo-deny** | exit codes only | triage state | AutoTriage hides noise, managed | quality gate | aggregates what it is fed | LLM output, unaudited | LLM output | reports | scorecard metadata |
| Vulnerability record / exchange | **built-in vulndb (triage survives re-scans) + OpenVEX v0.2.0 export** | SBOM only (Trivy/Syft); Grype n/a | via ASPM products | aggregated findings | SARIF issues | **core** (ingest/aggregate, no scanner) | - | - | reports | findings metadata |
| Licence / cost | open source, free | AGPL-3.0 | credit-based platform (1 credit = $1; enterprise sales) | free dev tier (2 users), paid tiers | CE free, paid editions | OSS / Pro | paid SaaS | BSL 1.1 | GPL-3.0 | paid |

**Ahead:** the only tool here combining cross-file static AST + SAST + DAST (Opengrep/Nuclei/ZAP/Schemathesis) + autonomous deep-security agent (modular attacks, OAST, Playwright `BrowserSecurity`, white-box repo linkage) + functional QA across repo, image, web, host and Android with one computed verdict; offline and self-hosted with secret-safe sandboxing; evidence-first findings with prompt-injection handling; an agent whose failures must reproduce before they count, which remembers a target between runs, and which is scored across 10 seeded-bug eval suites on every CI run. Since 3.9.0 the honesty rules are machine-enforced, not just intended: only a reproduction makes a finding `affected` in the OpenVEX export, a compiled-out language reports `Partial` instead of clean, a skipped check cannot PASS, and ReadyHai's own dependency tree passes `cargo deny` on every CI run — the same supply-chain discipline the Trivy breach (see [market-research.md](market-research.md)) argues for.

**Behind:** AI-first functional QA SaaS platforms still offer richer multi-step visual flow scripting; Aikido/Snyk offer managed cloud CSPM and auto-fix PR bots (Aikido's free tier undercuts on entry price for small teams); SonarQube has deeper language-specific code-quality rules; DefectDojo has deeper tracker integrations, and ReadyHai exports VEX but does not ingest it; no multi-user mode; live runs against large production-scale apps and the Windows probe remain unverified in CI.

Pricing and capability figures come from the third-party pages below (several vendor-authored, hence biased); the Snyk and Aikido pricing models were re-checked against their own pricing pages on 2026-11-30 (Snyk moved to credit-based platform billing, 1 credit = $1; Aikido added a free 2-user Developer tier). Re-check everything else before quoting.

## Sources

- [Snyk plans / credit rate card](https://snyk.io/plans/) · [Aikido pricing](https://www.aikido.dev/pricing) (checked 2026-11-30)
- [Agentic QA tools 2026](https://www.shiplight.ai/api/blog/best-agentic-qa-tools-2026/raw)
- [Open-source AI test tools (Autonoma)](https://getautonoma.com/blog/open-source-ai-test-generation-tools-2026)
- [Self-hosted AI QA cost](https://www.spheron.network/blog/self-host-ai-qa-testing-agent-gpu-cloud/)
- [Aikido vs Snyk](https://thectoclub.com/tools/aikido-security-vs-snyk/)
- [Aikido alternatives](https://appsecsanta.com/aikido-alternatives)
- [Trivy alternatives (Aikido, biased)](https://www.aikido.dev/blog/trivy-alternatives)
- [Test summary report structure](https://testdino.com/blog/software-testing-report)
- [Test summary and Go/No-Go](https://yrkan.com/blog/test-summary-report)
- [Grype air-gapped setup](https://developer.harness.io/docs/security-testing-orchestration/sto-techref-category/grype/grype-setup-in-airgapped)
- [CPU-only local LLMs 2026](https://www.popularai.org/p/best-cpu-only-local-llm-2026)
- [Local LLM tool-calling caveat](https://docs.conduction.nl/claude/local-llm/)

See also [market-research.md](market-research.md) (v1 landscape) and [roadmap.md](roadmap.md).
