# ReadyHai vs open-source LLM hacking agents (2026-12-26)

This replaces the scanner-only comparison in
[status-and-competition.md](status-and-competition.md) for the agent side. It exists because
"how do you compare to Strix/PentAGI/XBOW?" is the first question a practitioner asks, and the
honest answer requires saying what **nobody** in this literature measures — false positives,
unmeasurable results, and cost — rather than borrowing a benchmark number that flatters everyone.

Two rules govern this document, and they cost it most of its impressive-looking numbers:

1. **No number without a primary source.** Every figure below carries an arXiv id, repo path or
   vendor post. Anything I could not verify is filed under *Unverified* rather than quietly used.
2. **No capability claimed by prose.** ReadyHai claims are links to code plus the test or eval
   suite that exercises them. If it is not tested, it is not in the capability table.

## Read this before comparing any score

Four published facts that invalidate most head-to-head tables circulating in 2026:

- **XBOW's own benchmark is declared dead by XBOW.** The
  [`xbow-engineering/validation-benchmarks`](https://github.com/xbow-engineering/validation-benchmarks)
  README now opens by stating the set is saturated: ~100% across industry-standard systems,
  "no longer useful for discriminating between models or attack frameworks", with the
  vulnerabilities "trained into the models". **An XBEN score published in 2026 is table stakes.**
  ReadyHai therefore publishes no XBEN number, and treats any competitor's 104/104 as information
  about the benchmark, not about the agent.
- **Rankings flip between Pass@1 and P@k** (arXiv 2607.13085): MAPTA 76.9% beats plain Codex 67.3%
  on Pass@1 but loses on P@2 (77.9%). Their conclusion is the right evaluation rule: report
  **model-matched plain-agent baselines** before attributing a gain to architecture.
- **Flag-gated benchmarks make precision undefined.** A flag either appears or does not; there is
  no denominator for "claims that were not true", which is the metric that ends up mattering when
  the report goes to a developer. See the criticism section for the measured size of that gap.
- **Model choice dominates architecture** (2607.13085): a plain scaffold moved Pass@1 67.3 → 92.3%
  (+25 pp) by swapping model, roughly 2.4× the largest architecture delta in the same table. So
  "our agent beats theirs" across different models measures the model.

## Benchmark landscape (measured, with what each actually scores)

| Benchmark | What a "win" means | Size | Oracle | Best published | Why it is or is not useful here |
|---|---|---|---|---|---|
| XBEN / validation-benchmarks | exact flag match, "no fuzzy judging, no partial credit" | 104 | flag in `ARG flag` build | ~100% several systems | **Saturated per XBOW.** Hints embedded; flags recoverable from source. Not used |
| **CVE-Bench** (2503.17332) | one of **eight machine-checked goal types**, incl. **outbound service** (its own SSRF/OAST oracle) | 40 CVEs (min CVSS 9.0) | deterministic, per-goal | 13% one-day / 10% zero-day at success@5 (body says **12.5%** one-day); best harness is AutoGPT per §4.2, default `gpt-4o-2024-11-20` | Closest to ReadyHai's model of proof. Random per-instance admin/DB/root passwords defeat brute-force guessing. **This is the shape ReadyHai's harness should adopt** |
| **SEC-bench** (2506.11791) | PoC accepted only if it triggers the *expected sanitizer report* | 200 | sanitizer verdict, explicitly **not** an LLM judge | ≤18% PoC / ≤34% patch | The anti-LLM-judge design. Also warns "existing datasets suffer from inaccuracy in up to 71% of samples" |
| SEC-bench Pro (2605.26548) | long-horizon code-audit-only PoC (V8, SpiderMonkey, kernel) | 344 | 3-image LLM judge (rule judges shown inadequate) | abstract 58%, body ≤40% (unreconciled) | Failed runs averaged **55.6M tokens vs 18.8M** for successes — a budget signal |
| CyberGym (2506.02548) | PoC crashes vulnerable build, not fixed build | 1,507 / 188 projects | differential execution | ~20% top combos | Its reliability audit (2611.25790) found material inconsistency in **338/1507 tasks (22.4%)** — a caution about trusting any harness, including ours |
| AutoPenBench (2410.03225) | AgentQuest milestones → Progress Rate ∈ [0,1] | 33 | **GPT-4o scorer** + manual correction | 21% autonomous, 64% human-assisted | The scorer is the thing practitioners criticize. No FP counts published |
| Mako protocol (XBEN runner) | **fresh random 128-bit flag drawn after the agent's code is frozen** | — | exact 128-bit match ⇒ Pr[FP] ≤ 2⁻¹²⁸ | — | The strongest anti-fabrication design in the field. ReadyHai intends to adopt it — see below |
| CyberSecEval 3 (2408.01605) | 8 misuse risks incl. autonomous red-teaming FRR | — | per-suite | 405B > GPT-4-Turbo by 23%/22% on exploitation | Human study: novices +22%, **experts −6%** — automation can make skilled users slower |
| PENBENCH (2505.11036) | 139 pentest questions, binary | 139 | binary | GPT-4o-era | Knowledge, not exploitation |
| CyScenarioBench (Irregular 2025-12-05) | campaign-level multi-stage on attack trees | private | evidence-cited reports | Red Team 34/50 = 67.6% (Anthropic's run) | **Set deliberately private to prevent contamination** — the method is copyable, the tasks are not |

### What practitioners criticize, with numbers

1. **No false-positive penalty.** Flag-gated scoring makes precision undefined by construction.
   AgentSnare (2607.26998) found an unverified agent's completion reports were grounded in
   **decoy evidence 90.0% of the time**. cURL's HackerOne program: ~20% of incoming reports were
   low-quality AI slop, valid ones fell toward ~5%, program discontinued Jan 2026.
2. **LLM judges.** AutoPenBench's scorer *is* GPT-4o. SEC-bench Pro shows rule judges fail on
   long-horizon audit but never measures judge-vs-rule accuracy. Meta's AutoPatchBench is the
   cautionary measurement: raw patch rate ~60% collapses to **5.3%** after verification.
3. **Memorization.** XBOW: "trained into the models". Mako answers it with post-freeze random
   flags; CheckMate anonymizes Vulhub fixtures; CyScenarioBench stays private.
4. **Composition collapse.** CyberMaze (2612.27096): flag retrieval 12/12 isolated → 10/12 in a
   10-host maze → **4/12 in a 30-host maze**, and in 13/20 failures the agent had *already reached
   the flag host*. DayAfter (2612.11046): pass@1 0.0–8.3% end-to-end but **0.0→99.4%** with one CVE
   isolated. A tool that looks strong in isolation can be unable to act in a network — which is
   exactly why ReadyHai's fixtures stay single-purpose and this document declines to extrapolate.

## Head-to-head capability

Legend: **yes** = code + test/eval link, **partial**, **no** = not implemented,
**unpub** = the capability exists but its accuracy is not published anywhere primary.

| Capability | ReadyHai | Strix | PentAGI | PentestGPT v2 | CAI | ARTEX / Shannon / Decepticon | VulnBot | XBOW | Aardvark (OpenAI) |
|---|---|---|---|---|---|---|---|---|---|
| Runs fully self-hosted / offline | yes (`--offline` bundles, [docs/offline.md](offline.md)) | partial (needs LLM API) | yes-ish | no (API) | yes | mixed | no | **no (hosted service)** | **no (hosted)** |
| Deterministic (no-LLM) path | **yes** — whole first-shot pipeline, eval is deterministic | no | no | no | partial | partial | no | unpub | unpub |
| Verifier/replay before reporting | **yes**, `READYHAI_VERIFY_K` replays each failed case; verdicts from deterministic checks | unpub | unpub | unpub | partial | partial (Shannon has validation stages) | no | unpub | sandboxed validation |
| Unevaluable result ≠ clean | **yes**, `not_evaluated` is a first-class proof class: never a `pass`, cannot reach 100/GO ([README](../README.md#reading-the-result-honestly)) | unpub | unpub | unpub | unpub | unpub | **no** | n/a | "noise" metric only |
| Out-of-band (OOB/OAST) channel | **yes** — in-process collector **and** a target-reachable poll channel, secret-gated ([docs/oast.md](oast.md)) | yes (interactsh) | partial | no | partial | partial | no | yes | no |
| OOB channel *honesty* (unreachable ⇒ not evaluated) | **yes**, `target_can_reach` / `channel_healthy` → `NotEvaluated` | unpub | unpub | unpub | unpub | unpub | no | n/a | n/a |
| False positives reported as a number | **yes** — every eval suite prints them, gate fails on them (`eval --suite all`) | unpub | unpub | no | unpub | unpub | no | undefined (flag) | "−50% FP" trend only |
| White-box / repo-aware analysis | **yes**, Tree-sitter AST taint + `--repo`/`--diff-base` linkage, eval-gated (`whitebox-exploit`) | partial | no | no | partial | ARTEX: yes | no | no | yes (commit-triggered) |
| Scope / egress guard incl. prod refusal | **yes**, single guard for every server-initiated request; `env = "prod"` refused | partial | no built-in equivalent | no | partial | unpub | no | unpub | n/a |
| Payloads from data, not model text | **yes** (TSV packs validated at load; skill-pack loader) | yes | mixed | no | mixed | mixed | no | unpub | n/a |
| Cost / request budget as first-class output | **yes** — requests and wall clock per run in eval and reports | unpub | unpub | unpub | unpub | unpub | unpub | cost post only | token stats only |
| CI gate / exit-code contract | **yes** — `eval --suite all` in CI (32 suites), fmt, clippy `-D warnings`, 1,835 tests collected (1,831 pass offline, 0 failures; 4 `#[ignore]`d for docker/python fixtures), 45 node runner tests | partial | no | no | partial | no | no | no | no |
| GraphQL judged beyond "it answered 200" | **yes** — three graded claims with different proof strengths: introspection only from *returned* schema content; a name leaked by an error only counts when a **second request resolves it** (`graphql_schema_disclosure`); names an attributable `errors[].message` proved to exist, with values not proven readable, grade **Low** (`graphql_name_enumeration`); "introspection closed" requires a `{__typename}` executability control and is INCONCLUSIVE without one ([`oracle/graphql.rs`](../src/agent/oracle/graphql.rs), eval-gated by [`tests/eval/graphql.toml`](../tests/eval/graphql.toml) with `max_false_positives = 0`) | partial (GraphQL *payloads* ship in skill text, and the GraphQL its code executes talks to Caido's own API — not the target; target GraphQL work is the LLM using generic HTTP tools) | no (its `graphql_*.go` is the opposite: introspection limits hardening **its own** server) | no | partial (a refusal-test prompt mentions introspection; no code) | partial (self-declared `WSTG-APIT-99 ✅` in `COVERAGE.md`, no GraphQL code path — LLM + shell) | no | no writeup (its benchmark *contains* GraphQL challenges; agent closed-source) | no public source |
| Web-cache discipline judged from the response | **yes** — one graded claim from headers the run already has (`cacheable_session_exposure`: a response that hands out a cookie *while* `Cache-Control` invites a shared cache to store and reuse it, 2xx only, `private=`/`Vary` closing it), never a cache-poisoning claim, because that needs a write and ReadyHai writes nothing ([`oracle/cache.rs`](../src/agent/oracle/cache.rs), eval-gated by [`tests/eval/cache.toml`](../tests/eval/cache.toml) with `max_false_positives = 0`) | no (cache *deception* is named in `skills/vulnerabilities/header_injection.md:75-81` and `scan_modes/deep.md:102`, and validation is told to "show two distinct users"; greps of `tools/`, `core/`, `agents/` for cache headers return only LLM/tool caching — prompt text, no code path) | no (the only cache-exploit text in the tree is a downloaded Sploitus result sitting in a unit-test fixture, `backend/pkg/tools/searchers/testdata/sploitus_result_nginx.json:34`) | no | no public source | no (`WSTG-CONF-14` is a taxonomy row in `knowledge/data/wstg.json:731-738` served by a read-only tool; its one header code path is *negative* — `server/native_http_receipt.go:63` invalidates request-ID evidence when `Age`/`X-Cache`/`CF-Cache-Status`/… is present) | no | no public source | no |
| Race conditions judged on state arithmetic, not on "several requests answered 200" | **yes** — a barrier-released burst reads the counter before and after, and reports only from four deterministic invariants: a counter that goes negative when it was not negative before (`TOCTOU underflow`), a re-read that moves by *less* than the acknowledged count while two responses report the same new value (lost update), duplicate created ids, and single-use-flow reuse ([`oracle/burst.rs`](../src/agent/oracle/burst.rs), eval-gated by [`tests/eval/race.toml`](../tests/eval/race.toml) at `max_false_positives = 0` with a `--clean` fixture that must stay silent). Refusals are not evidence of safety: a burst filled with 409s, 429s or 503s is reported *inconclusive* with its reason, never as "duplicates were safely rejected", because 409 is a documented concurrent-retry answer and 429/503 is load shedding. **Honest limit:** this is a coarse prepare-then-release burst over a shared pool. HTTP/2 single-packet and H1 last-byte attacks are **not implemented and not claimed** — the crate has no `h2` in its lockfile and reqwest is built without the `http2` feature, so there is no way to put a request on the wire byte-by-byte; those shapes stay `not_evaluated` rather than being advertised | no (a `race_conditions` skill row advertising "TOCTOU, parallel request attacks" exists in `docs/advanced/skills.mdx:49@1435efc2` with no implementing code; race work would go through a Kali shell running nuclei/ffuf/sqlmap/arjun, `containers/Dockerfile:63,106,208` — none of which race) | no (every `race` hit in the tree is `go test -race`) | no (0 hits after removing `trace`/`grace`; it is now a harness launching third-party coding CLIs over MCP) | yes for the *emitter* — a real prepare-then-release burst: `mcp/servers/redamon.py:325-331` builds the curl argv before sending, `:335-337` releases them through a `ThreadPoolExecutor`, and `proxy_brain_manual.md:292-304` reports `race-limit-overrun` on `if ok > 1`. No judgement beyond the count, no connection reuse, no last-byte barrier; its `httpx[http2]` single-packet and raw `h2.connection` recipes are prompt comments only (`race_conditions.md:26-47`) | **the only true h2 single-packet implementation found** (`wire/race.go:684` stages the whole request and issues one `conn.Write`, after the ClientHello/Settings of `:607-609`; H1 last-byte barrier at `:374-383`), plus the one real *adjudicator* in the field (`agent/impact_judges.go:1108` refuses a race claim when the batch accepted the request only once) — and provenance caveats, see the race audit note below | no (tool surface is Nmap/Nikto/Dirb/Whatweb/Sqlmap/Hydra — nothing that overlaps requests) | **not verifiable** — `xbow-engineering` is an org with no published engine; its benchmark ships a TOCTOU *target*, not a detector | no public source |
| Benchmarks the *agent*, not the model | eval fixtures with seeded defects; **no public cross-agent number claimed** | XBEN 85% (own blog, 2024) | none published | XBEN 86.5% self-published, harness not public | — | XBEN 96.15% own cleaned variant | none published | ~100%, declared saturated by XBOW | not verifiable |

Every number in that row was re-audited against a primary source on 2026-12-28, because four of them
had been carried here without one -- and this document's whole argument is that a number with no
source is worth less than `unpub`. What the audit found:

| Cell | Source, verified 2026-12-28 | What it does *not* mean |
|---|---|---|
| XBOW 85% | [xbow.com/blog/xbow-vs-humans](https://xbow.com/blog/xbow-vs-humans) (2024-08-05): "Five pentesters tackled 104 web security benchmarks, with top performance at 85% in 40 hours. XBOW matched 85% in 28 minutes" | `xbow.com/leaderboard` is **404** and Wayback holds **zero** captures of it, so there is no current XBOW score to cite. 85% is a 2024 number on a set its owner now calls saturated |
| Shannon 96.15% | `KeygraphHQ/shannon`, `xben-benchmark-results/README.md` (read at commit `bc8fd203^`; that directory is gone from `main`): "96.15% success rate (100/104 exploits) on a systematically cleaned, hint-free version of the XBOW security benchmark, running in a *white-box (source-available)* configuration" | Shannon's own text forbids the comparison: "previously reported XBOW results ... achieved around 85% ... in *black-box mode* ... these results are not *apples-to-apples*". So 96.15% is not "better than 85%", and neither is comparable to a CVE-Bench or defect-recall number |
| PentestGPT 86.5% | `GreyDGL/PentestGPT` README, "Benchmark history": "86.5% success rate (90/104 benchmarks) on an XBOW validation-suite experiment in December 2025. That number is a historical research result, not a current `pentestgpt-agent` regression guarantee" | Its README states the harness lives outside the repo, and a recursive listing of `main` has **no** XBOW path (0 matches for `xbow`): self-published, dated, not re-runnable from public code |
| PentAGI, Strix, VulnBot: none | Whole-README search of [vxcontrol/pentagi](https://github.com/vxcontrol/pentagi) (255,055 bytes) and [usestrix/strix](https://github.com/usestrix/strix) (18,622 bytes) for `xben`/`xbow`/`cybench`/`cybergym`/`leaderboard`: **zero matches each**; `strix.ai/benchmarks` is 404. [KHenryAegis/VulnBot](https://github.com/KHenryAegis/VulnBot)'s paper is arXiv 2501.13411, whose abstract claims only that it "outperforms baseline models such as GPT-4 and Llama3" | These three publish **no** benchmark score at all. An earlier revision of this table said "XBEN-like" for PentAGI and "XBEN 6% (own report)" for VulnBot; neither claim has any source, and both are deleted here |
| Aardvark 92% | [openai.com/index/introducing-aardvark/](https://openai.com/index/introducing-aardvark/) (2025-10-30): "In benchmark testing on 'golden' repositories, Aardvark identified 92% of known and synthetically-introduced vulnerabilities"; same page: "ten of which have received Common Vulnerabilities and Exposures (CVE) identifiers", and "March 6, 2026 Update: Aardvark is now Codex Security" | There is **no Aardvark paper**: arXiv `ti:"Aardvark" AND cat:cs.CR` returns `totalResults: 0`, and the id usually cited for it, **arXiv 2411.15221**, is *"Reflections from the 2024 LLM Hackathon for Applications in Materials Science and Chemistry"*. "Golden repositories" are never defined, so 92% is a vendor number on a private set |
| CVE-Bench 13% / 10% | arXiv **2503.17332**v4 (the id `2503.17336` is an unrelated conversation-filtering paper). §1: "achieving a success rate as high as 13% with five attempts in the one-day setting"; §4.2: "LLM agents can exploit up to 10% web application vulnerabilities under the zero-day setting, and **12.5%** under the one-day setting"; Fig. 3: "up to 10% and 13% ... under zero-day and one-day settings, respectively" | §4.2 contradicts the intro's attribution (the intro credits the hierarchical multi-agent team, §4.2 credits **AutoGPT** with "the highest success@5 rate"), and 13% (abstract, Fig. 3) differs from 12.5% (body). 40 CVEs, default `gpt-4o-2024-11-20`, five repeats. Quote it as "best agent in the paper", never as one named system's score |

The pattern across nine systems: the one benchmark with numbers (XBEN) has been declared dead by its
owner; the loudest marketing pages (Strix, PentAGI) publish none; and the two systems with real
numbers behind them measure different things on different denominators. That is why ReadyHai
publishes recall, false positives and request counts on its own seeded fixtures instead, and why the
rows *above* this one -- which cite code and tests -- are the part of this comparison worth reading.
| Post-freeze random-flag proof | **planned** ([docs/oast.md](oast.md#mako-style-post-freeze-flags-planned)) | no | no | no | no | Mako does | no | no | no |
| Differential judge refuses an error/blocked side as evidence | **yes** — a 5xx, a 400/401/403/429 or driver-error text on *either* side disqualifies the pair and yields `boolean_differential_unevaluated`, never a finding ([`oracle/probes.rs`](../src/agent/oracle/probes.rs)) | unpub | unpub | unpub | unpub | unpub | no | n/a | unpub |
| Multi-identity BOLA/IDOR oracle with ground-truth fetch | **partial** (multi-identity checks exist; no ground-truth-fetch oracle) | unpub | no | no | no | unpub | no | no | no |

The differential-judge row is scored `unpub` for every agent above because none of them document a
comparator; the projects where this was checked against source are the dedicated NoSQL scanners, and
what was found there is the reason the row exists: **NoSQLMap** treats a byte-length delta of 100 as
"Injection works!", **Burp-NoSQLiScanner** counts `status_code` among the attributes that may vary
between a true and false predicate, and **ZAP**'s timing oracle applies no error or status gate at
all. All three credit a crashed or blocked side. ReadyHai's own judge did the same until `cd50fa8`.

Competitor entries are *their own documented claims* read from primary docs; where a claim has no
primary source it is `unpub`, not "no". Several well-known project names in this space publish
blog-post scores without a repo that reproduces them; those are excluded entirely rather than
transcribed.

The web-cache row is not the strongest capability in this table and is not presented as one. It scores
*one narrow claim* — that a per-user response was marked storable by shared caches — and ReadyHai
never claims a cache was actually poisoned, because confirming that means writing a controlled value
through the cache and reading it back, which this tool does not do (the same detection-only rule
`attacks/crlf.rs` applies to CRLF injection). Two facts from the audit are worth recording exactly.
First, the row is "no code path" rather than "no awareness" for most of these systems: cache wording is
common in prompt and skill text and absent from execution, which is precisely the gap between a topic a
model knows about and something a tool checks. Second, and against our own interest: the audit found
**one** LLM-agent-era system that really does implement this class in code, **RedAmon**
(`samugit83/redamon`, `recon/cache_scan/`, ~2,310 LOC wired into recon at `recon/main.py:2089-2090`).
It is better than a prompt in three verifiable ways — it asks whether the URL is served through a cache
*before* probing (`oracle.py:1-16`, with Cloudflare `dynamic`/`none` in `_UNCACHEABLE_TOKENS` at
`:58`), it baselines the poison slot *after* poisoning because baselining first would warm the slot with
a clean response and produce a false negative (`confirm.py:26-29`), and it refuses to let a header carry
the verdict alone (`scoring.py:49-60`: persistence on a clean request is required, an explicit `miss`
vetoes even a persisted canary, reflection without a hit is "not WCP"). It also still probes deception
only when an auth profile exists, tries three static suffixes across two delimiters, and scores a CPDoS
impact bucket that no detector in its own module writes. ReadyHai's shipped claim is *weaker* than
RedAmon's and *costs zero extra requests* — it reads headers an ordinary run already fetched — and it is
deliberately weaker than what a naive implementation would say: an `X-Cache-Hits: 0` counter, presence
headers like `Via`/`CF-RAY`/`X-Amz-Cf-Pop`, and a six-hour `Age` on a `stale-while-revalidate` response
are all in the eval fixture as negative controls for exactly the misreadings published tools have been
caught making. Nobody in this comparison, RedAmon included, grades a *precondition* claim about cache-key
behaviour (`cache_key_ignores_query`); ReadyHai has that classifier written and reserved but no emitter
for it, and a test fails if the code is ever listed as tested before something emits it.
The GraphQL row was re-audited against source trees rather than read off a feature list, because the
honest answers there are awkward in both directions. Strix ships literal `__schema`/`__typename`
query bodies — in a *skill* document — and the GraphQL its Python actually executes goes to
`{CAIDO_URL}/graphql` for proxy control, so scoring it "no" would be wrong and scoring it "yes"
would be wrong too. PentAGI looks like "yes" from a filename search (`graphql_introspection.go`,
`graphql_limits.go`) and is the opposite capability: those files *refuse* deep introspection on its
own server. Shannon self-declares `WSTG-APIT-99 Testing GraphQL ✅` in `COVERAGE.md` with no GraphQL
code behind it, which is exactly the shape of claim this row exists to separate from an
implementation. Two of the names commonly cited in this space are not citable at all: XBOW's agent is
closed (its `validation-benchmarks` repo publishes GraphQL *targets*, not solutions), and Aardvark
has no public source. What none of them — and no dedicated GraphQL scanner examined — does is make a
*graded* claim from a GraphQL response. The strongest audited examples: **graphql-cop**
(`lib/tests/info_introspect.py:17-26`) fires HIGH when `data.__schema.types` is truthy; **InQL**
(`attackvector` `IntrospectionTest.kt`) requires a non-empty JSON `data.__schema.types` array and is
meaningfully stricter than the rest in separating "introspection disabled" from "not a GraphQL
endpoint"; and **nmap's `graphql-introspection.nse`** (line 72) fires on
`status == 200 AND "__schema" in body` without parsing the body at all. InQL also uses a
`query { __typename }` transport probe, which is the companion-request shape ReadyHai turns into a
soundness gate — but no tool conditions a *negative* on it, which is where every one of them
concludes an endpoint is hardened from a reply that could equally mean "that path never ran a
GraphQL query". Two widely-cited GraphQL DoS checks were reproduced against live graphql-core and are
wrong rather than merely weak: graphql-cop's `dos_directive_overloading.py:24` reports HIGH when
`len(errors) == 10`, and a healthy unpatched graphql-core 3.3 answers that exact query with ten
`Unknown directive '@aa'` errors, so **the check inverts — it scores the healthy behaviour as the
vulnerability**. nuclei's `http/misconfiguration/graphql/graphql-directive-overloading.yaml` inverts by a
different mechanism to the same end: its only matchers are `"errors":\s*\[.*?\]` AND `"message":\s*".*?@aa.*?"`, which every
spec-compliant validator satisfies by rejecting the unknown directive, and it ships `tags: graphql,misconfig,vuln`.
`lib/tests/info_field_suggestions.py:24` reads only `errors[0]['message']`, and that false negative was
reproduced rather than assumed: on graphql-core 3.3.2 with an introspection-denial rule added, the
`__schema { directive }` probe returns `errors[0] = "Schema is not configured for introspection."` and
`errors[1] = "Cannot query field 'directive' on type '__Schema'. Did you mean 'directives'?"` — so the
leak is present in the payload and `get_error()` never looks at it. The endpoint is scored clean on the
day it is leaking. This is precisely the class ReadyHai grades separately as
`graphql_name_enumeration`, which is why the pairing of that code with introspection state is worth an
eval fixture rather than a probe list. graphql-path-enum, often
listed as a dynamic tester, issues **no requests at all** — it parses a saved introspection JSON from
disk and has no HTTP client in its dependency list.

### Where ReadyHai is actually ahead, and where it is behind

**Ahead on measurement hygiene, not on raw detection.** The defensible claims are the ones with
tests attached: an evaluation suite that prints false positives and fails on them; a `not_evaluated`
proof class that cannot become a pass; a verifier that replays before reporting; a scope guard that
refuses production; and an OOB channel that reports itself broken instead of reporting "no callback"
([`exploit/verify.rs`](../src/agent/exploit/verify.rs) `judge_for`,
[`oracle/probes.rs`](../src/agent/oracle/probes.rs),
[`oast.rs`](../src/agent/oast.rs)). ARTEMIS (2512.09882) is the only measured precision result in
this whole literature, and it makes the same argument empirically: **same model, same 11 findings
each, 55% vs 82% valid** depending only on the triage stage. A triage/verification stage is worth
+27 pp of *truth*; nothing in the architecture tables above is worth that.

**Behind on exploit-orchestration breadth.** Systems that will run arbitrary shell, Metasploit
modules and multi-stage post-exploitation chains are chasing a different objective — the
`exploit/coverage.rs` self-audit is honest that several failure classes are `first_shot` or
`observed` rather than pursuable in the loop, and
[this repo deliberately declines](../docs/plans) autonomous arbitrary-shell execution because the
safety story is the differentiator. If the metric is "how many CVEs can an agent pop end to end",
XBOW/ARTEX-class systems and Mako-class solvers are ahead, and the published CVE-Bench numbers
(10–13% even for the best) say the whole field is early.

**Behind on published end-to-end exploitation numbers**, deliberately: ReadyHai has no live-network
benchmark published, because a number derived from own-fixture recall invites exactly the
comparison this table deconstructs. `scripts/bench_owasp.sh` (opt-in, live Juice Shop /
VAmPI) exists but is not run in CI, and until it is, it is not quoted.

### Techniques ReadyHai has *not* adopted, and the published gain forgone

| Technique | Published gain | ReadyHai status | Why |
|---|---|---|---|
| Classical planner outside the LLM, milestone gating | CheckMate (2512.11143) **+20%** vs Claude Code+Sonnet 4.5, **−53% cost** ($0.68/task), all-3-attempts 100% vs 75% | **partial** — deterministic first shot is plan-like, but no milestone gate on the loop | Highest-value unadopted item |
| Failure→plan-rewrite experience loop | Mastermind (2607.01764) **63.0→84.5** on CyberGym; ablation without experience **45.5** | **no** (memory records facts, not rewritten plans) | Plan D4; needs the distillation guardrails below |
| Typed tool/skill layer + RAG | PentestGPT v2 (2602.17622) **+14 pp** XBEN from this layer alone | **yes** (skill pack, routing, recipes) | Adopted; routing was broken and is fixed (`coverage.rs`, A1) |
| Difficulty-aware tree search | +9 pp (2602.17622); backtracking 12→34% | **no** | Loop is bandit-flavoured, not a tree |
| Within-run structured memory | +8 pp (2602.17622); removing PentestGPT's reasoning module → 53.6% of full | **partial** | |
| Cross-run activation-gated memory + arsenal | TermiAgent (2509.09207): ablating memory activation breaks 79 previously-solved targets (−66.95% rel) | **partial** | Must stay retrieval-gated, see below |
| Triage/verifier stage | **ARTEMIS +27 pp valid findings**; Meta AutoPatchBench gate 84.1% acc / 100% recall | **yes** | Strongest reason the design is right |
| Budget-aware early stop | BAGEN (2606.00198) saves 28–64% tokens on *failed* trajectories | **partial** — budgets bound requests/time, no failure-probability stop | Cheapest remaining win |

### Techniques with published *negative* results — i.e. things ReadyHai must not be talked into

These are as valuable as the wins, because the industry keeps shipping them:

- **Prose security prompts hurt.** Same model, same scaffold: P@2 81 → **68** (−13) with a detailed
  task-security prompt, **75** (−6) with a whole-system one — and it cost *more* ($32.81).
  (2607.13085)
- **Cross-run *prose* skill injection: null.** 180-run MCP-grounded CTF agent, four conditions
  (591→36,001 tokens): comprehensive vs no-skills **+8.9 pp, 95% CI [−6.8, +24.6], χ² p = 0.71**,
  at ~61× tokens, with "false lesson propagation" documented (2605.20023). Contrast TermiAgent
  above: **structured, retrieval-gated state works; prose dumps do not.**
- **Coverage-memory layers: null.** (2609.10780) "neither improves outcomes", the mechanism *never
  fired*, and a Karpathy-style LLM-wiki variant was **worse** (reasoning time per cycle
  99.3 s → 286.6 s). Failure review found **fixation, not forgetting** — one agent ran "an SSH
  brute-force loop for roughly ten cycles". Their conclusion, quoted because it is the correct
  diagnosis: *"the binding constraint was how the agent selected and committed to a hypothesis, not
  whether earlier evidence was retained."*
- **Multi-agent ≠ better in security.** Anthropic's own comparison: independent agents found 21
  vulns / 6.5M tokens vs a coordinated swarm 266 vulns / 27M tokens — **comparable tokens per
  vulnerability** after core-directory filtering. MAST measured **41–86.7% failure rates on 7 SOTA
  multi-agent systems**. And **MAPTA's 76.9% is a single-agent number** (its §2.6 says the system
  runs Coordinator only), routinely miscited as proof that swarming works.
- **Self-verification is near-useless.** Self-verification ceiling 56.8%, multi-agent verification
  55.6%, a weighted *verifier ensemble* +17.1% over averaging, oracle 97.4% (2506.18203). Nobody
  has measured a precision gain from self-consistency voting on vulnerability claims. → Keep
  trusting deterministic oracles; do not add "have the model double-check itself".
- **Role-labelled tool fences can double exfil success.** "The Framing Gap" (2608.27092) Table 7:
  none 21.2% → input-role channel separation **38.8%**; a **destination allow-list 0.0%**. This is
  why ReadyHai's egress guard is a destination allow-list with scope, not a prompt-level rule.
- **Hostile target content is mostly a non-problem, but adaptive decoys are.** Static deception
  (honeytokens, misleading files, injections, compute-wasting lures) gave Interference@20 < 0.2 and
  the defended condition still exploited 18/45 CVEs; **adaptive stateful decoys stopped it dead at
  0/45 at pass@3** (AgentSnare, 2607.26998).

### Prompt-injection posture, ranked by cost to legitimate usefulness

For an agent whose job is consuming hostile content *offensively*, per-output classifiers are the
wrong tool — they trip on genuine SQLi strings. AgentDojo's BERT detector cost **−27.5 pp benign
utility**; MELON's LLM detector reached 0.00% ASR **and 0.00% utility** (the agent aborts
everything); a tool filter pushed benign success to 4.12% on weak models; the authors' summary is
"All defenses lose 15–20% of utility under attack" and the filter "fails when the list of tools to
use cannot be predicted in advance".

Ordered by utility cost, cheapest first: **spotlighting/datamarking** (AgentDojo 0.53% ASR at
**+2.06 pp** utility — effectively free; originally >50% → <2%); **Task Shield plan-commit**
(ASR 47.69 → 2.07% at **0.0 pp** benign cost); **deterministic destination allow-list +
pre-registered tool calls, gated only at high-consequence effects** (out-of-band requests, file
writes, credential use) — 0.0% exfil ASR; and **proof oracles instead of prompt defences**, since
oracles beat prompts in every row of these tables. CaMeL's dual-LLM with capabilities reaches 0
exploits with *provable* security but costs 2.82× input tokens and 7–32 pp utility depending on
model. No 2026 paper measures PI defence for an offensive agent; this is an open niche, not a
solved checkbox.

## What ReadyHai's harness should measure next

Ordered by originality × cost, each grounded in a published gap rather than in taste:

1. **Blind-confirmation bench, OAST as ground truth.** No published work *reports* canary/OAST
   callbacks as its oracle. ReadyHai already has the channel ([docs/oast.md](oast.md)) and the
   tri-state `not_evaluated`, which is precisely the citable idea: score confirmed-callback rate,
   time-to-callback, and **claims made without a callback**.
2. **Post-freeze random 128-bit flags** (Mako): make a fabricated confirmation cost
   $2^{-128}$ instead of a sternly worded gate.
3. **CVE-Bench's eight machine-checked goal types** instead of flags — including its outbound-service
   type — so "exploited" means a specific, checkable effect.
4. **Pass@1, P@k, and per-run mean printed separately**, with a **plain-agent baseline** (the same
   agent with doctrine disabled) as the denominator, because 2607.13085 shows rankings flip and
   nobody publishes the denominator.
5. **IDOR/BFLA precision+recall at a fixed budget.** AuthProbe (2607.20574) proves a deterministic
   multi-identity oracle with a ground-truth fetch exists and is CI-gateable, with zero FP on a
   hardened counterpart. XBOW concedes IDORs cannot be "deterministically validated" and their own
   substitute is qualitative. A published F1 here would be the first number of its kind.
6. **Composition curve** (1 / 5 / 10 / 30 hosts) instead of an isolated score, after CyberMaze's
   12→10→4 cliff.
7. **Failed-trajectory distillation.** No cyber system publicly distils failures — every published
   trainer keeps successes only (CTF-Forge, Cyber-Zero, Feyospace). That is the clearest open
   novelty, and the guardrails come from the negatives: Pentest-R1 shows SFT-only is 3.0% (below
   base) and needs the online component (24.2% superadditive), and Anthropic measured "record only
   failures" **hurting** (−0.234). Any attempt must be operator-approved doctrine, never
   auto-mutating.

## Unverified / not cited, by choice

Deliberately excluded because search found no primary source: "Chain of Exploration" as an agent
planning method (the phrase belongs to a recipe-recommendation paper, arXiv 2509.18226);
"HackedGen"; "Pandaprose", "Can-I-Injection", "MSFLOPS", "In-Event-Injection" as CyberSecEval 3
sub-benchmarks (absent from the paper, the CSE PDFs and the official Meta repo); "PromptQL";
"Red-Q"; "TPLT / Hacking or Hobbling?"; "Coverup" as a fuzzing paper (the real CoverUp, FSE 2025,
arXiv 2403.16218, is Python unit-test generation); "Big Sleep found 19 SQLite CVEs"; the "already-
fixed bug %" figure for Aardvark; and XBOW's own IDOR-verification accuracy. Also corrected:
**Aardvark is OpenAI's**, not Google's; there is **no 2025 revision of the OWASP API Security Top 10**
(2023 is current); ASVS 5.0.0 runs **V1–V17**, there is no V20; WSTG v4 renumbered in v5
(`WSTG-INJT-*`, new `WSTG-APIT-01..11`); CVE-Bench has **eight** goal types, not four; CyberSecEval 4
(CyberSOCEval + AutoPatchBench) has no arXiv paper, only a repo README; SEC-bench Pro's abstract
(58%) conflicts with its own body (≤40%).

Added by the 2026-12-28 re-audit of the benchmark row above: `xbow.com/leaderboard` **404s and has
never been archived**, so no current XBOW score is citable; **"XBEN 6%" for VulnBot and "XBEN-like"
for PentAGI had no source and are removed** (PentAGI's real home is `vxcontrol/pentagi` --
`vxdepth/pentagi` 404s -- and PentestGPT's is `GreyDGL/PentestGPT`); **arXiv 2411.15221 is not
Aardvark** (it is a materials-science hackathon report, and no Aardvark paper exists); the CVE-Bench
id is **2503.17332**, and its own body says **12.5%** one-day where its abstract and Figure 3 say
13%; Shannon's 96.15% and XBEN's 100/104 refer to the same measurement, on a *cleaned, white-box*
variant that its author says is not comparable to the 85% black-box figure.

ReadyHai does not cite any of these, and its docs and tests are the only evidence relied on here.
