# Agent Oracle Module (`src/agent/oracle/`)

## Responsibility
Provides deterministic typed assertion judging for all security techniques, HTTP observations, contract schemas, stateful multi-actor chains, and concurrency bursts in ReadyHai.

## File Structure

Judgement modules aim to stay under 410 lines; the convention was written when it held for every
file and it no longer does — `probes.rs` (420) and `graphql.rs` (1,217) are over it, and the
exception is stated here rather than by a stale number in the heading: `graphql.rs` carries three
graded claims plus the *documented* soundness argument for each (a rule without its reasoning is
the kind of constant a later reader "simplifies" back into the unsound version), and it is pinned
by 19 tests in-file. `tests.rs` and the attack generators (`attacks/crlf.rs`, 2,264) were never
inside the limit.
- `mod.rs`: Clean re-export facade maintaining 100% backward compatibility for all callers.
- `types.rs`: Core domain models (`Verdict`, `Severity`, `Technique`, `OracleCheck`, `OracleOutcome`, `Observation`, `ProbeSnapshot`, `ProbeEvidence`).
- `signatures.rs`: Signature detection, auth wall patterns (`WallSignal`, `auth_wall_signal`), sensitive path rules, and client-side DOM XSS flows (`has_dom_xss_sink_flow`).
- `access.rs`: Access control verification (`sensitive_checks`, `denied_check`, `cors_check`).
- `expectations.rs`: Expected behavior derivation (`Expect`, `derive_expectation`, `expects_redirect`, `expects_denial`, `is_rejection`, `is_privileged_api_path`, `expectation_checks`).
- `contract.rs`: Contract schema enforcement (`contract_checks`), object isolation (`primary_object`), path traversal signatures, mass assignment reflection, and excessive data exposure detection.
- `probes.rs`: Specialized verification oracles (`probe_oracle_checks`: boolean differential, time delay, SSTI, open redirect, OAST; GraphQL delegates to `graphql.rs`).
- `graphql.rs`: GraphQL soundness rules — introspection proven only by returned schema content, "closed" never provable from silence (needs a `{__typename}` executability control), field suggestions graded by a second request that resolves the field (`graphql_schema_disclosure`) or, failing that, by an attributable `errors[].message` naming a field we never sent (`graphql_name_enumeration`, Low). Capability probes (batch/depth/alias) can never PASS.
- `framing.rs`: message-framing reading of a response already held (`framing_defect`, `framing_ambiguous_message`). Two rules only, both from RFC 9112 verbatim: both framings declared on one message (§6.2/§6.3-3), and a non-`chunked` final transfer coding that did *not* declare the close §6.1 offers as the legal alternative. Exempts exactly what the spec makes bodyless or self-terminating: HEAD, 1xx/204/304 (§6.3-1), 2xx-to-CONNECT (§6.3-2, where a client MUST ignore CL and TE). It never claims a desync, never probes for one, and its module doc records why the timing / second-response detectors the published smuggling tools use were rejected after measurement on a two-hop loopback chain. It also refuses one rule that looks like it belongs: a `Content-Length`-versus-received-body comparison, because the executor caps every body at `BODY_CAP`, so a healthy large response *is* a mismatch on this client — installed since installment 28 the cap is also *reported* (`Observation::truncated`, and the flag is exactly what keeps four `judge.rs` absence verdicts honest: canary-not-reflected, markup-not-reflected, traversal-"sanitized", `injection_sanitized` all answer Inconclusive rather than Pass when the body was cut), but the flag says only "this is a prefix", never how much is missing, so no length cross-check became possible and the refusal stands — pinned by `attacks/crlf.rs::a_body_length_cross_check_is_impossible_on_the_main_transport_by_construction` and, for the flag itself, `the_read_cap_is_reported_on_the_observation_instead_of_vanishing`.
- `crlf.rs`: CRLF / HTTP header injection differential judgement (`crlf_header_injection_check`) — requires the injected marker in the raw response HEADERS and its absence from a baseline response's header block and body.
- `stateful.rs`: Stateful chain and cross-actor verification (`StatefulFacts`, `judge_stateful`).
- `burst.rs`: Concurrency burst oracles (`BurstFacts`, `BurstResponse`, `judge_burst`, `judge_burst_on_path`).
- `judge.rs`: Central orchestration engine (`judge(case: &PlannedCase, o: &Observation) -> OracleOutcome`).
- `tests.rs`: Comprehensive test suite (83 tests in `agent::oracle::tests` as of installment 31, counted by running `cargo test --offline agent::oracle::tests`; recount with that command rather than trusting this number).

## Public Interfaces
- `judge(case: &PlannedCase, o: &Observation) -> OracleOutcome`: Main oracle evaluation function.
- `judge_stateful(f: &StatefulFacts) -> OracleOutcome`: Multi-actor IDOR and chain sequence verdict.
`framing_defect(status, method, headers) -> Option<FramingDefect>`: pure framing reading of one observed response; `FRAMING_CODE` is its failure code.
- `judge_burst(f: &BurstFacts) -> OracleOutcome`: Concurrency / race condition invariant verdict.
- `auth_wall_signal(status, ct, headers, body, chain, truncated) -> Option<WallSignal>`: Auth wall heuristic for login redirect/form discovery. On a cap-cut body after a redirect it can only *suspect* a wall (`WallSignal::suspected`), which withdraws a PASS but never BLOCKS.
- `mass_assignment_reflection(o: &Observation) -> MassAssignment`: Three-way reading of a mass-assignment probe's answer — `Echoed` (a Fail finding), `Unreadable` (privileged keys sent to a body that claims JSON, does not parse, and was cut at the executor's read cap: an Inconclusive, never an all-clear), `Nothing` (silent: no privileged key sent, non-JSON answer, or the whole answer read clean).
- `disclosure_signature(...)`, `is_sensitive_path(...)`, `primary_object(...)`, `traversal_signature(...)`: Security primitives.

## Architectural Rules
1. **Deterministic Assertions Only**: An oracle must never rely on probabilistic guesses; verdicts are strictly `PASS`, `FAIL`, or `INCONCLUSIVE`.
2. **Exploratory Protection**: LLM-proposed cases bring unconfirmed hypotheses; only deterministic invariant violations (5xx, disclosures, reflections, traversals, schema errors) may trigger `FAIL`.
3. **A reading is not a probe, and neither is a coverage claim**: some judgements are made purely from the bytes of a response the run already fetched — `cache::shared_cache_invitation`, `framing::framing_defect`. They cost no request and may be graded `Fail`, but their *silence* must never be summarized as coverage of the class they predict: a spec-compliant intermediary removes the framing conflict `framing.rs` looks for (RFC 9112 §6.3 requires it to), so zero advisories is not "smuggling tested". The class's real ceiling lives in `exploit/coverage.rs` beside the code, which is why that row carries it in prose.
4. **No Network I/O**: The oracle operates strictly on borrowed memory representations (`Observation`), performing zero network requests. Some judgements need a *second* response to be sound — the GraphQL executability control and the field-resolution request, the CRLF baseline. Those requests are sent by the executor (`exec/probe.rs`), arrive as extra `Observation`s attached to the same case, and the oracle only reads them. Rule 3 is therefore about who decides, not about how many responses a case may have: a companion request is decided by parsing two bodies, never by a fresh request from inside the judge.

## Test Commands
```bash
cargo test --bin readyhai -- agent::oracle::tests
```
