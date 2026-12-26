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
- `crlf.rs`: CRLF / HTTP header injection differential judgement (`crlf_header_injection_check`) — requires the injected marker in the raw response HEADERS and its absence from a baseline response's header block and body.
- `stateful.rs`: Stateful chain and cross-actor verification (`StatefulFacts`, `judge_stateful`).
- `burst.rs`: Concurrency burst oracles (`BurstFacts`, `BurstResponse`, `judge_burst`, `judge_burst_on_path`).
- `judge.rs`: Central orchestration engine (`judge(case: &PlannedCase, o: &Observation) -> OracleOutcome`).
- `tests.rs`: Comprehensive test suite (36 unit tests; `cargo test --offline agent::oracle::tests`).

## Public Interfaces
- `judge(case: &PlannedCase, o: &Observation) -> OracleOutcome`: Main oracle evaluation function.
- `judge_stateful(f: &StatefulFacts) -> OracleOutcome`: Multi-actor IDOR and chain sequence verdict.
- `judge_burst(f: &BurstFacts) -> OracleOutcome`: Concurrency / race condition invariant verdict.
- `auth_wall_signal(...) -> Option<WallSignal>`: Auth wall heuristic for login redirect/form discovery.
- `disclosure_signature(...)`, `is_sensitive_path(...)`, `primary_object(...)`, `traversal_signature(...)`: Security primitives.

## Architectural Rules
1. **Deterministic Assertions Only**: An oracle must never rely on probabilistic guesses; verdicts are strictly `PASS`, `FAIL`, or `INCONCLUSIVE`.
2. **Exploratory Protection**: LLM-proposed cases bring unconfirmed hypotheses; only deterministic invariant violations (5xx, disclosures, reflections, traversals, schema errors) may trigger `FAIL`.
3. **No Network I/O**: The oracle operates strictly on borrowed memory representations (`Observation`), performing zero network requests. Some judgements need a *second* response to be sound — the GraphQL executability control and the field-resolution request, the CRLF baseline. Those requests are sent by the executor (`exec/probe.rs`), arrive as extra `Observation`s attached to the same case, and the oracle only reads them. Rule 3 is therefore about who decides, not about how many responses a case may have: a companion request is decided by parsing two bodies, never by a fresh request from inside the judge.

## Test Commands
```bash
cargo test --bin readyhai -- agent::oracle::tests
```
