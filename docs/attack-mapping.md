# MITRE ATT&CK mapping

ReadyHai reports technique ids (`T1190`, `T1552.001`, …) alongside findings so a
finding answers "what could an attacker do with this?", not only "what is
misconfigured?".

## Design: two sources, one field

`Finding.attack` is a `Vec<String>` of validated technique ids. Two sources
fill it:

1. **Harvested** from third-party SARIF. Tools such as Trivy, Checkov and
   CodeQL tag their reporting configs with `attack.tNNNN` strings in
   `rules[].properties.tags`. The SARIF parser
   ([`src/tools/sarif_junit.rs`](../src/tools/sarif_junit.rs)) reads those
   tags, normalizes case (`attack.t1552.001` → `T1552.001`), validates shape
   and copies them to the matching `Finding`. Anything that is not a
   well-formed technique id is dropped; tags never become findings themselves.
   `security-severity` and other properties are left to whoever consumes them.
2. **Mapped** from ReadyHai's own rules, lazily, at report time.
   [`attack::attack_for(check, rule, category)`](../src/attack/mapping.rs)
   returns the certain techniques for a rule id. Findings are not mutated; the
   SARIF reporter computes `effective_attack = own ids, else mapped ids` and
   writes it to `results[].properties.attack` and
   `rules[].properties.tags` (lowercase `attack.tNNNN`, the convention other
   tools emit). `Finding.attack` wins over the mapping, so harvested data is
   always respected.

## The conservative policy

* Only rule families whose mapping is certain ship. Everything else returns
  "no techniques".
* **Absence of a mapping never means "not attacked" or "not important".** It
  means ReadyHai has no trustworthy mapping for that rule. Do not draw
  conclusions from empty `attack` fields.
* The tactic table ([`src/attack/tactics.rs`](../src/attack/tactics.rs)) is
  intentionally partial too and lists only techniques ReadyHai can actually
  emit whose Enterprise-matrix tactic we know. A tactic list may be longer
  than what the table shows, but never wrong.
* Validation is shape-only (`T` + 4 digits, optional `.DD`–`DDD`) via
  `crate::model::is_attack_technique`; unknown-but-well-formed ids from SARIF
  tags are kept — they came from the tool, and pruning them would hide data.

## Currently mapped ReadyHai rule families

| Rule id(s) | Check context | Technique | |
|---|---|---|---|
| `secrets.*` (all suffixes) | any (gitleaks parser) | T1552.001 | credential-access |
| any rule | `tool.gitleaks` | T1552.001 | credential-access |
| `readiness.k8s.plaintext_secret` | readiness.k8s | T1552.001 | credential-access |
| `readiness.repo.tracked_secret_file` | readiness.repo | T1552.001 | credential-access |
| `wireguard.private-key-committed` | wireguard | T1552.001 | credential-access |
| `readiness.k8s.privileged` | readiness.k8s | T1611 | privilege-escalation, defense-evasion |
| `readiness.compose.privileged` | readiness.compose | T1611 | privilege-escalation, defense-evasion |
| `readiness.compose.docker_sock` | readiness.compose | T1611 | privilege-escalation, defense-evasion |
| `security.taint.command_exec` | security.code_audit | T1059.004 | execution |

Deliberately **not** mapped: exploit-template ids (`http.*` are probe
templates, and their `verified_by` stamp lives on another finding's own rule),
web header/TLS/cookie rules, `qa.api.*` (rule behaviour depends on the
generated suite), `host.*`, `image.*`, supply-chain posture scores
(`scorecard.*`, `readiness.deps.*` — readiness gaps, not a single technique),
CI gaps, reliability/observability families.

## Extending the mapping

1. Add the rule → technique arm in `attack_for` and a test that pins it, using
   a real rule id you grepped from the checkers (rule ids are built as
   `{check}.{suffix}`; see `src/rules/*.rs`).
2. If the technique is not in `tactics.rs` and you are certain of its tactics,
   add it there; the test `every_mapped_id_is_shape_valid` fails otherwise.
3. Do not add a mapping you inferred from the rule *description* alone; map
   what an attacker *with that primitive* can do, not what the rule title
   sounds like.
