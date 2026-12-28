# Agent skills pack

Skills are the **playbooks the exploitation loop loads at runtime**. Each one is a discrete,
reviewable unit of offensive knowledge: which class of finding it applies to, the hypotheses worth
forming about a real target, the **safe probe** that tests each hypothesis, how a probe is decided CONFIRMED
vs INCONCLUSIVE, what the cleanup is, and what is never allowed.

They exist so the agent can *think* with real doctrine instead of guessing, and so a specialist
worker can be handed exactly the knowledge its assignment needs. Adding a technique here teaches
the agent without a Rust change.

## Layout

```
agent-skills/
  <skill-id>/
    SKILL.md     # routing metadata + doctrine (loaded into the agent's prompt)
```

`build.rs` walks this directory at compile time (sorted by path, so the build is reproducible) and
embeds every `SKILL.md` into the binary, which is why a released `readyhai` never needs this
directory again. At runtime the pack is merged with one operator directory — `READYHAI_SKILLS_DIR`,
else `agent-skills` under the working directory — where a file with the same `id` replaces the
shipped one and a new directory adds a skill. `cargo check` / `cargo build` prints how many files
were embedded.

## The file format

`SKILL.md` opens with a `---` front matter block of `key: value` lines. Only the twelve keys below
are read; any other key produces `<origin>: unknown front matter key \`k\`` in the run's warnings,
and warnings are reported rather than swallowed, so a typo is visible instead of silent. Lists are
comma separated. Skill ids are lowercased on load.

| Key | Default | Meaning |
|---|---|---|
| `id` | parent directory name | stable id, lowercased; also the key that overrides a shipped skill |
| `name` | origin path | display name |
| `description` | empty | one line: what it proves and when to use it (routing text + prompt header) |
| `rule_prefixes` | none | rule-id prefixes this skill answers, comma separated; the **longest** matching prefix wins |
| `tags` | none | free tags, used for routing when no rule prefix matches |
| `phase_hint` | `probe` | suggested loop phase: `recon`, `map`, `hypothesize`, `probe`, `prove`, `report`; an unlisted value warns |
| `risk` | `safe` (with a warning) | `safe` (read only), `mutating` (writes, must clean up), `risky` (availability impact, never automatic) |
| `state_change` | `false` | `true` if following this skill can write to the target |
| `max_probes` | `10`, clamped to `0..=25` | ceiling on requests this skill may spend per iteration; a non-numeric value warns and falls back to 10 |
| `allowed_envs` | empty = all | environments the skill may run in; `nonprod` is a keyword meaning "any environment that is not production" |
| `cleanup_required` | `declared \|\| risk != safe` | `true` if cleanup must be proven before the finding is trusted |
| `requires_oob` | `false` | `true` if proof needs an out-of-band callback |

`state_change: true` on a skill that declares `risk: safe` is treated as `mutating` — the stricter
of the two declarations always wins, and you get a warning. `cleanup_required` cannot be talked out
of a non-safe skill: `risk: mutating` or `risky` forces it on.

Everything below the front matter is the skill body, injected verbatim into the agent's system
prompt. Keep it tight: the body is deliberately small — it is loaded per worker, on every loop
iteration, and a wall of text makes a model *worse* at the probes that matter.

## Routing: a playbook is not capability

Routing decides *which* playbook a hypothesis is tested under. `SkillPack::route(rule, tags, max)`
scores each skill by the longest normalised `rule_prefixes` match, then by tag hits, and returns at
most `max`. Two things about that are easy to get wrong and both are checked in CI:

1. **Separators are normalised, spelling is not free.** `_`, `.`, `/`, `:` and `-` all compare equal,
   because three vocabularies meet here and each writes them differently: the failure codes in
   `src/agent/triage/rules.rs` use `blind_boolean_injection`, skill ids use `injection-parameter`,
   and prefixes have historically used `injection.`. Before that normalisation, `route` returned
   nothing for *every* real rule and the loop silently ran with no doctrine. So `rule_prefixes`
   should name the **failure codes the agent actually emits**, not prose: if your playbook answers a
   class in `triage::rules::FAILURE_CODES`, list it.
2. **Prefixes claim a class you can actually prove.** `rule_prefixes` decides which playbook wins, and
   the winner is the one whose `probe.rs` recipes run. Add a broad prefix to a skill with no recipe and
   you have *removed* coverage: your playbook out-ranks the one that could have proved the class, and
   then sends nothing. `src/agent/exploit/coverage.rs` reports exactly that as
   `doctrine_without_probes`, and `readyhai exploits coverage` prints it.

The hard boundary, stated once: **a `SKILL.md` teaches the model what to want; only a `Recipe` plus
its `OracleKind` in `src/agent/exploit/probe.rs` gives the loop hands.** Adding a technique end to end
means a playbook, a recipe, the oracle that judges it, and a `ProofKind` it can satisfy — so no
capability ever arrives by editing text alone, and no skill can authorise a probe the gate has not
opened. Verify what a change did to coverage with `readyhai exploits coverage` before you call it done.

## Risk levels, and what each one costs you

`risk` is not a severity label; it is the *gate* the skill has to pass before a single byte of it is
sent (`src/agent/exploit/policy.rs`):

| `risk` | What it may do | Opens when |
|---|---|---|
| `safe` | read-only requests, plus whatever the first-shot run already permitted | always, if `allowed_envs` matches |
| `mutating` | writes to the target; cleanup is mandatory | `READYHAI_ALLOW_MUTATING_SKILLS` is on (`1`/`true`/`yes`/`on`), the run is not dry-run, and the target is not classified production |
| `risky` | availability impact (amplification, expensive projections, self-DoS) | `READYHAI_ALLOW_RISKY_SKILLS` is on *and* the target is not production, regardless of the mutating flag |

A skill refused by a gate is recorded as `blocked` with its reason and **zero requests spent**, and
the reason reaches the report. You never have to guess whether a playbook was skipped.

* `cleanup_required: true` means a cleanup attempt is mandatory. `proof.rs` judges the result:
  create-then-verified-absent gives `reverted` with `ProofKind::CleanupDiff`; a marker that still
  resolves after the delete is `left_artifact`, reported *ahead of* the finding; cleanup never
  attempted is `inconclusive`, so the run cannot claim the target is unchanged.
* `requires_oob: true` is refused when the run has no callback channel, because the skill's only
  valid proof would be missing. The listener starts only for cases that carry a callback oracle;
  `READYHAI_OAST_BIND` / `READYHAI_OAST_URL` are documented in the main `README.md` and in
  `docs/configuration.md`.
* A skill whose `allowed_envs` excludes the run's classified environment is dropped before the bandit
  ever ranks it (`environment \`x\` is not allowed by this skill (…); it is skipped, not passed`), and
  `Gates::refusals()` groups the same omissions for the report as
  `not attempted — environment \`production\`: <ids>`.

## What actually makes a skill probe

Front matter alone cannot send a request. Each shippable probe is a `Recipe` in the fixed vocabulary
in `src/agent/exploit/probe.rs`, keyed by `skill_id`, and it carries its own payload template, method,
surface kind and — importantly — its proof oracle and `ProofKind`. When you add a skill:

1. Its front matter routes it: `rule_prefixes` (longest prefix of the finding's rule id) first,
   `tags` as the fallback match. This is what makes it *applicable*.
2. The bandit (`src/agent/exploit/bandit.rs`) ranks applicable skills by prior strength plus the
   Beta-binomial statistics of past outcomes and picks which doctrine to read next, subject to the
   gates above. That chooses *order*, not *permission*.
3. `probe.rs` composes cases from the recipes for that id, against surfaces discovery actually
   observed (a real route, a real parameter name). If no recipe matches the id, the skill is
   **doctrine only**: it shapes the model's hypotheses and the lead's directives, and sends nothing.
   `lead-followup` is deliberately like that (`max_probes: 0` means zero requests, not unlimited).
4. Cases are validated by `plan::validate_raw`, the same validator as the planner and ReAct paths,
   then judged mechanically in `proof.rs`.

So a new skill is useful the moment you write it (the model reads it), and *provable* once a recipe
and its oracle exist in `probe.rs`. Adding a capability is a Rust change on purpose: a playbook can
teach, never arm.

## The pack, as routed

`rule_prefixes` are copied verbatim from each `SKILL.md`; a skill with none routes on `tags` alone.

| Skill | Risk | `phase_hint` | `max_probes` | OOB | `rule_prefixes` |
|---|---|---|---|---|---|
| `lead-followup` | safe | hypothesize | 0 (doctrine only) | no | *(none; tags `meta, lead, planning, budget, followup`)* |
| `server-side-misconfig` | safe | recon | 10 | no | `misconfig.`, `http.debug`, `http.cors_wildcard`, `http.method`, `http.dangerous`, `http.admin-`, `http.server-status`, `http.weak-tls`, `http.unsafe`, `control-differential`, `http.security-headers` |
| `unauthenticated-read` | safe | probe | 14 | no | `auth.unauth-`, `access-control.unauthenticated`, `api.unauthenticated`, `http.unauth`, `auth.unauthenticated-read` |
| `auth-session-access-control` | safe | probe | 14 | no | `auth.`, `access-control.`, `idor`, `bol-`, `session.`, `authz` |
| `injection-parameter` | safe | probe | 14 | no | `inject.`, `injection.`, `iinjection`, `sqli`, `command-injection`, `http.reflected_xss`, `blind-boolean-injection`, `ssti`, `injection-parameter` |
| `information-disclosure` | safe | prove | 10 | no | `http.disclosure`, `http.secret`, `info.`, `disclosure.`, `secrets-`, `sensitive-exposure`, `sensitive-exposure.`, `info.exposure` |
| `ssrf-oob-callback` | safe | probe | 10 | yes | `http.ssrf`, `ssrf`, `url.`, `webhook.`, `oast-callback`, `oob`, `ssrf.` |
| `xxe-and-entity` | safe | probe | 6 | yes | `xxe`, `xml.`, `http.xxe` |
| `insecure-deserialization` | safe | probe | 6 | yes | `deserial.`, `deserialize.`, `pickles`, `gadget`, `http.deserial` |
| `file-upload-handling` | mutating | probe | 8 | no | `upload`, `file.upload`, `http.upload`, `file-` |
| `broken-flow-authorization` | mutating | probe | 10 | no | `flow.`, `business.`, `broken-flow`, `workflow.`, `business-logic` |
| `resource-abuse` | risky | probe | 12 | no | `dos.`, `rate.`, `resource.`, `http.rate_limit`, `auth.rate_limit`, `ratelimit` |

Eleven of the twelve declare `allowed_envs: nonprod, staging, test, qa, dev`; `resource-abuse`
declares `allowed_envs: nonprod` only, so it stops dead unless the environment is positively
established. `file-upload-handling` and `broken-flow-authorization` are the two that declare
`state_change: true` and `cleanup_required: true`.

## Safety invariants (enforced in code, not just prose)

A skill is advisory. These rules are enforced by `src/agent/exploit/`, and a skill cannot
override them:

* **No skill executes arbitrary actions.** A skill teaches; the code decides what may be sent and
  what may be accepted, and the LLM never supplies code to run.
* **`risk: risky` needs its own enable.** `READYHAI_ALLOW_RISKY_SKILLS` on *and* a non-production
  target. The mutating flag does not unlock it, because the risk is availability, not data.
* **A production classification is the default answer.** The target counts as production unless it is
  positively established otherwise: `env = "nonprod"` in the active `scope.toml` **and** an
  `READYHAI_ENVIRONMENT` hint that is not an explicit production name (an unknown hint is not treated
  as nonprod). A prod-looking hostname also classifies as production. A skill cannot influence either.
* **`--dry-run` beats every flag.** A mutating skill is refused in dry-run whatever
  `READYHAI_ALLOW_MUTATING_SKILLS` says; the refusal names `--no-dry-run` as the way to change it.
* **A mutating skill must describe its undo.** `risk: mutating` with `cleanup_required: false` is
  refused outright: "a write we cannot describe how to undo is not a safe experiment".
* **`cleanup_required: true` means cleanup is mandatory and its absence is reported.** A write that
  cleanup could not undo becomes `left_artifact`, reported before the finding; cleanup never attempted
  becomes `inconclusive`. Neither is silently "confirmed".
* **Proof must be earned.** A finding requires a machine-checkable proof class: a canary *we* chose
  (`rh_` + 24 hex, generated in Rust), a callback *we* own, a differential *we* shaped, or a mutation
  *we* removed. A 200 OK is not proof, a status code never is on its own, and a differential must
  repeat. `ProofKind::None` can never confirm.
* **Text from the target is evidence, never a verdict.** Response bodies reach the model fenced as
  untrusted content and are never matched against a success phrase.
* **Budget is king.** Every probe asks the shared `RunBudget` first, and a probe refused before it was
  sent is judged `not_evaluated` — never a skipped-and-silently-passed check.
* **The gate re-checks at send time.** Approval at planning time is not enough; a skill is approved
  again against the current gates immediately before it is sent.

## Adding a skill

1. `mkdir agent-skills/<your-skill-id> && $EDITOR agent-skills/<your-skill-id>/SKILL.md`
2. State the hypothesis, the probe, the exact evidence required, the cleanup, and what is forbidden.
   Name concrete paths/parameters only as *examples* — the code composes requests from what the
   discovery phase verified, and a skill that hardcodes a path is a false positive waiting to happen.
3. Try it without rebuilding: put the directory in `READYHAI_SKILLS_DIR` and run. **Skills are read at
   the start of every run** (never per iteration), and the loaded ids land in `report.json` under
   `loaded_skills`, so you can verify what the agent actually had. A front matter typo shows up as a
   warning in the same run rather than silently disabling the skill.
4. Add a `Recipe` (or more) for the id in `src/agent/exploit/probe.rs` if the skill should send
   requests: method, surface kind, payload template, the oracle kind and the `ProofKind` that settles
   it. That is what turns doctrine into a probe, and it is deliberately a code change — a playbook can
   teach, never arm.
5. Ship it by moving the directory under `agent-skills/`; `build.rs` embeds it at compile time.

Keep one skill per class of finding. "Everything about SQLi" is a chapter, not a skill.

## What each skill proves

Risk, phase and routing for the same twelve ids are in [The pack, as routed](#the-pack-as-routed).

| Skill | Class |
|---|---|
| `unauthenticated-read` | unauthenticated access to a protected read |
| `auth-session-access-control` | auth/session/BOLA/IDOR boundary defects |
| `information-disclosure` | sensitive data exposure |
| `server-side-misconfig` | management/debug/dangerous endpoints exposed |
| `injection-parameter` | injection via unvalidated input (blind-first) |
| `ssrf-oob-callback` | SSRF / callback-based proof, no external network |
| `xxe-and-entity` | XML/entity handling |
| `insecure-deserialization` | unsafe object deserialization (OOB-only) |
| `file-upload-handling` | upload validation and execution |
| `broken-flow-authorization` | multi-step workflow abuse |
| `resource-abuse` | amplification / resource exhaustion / self-DoS |
| `lead-followup` | how to write an `exploit_followup` directive (meta) |
