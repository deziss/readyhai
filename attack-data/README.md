# Attack data packs

Payload **data**, not prose. Each `*.tsv` is embedded into the binary by `build.rs` (the same
mechanism as `agent-skills/`) so a released `readyhai` carries its probes and runs identically on a
machine without this source tree. Override the directory at runtime with `READYHAI_ATTACK_DATA_DIR`.

A pack never sends anything. `attacks::packs` turns validated rows into `PlannedCase`s, and every
case goes through the same scope guard, rate limit, risk gate and dry-run refusal as a hand-written
probe. Adding a row here cannot widen what ReadyHai is allowed to do; the `risk` column can only
*lower* what a case is allowed to attempt.

## Format

Tab-separated, one row per payload, `#` starts a comment line, first line is the header and must
match `id, applies, depth, risk, payload, oracle, oracle_arg, why` exactly — same names, same order.
Reordering is refused too, because every row below is read by position: a header the loader accepts
while the rows are still in the old order would silently swap `payload` and `oracle`, which is a
malformed probe carrying a plausible-looking description. Missing columns and unknown enum values are
**rejected at load**, not ignored:
a row that silently fails to parse is a probe that silently never runs, which is the failure this
whole campaign is about.

| column | meaning |
|---|---|
| `id` | stable per-pack identifier; appears in the case title, so renaming one is a visible change |
| `applies` | which `ParamKind` the parameter classifier must pick for the row to fire |
| `depth` | `standard` runs on every profile that plans injections; `deep` only on `--depth deep` |
| `risk` | `critical`/`high`/`medium`/`low`; feeds the existing risk gate |
| `payload` | the literal value placed in the parameter. `{{OAST_URL}}` is substituted with this run's callback URL |
| `oracle` | how a hit is *decided* — the entry's whole reason to exist (below) |
| `oracle_arg` | argument for that oracle; empty when the oracle needs none |
| `why` | what the payload actually gets past. A row without a mechanism is a guess, and `pack_rows_state_a_mechanism` says so |

## `oracle` values — no row may say `none` without a reason

A probe with no oracle is not free: it can only ever produce a class-evidence signal, never a
proof. Rows therefore bind explicitly to one of:

- `judge` — decided by `oracle::judge` from the response (an error/leak/traversal-content
  signature). Honest, but only *class evidence*.
- `ssti_eval <expected>` — the body must contain `<expected>`; arithmetic evaluation, proven.
- `time_delay <ms>` — latency must reach `<ms>` **and** beat the paired baseline by 3/4 of it. The
  baseline is always a well-formed benign value, so the only difference is the payload.
- `bool_diff_false <false-payload>` — true/false pair. Both halves carry `{sample}` and are checked to
  be the **same length**: a length difference is a confound no judge can separate from a real boolean
  effect. Load rejects a pair that differs.
- `oast_placeholder {{OAST_URL}}` — out-of-band callback via the collector selected in
  `docs/oast.md`. Without a reachable listener this is `not_evaluated`, never "no callback".

## What a row cannot say

`payload` is one line of a file, so it cannot contain a raw tab or newline; anything needing a raw
control byte must be percent-encoded, which means the *target* has to decode it for the probe to
mean anything. Rows that depend on that say so in `why` rather than claiming the byte was sent.

## What adding a row costs

A row is **added breadth**, and the planner treats it that way on purpose:

- Pack cases are tagged `source = "attack-data"` and `plan_order` sorts them *last*, below every
  shipped probe and every baseline case. So a row cannot buy a slot by deleting a case that already
  works; when a plan hits its case cap, pack rows are what the cap spends, and the run says how many
  in its `plan cap:` note.
- Exception: a pack row that reproduces an open finding, re-tests a remembered defect, belongs to an
  operation that failed or was flaky before, or tests a changed operation is no longer speculative,
  and it keeps the priority that evidence gives it. Provenance never outranks evidence.
- Pack rows are shared fairly across parameters: the injection planner interleaves targets
  round-robin, so a verbose parameter cannot starve the others. Before this, adding payloads to
  parameters that were already tested removed a *different* parameter from the test set entirely.

Adding a row is therefore cheap in coverage terms. Its request cost, though, depends entirely on
whether the plan already has room: measured across the ten benchmark suites the packs cost
**+16 requests (+1.1%)** with recall unchanged -- but the suite whose injection planner already sits
at its case ceiling moved by **+0**, meaning nearly every added row there was composed and then cut
before it could become a request. **On a cap-bound target most pack rows never run.** The breadth
ships; the budget decides, out loud.

Which budget, precisely, because the obvious advice is wrong twice over. The deep benchmark suite
runs at `--depth deep` and still gained nothing when the packs shipped, so raising the *profile* does
not unlock these payloads. Then `READYHAI_INJECTION_PROBES` was added, and the simple story failed too.

What is measured:

- The variable is real and load-bearing. On the deep fixture's own spec, `standard` plans 8 injection
  probes (3 from a pack); `deep` plans 28 (18 from a pack) and says so — `injection budget: … 4 (4 from
  the attack-data payload pack) were composed and dropped`. Set it to `120` and the plan carries 32
  injection probes, 22 from a pack, and the note disappears. Set it to `2` on the deep benchmark and
  measured requests fall 272 → 233 and recall 1.00 → **0.75**. The budget is not decoration.
- Raising it did **not** move the cap-bound benchmark suite: `120` changed nothing at all — 272 requests
  and 272 requests, identical case counts, identical wall time. So on that target the injection budget
  is *not* what truncated the added rows, and this repository has not established what did. Do not
  upgrade this README's earlier guess into a fact: it said the rows were cut by this ceiling, and the
  measurement says otherwise.

So read the variable as "send more injection probes per run", not as "the pack payloads I added will
reach this target". Whether a row reaches the wire depends on the parameters the target exposes and on
the plan-wide case cap (`MAX_CASES`, 100 at deep) that injection competes with every other class for.
The `injection budget:` note in a finished run's report is the only trustworthy answer for a given
target, because it reports that run's own arithmetic rather than this document's. (It lives in the
report: `--dry-run` prints a static preview without planning, and `eval` output carries check verdicts
only, so verify against a real run report.)

All of this is measured rather than assumed: the first version of this system let pack rows inherit
the injection class's priority and two benchmark suites went red the same day — one lost a blind
boolean SQLi the tool had always found.
`added_pack_payloads_are_the_first_thing_a_case_cap_costs` pins the rule (and was seen to fail before
the rule existed).

## Deliberately not here, and why

- **Command execution beyond a timing/OOB oracle**, anything destructive, `UNION` data extraction,
  stored/persistent payloads: those need an operator decision and a target that can take it, not a
  row in a file.
- **SQL `UNION` extraction and error-based exfiltration**: they *read data out*, which is a
  different permission level from proving a predicate changed. Not a pack's job.
- **NoSQL operator injection** (`{"$ne":null}`) and **CRLF / response splitting** were drafted here
  and **deleted**: the transport cannot deliver them honestly. `build_json_payload` inserts the
  value as a JSON *string*, so `{"$ne":null}` reaches Mongo as a string, not an operator object —
  the probe would run, find nothing, and read as "noSQL injection not present". CRLF needs a raw
  CR/LF in a header value, and the case transport rejects payloads containing control characters.
  Both need a dedicated sender with its own oracle; a pack row that cannot fire is worse than no
  row, because it converts "not tested" into "tested, clean".
