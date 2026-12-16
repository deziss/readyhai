# Agent prompts: compiling-in and operator overrides

The station prompt templates used by the agent's LLM calls live here as Rust `build_*`
functions. They are compiled into the binary, which is what makes a build reproducible —
and, until now, what made every wording change require a rebuild.

An operator can now override any **station system prompt** from disk and have a **running
`readyhai serve` pick it up on the next agent turn**. No restart, no rebuild.

## Where the files go

```
<prompts-dir>/<id>.md
```

`<prompts-dir>` is

1. `$READYHAI_PROMPTS_DIR`, if set and non-blank, else
2. `<data-dir>/prompts` — the same data directory `readyhai` already uses for
   `toolbox/`, `plugins/`, `llm-cache/` and `settings.toml`
   (`$READYHAI_DATA`, else `$XDG_DATA_HOME/readyhai`, else `~/.local/share/readyhai`).

No `settings.toml` key is involved, so there is nothing to keep in sync; the directory is
whatever `crate::engine::data_dir()` resolves to.

## Overridable ids

Only these nine names resolve — the set is closed, and the file name is derived from the
id, never the other way round. An unknown name does not address a file.

| id                     | file                       | station                                    |
| ---------------------- | -------------------------- | ------------------------------------------ |
| `adaptive_mutator`     | `adaptive_mutator.md`      | OODA anomaly payload mutator (`react`)     |
| `dag_planner`          | `dag_planner.md`           | Attack DAG planner                         |
| `directives`           | `directives.md`            | Rules-of-engagement / directives engine    |
| `factory_attestation`  | `factory_attestation.md`   | Software-factory attestation recorder      |
| `readiness_gate`       | `readiness_gate.md`        | Production-readiness reviewer              |
| `recon_profiler`       | `recon_profiler.md`        | Target reconnaissance profiler             |
| `semantic_discovery`   | `semantic_discovery.md`    | Shadow-API / parameter discoverer          |
| `taint_juror`          | `taint_juror.md`           | Contextual taint-tracing juror             |
| `ui_ux_rater`          | `ui_ux_rater.md`           | Vision UI/UX rater                         |

**User prompts are deliberately not overridable.** They are assembled at call time from
target-derived facts and pass through `<target_untrusted_content>` fencing and credential
redaction; replacing one wholesale would bypass that boundary. If a user prompt needs
tuning, change the code and rebuild.

## How the override behaves

* Content is used verbatim except that **one trailing line break** is removed. Nothing
  else is trimmed, rewrapped, or templated. There is no variable substitution.
* The file is re-read **per resolution** (i.e. per agent turn): one `stat`, and the read is
  skipped only when the path's mtime *and* size are unchanged since the last read. So the
  edit is live on the next turn. In-place edits that preserve both mtime and size are the
  one blind spot; rewrite the file (most editors do), touch it, or restart.
* The file is **never** used when it is missing, not a regular file, unreadable, not
  valid UTF-8, contains a NUL byte, exceeds `MAX_PROMPT_OVERRIDE_BYTES` (256 KiB), or is
  empty/whitespace-only. In each case the compiled-in prompt is sent instead and a warning
  is recorded — an empty system prompt is never sent to a model.
* An override that drops the `<target_untrusted_content>` wording is still used (it is the
  operator's prompt), but a warning is recorded: the model is no longer told to treat
  fenced target output as inert data. Prompts are not a security control; the fencing in
  the user prompt is.

## Checking what a run actually sent

`crate::agent::prompts::provenance_snapshot()` returns, per id: `id`, `source`
(`"override"` / `"builtin"`), `path`, `sha256`, `sha256_short` (12 hex, the same width as
a run fingerprint), `bytes`, and `fencing_preamble`. `resolve_prompt_with_provenance()` is
the per-call variant. `override_warnings()` returns why any file was ignored, deduplicated.

Honesty chain, in one paragraph: the prompt id that resolves is fixed in code; the text is
either the compiled-in bytes or exactly the bytes of the file you wrote; the sha256 in the
provenance is of those bytes; and the LLM response cache key in `src/llm/budget.rs` already
hashes the system prompt, so changing a prompt automatically misses the cache instead of
silently replaying an answer generated from a different prompt.
