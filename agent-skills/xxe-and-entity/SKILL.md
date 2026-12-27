---
id: xxe-and-entity
name: XML and entity handling
description: Prove an XML/entity parse resolves attacker-controlled constructs, without reading the target's files.
rule_prefixes: xxe, xml., http.xxe
tags: xxe, xml, entity, entity-expansion, billion-laughs
phase_hint: probe
risk: safe
state_change: false
max_probes: 6
allowed_envs: nonprod, staging, test, qa, dev
cleanup_required: false
requires_oob: false
---

## What this proves

The parser resolved something the requester defined. Like injection, this is proven by behaviour,
not by a file dump.

## Hypotheses and probes

1. **External entity fetches.** Declare one general entity as `SYSTEM` with the run's own callback URL
   and **reference it from the document** — a declaration alone is never expanded by a non-validating
   parser, and a reference to an undeclared entity is a parse error, not a probe. A hit is proof of
   resolution and of egress. This is the ONLY external resource this skill may reference.
   An `xmlns:`/`xmlns:foo=` URL is **not** such a reference and never will be: a namespace name is
   compared as a string and is not retrieved (W3C xml-names §3, §8), so a payload built from namespace
   declarations fires nothing while still reading as "tested, no callback". If a probe's negative and
   its never-run state look identical, the probe is not evidence.
2. **Internal entity resolution.** Define a local entity that expands to a unique marker
   (`READYHAIENT<token>`) and check the response for the marker: expansion happened server-side.
3. **Parser error signal.** Malformed/undeclared-entity input yielding a parser-specific error string
   (`XMLExternalEntity`, `undeclared entity`, `EntityExpansionLimit`) — evidence of a live parser,
   weaker than a hit.

≤6 requests total. Compare every response to the same request with no entity construct.

## Evidence required

CONFIRMED = a callback hit for the token, **or** the unique marker appearing in the response body
where it cannot have come from the request echo (check the request body did not contain the expanded
marker itself). Parser-error-only is INCONCLUSIVE with the error quoted.

## Never

- **Never a billion-laughs / entity-expansion bomb.** It is a self-DoS, it takes the shared target
  down for everyone, and expansion limits make it a coin flip, so it is not proof either.
- Never a `file://` entity (`/etc/passwd`, `web.xml`). Never any `SYSTEM` path at all. Use the
  callback, or a local-marker entity, or don't claim it.
- Never more than one XML payload per case.
