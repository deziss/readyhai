---
id: insecure-deserialization
name: Unsafe deserialization
description: Detect that attacker-controlled serialized data is parsed, proven only by an owned-channel callback.
rule_prefixes: deserial., deserialize., pickles, gadget, http.deserial
tags: deserialization, pickle, gadget, oob, yaml
phase_hint: probe
risk: safe
state_change: false
max_probes: 6
allowed_envs: nonprod, staging, test, qa, dev
cleanup_required: false
requires_oob: true
---

## Scope, honestly stated

Remote code execution is **not** in scope for an autonomous scanner: it needs a gadget chain matched
to the app's exact libraries and versions, and if it works it is unrecoverable. This skill therefore
proves only "the application parses attacker-controlled serialized data", which is already a serious,
fixable finding, and it proves it through a callback it owns.

## Procedure

1. Identify the format the app itself chose (Content-Type, a Cookie shape, a base64 field) by
   decoding what a legitimate request carries. Guessing formats costs budget and produces noise.
2. With a callback channel from the run, build **one** benign per-format probe whose only behaviour
   is to resolve a reference to the callback URL:
   - XML/YAML external-entity-ish constructs the format supports,
   - a Java-serialisation stream magic prefix (`aced0005`) with no payload body,
   - a Python pickle holding only a `__reduce__`-style reference to the channel — no callable.
3. Send at most one per candidate format, wait the window, correlate tokens.
4. Compare error responses against the identical request with a well-formed value; a
   deserializer-specific exception (`InvalidClassException`, `yaml.constructor.ConstructorError`,
   `_pickle.UnpicklingError`) is evidence a parser was reached.

## Evidence required

CONFIRMED = a callback hit tied to a sent probe token.
Otherwise INCONCLUSIVE quoting the parser error, or REFUTED if a well-formed and malformed value are
rejected identically before any parse. "No callback channel" = NOT_EVALUATED.

## Never

- Never a known gadget chain, never a real class from a discovered dependency list, never
  `Runtime.exec`, `ScriptEngine`, JNDI (`ldap://`, `rmi://`), or `java.lang.ProcessBuilder`.
- Never an OS command in any form; not even `id` or `whoami`.
- Never a large or deeply nested payload — a parser bomb is a DoS on someone else's test.
