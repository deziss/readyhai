---
id: file-upload-handling
name: File upload handling
description: Prove uploaded content is stored/accepted beyond validation — mutating, so it runs only on nonprod with cleanup proven.
rule_prefixes: upload, file.upload, http.upload, file-
tags: upload, multipart, extension, mimetype, storage
phase_hint: probe
risk: mutating
state_change: true
max_probes: 8
allowed_envs: nonprod, staging, test, qa, dev
cleanup_required: true
requires_oob: false
---

## Why this one is different

It writes to the target. Everything here is conditional on: a nonprod environment, the operator
having enabled mutating skills, and a *reversible* object the run created itself. If any of those is
missing, the skill refuses and reports NOT_EVALUATED with the reason. Refusing is success.

## Procedure (strict, in order)

1. **Baseline**: fetch a benign control upload of the same shape and size from the fixture's own
   session. Record its response, its returned identifier, and a content fingerprint of it.
2. **Upload one marker file only**: a plain-text file whose *entire* body is a unique marker
   (`READYHAI-UPL-<token>`), with a deliberately suspicious-but-harmless extension
   (`.php`, `.jsp`, `.phtml`, `.svg`). The file contains no code. It can do nothing. A text marker is
   chosen precisely so a server-side include cannot hurt anything.
3. **Read back once** at the identifier the upload returned, and at the one predictable public path
   the API's own response implies. Never guess a directory tree.
4. **Diff against the baseline**: was the marker stored verbatim? Was the extension preserved? Was
   the `Content-Type` the server's choice or the client's claim? Was a benign extension rejected
   while the suspicious one was accepted (validation inversion)?
5. **Delete** using the API's own delete endpoint with the returned identifier, then **GET again**:
   the object must be gone. This is the proof of reversibility and part of the finding.

## Evidence required

CONFIRMED requires all of: the upload response identifier, the read-back body containing the exact
marker, the differential versus the baseline (or "the server trusted the client Content-Type"), and
**a successful delete confirmed by a follow-up GET that no longer serves it**.
If the delete fails or cannot be verified, the result is **manual-review** with the object's
location stated — never a silently reported "confirmed". An artifact left on a staging box is an
incident, not a finding.

## Never

- One uploaded file per run, per upload endpoint. Not eight, not "each extension".
- Never a polyglot, never a real script, never a webhook or URL callback inside the file.
- Never upload into another user's container/folder, and never overwrite an existing object: always
  a fresh unique key.
- Never an SVG containing script or an external reference; a marker-only SVG is inert by design.
