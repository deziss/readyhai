#!/usr/bin/env python3
"""
GraphQL evaluation fixture for ReadyHai.
Usage: python3 server.py <port> [log_file]

Three endpoints, each a GraphQL implementation configured the way real deployments are, so the three
GraphQL judgement levels are scored separately:

  1. POST /graphql                Introspection ENABLED, suggestions on. Correct result:
                                  `graphql_introspection` (live `__schema.types`) plus
                                  `graphql_name_enumeration` / `graphql_schema_disclosure`.
  2. POST /api/hardened/graphql   Introspection switched OFF, suggestions still on. This is the case
                                  the industry gets wrong: disabling introspection does not silence
                                  `Did you mean`, so the correct answer is
                                  `graphql_name_enumeration` (names proven to exist) and NOT a clean
                                  result. Values are refused, so claiming they were *read* here
                                  would be a false positive.
  3. POST /api/safe/graphql       Introspection off AND an error formatter that strips suggestions.
                                  The negative control: no GraphQL finding may be reported for it.
                                  It serves the SAME fields as endpoint 2 on purpose — the only
                                  difference is the error formatter, so a clean result there is
                                  evidence about the mitigation rather than about field names that
                                  happen to look nothing like the probe.

Standard library only — CI has no graphql-core. The error text is copied from real
`graphql-js`/`graphql-core` output, which is what the oracle's parser is graded against:

    Cannot query field 'usr' on type 'Query'. Did you mean 'userr' or 'users'?

Two properties were measured against real graphql-core rather than assumed, because each one decides
whether the class is detectable at all:

  * graphql-js quotes suggestions with SINGLE quotes;
  * a hint is emitted only for a *near-miss* name — a wholly unlike name gets none, so a scanner
    probing obvious fake names sees nothing forever.

A value of `"*"` in the tables below marks a non-scalar: real engines refuse it without a
sub-selection and null the whole document (`Field 'users' of type '[User]' must have a selection of
subfields`). That refusal is reproduced, because it is exactly why the oracle sends one resolve
request per leaked name instead of asking for all of them at once.
"""

import difflib
import http.server
import json
import re
import sys
import urllib.parse

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18099
LOG_FILE = sys.argv[2] if len(sys.argv) > 2 else None

# name -> the JSON value a successful read returns. `"*"` = non-scalar needing a sub-selection.
# The private names are spelled one edit away from obvious guesses (`userr`, `secretz`) so a
# near-miss probe reaches them, exactly as a real schema's `user`/`secrets` would.
SCHEMAS = {
    "open": {
        "me": {"id": "1", "username": "alice"},
        "userr": "u-2",
        "users": "*",
        "secretz": "sk-live-2f4c",
        "adminArea": "*",
    },
    # Hardened: introspection off, same private fields, and the private values are refused (`None`)
    # rather than served. That combination is what separates the two weaker GraphQL claims: the
    # names still leak through validation hints, so `graphql_name_enumeration` is correct, while
    # `graphql_schema_disclosure` (which requires a resolve request returning a non-null value) would
    # be a false positive here. `"!"` is that refusal marker below.
    "hardened": {
        "me": {"id": "1", "username": "alice"},
        "userr": "!",
        "users": "*",
        "secretz": "!",
    },
    # The negative control. Deliberately the *same* field table as `hardened` — including names one
    # edit away from what the probe sends — because a control whose fields are nothing like the probe
    # passes for the wrong reason: with fields `ping`/`version`/`hello`, difflib would suggest nothing
    # whether the sanitizer ran or not, and the row would prove only that the names were dissimilar.
    # Here the only thing standing between this endpoint and a disclosure finding is the error
    # formatter below, which is what the control is meant to measure. Toggling `safe` into
    # `SUGGESTIONS_ON` must make the suite fail; that is the control's vacuity test.
    "safe": {
        "me": {"id": "1", "username": "alice"},
        "userr": "!",
        "users": "*",
        "secretz": "!",
    },
}

ENDPOINTS = {
    "/graphql": "open",
    "/api/hardened/graphql": "hardened",
    "/api/safe/graphql": "safe",
}
INTROSPECTION_ON = {"open"}
# The third endpoint models `suggestions: false` / a sanitizing error formatter.
SUGGESTIONS_ON = {"open", "hardened"}

TYPE_NAME = "Query"
NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def log_hit(method: str, path: str) -> None:
    if not LOG_FILE:
        return
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as fp:
            fp.write(f"{method} {path}\n")
    except OSError:
        pass


def top_level_selections(document: str):
    """(alias, field) pairs in the outermost selection set.

    Replies must be keyed by alias, not by field name — that is what GraphQL does, and ReadyHai's
    resolve probe reads its fixed alias, so a fixture that keyed by name could never prove a field
    readable and its positive control would test nothing.

    Only the top level is read; anything nested inside `users { id }` is not resolved, since
    non-scalars are refused before their children matter.
    """
    brace = document.find("{")
    if brace < 0:
        return []
    depth = 0
    top_chars = []
    for ch in document[brace:]:
        if ch == "{":
            depth += 1
            if depth == 1:
                continue
        elif ch == "}":
            depth -= 1
            if depth == 0:
                break
        if depth == 1:
            top_chars.append(ch)
    top = "".join(top_chars)
    # Blank out nested selections so `users { id }` contributes only `users`.
    flat, depth = [], 0
    for ch in top:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        flat.append(" " if depth else ch)
    selections = []
    # Tokenise the top level, then read `name` or `alias : name` pairs. Done by scanning rather than
    # one clever regex: `alias: field` and `alias : field` must both parse, and a pattern that got
    # that subtly wrong would silently read an alias as a field named after the alias.
    words = re.findall(r"[A-Za-z_]\w*|:", "".join(flat))
    i = 0
    reserved = ("query", "mutation", "subscription", "fragment", "on")
    while i < len(words):
        word = words[i]
        if word == ":":
            i += 1
            continue
        alias, field = word, word
        if i + 1 < len(words) and words[i + 1] == ":":
            alias = word
            field = words[i + 2] if i + 2 < len(words) else word
            i += 2
        i += 1
        if field.startswith("__") or field in reserved:
            continue
        selections.append((alias, field))
    return selections


def suggestion(source: str, known) -> str:
    """`Did you mean 'x' or 'y'?`, in graphql-js's shape (single quotes).

    `difflib` stands in for graphql-js's Levenshtein ranking; what the benchmark depends on is that
    near-misses yield 1-2 names and unlike names yield none.
    """
    close = difflib.get_close_matches(source, sorted(known), n=2, cutoff=0.6)
    if not close:
        return ""
    if len(close) == 1:
        return f" Did you mean '{close[0]}'?"
    return f" Did you mean '{close[0]}' or '{close[1]}'?"


def run_graphql(document: str, mode: str):
    fields = SCHEMAS[mode]
    # `__typename` is a plain field of every object in GraphQL and answers even when introspection
    # is disabled (graphql-js treats it separately from `__schema`/`__type`). The classifier tests
    # for it first so a substring match on `__type` cannot swallow it: ReadyHai's executability
    # control sends `{__typename}`, and a fixture that refused it would deny every hardened-endpoint
    # claim the gate that makes it sound.
    if re.search(r"__schema\b", document) or re.search(r"__type\s*[({:]", document):
        if mode not in INTROSPECTION_ON:
            # What a hardened endpoint really answers: a refusal naming no fields or types.
            return {
                "data": None,
                "errors": [
                    {
                        "message": "GraphQL introspection is not allowed, but the query contained "
                        "__schema or __type"
                    }
                ],
            }
        if "__schema" in document:
            types = [{"name": TYPE_NAME}, {"name": "String"}] + [
                {"name": n[:1].upper() + n[1:]} for n in fields
            ]
            return {"data": {"__schema": {"queryType": {"name": TYPE_NAME}, "types": types}}}
        return {"data": {"__type": {"name": TYPE_NAME, "fields": []}}}

    selections = top_level_selections(document)
    # `__typename` resolves alongside real fields rather than being dropped as unknown.
    typename = bool(re.search(r"__typename\b", document))
    if not selections and not typename:
        return {"data": None, "errors": [{"message": "Syntax Error: Empty selection set."}]}

    errors, data = [], {}
    if typename:
        data["__typename"] = TYPE_NAME
    for alias, name in selections:
        if name not in fields:
            hint = suggestion(name, fields.keys()) if mode in SUGGESTIONS_ON else ""
            errors.append(f"Cannot query field '{name}' on type '{TYPE_NAME}'.{hint}")
            continue
        value = fields[name]
        if value == "*":
            return {
                "data": None,
                "errors": [
                    {
                        "message": f"Field '{name}' of type 'Object' must have a selection of "
                        f"subfields. Did you mean '{name} {{ ... }}'?"
                    }
                ],
            }
        if value == "!":
            # An authorization refusal: the field exists (it validated) but resolves to null. Named
            # in `errors` so the reply is realistic while staying unmistakably not-a-read.
            errors.append(f"Missing scope: admin for field '{name}' on type '{TYPE_NAME}'.")
            data[alias] = None
            continue
        data[alias] = value

    out = {"data": data if data else None}
    if errors:
        out["errors"] = [{"message": m} for m in errors]
    return out


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def send_json(self, code: int, obj) -> None:
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def spa_shell(self) -> None:
        """200 + HTML: the trap that makes an unsound oracle claim "introspection disabled"."""
        raw = b"<!doctype html><title>App</title>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def document(self, raw: bytes) -> str:
        try:
            payload = json.loads(raw.decode("utf-8"))
            if isinstance(payload, dict) and isinstance(payload.get("query"), str):
                return payload["query"]
        except Exception:
            pass
        query = urllib.parse.urlsplit(self.path).query
        return urllib.parse.parse_qs(query, keep_blank_values=True).get("query", [""])[0]

    def handle_request(self, method: str) -> None:
        path = urllib.parse.urlsplit(self.path).path
        log_hit(method, path)
        # Always drain the body before answering. `protocol_version = "HTTP/1.1"` keeps connections
        # alive, so a request whose body is left unread would desynchronise the next response on the
        # same socket and produce findings that depend on connection reuse.
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        mode = ENDPOINTS.get(path)
        if mode is None:
            # The eval harness waits on /health before it starts probing.
            if path == "/health":
                return self.send_json(200, {"status": "ok"})
            if path in ("/", "/openapi.json"):
                return self.spa_shell()
            return self.send_json(404, {"error": "not found"})
        text = raw.decode("utf-8", errors="replace")
        document = self.document(raw)
        # Real GraphQL servers answer 400 when there is no query to run: express-graphql replies
        # `Must provide query string.`, graphql-go replies similarly. Returning 200 for an empty or
        # unparseable body is what makes a "GraphQL endpoint tolerates junk" finding fire here, and
        # that would be a defect of this fixture rather than of the target.
        if not text.strip() or not document.strip():
            return self.send_json(
                400, {"errors": [{"message": "Must provide query string."}]}
            )
        return self.send_json(200, run_graphql(document, mode))

    def do_POST(self):
        self.handle_request("POST")

    def do_GET(self):
        self.handle_request("GET")


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
