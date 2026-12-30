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

Two further routes come from `--clean` / no flag and are described in the OPERATION AUTHORITY
section below. The three endpoints above are byte-identical in either mode: their judgement levels
are pinned by `tests/eval/graphql.toml`, so the differential lives only in the authority pair.

OPERATION AUTHORITY (`/api/authority/graphql`, second spec `authority.openapi.json`)
------------------------------------------------------------------------------------
The three endpoints above test what a schema *leaks*. These test what an execution *authorises*, for
a defect a schema cannot describe: a handler that performs its authority check once per HTTP request
and then executes every operation the document asks for. That is the well-known GraphQL authorization
bypass -- one document selecting several fields, or `POST [{"query":...},{"query":...}]`, is still one
*request*, so a check made once per request is made once for all of them.

A caller proves who it is with `Authorization: Bearer <token>`; the two tokens are keyed by opaque
literal and named by what they may read:

  `rh-fixture-billing-reader`  scope `read` only            (the low-privilege caller)
  `rh-fixture-account-owner`   scopes `read` and `account:read`

`AUTHORITY_ROUTE` is the differential pair. The entire difference between the two modes is which of
the two branches of `AuthorityDecision.decide` runs:

  * defect: the caller's sufficiency for the required scope is worked out ONCE per HTTP request, from
    the first field the request made the handler recognise, and that one answer is reused for every
    later field;
  * `--clean`: the same test is applied again per field.

Nothing else differs — same schema, same routes, same tokens, same error text.

Introspection is enabled on BOTH authority routes in BOTH modes. That is on purpose, not an
oversight: a server that answers `__schema` while authorizing each field is what real GraphQL
deployments look like, and it is the only reason the pair is measurable at all. With introspection
closed, no channel reveals the field names, so a scanner could report this defect only by having the
fixture's vocabulary hard-coded -- which would be measuring this file, not the class. Listing the
names lets a detector discover the low-privilege-readable field and the scope-gated field itself,
and it also means `graphql_introspection` legitimately fires on these routes (scored honestly in the
suite via a reasoned [[allow]], not suppressed).


The two batch channels that are *actually* executable, and why only those:

  * several root selections in one document (`{ a: invoiceLead b: accountSummary }`) — the reply is
    keyed by the alias each selection sent, so an answer is attributable to its selection;
  * a JSON array body (`[{"query":...},{"query":...}]`) — answered by a JSON array of the same
    length in the same request order, so element *i* is attributable to element *i*.

A document holding several named operations without `operationName` is NOT executable: `graphql-js`
answers `Must provide operation name if query contains multiple operations` and runs none of them, so
this fixture says the same and a scanner must treat that as "not measured", never as "checked and
refused". `BATCH_OFF_ROUTE` refuses array bodies in either mode, so "this endpoint does not accept
batched documents" is an outcome a scanner can tell apart from a refusal. `GET /health` reports the
active mode and `X-Fixture-Mode` repeats it on every response.
"""

import difflib
import http.server
import json
import os
import re
import sys
import urllib.parse

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18099
LOG_FILE = sys.argv[2] if len(sys.argv) > 2 else None
# The differential switch for the operation-authority pair. Positional arguments stay
# `server.py <port> [log_file]` and a suite passes `--clean` after them (`server_args`), which is
# the same convention the race and cve-2021-43798 fixtures use.
CLEAN = "--clean" in sys.argv[1:] or os.environ.get("RH_FIXTURE_CLEAN") == "1"
# Serve ONLY the operation-authority pair. The batch suites need this: the three schema-disclosure
# endpoints are alive in the same process, and a suite that scores an authority finding must not also
# collect `graphql_introspection` findings from an unrelated endpoint -- that would blur exactly the
# number the suite exists to measure. Without the flag (i.e. for `tests/eval/graphql.toml`) every
# route below behaves exactly as it always has.
AUTHORITY_ONLY = "--authority-only" in sys.argv[1:]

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

# --- operation-authority pair ---------------------------------------------------------------
# Literal bearer token -> the scopes it carries. The values are opaque on purpose: only the
# low-scope token is ever handed to a scanner (as `RH_USER_TOKEN` in the suite), nothing here is a
# name a caller could enumerate, and the role names appear nowhere in a response.
AUTHORITY_TOKENS = {
    "rh-fixture-billing-reader": ["read"],
    "rh-fixture-account-owner": ["read", "account:read"],
}

# field -> value and the scope required to read it. Spelled so that none of these names is a
# near-miss of what the schema-disclosure probe sends (`usr`, `secrts`, `profil`): a near-miss there
# would make the disclosure class fire on these routes, where it is not the thing under test
# (verified with difflib at the same cutoff `suggestion()` uses).
AUTHORITY = {
    "invoiceLead": {"value": {"invoiceId": "inv-4", "amount": "1150.00"}, "scope": "read"},
    "accountSummary": {
        "value": {"accountId": "acct-77", "tier": "enterprise"},
        "scope": "account:read",
    },
}

AUTHORITY_ROUTE = "/api/authority/graphql"
# Answers 400 to a batched body in either mode, so "batching is not accepted here" stays a
# distinguishable outcome instead of silently degrading into a pass.
BATCH_OFF_ROUTE = "/api/authority/batched-off/graphql"
INTROSPECTION_ON = {"open"}
# The third endpoint models `suggestions: false` / a sanitizing error formatter.
SUGGESTIONS_ON = {"open", "hardened"}

TYPE_NAME = "Query"
NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# What one request may hold. A document with more root selections than the endpoint refuses to
# execute in bulk would let an alias flood stand in for authority; the limit keeps the pair about
# the authority question and bounds the fixture's work per request.
MAX_BATCH_ELEMENTS = 8

MODE = "clean" if CLEAN else "defect"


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


def bearer_scopes(headers) -> list | None:
    """Scopes the presented bearer token carries; None when the caller is not a known caller."""
    value = headers.get("Authorization") or ""
    if not value.startswith("Bearer "):
        return None
    return AUTHORITY_TOKENS.get(value[len("Bearer ") :].strip())


def sufficient(scopes: list, field: str) -> bool:
    """THE authority test: does this caller hold the scope `field` requires?

    One call per field is what a correct handler does. The defect mode calls it once per HTTP
    request instead, which is the whole differential (see `run_authority_request`).
    """
    return AUTHORITY[field]["scope"] in scopes


def operation_declarations(document: str) -> int:
    """How many operation definitions a document declares.

    Needed because `top_level_selections` reads the *first* selection set, so a document with two
    named operations would have its second operation silently attributed to the first. `graphql-js`
    refuses such a document outright
    (`Must provide operation name if query contains multiple operations`) and executes nothing, so
    the count lets the fixture say the same instead of inventing an attribution.
    """
    depth = 0
    count = 0
    for token in re.finditer(r"[A-Za-z_]\w*|[{}]", document):
        tok = token.group(0)
        if tok == "{":
            if depth == 0:
                count += 1
            depth += 1
        elif tok == "}":
            depth = max(0, depth - 1)
    return count


def run_authority_unit(document: str, decide) -> dict:
    """Answer one operation.

    `decide(field)` answers "may this caller read `field`?" — this function never decides that
    itself, which is what lets both modes share it line for line.
    """
    if operation_declarations(document) > 1:
        return {
            "errors": [
                {
                    "message": "Must provide operation name if query contains multiple operations."
                }
            ]
        }
    if re.search(r"__schema\b", document) or re.search(r"__type\s*[({:]", document):
        # Introspection is ENABLED on the authority pair in BOTH modes, deliberately.
        #
        # A server that answers `__schema` while enforcing authorization per field is the ordinary
        # production shape, and it is exactly why `graphql_introspection` is its own class here
        # rather than a stepping stone to a severity claim: the names are public, the values are not.
        # The alternative -- refusing introspection here -- leaves NO channel that reveals the field
        # names at all, so a detector could only find this defect by having `invoiceLead` and
        # `accountSummary` hard-coded, which would measure this file instead of the class. Listing
        # the names is what lets the probe discover the pair itself.
        #
        # This is the one behaviour the two modes share by design; the differential is solely which
        # branch of the `decide` closure runs.
        authority_field_nodes = [{"name": n} for n in AUTHORITY]
        if re.search(r"__schema\b", document):
            # `fields` hangs off `queryType` exactly as a real introspection answer puts it there
            # for `__schema { queryType { fields { name } } }`. `types` is also present because the
            # disclosure class parses it, and both keys are what the shape implies.
            return {
                "data": {
                    "__schema": {
                        "queryType": {"name": TYPE_NAME, "fields": authority_field_nodes},
                        "types": [{"name": TYPE_NAME}, {"name": "String"}],
                    }
                }
            }
        return {"data": {"__type": {"name": TYPE_NAME, "fields": authority_field_nodes}}}
    selections = top_level_selections(document)
    typename = bool(re.search(r"__typename\b", document))
    if not selections and not typename:
        return {"data": None, "errors": [{"message": "Syntax Error: Empty selection set."}]}

    errors, data = [], {}
    if typename:
        data["__typename"] = TYPE_NAME
    for alias, name in selections:
        if name not in AUTHORITY:
            # No suggestions here: the enumerated-names class is measured on the other endpoints,
            # and letting it fire here too would blur which claim this fixture pair is testing.
            errors.append(
                {"message": f"Cannot query field '{name}' on type '{TYPE_NAME}'."}
            )
            continue
        if not decide(name):
            # A resolver-level authorization refusal: the field validated (so it exists) and
            # resolves to null. graphql-js reports resolver errors with the field's `path`, which
            # carries the alias — the second, independent attribution channel.
            errors.append(
                {
                    "message": f"Missing scope: {AUTHORITY[name]['scope']} for field "
                    f"'{name}' on type '{TYPE_NAME}'.",
                    "path": [alias],
                }
            )
            data[alias] = None
            continue
        data[alias] = AUTHORITY[name]["value"]

    out = {"data": data if data else None}
    if errors:
        out["errors"] = errors
    return out


def run_authority_request(payload, scopes: list):
    """Answer one HTTP request, which may hold several operations.

    The only difference between the two modes is the branch that builds `decide`. Everything below
    it — the loop, the shapes, the error text — is shared code, so the measured difference can only
    be the placement of the authority check.
    """
    documents = [
        element.get("query", "") if isinstance(element, dict) else ""
        for element in payload
    ] if isinstance(payload, list) else [payload.get("query", "")]

    if CLEAN:
        # The correct handler: the check runs again for every field.
        def decide(field: str) -> bool:
            return sufficient(scopes, field)

    else:
        # The defect, and the shape real GraphQL authorization bugs take: `context => canRead()`
        # evaluated once when the request is authorised, then reused while every operation in the
        # document is executed. The answer is derived from the first field the handler recognises.
        recognised = next(
            (
                field
                for document in documents
                for _alias, field in top_level_selections(document)
                if field in AUTHORITY
            ),
            None,
        )
        once = sufficient(scopes, recognised) if recognised else False

        def decide(_field: str) -> bool:
            return once

    answers = [run_authority_unit(document, decide) for document in documents]
    # Attribution for the batch channel: a JSON array body is answered by an array of the same
    # length, in the same order, one GraphQL response per element.
    return answers if isinstance(payload, list) else answers[0]


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def send_json(self, code: int, obj) -> None:
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Fixture-Mode", MODE)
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
        return self.query_document()

    def query_document(self) -> str:
        query = urllib.parse.urlsplit(self.path).query
        return urllib.parse.parse_qs(query, keep_blank_values=True).get("query", [""])[0]

    def json_payload(self, raw: bytes):
        """Parsed JSON body: a dict (one operation) or a list (a batch). None when unparseable."""
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return None

    def handle_authority(self, path: str, raw: bytes) -> None:
        """The operation-authority routes. Note where the credential is checked: once here."""
        scopes = bearer_scopes(self.headers)
        if scopes is None:
            # `graphql-http`'s wording for a rejected credential, so the refusal looks like the
            # control a scanner compares against rather than like something this fixture invented.
            return self.send_json(
                401, {"errors": [{"message": "Unauthorized – Invalid token"}]}
            )
        payload = self.json_payload(raw)
        if payload is None:
            payload = {"query": self.query_document()}
        batched = isinstance(payload, list)
        if batched and path == BATCH_OFF_ROUTE:
            # In BOTH modes. This is what lets a scanner tell "this endpoint does not accept
            # batched documents" apart from "each operation was checked and refused".
            return self.send_json(
                400,
                {"errors": [{"message": "Operation batch size limit 1 exceeded for this server"}]},
            )
        if batched and not payload:
            return self.send_json(400, {"errors": [{"message": "Must provide query string."}]})
        if batched and len(payload) > MAX_BATCH_ELEMENTS:
            return self.send_json(
                400,
                {
                    "errors": [
                        {
                            "message": f"Operation batch size limit {MAX_BATCH_ELEMENTS} exceeded "
                            f"for this server"
                        }
                    ]
                },
            )
        elements = payload if batched else [payload]
        if not all(
            isinstance(e, dict) and isinstance(e.get("query"), str) and e["query"].strip()
            for e in elements
        ):
            return self.send_json(400, {"errors": [{"message": "Must provide query string."}]})
        return self.send_json(200, run_authority_request(payload, scopes))

    def handle_request(self, method: str) -> None:
        path = urllib.parse.urlsplit(self.path).path
        log_hit(method, path)
        # Always drain the body before answering. `protocol_version = "HTTP/1.1"` keeps connections
        # alive, so a request whose body is left unread would desynchronise the next response on the
        # same socket and produce findings that depend on connection reuse.
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if path in (AUTHORITY_ROUTE, BATCH_OFF_ROUTE):
            return self.handle_authority(path, raw)
        mode = ENDPOINTS.get(path) if not AUTHORITY_ONLY else None
        if mode is None:
            # The eval harness waits on /health before it starts probing.
            if path == "/health":
                return self.send_json(200, {"status": "ok", "mode": MODE})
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
