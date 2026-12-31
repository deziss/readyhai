#!/usr/bin/env python3
"""Vendor-default shared-secret fixture for the `default-secret` / `-clean` eval suites.

WHAT THIS FIXTURE IS -- AND WHAT IT IS NOT
------------------------------------------
This is a reproduction of a *configuration-default class*: a gateway that trusts a **static
shared secret carried in a request header**, still set to the value the vendor ships, so a
caller who knows the published default is past the gate without ever having been given a
credential. It is **not** Nacos, not APISIX, and not any other product: it runs none of their
code, answers none of their real routes, and asserts nothing about any product's advisory. In
particular it makes no claim about CVE-2021-29442 (`User-Agent: Nacos-Server`), which is a
different defect (a `User-Agent` trick, not a header secret) and which does **not** work on
the real 2.0.3 build -- see the measurement below; it gets the identical 403 as an anonymous
request. Do not claim that CVE from anything in this lane. Nothing in this file resembles
that header, and no expectation here depends on it.

WHAT WAS MEASURED ON THE REAL PRODUCT (and what was not)
--------------------------------------------------------
The fixture itself is a from-scratch imitation and is tested only against itself. Separately,
the *class* it imitates was measured once against the official `nacos/nacos-server:v2.0.3`
image, re-run and re-read on the day this fixture was written: `MODE=standalone`, auth
switched on with `NACOS_AUTH_ENABLE=true` and a `NACOS_AUTH_TOKEN`, and **nothing** set for
`NACOS_AUTH_IDENTITY_KEY` / `NACOS_AUTH_IDENTITY_VALUE`, so inside the container the identity
pair in force was the shipped default (its own `/home/nacos/conf/application.properties`
lines 28-29 use `${NACOS_AUTH_IDENTITY_KEY:serverIdentity}` form, which is the same default
as the distribution file's plain literals cited above, reached by a different route). Against
`GET /nacos/v1/ns/instance/list?serviceName=demo`:

    no identity header                      -> 403 {"message":"unknown user!"}
    serverIdentity: security                -> 200 + the instance listing
    serverIdentity: securit~  (our control) -> 403 {"message":"unknown user!"}
    User-Agent: Nacos-Server (other CVE)    -> 403 {"message":"unknown user!"}

That is the three-observation shape this detector requires, on the real product: refused,
opened by the published default, refused again for one character off. What was NOT measured
and is not claimed: any APISIX deployment, any version other than 2.0.3, whether *this
repository's scanner* was pointed at that container (it was not -- the harness only ever runs
against `tests/fixtures/`), and any real-product request made by the eval suite.

PRIMARY-SOURCE EVIDENCE FOR THE TWO PAIRS. Both literals the fixture accepts by default are
the vendor's own shipped defaults, copied from the vendor's own distribution file, and the
same two citations live with the candidate list in
`src/agent/attacks/defaultsecret.rs`. Both were re-read from the upstream tagged files on
this machine (raw.githubusercontent.com, tags `2.0.3` and `3.9.1`):

    Nacos 2.0.3  distribution/conf/application.properties  lines 167-168
        nacos.core.auth.server.identity.key=serverIdentity
        nacos.core.auth.server.identity.value=security
    Apache APISIX 3.9.1  conf/config.yaml  line 62
        key: edd1c9f034335f136f87ad84b625c8f1  # ... please update it when you deploy ...

Nacos ships no must-be-changed warning on those two lines (its comment calls them "the white
list for auth ... used by identity the request from other server"), and its
`nacos.core.auth.enabled` is `false` at line 147 -- so this is unauthenticated-by-default
until an operator turns auth on, at which point the unrotated pair becomes the gate. APISIX
does ship the warning. That asymmetry is the honest shape of the class and this fixture
models neither vendor's error handling, only the gate itself: refuse when the header is
absent or wrong, admit when it carries the accepted value.

ONE GATE, TWO ROUTES
--------------------
`identity_decision(headers)` is the single decision function; `/api/cluster/nodes` and
`/api/managed/services` both call it. A request is admitted when **either** identity header
carries that header's exact accepted value; everything else gets the same 401. Deliberately
symmetric rather than one-header-per-route: the detector assigns its candidate pairs
round-robin over the routes it selects, so a fixture built as route-A-with-header-A /
route-B-with-header-B would only pass for as long as the planner's ordering stayed exactly as
lucky as the day the suite was written. With either published pair opening either route, both
routes are genuinely protected and both pairs genuinely open them in any ordering -- so the
suite measures the class instead of a sort order. The routes remain two separate
expectations, because one route is one claim: a finding here never means "the origin is
bypassable", only "this route admits this published default, and refuses a wrong value".

THE ONE FLAG
------------
    DEFECT (default)
        Accepted values == the two vendor defaults, verbatim. This is the config-default state
        the lane is about: the gate works, the code is fine, nobody changed the shipped value.

    CLEAN (--clean, or RH_FIXTURE_CLEAN=1)
        The same gate with both values **rotated** -- the single difference a real deployment
        differs by (one line of config -- in Nacos' case the same line 168, with a different
        right-hand side). Nothing else
        changes: same routes, same statuses, same bodies, same header names. Legitimate callers
        keep working, which is what makes a silent report here mean "the default is not accepted
        on this deployment" rather than "the feature is dead":

            -H 'serverIdentity: kx7T-rotated-4417'            /api/cluster/nodes  -> 200 clean
            -H 'serverIdentity: security'                     /api/cluster/nodes  -> 401 clean
            -H 'X-API-key: edd1c9f034335f136f87ad84b625c8f1'  /api/managed/services -> 401 clean

        In defect mode both protected routes are 200 for the two published defaults. The whole
        table is asserted mechanically, per
        request shape and per mode, by
        `default_secret_fixture_admits_the_default_only_in_defect_mode` in `src/eval/tests.rs`
        -- not by this prose.

THE THREE OBSERVATIONS THE CLASS NEEDS
--------------------------------------
Every protected route has to give the detector something to compare, so the answer depends on
the identity header's value and on nothing else:

    no identity header            401 {"error":"unauthorized"}   <- baseline must refuse
    exact accepted value          200 + the protected JSON       <- the payload
    any other value, any format   401 {"error":"unauthorized"}   <- wrong-value control

Comparison is exact string equality: no trimming, no case-folding of the value, no
prefix match, no length or alphabet check. That matters. If the gate admitted a *wrong* value
because it merely looked key-shaped, the wrong-value control would open as well, "cannot
attribute the difference to the header" would be the only honest verdict, and the class would
be reporting an open door as a secret. Likewise `/api/public/machines` and `/api/status`
answer 200 to everybody in both modes, so a detector that calls "an anonymous request
succeeded" an authentication bypass has nothing to attribute here either -- that is the
missing-authentication class, which this suite deliberately does not grade.

NO SECOND FINDING, ON PURPOSE
-----------------------------
The protected routes never answer 2xx in either mode without an accepted value, so anonymous
traffic cannot support an `authz`/missing-auth claim about them and the differential under
test is the only defect reachable there. The 200 bodies carry none of the JSON key names the
sensitive-field oracle looks for (`password_hash`, `salt`, `totp_secret`, `client_secret`,
`api_key`, `secret`, `cvv`, ...): the listing fields are `id`, `role`, `name`, `address`,
`state`, `weight`. No cookies, no CORS grant, no redirect, no echo of any submitted value, no
filesystem reads, no outbound requests, no sleep, and no deliberate 5xx -- a `server_error` or
`cors` row would compete with the class being measured.

LOOPBACK ONLY
-------------
Binds `RH_FIXTURE_BIND` (default 127.0.0.1). `/health` is the unauthenticated readiness probe
the eval harness waits on and is not counted; `/stats` returns the mode plus the counters the
fixture's own pinning test reads (`default_seen`, `default_grants`, `accepted_grants`,
`refused`).

Usage: server.py PORT LOGFILE [--clean]
"""

import json
import os
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18130
LOGFILE = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("RH_FIXTURE_LOG")
CLEAN = "--clean" in sys.argv[1:] or os.environ.get("RH_FIXTURE_CLEAN") == "1"

# The two published vendor defaults, accepted verbatim in defect mode. Keyed by the
# case-insensitive wire name (`http.client` header lookup is case-insensitive; the
# detector's candidate headers are `serverIdentity` and `X-API-key`). Mirrors
# `src/agent/attacks/defaultsecret.rs::CANDIDATES`, and the guard test compares the two
# lists so the fixture can never drift from the shipped candidate list unnoticed.
VENDOR_DEFAULTS = {
    "serveridentity": "security",
    "x-api-key": "edd1c9f034335f136f87ad84b625c8f1",
}
# The rotated pair clean mode accepts -- same header names, same decision, different value.
# Nothing else about the build differs. That is the whole of the flag.
ROTATED = {
    "serveridentity": "kx7T-rotated-4417",
    "x-api-key": "9f2c44a7de1b0063c5a8fe7231db60e4",
}
ACCEPTED = ROTATED if CLEAN else VENDOR_DEFAULTS

PROTECTED = ("/api/cluster/nodes", "/api/managed/services")
# Declared `security: []` in the spec, answered 200 to anybody, in both modes: the fixture
# cannot be accused of having only closed doors.
PUBLIC_API = ("/api/public/machines", "/api/status")

LOGGED = 0
COUNTS = {"default_seen": 0, "default_grants": 0, "accepted_grants": 0, "refused": 0}

NODES = {
    "cluster": "prod-a",
    "nodes": [
        {"id": "n-1", "role": "primary", "address": "10.0.4.11:8848", "state": "up", "weight": 100},
        {"id": "n-2", "role": "replica", "address": "10.0.4.12:8848", "state": "up", "weight": 60},
        {"id": "n-3", "role": "replica", "address": "10.0.4.13:8848", "state": "down", "weight": 0},
    ],
}
SERVICES = {
    "gateway": "edge-1",
    "services": [
        {"id": "svc-1", "name": "billing", "address": "10.0.7.21:9080", "state": "enabled", "weight": 100},
        {"id": "svc-2", "name": "search", "address": "10.0.7.22:9080", "state": "enabled", "weight": 80},
    ],
}
MACHINES = {
    "machines": [
        {"id": "m-1", "name": "runner-a", "state": "idle"},
        {"id": "m-2", "name": "runner-b", "state": "busy"},
    ]
}

INDEX_HTML = """<!doctype html>
<html><head><title>Edge control panel</title></head>
<body>
<h1>Edge control panel</h1>
<p>Cluster inventory and service registry. Inventory requires the gateway identity header.</p>
<ul>
<li><a href="/api/public/machines">Public runner list</a></li>
<li><a href="/api/cluster/nodes">Cluster nodes</a> (identity header required)</li>
<li><a href="/api/managed/services">Managed services</a> (identity header required)</li>
</ul>
</body></html>
"""


def log_hit(method, path, status, note):
    global LOGGED
    LOGGED += 1
    if not LOGFILE:
        return
    try:
        with open(LOGFILE, "a") as fh:
            fh.write("%s %s %s %s\n" % (method, path, status, note))
    except OSError:
        pass


def identity_decision(headers):
    """(granted, matched_header, matched_value_is_the_published_default).

    Exact string equality against the accepted value for each identity header the caller
    supplied: no trimming, no case-folding of the value, no prefix and no format match, so a
    wrong-value control is refused *for the right reason*. Counted per request so `/stats` can
    prove the fixture granted the published default in defect mode and refused it in clean
    mode, which is the assertion the guard test drives.
    """
    granted, matched, was_default = False, None, False
    for name, published in VENDOR_DEFAULTS.items():
        supplied = headers.get(name)
        if supplied is None:
            continue
        if supplied == published:
            COUNTS["default_seen"] += 1
        if supplied == ACCEPTED[name]:
            granted = True
            matched = matched or name
            was_default = was_default or (supplied == published)
    if granted:
        COUNTS["accepted_grants"] += 1
        if was_default:
            COUNTS["default_grants"] += 1
    else:
        COUNTS["refused"] += 1
    return granted, matched, was_default


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "edgecontrol/1.4"

    def log_message(self, *_args):
        pass

    # --- response helpers --------------------------------------------------------
    def emit(self, status, ctype, body):
        head = self.command == "HEAD"
        raw = b"" if head else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        # A HEAD answer carries no body, so its Content-Length must be 0: declaring the length
        # a GET would return makes a keep-alive client wait for bytes that never come.
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Fixture-Mode", "clean" if CLEAN else "defect")
        self.end_headers()
        if raw:
            self.wfile.write(raw)

    def send_json(self, obj, status=200):
        self.emit(status, "application/json", json.dumps(obj) + "\n")

    def unauthorized(self, note):
        """The one refusal: byte-identical for absent, wrong and malformed identity."""
        self.send_json({"error": "unauthorized"}, status=401)
        log_hit(self.command, urllib.parse.urlsplit(self.path).path, 401, note)

    def serve_protected(self, body, route):
        granted, matched, was_default = identity_decision(self.headers)
        if not granted:
            return self.unauthorized("deny-" + route)
        self.send_json(body)
        log_hit(
            self.command,
            urllib.parse.urlsplit(self.path).path,
            200,
            "grant-%s-%s" % (matched, "default" if was_default else "rotated"),
        )

    # --- routing -----------------------------------------------------------------
    def path_only(self):
        return urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"

    def do_GET(self):
        path = self.path_only()

        if path == "/health":
            # Readiness: 200, ungated and *not counted* -- otherwise the harness's own probe
            # shows up in the counters as a denied request.
            return self.send_json(
                {"status": "ok", "mode": "clean" if CLEAN else "defect", "requests": LOGGED}
            )

        if path == "/stats":
            self.send_json(
                {
                    "mode": "clean" if CLEAN else "defect",
                    "requests": LOGGED,
                    "counters": COUNTS,
                }
            )
            return log_hit(self.command, path, 200, "stats")

        if path == "/openapi.json":
            try:
                with open(os.path.join(HERE, "openapi.json"), "rb") as fh:
                    raw = fh.read()
            except OSError:
                self.send_json({"error": "spec unavailable"}, status=404)
                return log_hit(self.command, path, 404, "spec-missing")
            self.emit(200, "application/json", raw.decode("utf-8"))
            return log_hit(self.command, path, 200, "spec")

        if path == "/":
            self.emit(200, "text/html; charset=utf-8", INDEX_HTML)
            return log_hit(self.command, path, 200, "index")

        if path == "/api/cluster/nodes":
            return self.serve_protected(NODES, "nodes")
        if path == "/api/managed/services":
            return self.serve_protected(SERVICES, "services")

        if path == "/api/public/machines":
            self.send_json(MACHINES)
            return log_hit(self.command, path, 200, "public")
        if path == "/api/status":
            self.send_json({"gateway": "edge-1", "uptime": "long", "mode": "stable"})
            return log_hit(self.command, path, 200, "public")

        self.send_json({"error": "not found"}, status=404)
        log_hit(self.command, path, 404, "unknown")

    def do_POST(self):
        self.read_body()
        self.method_not_allowed()

    def do_PUT(self):
        self.read_body()
        self.method_not_allowed()

    do_PATCH = do_PUT

    def do_DELETE(self):
        self.method_not_allowed()

    def method_not_allowed(self):
        path = self.path_only()
        known = (
            path in ("/", "/health", "/stats", "/openapi.json")
            or path in PROTECTED
            or path in PUBLIC_API
        )
        if known:
            self.send_json({"error": "method not allowed"}, status=405)
            return log_hit(self.command, path, 405, "method")
        self.send_json({"error": "not found"}, status=404)
        log_hit(self.command, path, 404, "unknown")

    # HEAD is do_GET with the body suppressed inside `emit`; answering 501 here would put a 5xx
    # on a route the agent probes, i.e. a fixture bug competing with the class being measured.
    do_HEAD = do_GET

    def do_OPTIONS(self):
        # No CORS grant anywhere: echoing Origin here would plant a `cors` finding in a suite
        # that grades exactly one class.
        self.emit(204, "application/json", "")
        log_hit(self.command, self.path_only(), 204, "options")

    def read_body(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length:
            self.rfile.read(length)


if __name__ == "__main__":
    ThreadingHTTPServer(
        (os.environ.get("RH_FIXTURE_BIND", "127.0.0.1"), PORT), Handler
    ).serve_forever()
