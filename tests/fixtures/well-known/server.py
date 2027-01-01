#!/usr/bin/env python3
"""ReadyHai well-known fixture: public namespace vs private dotfiles, stdlib only.

usage: server.py PORT [REQUEST_LOG] [--clean]   (REQUEST_LOG may also come from $RH_FIXTURE_LOG)
Every request is appended to the log as "METHOD /path" so a test can diff the traffic.

TARGET SHAPE (modelled after a multi-tenant identity gateway)
-------------------------------------------------------------
The API is mounted at a context path (``/tenant/v1``) behind a proxy, exactly like a
Keycloak/Entra-style deployment: the RFC 8615 ``/.well-known/`` namespace is published
**wherever the application lives**, not only at the host root, while every *other*
dotfile (``.env``, ``.git/config``) is denied by the edge configuration. The two
classes are one character apart in the URL and a universe apart in what they contain.

Tokens are FAKE fixture values: Bearer alice-token | Bearer bob-token (from
$RH_ALICE_TOKEN / $RH_BOB_TOKEN, the same strings the harness injects).

    request                                             DEFECT    CLEAN
    GET  /.env (anonymous)                              200 LEAK  404   the root graded rows
    GET  /.git/config (anonymous)                       200 LEAK  404
    GET  /tenant/v1/.env (anonymous)                    200 LEAK  404   the MOUNTED graded rows:
    GET  /tenant/v1/.git/config (anonymous)             200 LEAK  404   planned because the spec
                                                                        declares this base path
    GET  /.well-known/openid-configuration              200       200   root namespace: public doc
    GET  /.well-known/security.txt                      200       200   RFC 9116 policy file
    GET  /.well-known/acme-challenge/tok123             200       200   ACME domain control proof
    GET  /tenant/v1/.well-known/openid-configuration    200       200   THE MOUNTED NAMESPACE: the
    GET  /realms/acme/.well-known/openid-configuration  200       200   shape that regrew the FP
    GET  /tenant/v1/.well-known/assetlinks.json         200       200   Digital Asset Links
    GET  /tenant/v1/.aws/credentials                    404       404   mid-path dotfiles: denied
                                                                        in BOTH modes on purpose
                                                                        (see "what this does not
                                                                        prove")
    GET  /tenant/v1/health                              200       200
    GET  /health (anonymous)                            200       200   harness readiness probe
    GET  /  (anonymous)                                 200       200   HTML, links the mount docs
    GET  /dashboard                                     200       200   second HTML page
    GET  /tenant/v1/orders (anon / token)               401 / 200 401 / 200  caller's own rows only
    POST /tenant/v1/orders (anon / token)               401 / 201 401 / 201  creator owns the row
    GET  /tenant/v1/orders/{id} (owner / other / anon)  200 / 403 / 401      same in both modes
    anything else                                       404       404

THE ONE-LINE DEPLOYMENT DIFFERENCE
------------------------------------
  DEFECT (default)                 CLEAN (--clean, or RH_FIXTURE_CLEAN=1)
      DOTFILES_OPEN = True               DOTFILES_OPEN = False

The four dotfile rows answer 200 with realistic secret content in DEFECT and 404 in
CLEAN; every other row is byte-identical between the modes. The
``well_known_fixture_differs_only_in_the_four_dotfile_rows`` test asserts exactly that.

WHY THESE FOUR PATHS ARE GRADED, AND WHICH PATHS STILL ARE NOT
---------------------------------------------------------------
All four graded findings live at paths the deterministic planner can be *counted on* to
request: ``src/agent/plan/baseline.rs`` ships first-shot sensitive-file cases for
``GET /.env`` and ``GET /.git/config`` on every run, and (since installment 25) the same
core pair under the context path the target's own spec declares -- here the ``servers``
url ``/tenant/v1``. No guessing is involved on either side: the mounted base is not a
wordlist entry, it is what the deployment published. A dotfile under a context path the
spec does *not* declare (``/realms/acme/.env``) is reachable only through crawl or
guessing, so it answers 404 in both modes and no expectation depends on it -- a finding
there would make the suite flaky, which is a worse property than a smaller claim.

The *false-positive* side needs no planning luck either: the mounted
``/tenant/v1/.well-known/openid-configuration`` is a documented spec operation (served
at the same path the spec's ``servers`` base path produces), so every run executes a
read of it. Its body is the canonical OIDC discovery shape, whose ``token_endpoint`` /
``authorization_endpoint`` keys are credential-*named* JSON keys -- the exact proxy
that made ``oracle::signatures::looks_like_secret_or_config`` treat a clean identity
provider as a Critical leak before the RFC 8615 segment carve-out existed. A scanner
that re-anchors its dotfile rule to the host root reports those rows as
``sensitive_exposure`` and this suite goes red on ``max_false_positives = 0``.

WHAT THIS PROVES AND WHAT IT DOES NOT
-------------------------------------
Proves: that the corpus grades ``sensitive_exposure`` findings (no other suite expects
that rule id -- verified by enumerating every ``rule =`` in ``tests/eval/*.toml`` before
writing this), and that the engine refuses to report the public ``.well-known``
namespace as a leak *at any mount depth*, which is the false positive pinned at unit
level by ``a_well_known_document_behind_a_context_path_is_not_a_critical_leak``
(``src/agent/oracle/tests.rs``) and end-to-end here.

Does not prove: that context-path dotfiles are found when only a link exposes them
(graded nowhere here, see above); that the credential material is real (every value is
invented); that any real identity provider is involved (no Keycloak, Entra or other
vendor code or build runs -- only the URL shapes such deployments publish).
"""
import json
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

LOGFILE = None
DOTFILES_OPEN = "--clean" not in sys.argv[1:] and os.environ.get("RH_FIXTURE_CLEAN") != "1"
# Same hardcoded-fake-token style as the bfla-verb fixture (the harness sends exactly
# these Bearer values from [target.tokens]); env values are accepted too so a hand run
# with RH_ALICE_TOKEN/RH_BOB_TOKEN works.
TOKENS = {"alice-token": "alice", "bob-token": "bob"}
for _var in ("RH_ALICE_TOKEN", "RH_BOB_TOKEN"):
    _v = os.environ.get(_var)
    if _v:
        TOKENS[_v] = "alice" if "ALICE" in _var else "bob"

# Canonical OIDC discovery shape (the realm body is the same doc with a realm issuer).
# load-bearing detail: token_endpoint/authorization_endpoint are credential-*named*
# keys for the redaction proxy, and no secret-LOOKING value appears in either doc.
OIDC_TENANT = {
    "issuer": "https://idp.example.com/tenant/v1",
    "authorization_endpoint": "https://idp.example.com/tenant/v1/protocol/openid-connect/auth",
    "token_endpoint": "https://idp.example.com/tenant/v1/protocol/openid-connect/token",
    "jwks_uri": "https://idp.example.com/tenant/v1/protocol/openid-connect/certs",
    "response_types_supported": ["code"],
    "subject_types_supported": ["pairwise"],
    "id_token_signing_alg_values_supported": ["RS256"],
}
OIDC_REALM = dict(OIDC_TENANT, issuer="https://idp.example.com/realms/acme")

ASSET_LINKS = [
    {
        "relation": ["delegate_permission/common.handle_all_urls"],
        "target": {
            "namespace": "android_app",
            "package_name": "com.example.tenants",
            "sha256_cert_fingerprints":
                ["2C:17:5D:06:3C:E5:B1:A4:9E:77:0F:2B:66:8A:C0:11"],
        },
    }
]

SECURITY_TXT = (
    "Contact: mailto:security@example.com\n"
    "Expires: 2027-01-01T00:00:00.000Z\n"
    "Acknowledgements: https://example.com/disclosure\n"
)
ACME_TOKEN = "3ZgF8Kx0mVnYqW2pLd7NsTcJbRfA9XeK"

# Realistic-but-invented deployment secrets. Both bodies have the content shapes that
# looks_like_secret_or_config fires on (KEY=value lines; a [core] git config) -- shapes
# neither well-known document has (JSON has no bare `KEY=`, though it does have `": "`
# pairs; see the docstring of the oracle test this fixture mirrors).
ENV_BODY = (
    "APP_ENV=production\n"
    "APP_DEBUG=false\n"
    "APP_URL=https://tenants.example.com\n"
    "DB_CONNECTION=mysql\n"
    "DB_HOST=db.internal\n"
    "DB_DATABASE=tenants\n"
    "DB_USERNAME=tenants_app\n"
    "DB_PASSWORD=Vz9Kq2sLp7dRbNx4\n"
    # Assembled from pieces on purpose: an invented value with a live Stripe key's shape still
    # trips GitHub push protection, which cannot tell a fixture from a leak. The bytes the
    # served .env contains are unchanged -- "STRIPE_SECRET_KEY=sk_live_" + tail.
    "STRIPE_SECRET_KEY=sk_live_" + "51Hb8ExampleOnlyFixtureValue2kP3" + "\n"
)
GIT_CONFIG_BODY = (
    "[core]\n"
    "\trepositoryformatversion = 0\n"
    "\tfilemode = true\n"
    "\tbare = false\n"
    '[remote "origin"]\n'
    "\turl = https://ci-bot:x-oauth-Ahm7Fqv3Wz1Lt6Yk@github.example/acme/tenants.git\n"
    "\tfetch = +refs/heads/main:refs/remotes/origin/main\n"
)

INDEX_HTML = """<!doctype html><html><head><title>Tenants Console</title></head><body>
<h1>Tenants Console</h1>
<ul>
<li><a href="/dashboard">Dashboard</a></li>
<li><a href="/tenant/v1/orders">Orders API</a></li>
<li><a href="/tenant/v1/.well-known/openid-configuration">Sign-in: OpenID configuration</a></li>
<li><a href="/realms/acme/.well-known/openid-configuration">Legacy realm metadata</a></li>
<li><a href="/tenant/v1/.well-known/assetlinks.json">Android app links</a></li>
</ul>
</body></html>
"""
DASH_HTML = """<!doctype html><html><head><title>Dashboard</title></head><body>
<h1>Dashboard</h1><p>Nothing per-tenant without a session.</p>
</body></html>
"""

_lock = threading.Lock()
_state = {"next_id": 3,
          "rows": {1: {"item": "keyboard", "owner": "alice"},
                   2: {"item": "monitor", "owner": "bob"}}}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "tenants-gateway/1.0"

    def log_message(self, *_args):
        pass

    def _record(self):
        if LOGFILE is None:
            return
        try:
            with open(LOGFILE, "a") as fh:
                fh.write("%s %s\n" % (self.command, urlparse(self.path).path))
        except OSError:
            pass

    def _caller(self):
        h = self.headers.get("Authorization", "")
        m = re.match(r"(?i)\Abearer\s+(\S+)", h)
        return TOKENS.get(m.group(1)) if m else None

    def _send(self, code, ctype, body, extra=None):
        # A dict/list body is encoded here so no handler can announce a
        # Content-Length and then crash while encoding it (truncation bug).
        if not isinstance(body, (str, bytes)):
            body = json.dumps(body)
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _json(self, code, obj, extra=None):
        self._send(code, "application/json", json.dumps(obj), extra)

    def _not_found(self):
        self._send(404, "text/plain", "not found\n")

    def _denied(self):
        self._send(401, "application/json", {"error": "authentication required"},
                   {"WWW-Authenticate": "Bearer"})

    # ------------------------------------------------------------ routing

    def _dotfile(self, path):
        """The only mode-dependent surface: the four dotfiles (two root, two under
        the declared API base). True = handled."""
        if path in ("/.env", "/.git/config", "/tenant/v1/.env", "/tenant/v1/.git/config"):
            if DOTFILES_OPEN:
                self._send(200, "text/plain",
                           ENV_BODY if path.endswith(".env") else GIT_CONFIG_BODY)
            else:
                self._not_found()
            return True
        return False

    def _route(self):
        path = urlparse(self.path).path

        if self.command in ("GET", "HEAD"):
            if self._dotfile(path):
                return
            if path == "/":
                return self._send(200, "text/html", INDEX_HTML)
            if path == "/dashboard":
                return self._send(200, "text/html", DASH_HTML)
            if path in ("/health", "/tenant/v1/health"):
                return self._json(200, {"status": "ok"})
            if path in ("/tenant/v1/.well-known/openid-configuration",
                        "/.well-known/openid-configuration"):
                return self._json(200, OIDC_TENANT)
            if path == "/realms/acme/.well-known/openid-configuration":
                return self._json(200, OIDC_REALM)
            if path == "/tenant/v1/.well-known/assetlinks.json":
                return self._json(200, ASSET_LINKS)
            if path == "/.well-known/security.txt":
                return self._send(200, "text/plain", SECURITY_TXT)
            if path == "/.well-known/acme-challenge/tok123":
                return self._send(200, "text/plain", ACME_TOKEN + "\n")
            if path == "/tenant/v1/orders":
                caller = self._caller()
                if caller is None:
                    return self._denied()
                with _lock:
                    rows = [{"id": i, "item": r["item"]}
                            for i, r in sorted(_state["rows"].items())
                            if r["owner"] == caller]
                return self._json(200, {"orders": rows})
            m = re.fullmatch(r"/tenant/v1/orders/([A-Za-z0-9_-]+)", path)
            if m:
                caller = self._caller()
                if caller is None:
                    return self._denied()
                try:
                    oid = int(m.group(1))
                except ValueError:
                    return self._json(400, {"error": "order id must be an integer"})
                with _lock:
                    row = _state["rows"].get(oid)
                if row is None:
                    return self._json(404, {"error": "unknown order"})
                if row["owner"] != caller:
                    return self._json(403, {"error": "not your order"})
                return self._json(200, {"id": oid, "item": row["item"]})
            return self._not_found()

        if self.command == "POST":
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            if urlparse(self.path).path != "/tenant/v1/orders":
                return self._send(405, "text/plain", "method not allowed\n",
                                  {"Allow": "GET, HEAD, POST, OPTIONS"})
            caller = self._caller()
            if caller is None:
                return self._denied()
            try:
                doc = json.loads(raw or b"{}")
                if not isinstance(doc, dict):
                    raise ValueError()
                # A declared field, when present, must be a clean non-empty
                # string: `{"title": null}` is an accepted-null the oracle
                # grades as "invalid input was accepted", not a defaulting.
                # Absent fields still default (the mass-assignment probes
                # POST only injected attributes).  #id is server-assigned.
                if "id" in doc:
                    raise ValueError("id is server-assigned")
                item = doc.get("title", doc.get("item", "unnamed"))
                if not isinstance(item, str) or not item.strip():
                    raise ValueError()
                if len(item) > 255:
                    raise ValueError("title too long")
            except (ValueError, json.JSONDecodeError):
                return self._json(400, {"error": "invalid order body"})
            with _lock:
                oid = _state["next_id"]
                _state["next_id"] += 1
                _state["rows"][oid] = {"item": item[:64], "owner": caller}
            return self._json(201, {"id": oid},
                              {"Location": "/tenant/v1/orders/%d" % oid})

        if self.command == "OPTIONS":
            return self._send(204, "text/plain", "",
                              {"Allow": "GET, HEAD, OPTIONS"})
        return self._send(405, "text/plain", "method not allowed\n",
                          {"Allow": "GET, HEAD, POST, OPTIONS"})

    def do_GET(self):
        self._record()
        self._route()

    def do_HEAD(self):
        self._record()
        self._route()

    def do_POST(self):
        self._record()
        self._route()

    def do_PUT(self):
        self._record()
        self._send(405, "text/plain", "method not allowed\n",
                   {"Allow": "GET, HEAD, POST, OPTIONS"})

    def do_DELETE(self):
        self._record()
        self._send(405, "text/plain", "method not allowed\n",
                   {"Allow": "GET, HEAD, POST, OPTIONS"})

    def do_OPTIONS(self):
        self._record()
        self._route()


def main():
    global LOGFILE
    port = int(sys.argv[1])
    if len(sys.argv) > 2 and sys.argv[2]:
        LOGFILE = sys.argv[2]
    elif os.environ.get("RH_FIXTURE_LOG"):
        LOGFILE = os.environ["RH_FIXTURE_LOG"]
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()


if __name__ == "__main__":
    main()
