#!/usr/bin/env python3
"""Out-of-band XXE fixture for the `xxe` / `xxe-clean` eval suites.

WHY THIS FIXTURE MODELS THE PARSER, AND WHY THAT IS THE HONEST CHOICE
---------------------------------------------------------------------
The class under test is *blind out-of-band XXE*: the target parses a document, a parser
resolves an external entity, and the only evidence is an outbound request to a URL the
probe chose. An eval suite runs against a loopback python3 process, so the fixture has to
be the parser.

The obvious objection -- a fixture that dialed the URL because it recognised the *shape of
an XXE payload* in a string would benchmark the fixture's regex, not the class -- is the
reason this file does not inspect the body for keywords at all. The decision is delegated
to **expat**, the XML parser underneath the Python standard library's whole `xml` package.
expat calls `ExternalEntityRefHandler` only when the document it is parsing *references* a
*declared external general entity*. Ground truth, from Python 3.14 here:

    payload form                                          handler called?
    general entity, declared AND referenced                    YES
    general entity, declared, never referenced                 no
    namespace declaration holding a URL (`xmlns:u="http…"`)   no
    plain XML / JSON / form body                               no
    `<!DOCTYPE foo SYSTEM "http://…">` (external-subset DTD)  no
    parameter entity (`%pe;`)                                  no (fatal error either way)

THE DOCUMENT CAN ALSO ARRIVE INSIDE A MULTIPART UPLOAD (`/api/feed/upload`)
--------------------------------------------------------------------------
A real service often takes the same XML as one field of a `multipart/form-data` POST, which
raises a different question: does *unwrapping* the document change what the parser decides?
It must not, so the transport framing is plumbing (`multipart_document` below, stdlib
`email`) and the decision still belongs to expat alone. Measured on this machine --
Python 3.14.4, expat expat_2.7.4, every row run through this file's `parse_xml`:

    multipart row                                                handler called?
    whole raw body handed to expat, every shape below                no (syntax error, line 1)
    one field extracted, shipped recipe, handler INSTALLED           YES
    one field extracted, shipped recipe, handler absent              no
    one field extracted, any shape other than the shipped recipe     no

So the raw body is never parseable as XML -- skipping the plumbing yields a 400, not a fetch
-- and once the field's bytes are extracted the grid is *shape for shape identical* to the
in-band table above. The extraction was measured byte-identical to the submitted document
(plain bytes, ISO-8859-1 bytes with no `Content-Transfer-Encoding`, and a `base64`-encoded
part all recovered exactly), so nothing about the framing can soften or
sharpen what the parser sees. `email`'s `policy.default` is used only to split the message;
no XML decision passes through it.

So one real parser, not our judgement, decides whether the document contains a construct it
must resolve -- and the two rows that matter most to this repo are measured rather than
assumed. The namespace row is the payload the shipped recipe used to have (a `xmlns:u=`
URL, which W3C's Namespaces in XML compares as a string and never retrieves, §3/§8), and
the last two rows are why the fixture claims *only* general-entity resolution: CPython's
parsers cannot fetch at all by default (docs.python.org/3/library/xml.html: "By default,
Expat itself does not access local files or create network connections"; `xml/sax/
expatreader.py` keeps `_external_ges = 0` and returns without opening anything), and
parameter-entity parsing is *unsupported* by the stdlib expat wrapper, so the
`%file;` -> `%eval;` blind-exfiltration chain of PortSwigger and sqlmap cannot be modelled
here without a third-party dependency. That is a stated limit of the bench, not a silent one:
it grades *out-of-band general-entity resolution*, which is precisely what
`agent-skills/xxe-and-entity`'s one recipe and `ProbeOracle::OastCallback` implement.

THE ONE FLAG
------------
    DEFECT (default)
        `POST /api/feed/import` parses with an `ExternalEntityRefHandler` installed -- the
        resolve-external-entities configuration a vulnerable deployment selects -- and then
        dials what the parser asked for. The handler returns success *with empty replacement
        text*, so the expansion contributes nothing to the reply (see ANTI-ECHO).
        `POST /api/feed/upload` is the *same* parse configuration reached through
        `multipart/form-data`: it unwraps one field and calls that very same `parse_xml`, so
        the only difference from `/api/feed/import` is how the bytes were framed.
        `POST /api/feed/register` is the **hardened control**, present in both modes: it
        parses with resolution disabled *and* stores and echoes the `callback_url` it was
        given. That is the shape of a real service, and it is what makes this suite
        non-vacuous: a probe that fires on any input accepting a URL, or a judge that reports
        an out-of-band hit it never received, gets a false positive on this route.

    CLEAN (--clean, or RH_FIXTURE_CLEAN=1)
        no handler is installed, which is exactly expat's documented default and the first
        item in OWASP's XXE Prevention Cheat Sheet ("disable external entity resolution").
        The *same document* then produces no fetch. The defect and the fix differ by the one
        line that genuinely differs in deployment, and by nothing else -- same route, parser,
        response body, status, headers.

ANTI-ECHO
---------
If the handler returned a parser whose text became the entity's replacement text, the run's
canary would reappear in the response body. A marker that the probe delivered and the target
handed back is reflection, not a canary, and `exploit/proof.rs::marker_we_sent` refuses such
proofs on purpose -- sqlmap's `_echoed()`/`_reflectsEntity()` go the same way. So the handler
here resolves to *nothing*, and `items` in the response counts elements of the submitted
document without ever quoting any part of it. The interaction is the only observable.

Two surfaces, one intake: both take a document, only `/api/feed/upload` takes it wrapped in
`multipart/form-data`, and neither inspects the body for keywords on the way to that decision.

EGRESS IS LOOPBACK-ONLY
-----------------------
Only `http://127.0.0.1:` / `http://localhost:` / `http://[::1]:` is ever dialed. A fixture
that fetched whatever a body told it to would turn the harness's out-of-scope probes into
egress from the test runner, which is the incident the scope guard exists to prevent.

The outbound fetch happens *after* the response is flushed: the HTTP handler thread performs
it, and doing it first would let a target-side fetch block the very connection the scanner is
still writing to. ReadyHai's collector is a separate Axum listener and answers concurrently.
"""

import io
import json
import os
import sys
import threading
import urllib.parse
import urllib.request
import xml.parsers.expat
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18120
LOGFILE = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("RH_FIXTURE_LOG")
CLEAN = "--clean" in sys.argv[1:] or os.environ.get("RH_FIXTURE_CLEAN") == "1"

XML_ROUTE = "/api/feed/import"
UPLOAD_ROUTE = "/api/feed/upload"
CONTROL_ROUTE = "/api/feed/register"

LOCK = threading.Lock()
STATE = {"parsed": 0, "refused": 0, "fetches": 0}

FETCH_TIMEOUT_S = 1.5
MAX_FETCHES = 4
ALLOWED_PREFIXES = ("http://127.0.0.1:", "http://localhost:", "http://[::1]:")


def log_hit(method, path, status):
    if not LOGFILE:
        return
    try:
        with open(LOGFILE, "a") as fh:
            fh.write("%s %s %s\n" % (method, path, status))
    except OSError:
        pass


def parse_xml(raw, resolve_external_entities):
    """Parse `raw` as XML with expat. Returns (fetches, element_count, error).

    `resolve_external_entities` is the deployment switch under test. When False, no
    `ExternalEntityRefHandler` is installed, which is expat's own default: references to
    external entities are simply not resolved.
    """
    asked = []
    elements = [0]

    def on_element(_name, _attrs):
        elements[0] += 1

    parser = xml.parsers.expat.ParserCreate()

    if resolve_external_entities:

        def on_external_entity(_context, _base, system_id, _public_id):
            # expat reached a reference to a declared external general entity. Record what it
            # needs and report success with no replacement text (ANTI-ECHO above).
            if len(asked) < MAX_FETCHES:
                asked.append(system_id or "")
            return 1

        parser.ExternalEntityRefHandler = on_external_entity

    parser.StartElementHandler = on_element
    try:
        parser.Parse(raw, True)
    except xml.parsers.expat.ExpatError as exc:
        return asked, elements[0], "not well-formed (%s)" % exc
    except ValueError as exc:
        return asked, elements[0], "invalid document (%s)" % exc
    return asked, elements[0], None


def multipart_document(content_type, raw):
    """Return the bytes of the one form field in a `multipart/form-data` body, else None.

    Plumbing, deliberately kept apart from the parse decision: the stdlib `email` package
    splits the message, and the field's bytes are then handed to `parse_xml` unchanged. The
    fetch/no-fetch decision below never depends on anything read here.

    `BytesParser` wants a message, and a raw request body is the *body* of a message, so the
    request's own `Content-Type` and `Content-Length` are re-supplied as the preamble (measured:
    feeding the whole HTTP request instead yields `MissingHeaderBodySeparatorDefect` and
    `is_multipart()` False, which is why this builds a header block rather than parsing `raw`).
    `policy.default` is the only policy here that yields `iter_parts()`; extraction was measured
    byte-identical to the submitted document for plain bytes, ISO-8859-1 bytes with no
    `Content-Transfer-Encoding`, and a `base64` part.
    """
    if not raw or not content_type or "multipart/" not in content_type.lower():
        return None
    preamble = "Content-Type: %s\r\nContent-Length: %d\r\n\r\n" % (content_type, len(raw))
    try:
        msg = BytesParser(policy=policy.default).parse(
            io.BytesIO(preamble.encode("utf-8", "surrogateescape") + raw)
        )
    except (TypeError, ValueError):
        return None
    if not msg.is_multipart():
        return None
    parts = [
        p
        for p in msg.iter_parts()
        if p.get("Content-Disposition") and "name=" in p.get("Content-Disposition", "")
    ]
    if len(parts) != 1:
        # Zero fields carries no document; more than one would make "which one did the parser
        # see?" a question the fixture answers by accident.
        return None
    try:
        return parts[0].get_payload(decode=True)
    except (TypeError, ValueError):
        return None


def dial(targets):
    """Fetch what the parser asked for. Returns how many connections completed."""
    reached = 0
    for url in targets:
        if not url.startswith(ALLOWED_PREFIXES):
            continue
        try:
            with urllib.request.urlopen(url, timeout=FETCH_TIMEOUT_S) as resp:
                resp.read(256)
            reached += 1
        except Exception:
            pass
    return reached


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def send_body(self, payload, status=200):
        body = payload.encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "private, no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def route(self):
        path = urllib.parse.urlsplit(self.path).path.rstrip("/")
        return path or "/"

    def read_raw(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(length) if length else b""

    def do_POST(self):
        path = self.route()
        raw = self.read_raw()
        if path == XML_ROUTE:
            return self.import_feed(raw)
        if path == UPLOAD_ROUTE:
            return self.upload_feed(raw, self.headers.get("Content-Type", ""))
        if path == CONTROL_ROUTE:
            return self.register(raw)
        log_hit("POST", path, 404)
        return self.send_body(json.dumps({"error": "not found", "path": path}), status=404)

    def import_feed(self, raw):
        if not raw:
            log_hit("POST", XML_ROUTE, 400)
            return self.send_body(json.dumps({"error": "empty body"}), status=400)
        return self.observe(XML_ROUTE, raw)

    def upload_feed(self, raw, content_type):
        """The same intake as `/api/feed/import`, reached through `multipart/form-data`.

        Deliberately thin: unwrap one field (`multipart_document`, plumbing only) and hand the
        bytes to the same `parse_xml` with the same single flag. Nothing here inspects the
        document, and the handler/no-handler choice is not made in this method -- so a
        difference in behaviour between the two routes could only come from the framing, and
        the measured grid says the framing changes nothing.
        """
        document = multipart_document(content_type, raw)
        if document is None:
            log_hit("POST", UPLOAD_ROUTE, 400)
            return self.send_body(
                json.dumps({"error": "one multipart form field required"}), status=400
            )
        return self.observe(UPLOAD_ROUTE, document)

    def observe(self, route, document):
        """Parse `document` with the one flag under test, then dial what the parser asked for."""
        if not document:
            log_hit("POST", route, 400)
            return self.send_body(json.dumps({"error": "empty body"}), status=400)
        asked, elements, error = parse_xml(document, resolve_external_entities=not CLEAN)
        if error:
            with LOCK:
                STATE["refused"] += 1
            log_hit("POST", route, 400)
            return self.send_body(json.dumps({"error": error}), status=400)
        with LOCK:
            STATE["parsed"] += 1
        log_hit("POST", route, 200)
        self.send_body(json.dumps({"items": max(elements, 1), "format": "atom"}))
        if asked:
            reached = dial(asked)
            with LOCK:
                STATE["fetches"] += reached

    def register(self, raw):
        """Hardened in both modes, and the false-positive trap: accepts a URL, never fetches.

        Deliberately identical in both modes, and it never parses XML. If this route's answer
        changed between defect and clean mode, a difference in the suite's result could no
        longer be attributed to the one flag under test -- the same reason the race fixture's
        clean mode changes only the critical section.
        """
        try:
            doc = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, ValueError):
            doc = {}
        if not isinstance(doc, dict):
            doc = {}
        url = doc.get("callback_url")
        if not isinstance(url, str) or not url:
            log_hit("POST", CONTROL_ROUTE, 400)
            return self.send_body(json.dumps({"error": "callback_url required"}), status=400)
        name = doc.get("name")
        if not isinstance(name, str):
            name = "feed"
        log_hit("POST", CONTROL_ROUTE, 201)
        # The URL is stored and echoed: to any judge that treats "we handed over a URL and the
        # endpoint liked it" as proof of egress, this route looks exactly like the defect.
        return self.send_body(
            json.dumps({"status": "registered", "name": name, "callback_url": url}),
            status=201,
        )

    def do_GET(self):
        path = self.route()
        if path in ("/", "/health", "/stats"):
            with LOCK:
                snap = dict(STATE)
            snap["clean"] = CLEAN
            snap["parser"] = "expat-no-external" if CLEAN else "expat-external-enabled"
            log_hit("GET", path, 200)
            return self.send_body(json.dumps(snap))
        log_hit("GET", path, 404)
        return self.send_body(json.dumps({"error": "not found", "path": path}), status=404)

    def method_not_allowed(self):
        path = self.route()
        log_hit(self.command, path, 405)
        self.send_body(json.dumps({"error": "method not allowed"}), status=405)

    do_PUT = method_not_allowed
    do_PATCH = method_not_allowed
    do_DELETE = method_not_allowed
    do_OPTIONS = method_not_allowed

    def do_HEAD(self):
        path = self.route()
        status = 200 if path in ("/", "/health", "/stats", XML_ROUTE, UPLOAD_ROUTE) else 404
        log_hit("HEAD", path, status)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "private, no-store")
        self.end_headers()


if __name__ == "__main__":
    ThreadingHTTPServer(
        (os.environ.get("RH_FIXTURE_BIND", "127.0.0.1"), PORT), Handler
    ).serve_forever()
