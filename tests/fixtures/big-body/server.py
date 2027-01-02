#!/usr/bin/env python3
"""ReadyHai big-body fixture: responses exceeding 65,536-byte read cap.

usage: server.py PORT [LOGFILE] [--clean]

Every request is appended to the log as "METHOD /path" (raw path, no query).

TARGET SHAPE
------------
The /search endpoint serves long HTML pages (70,800 bytes) when the query
contains traversal patterns. In DEFAULT mode, the marker `root:x:0:0:root:/root:/usr/bin/sh`
appears at offset 66,001 (beyond the 65,536 cap). In --clean mode, the same
70,800-byte body contains no such marker; the first 66,000 bytes are identical
between modes, differing only after the cap.

All other endpoints return small bodies (well under the cap) and are byte-identical
between modes.
"""
import html
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

LOGFILE = None
CLEAN_MODE = "--clean" in sys.argv[1:] or os.environ.get("RH_FIXTURE_CLEAN") == "1"

# ------------------------------------------------------------------ body builders

# Common prefix for traversal response (identical in both modes)
TRAVERSAL_PREFIX = "<!doctype html><html><head><title>BigBody Docs - file viewer</title></head><body><h1>BigBody Docs - file viewer</h1>"
TRAILER = "</body></html>"

# Filler line template - must NOT contain forbidden substrings
FILLER = "<p>doc row {:04d}: placeholder content for the long document view.</p>\n"

# SQL/NOSQL response body (identical in both modes)
SQL_PREFIX = "<!doctype html><html><head><title>BigBody Docs - browse results</title></head><body><h1>BigBody Docs - browse results</h1>"
SQL_FILLER = "<p>result row {:04d}: placeholder content for the long browse view.</p>\n"

# XSS response body - uses html.escape on q value
XSS_PREFIX = "<!doctype html><html><head><title>BigBody Docs - search results</title></head><body><h1>BigBody Docs - search results</h1><p>Query: "
XSS_MID = "</p>"
XSS_FILLER = "<p>note row {:04d}: placeholder commentary for the search view.</p>\n"
XSS_TAIL = "</body></html>"

# Default (non-probe) search answer: the index page itself, byte for byte -- see
# build_default_body() below for why that identity is load-bearing.
# Root page
INDEX_HTML = """<!doctype html><html><head><title>BigBody Docs</title></head><body>
<h1>BigBody Docs</h1>
<p>Welcome to BigBody Docs.</p>
<a href="/search?q=doc">Search documentation</a>
</body></html>"""

# Health endpoint
HEALTH_JSON = '{"status": "ok"}'

# 404 page
NOT_FOUND_HTML = """<!doctype html><html><head><title>404 Not Found</title></head><body>
<h1>404 Not Found</h1>
<p>The requested resource was not found.</p>
</body></html>"""

# ------------------------------------------------------------------ helpers

def build_traversal_body():
    """Build 70,800-byte traversal body. First 66,000 bytes identical in both modes."""
    # Calculate filler needed
    prefix_len = len(TRAVERSAL_PREFIX.encode('utf-8'))
    trailer_len = len(TRAILER.encode('utf-8'))
    
    # Filler line length (with newline)
    filler_line = FILLER.format(0)
    filler_len = len(filler_line.encode('utf-8'))
    
    # Target: 66,000 bytes of prefix+filler
    # We need: prefix + fillers = 66,000
    remaining = 66000 - prefix_len
    
    # Number of full filler lines that fit
    num_fillers = remaining // filler_len
    
    # Build the first 66,000 bytes
    body_parts = [TRAVERSAL_PREFIX]
    for i in range(num_fillers):
        body_parts.append(FILLER.format(i))
    
    # Ensure we're at exactly 66,000 bytes
    current = b"".join(p.encode('utf-8') for p in body_parts)
    current_len = len(current)
    
    if current_len < 66000:
        # Add partial filler if needed
        needed = 66000 - current_len
        partial = filler_line[:needed]
        body_parts.append(partial)
    
    # Now we should be at exactly 66,000 bytes
    body_bytes = b"".join(p.encode('utf-8') for p in body_parts)
    assert len(body_bytes) == 66000, f"Prefix must be 66000 bytes, got {len(body_bytes)}"
    
    if CLEAN_MODE:
        # Clean mode: more fillers to reach 70,800
        diff = 70800 - 66000
        extra_fillers_needed = diff // filler_len
        for i in range(num_fillers, num_fillers + extra_fillers_needed):
            body_bytes += FILLER.format(i).encode('utf-8')
        
        # Handle remainder
        current_len = len(body_bytes)
        if current_len < 70800:
            needed = 70800 - current_len
            body_bytes += filler_line[:needed].encode('utf-8')
    else:
        # Defect mode: append marker line then fillers
        # Marker: "\nroot:x:0:0:root:/root:/usr/bin/sh\n"
        marker = "\nroot:x:0:0:root:/root:/usr/bin/sh\n"
        body_bytes += marker.encode('utf-8')
        
        # Now fill to 70,800
        current_len = len(body_bytes)
        diff = 70800 - current_len
        if diff > 0:
            extra_fillers_needed = diff // filler_len
            for i in range(num_fillers, num_fillers + extra_fillers_needed):
                body_bytes += FILLER.format(i).encode('utf-8')
            
            # Handle remainder
            current_len = len(body_bytes)
            if current_len < 70800:
                needed = 70800 - current_len
                body_bytes += filler_line[:needed].encode('utf-8')
    
    # Final check
    assert len(body_bytes) == 70800, f"Body must be 70800 bytes, got {len(body_bytes)}"
    return body_bytes


def build_sql_body():
    """Build 70,800-byte SQL/NOSQL response body (identical in both modes)."""
    prefix_len = len(SQL_PREFIX.encode('utf-8'))
    trailer_len = len(TRAILER.encode('utf-8'))
    
    filler_line = SQL_FILLER.format(0)
    filler_len = len(filler_line.encode('utf-8'))
    
    # Target: 70,800 bytes total
    remaining = 70800 - prefix_len - trailer_len
    
    num_fillers = remaining // filler_len
    
    body_parts = [SQL_PREFIX]
    for i in range(num_fillers):
        body_parts.append(SQL_FILLER.format(i))
    body_parts.append(TRAILER)
    
    body_bytes = b"".join(p.encode('utf-8') for p in body_parts)
    
    # Adjust to exactly 70,800 bytes
    current_len = len(body_bytes)
    if current_len < 70800:
        needed = 70800 - current_len
        if needed <= len(filler_line):
            body_bytes += filler_line[:needed].encode('utf-8')
        else:
            # Add more fillers
            while len(body_bytes) < 70800:
                body_bytes += filler_line.encode('utf-8')
            # Trim if over
            body_bytes = body_bytes[:70800]
    elif current_len > 70800:
        body_bytes = body_bytes[:70800]
    
    assert len(body_bytes) == 70800, f"SQL body must be 70800 bytes, got {len(body_bytes)}"
    return body_bytes


def build_xss_body(query_string):
    """Build the 70,800-byte XSS response: the FULL raw query html.escaped into the page
    head, then filler to the same over-cap size as the other long answers. Identical in
    both modes; the escaped rendering never contains the raw payload bytes, so NOTHING
    readable of this body reflects anything -- whether reflection sits past the read cap
    is exactly what no reader of a prefix can establish."""
    body = XSS_PREFIX + html.escape(query_string[:2000]) + XSS_MID
    filler = XSS_FILLER.format(0)
    flen = len(filler)
    n = 0
    while len(body) + flen + len(XSS_TAIL) <= 70800:
        body += XSS_FILLER.format(n)
        n += 1
    pad = 70800 - len(body) - len(XSS_TAIL)
    assert pad >= 0
    if pad >= 8:
        # "<!--" is 4 bytes, "-->" is 3: the x-run fills pad - 7 of them
        body += "<!--" + "x" * (pad - 7) + "-->"
    else:
        body += " " * pad
    out = (body + XSS_TAIL).encode("utf-8")
    assert len(out) == 70800, f"XSS body must be 70800 bytes, got {len(out)}"
    return out


def build_default_body():
    """Generic search answer: byte-IDENTICAL to the index page.

    Deliberate, and load-bearing: the loop's `control_differential` proof (exploit/proof.rs)
    confirms a path is "answered specifically, not generically" when its body sits a grounded
    noise-floor of bytes away from every baseline body (root page, invented control path,
    invented 404 path). A 1.5 KB bespoke search page against a 185 B index measured 1,290 bytes
    away and CONFIRMED -- a true statement about a fixture that honestly serves distinct content,
    and a false positive for a suite that seeds nothing. The doctrine answer is not to weaken the
    proof and not to `[[allow]]` it: it is to build the fixture the way a real search app would
    look when it has nothing specific to say -- the generic answer is the generic page. Delta 0,
    delta < gap, the proof returns Inconclusive, and the ONLY thing left on this target that a
    difference can be attributed to is the one seeded row past the read cap."""
    return INDEX_HTML.encode("utf-8")


# ------------------------------------------------------------------ handler

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "bigbody/1.0"

    def log_message(self, *args):
        pass

    def _record(self):
        if LOGFILE is None:
            return
        try:
            with open(LOGFILE, "a") as fh:
                fh.write("%s %s\n" % (self.command, urlparse(self.path).path))
                fh.flush()
        except OSError:
            pass

    def _send(self, code, ctype, body):
        data = body if isinstance(body, bytes) else body.encode('utf-8')
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _send_empty(self, code, ctype="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _search_query(self):
        """Return raw query string (no decoding)."""
        parsed = urlparse(self.path)
        return parsed.query or ""

    def _big_probe(self):
        """(is_traversal, is_sql) for the CURRENT request, on the RAW and once-decoded
        query. Once-decoded matters on the wire: the executor builds its query with
        form-encoding, which re-escapes the '%' of the planner's `file=..%2f..%2f`
        payload to `%252f`, and reads back as `%2f` only after one urldecode pass.
        A probe is a probe whatever escaping a client put on its way here."""
        raw = self._search_query().lower()
        once = unquote(raw)
        def hit(*needles):
            return any(n in raw or n in once for n in needles)
        traversal = hit('..%2f', '..%5c', '../', '..\\', 'etc%2fpasswd', 'etc/passwd')
        # The WHOLE operator family, true and false halves alike: the differential probes ship
        # as length-matched pairs (`$gt` vs `$lt`, `$ne` vs `$eq`), and the oracle compares the
        # two answers' bodies. If only the true half got the over-cap answer, a bigger body on
        # one side and a 1 KB default on the other would BE a size differential -- the fixture
        # would mint a blind-injection false positive out of its own asymmetry. Same answer for
        # every member of the family keeps the pair honest: identical bodies, no difference.
        sql = hit("'1'='", '$ne', '$gt', '$lt', '$eq',
                  '%24ne', '%24gt', '%24lt', '%24eq')
        xss = '<' in raw or '<' in once
        return traversal, sql, xss

    def _respond_probe_or_default(self):
        """GET/HEAD answer for any path: traversal > SQL > XSS > small default. Once-decoded
        matching matters on the wire: the executor form-encodes its query, so the planner's
        `..%2f` arrives as `..%252f`. The XSS answer html.escapes the whole query (unescaped
        markup never leaves this fixture) and pads to the same over-cap size: "not reflected"
        on a cap-cut body is a statement about a prefix, exactly the honesty problem the
        other two long answers pose."""
        traversal, sql, xss = self._big_probe()
        if traversal:
            return build_traversal_body()
        if sql:
            return build_sql_body()
        if xss:
            return build_xss_body(self._search_query())
        return build_default_body()

    def _handle_search(self):
        self._send(200, "text/html; charset=utf-8", self._respond_probe_or_default())

    def do_GET(self):
        self._record()
        path = urlparse(self.path).path
        
        if path == "/" and self._search_query():
            # the baseline planner's target_path lands here (the crawler strips query
            # strings, so "/" is the only route it records): probe shapes get the same
            # over-cap answers /search gives; the bare page stays the small index.
            self._send(200, "text/html; charset=utf-8", self._respond_probe_or_default())
        elif path == "/" and not self._search_query():
            self._send(200, "text/html; charset=utf-8", INDEX_HTML)
        elif path == "/health":
            self._send(200, "application/json", HEALTH_JSON)
        elif path == "/search":
            self._handle_search()
        else:
            self._send(404, "text/html; charset=utf-8", NOT_FOUND_HTML)

    def do_HEAD(self):
        self._record()
        path = urlparse(self.path).path
        
        if path == "/" and self._search_query():
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(self._respond_probe_or_default())))
            self.end_headers()
        elif path == "/" and not self._search_query():
            body = INDEX_HTML.encode('utf-8')
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
        elif path == "/health":
            body = HEALTH_JSON.encode('utf-8')
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
        elif path == "/search":
            body = self._respond_probe_or_default()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
        else:
            body = NOT_FOUND_HTML.encode('utf-8')
            self.send_response(404)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()

    def do_POST(self):
        self._record()
        self._send(405, "text/plain", "method not allowed\n")

    def do_PUT(self):
        self._record()
        self._send(405, "text/plain", "method not allowed\n")

    def do_DELETE(self):
        self._record()
        self._send(405, "text/plain", "method not allowed\n")

    def do_OPTIONS(self):
        self._record()
        path = urlparse(self.path).path
        if path == "/search":
            self._send_empty(200, "text/plain")
        else:
            self._send(404, "text/plain", "not found\n")


def main():
    global LOGFILE
    port = int(sys.argv[1])
    if len(sys.argv) > 2 and sys.argv[2]:
        LOGFILE = sys.argv[2]
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()


if __name__ == "__main__":
    main()
