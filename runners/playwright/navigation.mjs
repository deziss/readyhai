// What a failed page.goto() means, and how the report must say so.
//
// Why this exists: the crawler used to push `navigation failed: <message>` into the same
// `page_errors` list that Chromium's `pageerror` event feeds. Anything reading that list then
// reported a High "Uncaught JavaScript exception" for a page whose script never ran -- a DNS
// failure, a refused connection, a TLS error or a 15s timeout became a JavaScript bug, and the
// real problem (this URL is unreachable) went unreported.

/// First line of an error, bounded.
export function trunc(e, n = 300) {
  return String(e ?? '').slice(0, n);
}

/// Classify a `page.goto()` / navigation rejection.
/// Returns { kind, message } where `kind` is one of:
///   'timeout'  -- the page did not respond in time (the server may be fine but slow)
///   'net'      -- DNS/refused/reset/TLS: nothing answered at that address
///   'aborted'  -- the browser tore the page down underneath us (a coverage gap, not the site)
///   'other'    -- a real navigation error worth reading about
/// Never returns 'exception': a navigation failure is not a page's JavaScript failing.
export function classifyNavError(err) {
  const msg = trunc(err && err.message ? err.message : err, 600);
  const lower = msg.toLowerCase();
  if (/timeout of \d+ms exceeded|exceeded|timed out/.test(lower)) return { kind: 'timeout', message: msg };
  if (/net::err|getaddrinfo|enotfound|econnrefused|econnreset|econnaborted|eHOST_UNREACHABLE|EAI_|ERR_NAME_NOT_RESOLVED|ERR_CONNECTION|ERR_EMPTY_RESPONSE|ERR_INSECURE|ERR_CERT|SSL|certificate/.test(lower)) {
    return { kind: 'net', message: msg };
  }
  if (/target closed|has been closed|execution context|browser context|closed down|deadline/.test(lower)) {
    return { kind: 'aborted', message: msg };
  }
  return { kind: 'other', message: msg };
}

/// True for the marker the crawler writes when the crawler itself aborted a page on purpose,
/// which is a coverage gap and must never be counted as an exception or a site defect.
export const ABORT_MARKER = 'crawler: ';

/// Turn a navigation failure into the two fields the report carries:
/// `nav_error` (what stopped us) and — only for a genuinely unexpected error — a page_error entry.
/// `page_errors` stays reserved for real uncaught exceptions.
export function navFailureFields(err) {
  const { kind, message } = classifyNavError(err);
  const detail = kind === 'timeout' ? `${ABORT_MARKER}timeout navigating to page` : `${ABORT_MARKER}navigation error`;
  return {
    status: 0,
    nav_error: `${detail}: kind=${kind} ${message}`.slice(0, 300),
    // Nothing is pushed to page_errors: no code on the page ran, so no claim about its JS is possible.
    page_error: null,
  };
}
