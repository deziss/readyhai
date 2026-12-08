// DevTools harvest for a browser the operator already started.
//
// Using a real browser is only worth it for the data a launched headless one cannot give: warm
// navigation timings, the resources that actually cost time, JS heap, and the CDP-level view of
// console messages, blocked responses and failed requests. Everything here is therefore *additive*:
// the pure helpers return `undefined` (never 0, never 'ok') when a number cannot be derived, and
// the CDP listener attaches only when a session can actually be opened. An absent metric is
// rendered "not measured" downstream; an invented zero would read as a passing measurement.
//
// The pure functions take plain values, so they are testable without a browser or a network.

/** Refined longtask total: the part of each task beyond the 50 ms it costs nobody. */
export function totalBlockingTime(longTasks) {
  if (!Array.isArray(longTasks) || !longTasks.length) return undefined;
  const tbt = longTasks.reduce((t, d) => t + Math.max(0, (Number(d) || 0) - 50), 0);
  return Math.round(tbt) || undefined;
}

/** A finite non-negative rounded number, or undefined. Guards every metric the same way. */
const num = (v) => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.round(v) : undefined);

/**
 * Navigation-timing derived metrics (FCP, TBT, DCL, load). Only the metrics that could be derived
 * are present, so a browser without paint entries does not report a 0 ms first paint.
 */
export function navMetrics({ paintEntries, navEntry, longTasks } = {}) {
  const fcp = (Array.isArray(paintEntries) ? paintEntries : []).find((e) => e?.name === 'first-contentful-paint');
  const out = {
    fcp_ms: num(fcp?.startTime),
    tbt_ms: totalBlockingTime(longTasks),
    dom_content_loaded_ms: num(navEntry?.domContentLoadedEventEnd),
    load_ms: num(navEntry?.loadEventEnd),
  };
  return Object.fromEntries(Object.entries(out).filter(([, v]) => v !== undefined));
}

/**
 * Top-N slowest resources with transfer sizes. `transferSize` is 0 for anything served from cache,
 * which is honest for a warm browser, and it is reported next to the duration that cost time.
 */
export function slowestResources(entries, limit = 8) {
  if (!Array.isArray(entries)) return undefined;
  const rows = entries
    .filter((e) => Number.isFinite(e?.duration) && e.duration > 0)
    .map((e) => ({
      url: String(e.name || '').slice(0, 240),
      duration_ms: Math.round(e.duration),
      transfer_bytes: Number.isFinite(e.transferSize) ? e.transferSize : undefined,
    }))
    .sort((a, b) => b.duration_ms - a.duration_ms)
    .slice(0, Math.max(1, limit));
  return rows.length ? rows : undefined;
}

/** JS heap from `performance.memory` (Chromium only, and historically instrumentation-gated). */
export function heapMetrics(mem) {
  const used = num(mem?.usedJSHeapSize);
  const total = num(mem?.totalJSHeapSize);
  if (used === undefined && total === undefined) return undefined;
  return Object.fromEntries(
    Object.entries({ js_heap_used_bytes: used, js_heap_total_bytes: total }).filter(([, v]) => v !== undefined),
  );
}

/**
 * One in-page collector for everything above. It runs inside the page so it must stay
 * self-contained; it returns raw entries and the pure helpers turn them into the record.
 */
export const collectVitalsExtras = () => {
  const g = (t) => {
    try {
      return performance.getEntriesByType(t);
    } catch {
      return [];
    }
  };
  const nav = performance.getEntriesByType('navigation')[0];
  return {
    paints: g('paint').map((e) => ({ name: e.name, startTime: e.startTime })),
    longTasks: g('longtask').map((e) => e.duration),
    resources: g('resource')
      .slice(0, 300)
      .map((e) => ({ name: e.name, duration: e.duration, transferSize: e.transferSize })),
    nav: nav
      ? { domContentLoadedEventEnd: nav.domContentLoadedEventEnd, loadEventEnd: nav.loadEventEnd }
      : null,
    memory: performance.memory
      ? { usedJSHeapSize: performance.memory.usedJSHeapSize, totalJSHeapSize: performance.memory.totalJSHeapSize }
      : null,
  };
};

/**Full per-page vitals additions from a `collectVitalsExtras()` payload.*/
export function vitalsExtras(raw) {
  if (!raw) return {};
  const merged = {
    ...navMetrics({ paintEntries: raw.paints, navEntry: raw.nav, longTasks: raw.longTasks }),
    ...(heapMetrics(raw.memory) || {}),
    slow_resources: slowestResources(raw.resources),
  };
  // Keys with no value are dropped rather than serialised as null: a null in the JSON would read
  // back as a measured zero on the Rust side.
  return Object.fromEntries(Object.entries(merged).filter(([, v]) => v !== undefined));
}

/** Console/exception source position from a CDP location: `path:line:col` (1-based for humans). */
export function positionOf(location) {
  const l = location || {};
  const line = Number.isFinite(l.lineNumber) ? l.lineNumber + 1 : undefined;
  if (line === undefined) return undefined;
  const col = Number.isFinite(l.columnNumber) ? l.columnNumber + 1 : undefined;
  const raw = l.url || '';
  const file = raw.replace(/^https?:\/\/[^/]+/, '') || raw || '?';
  return col === undefined ? `${file}:${line}` : `${file}:${line}:${col}`;
}

/**
 * Opens the CDP session of one page and records what a Playwright listener cannot see: source
 * positions, responses blocked by CSP/extension, and request-level failures. The session is
 * page-scoped on purpose — a browser-level session would mix the operator's other tabs into this
 * page's record, which is worse than not measuring.
 *
 * Returns `undefined` when no session could be opened (non-Chromium engine, or a CDP connection
 * that will not grant one); the caller then omits the fields entirely.
 */
export async function attachDevtoolsSession(page, trunc = (s, n = 240) => String(s).slice(0, n)) {
  let session = null;
  try {
    const ctx = page.context();
    if (typeof ctx.newCDPSession !== 'function') return undefined;
    session = await ctx.newCDPSession(page);
    // Each domain is enabled on its own: a browser that refuses one still answers the others.
    await Promise.all(['Log.enable', 'Runtime.enable', 'Network.enable'].map((m) => session.send(m).catch(() => {})));
  } catch {
    return undefined;
  }
  return { collect: cdpRecorder(session, trunc), detach: async () => { try { await session.detach(); } catch {} } };
}

/** Wires the CDP events of an open session into the per-page additions object. */
function cdpRecorder(session, trunc) {
  const detail = { console_positions: [], blocked: [], request_failures: [] };
  const push = (list, row, cap) => { if (list.length < cap) list.push(row); };
  const on = (method, fn) => { try { session.on(method, fn); } catch {} };
  on('Log.entryAdded', (e) => {
    const en = e?.entry || {};
    if (en.level !== 'error') return;
    push(detail.console_positions, { text: trunc(en.text, 240), at: positionOf(en), source: en.source || undefined }, 20);
  });
  on('Runtime.exceptionThrown', (e) => {
    const d = e?.exceptionDetails || {};
    const at = positionOf(d) || positionOf(d?.stackTrace?.callFrames?.[0]);
    push(detail.console_positions, { text: trunc(d?.exception?.description ?? d?.text ?? 'exception', 240), at }, 20);
  });
  on('Network.responseReceived', (e) => {
    const r = e?.response || {};
    const reason = Array.isArray(r.blockedPatterns) && r.blockedPatterns.length
      ? r.blockedPatterns.join(',')
      : r.protocol === 'blocked' ? 'blocked' : undefined;
    if (reason) push(detail.blocked, { url: trunc(r.url, 240), reason: trunc(reason, 80) }, 20);
  });
  on('Network.loadingFailed', (e) => {
    if (!e?.requestId) return;
    push(detail.request_failures, { error: trunc(e.errorText || 'failed', 120), type: e.type || undefined }, 30);
  });
  return () => ({
    // The flag says a DevTools session was open on this page: an empty record below then means
    // "watched and clean", which is not the same as "never watched".
    cdp_watch: true,
    console_positions: detail.console_positions.length ? detail.console_positions : undefined,
    blocked: detail.blocked.length ? detail.blocked : undefined,
    request_failures: detail.request_failures.length ? detail.request_failures : undefined,
  });
}
