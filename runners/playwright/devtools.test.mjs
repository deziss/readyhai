// Unit tests for the pure helpers in devtools.mjs: `node --test runners/playwright/devtools.test.mjs`.
// They need no browser and no network, which is the point of keeping the maths in this module.
import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import {
  attachDevtoolsSession,
  heapMetrics,
  navMetrics,
  positionOf,
  slowestResources,
  totalBlockingTime,
  vitalsExtras,
} from './devtools.mjs';

test('totalBlockingTime sums only the part of a task over 50ms', () => {
  assert.equal(totalBlockingTime([120, 80, 30]), 70 + 30);
  assert.equal(totalBlockingTime([20]), undefined, 'no blocking time is not 0 ms of blocking');
  assert.equal(totalBlockingTime([]), undefined);
  assert.equal(totalBlockingTime(undefined), undefined);
  assert.equal(totalBlockingTime([300.4]), 250, 'rounded');
});

test('navMetrics omits whatever the browser did not record', () => {
  const full = navMetrics({
    paintEntries: [{ name: 'fp', startTime: 400 }, { name: 'first-contentful-paint', startTime: 812.6 }],
    navEntry: { domContentLoadedEventEnd: 610.2, loadEventEnd: 1200.8 },
    longTasks: [200],
  });
  assert.deepEqual(full, { fcp_ms: 813, tbt_ms: 150, dom_content_loaded_ms: 610, load_ms: 1201 });
  // A navigation entry that has not finished reports -1/0-style junk: never a fake measurement.
  assert.deepEqual(navMetrics({ navEntry: { domContentLoadedEventEnd: -1, loadEventEnd: 0 } }), { load_ms: 0 });
  assert.deepEqual(navMetrics({}), {});
  assert.deepEqual(navMetrics(), {});
  assert.deepEqual(navMetrics({ paintEntries: [{ name: 'fp', startTime: 100 }] }), {});
});

test('slowestResources ranks by duration and keeps transfer sizes', () => {
  const rows = slowestResources([
    { name: 'https://x/app.js', duration: 40.2, transferSize: 12000 },
    { name: 'https://x/slow.css', duration: 900, transferSize: 0 },
    { name: 'https://x/zero', duration: 0, transferSize: 5 },
    { name: 'https://x/nolen' },
  ]);
  assert.equal(rows.length, 2, 'zero-duration and non-measurable entries drop out');
  assert.equal(rows[0].url, 'https://x/slow.css');
  assert.equal(rows[0].transfer_bytes, 0, 'a cached asset really did transfer nothing');
  assert.equal(rows[1].duration_ms, 40);
  assert.equal(slowestResources([]), undefined);
  assert.equal(slowestResources(undefined), undefined);
  assert.equal(slowestResources([{ name: 'a', duration: 5 }], 0).length, 1, 'limit is clamped to at least 1');
});

test('heapMetrics reports the JS heap only when the browser exposes one', () => {
  assert.deepEqual(heapMetrics({ usedJSHeapSize: 12345.6, totalJSHeapSize: 30000 }), {
    js_heap_used_bytes: 12346,
    js_heap_total_bytes: 30000,
  });
  assert.equal(heapMetrics(undefined), undefined, 'Firefox and WebKit have no performance.memory');
  assert.equal(heapMetrics({}), undefined);
});

test('positionOf turns a CDP location into a human path:line:col', () => {
  assert.equal(positionOf({ url: 'https://app.test/static/app.js', lineNumber: 9, columnNumber: 4 }), '/static/app.js:10:5');
  assert.equal(positionOf({ url: 'app.js', lineNumber: 0 }), 'app.js:1');
  assert.equal(positionOf({ lineNumber: 3 }), '?:4', 'no url is disclosed as unknown, never guessed');
  assert.equal(positionOf({}), undefined);
  assert.equal(positionOf(undefined), undefined);
});

test('vitalsExtras merges the collector payload and omits the unavailable', () => {
  const full = vitalsExtras({
    paints: [{ name: 'first-contentful-paint', startTime: 500 }],
    longTasks: [100],
    resources: [{ name: 'a', duration: 10, transferSize: 3 }],
    nav: { domContentLoadedEventEnd: 200, loadEventEnd: 300 },
    memory: { usedJSHeapSize: 1, totalJSHeapSize: 2 },
  });
  assert.deepEqual(full, {
    fcp_ms: 500,
    tbt_ms: 50,
    dom_content_loaded_ms: 200,
    load_ms: 300,
    js_heap_used_bytes: 1,
    js_heap_total_bytes: 2,
    slow_resources: [{ url: 'a', duration_ms: 10, transfer_bytes: 3 }],
  });
  // The Firefox-shaped payload: paints and navigation timing exist, heap does not.
  const partial = vitalsExtras({ paints: [], longTasks: [], resources: [], nav: null, memory: null });
  assert.deepEqual(partial, {});
  assert.deepEqual(vitalsExtras(undefined), {});
  assert.deepEqual(vitalsExtras(null), {});
});

// A fake Playwright context/page/CDP session: enough surface for attachDevtoolsSession, and proof
// of the degrade paths without a browser.
function fakePage({ session, throwOnSession = false } = {}) {
  const ev = new EventEmitter();
  const sends = [];
  const s = session || Object.assign(ev, {
    send: async (m) => { sends.push(m); },
    detach: async () => {},
  });
  const page = {};
  page.context = () => ({
    newCDPSession: async () => {
      if (throwOnSession) throw new Error('not supported');
      if (!s) throw new Error('no session');
      return s;
    },
  });
  return { page, session: s, sends };
}

test('attachDevtoolsSession records the DevTools-only detail', async () => {
  const f = fakePage();
  const cdp = await attachDevtoolsSession(f.page, (s, n = 240) => String(s).slice(0, n));
  assert.ok(cdp, 'a session that opens is used');
  assert.deepEqual(f.sends.sort(), ['Log.enable', 'Network.enable', 'Runtime.enable']);
  // Nothing seen yet is reported as absent keys once serialised (undefined), never an empty list
  // or a zero, so Rust reads "not measured" rather than "clean". The `cdp_watch` flag survives the
  // round trip because it is a real measurement: it says a DevTools session watched this page, so
  // the empty record means "watched and clean", not "nobody looked".
  assert.deepEqual(JSON.parse(JSON.stringify(cdp.collect())), { cdp_watch: true });

  f.session.emit('Log.entryAdded', { entry: { level: 'error', text: 'boom', url: 'https://a/app.js', lineNumber: 4, columnNumber: 2, source: 'rendering' } });
  f.session.emit('Runtime.exceptionThrown', { exceptionDetails: { text: 'Uncaught', url: 'app.js', lineNumber: 0, columnNumber: 7, exception: { description: 'Uncaught TypeError: x' } } });
  f.session.emit('Network.responseReceived', { response: { url: 'https://a/x.js', blockedPatterns: ['csp'] } });
  f.session.emit('Network.loadingFailed', { requestId: '1', errorText: 'net::ERR_CONNECTION_REFUSED', type: 'Script' });
  const d = cdp.collect();
  assert.equal(d.console_positions.length, 2);
  assert.equal(d.console_positions[0].at, '/app.js:5:3');
  assert.equal(d.console_positions[0].source, 'rendering');
  assert.equal(d.console_positions[1].text, 'Uncaught TypeError: x');
  assert.deepEqual(d.blocked, [{ url: 'https://a/x.js', reason: 'csp' }]);
  assert.deepEqual(d.request_failures, [{ error: 'net::ERR_CONNECTION_REFUSED', type: 'Script' }]);
  // Warnings are not errors: the console-error count stays the page's own business.
  f.session.emit('Log.entryAdded', { entry: { level: 'warning', text: 'meh' } });
  assert.equal(cdp.collect().console_positions.length, 2);
  await cdp.detach();
});

test('attachDevtoolsSession degrades to nothing when CDP is unavailable', async () => {
  assert.equal(await attachDevtoolsSession(fakePage({ throwOnSession: true }).page), undefined);
  assert.equal(await attachDevtoolsSession({ context: () => ({}) }, String), undefined, 'no newCDPSession at all');
  assert.equal(await attachDevtoolsSession({ context: () => { throw new Error('closed'); } }, String), undefined);
});

test('a refused CDP domain still leaves the other domains usable', async () => {
  const ev = new EventEmitter();
  const sends = [];
  const session = Object.assign(ev, {
    send: (m) => (m === 'Log.enable' ? Promise.reject(new Error('denied')) : Promise.resolve(sends.push(m))),
    detach: async () => {},
  });
  const page = { context: () => ({ newCDPSession: async () => session }) };
  const cdp = await attachDevtoolsSession(page, String);
  assert.ok(cdp, 'a partial session is still a session');
  session.emit('Network.loadingFailed', { requestId: '9', errorText: 'net::ERR_ABORTED' });
  assert.deepEqual(cdp.collect().request_failures, [{ error: 'net::ERR_ABORTED', type: undefined }]);
});
