// Lighthouse lab audit. usage: node lighthouse.mjs [/out/qa-lh-input.json]
// Input : {urls[], base_url, form_factor, throttled, a11y_only, deadline_ms, skip_audits[]}
// Output: /out/qa-lh.json  (+ /out/lh/<n>.html, the full HTML reports a human opens; the Rust
//         side copies that directory into <run>/artifacts/ui/lh, and findings cite it as evidence)
// Timing: `deadline_ms` is the whole budget, Chrome startup included. The caller must give the
//         container a timeout strictly larger than it (~30 s of margin), otherwise the container
//         is SIGKILLed and even the pages that finished never reach the host.
//
// Why a separate script from qa.mjs: Lighthouse launches Chrome with its own flags, throttling
// and emulation, and sharing a browser with the crawl produces numbers that describe neither run.
// Attaching to the operator's browser is deliberately not offered here: Lighthouse needs a Chrome
// it launched itself (CPU throttling + clean profile), and a real user profile measures that
// profile's extensions, not the product.
//
// LHR fields this file depends on — check them against the pinned lighthouse version on a bump,
// because `#[serde(default)]` on the Rust side turns renamed keys into silent zeros:
//   lhr.categories[].{score,auditRefs[].id}, lhr.audits[].{score,numericValue,title,displayValue,
//   scoreDisplayMode}, lhr.finalDisplayedUrl, lhr.lighthouseVersion, lhr.runtimeError, runner.report
import fs from 'node:fs';
import path from 'node:path';
import lighthouse from 'lighthouse';
import { launch } from 'chrome-launcher';
import { chromium } from 'playwright';
// Merge fragment, not an `extends` target: see buildConfig.
import desktopConfig from 'lighthouse/core/config/desktop-config.js';

const OUT = process.env.QA_OUT || '/out';
const AUDIT_BAR = 0.9; // the bar Lighthouse itself calls "orange"
const MAX_PAGES = 10;
const MAX_REPORTS = 5;
const MAX_AUDITS_PER_CATEGORY = 4;
// Chrome needs ~15 s to start, and every audited page reloads several times under emulation.
const SETUP_MS = 90_000;
const PER_PAGE_MS = 70_000;

const empty = () => ({ lh_version: '', form_factor: 'mobile', pages: [], notes: [] });
let out = empty();
const note = (m) => { out.notes.push(m); console.log(`[lh] ${m}`); };
// Progressive flush: on a container timeout docker sends SIGKILL, so results written only at the
// end of the run would be lost wholesale and "measured three pages" would look like "never asked".
// Creates OUT itself: an unreadable input is precisely the case where the honest record still has
// to reach the file, and swallowing ENOENT here would turn "could not even start" back into silence.
const flush = () => {
  try {
    fs.mkdirSync(OUT, { recursive: true });
    fs.writeFileSync(path.join(OUT, 'qa-lh.json'), JSON.stringify(out, null, 2));
  } catch { /* disk unavailable: nothing to salvage */ }
};

// Lighthouse drives Chrome by CDP *port*, so it needs the binary path up front. The runner image
// installs no system Chrome — Playwright's Chromium is the only one — so ask Playwright where it
// lives rather than trusting chrome-launcher's search paths.
function chromePath() {
  if (process.env.CHROME_PATH && fs.existsSync(process.env.CHROME_PATH)) return process.env.CHROME_PATH;
  try {
    const p = chromium.executablePath();
    if (p && fs.existsSync(p)) return p;
  } catch { /* no browser installed in this image */ }
  return undefined;
}

// Same row key as qa.mjs (pathname + search): the coverage matrix merges rows by exact string, so
// a pathname-only key here would split one route into two half-covered rows.
function rowPath(u) {
  try {
    const x = new URL(u);
    return x.pathname + (x.search || '') || '/';
  } catch {
    return '/';
  }
}

// Lighthouse accepts only `extends: 'lighthouse:default'`, so the desktop preset is merged in as
// a settings fragment instead. Hard-coding just `formFactor: 'desktop'` leaves the inherited
// `screenEmulation.mobile: true`, and Lighthouse then rejects *every* page with
// "Screen emulation mobile setting (true) does not match formFactor setting (desktop)" — a run
// that reads as a broken target but is a broken config.
function buildConfig(input, formFactor) {
  const preset = formFactor === 'desktop' ? desktopConfig.settings : {};
  return {
    extends: 'lighthouse:default',
    settings: {
      ...preset,
      output: 'html',
      onlyCategories: input.a11y_only === true ? ['accessibility'] : ['performance', 'accessibility', 'best-practices', 'seo'],
      // ReadyHai owns the target's load budget, so an unthrottled run measures one page load
      // instead of the emulated CPU slowdown plus a shaped network. Both modes stay honest
      // because the report says which one produced the numbers.
      throttlingMethod: input.throttled === false ? 'provided' : 'simulate',
      maxWaitForLoad: 35_000,
      // Anything not an array here makes every lighthouse() call throw inside Lighthouse with a
      // message that reads like a Lighthouse bug, so validate rather than pass through.
      skipAudits: Array.isArray(input.skip_audits) ? input.skip_audits.filter((s) => typeof s === 'string') : [],
    },
  };
}

// Scores pass through unrounded: `+(0.8996).toFixed(3) === 0.9`, and the Rust bar test is a strict
// `<`, so rounding would report a page that misses the bar as sitting exactly on it.
const categoriesOf = (lhr, enabled) => Object.fromEntries(
  Object.entries(lhr.categories || {})
    .filter(([id, c]) => enabled.includes(id) && typeof c?.score === 'number')
    .map(([id, c]) => [id, c.score]),
);

// Rounded up, never down: a measurement just past a "poor" threshold must not be rounded back
// under it, because the Rust side reports on `>` and a rounded-down value hides a fail.
const ceilTo = (v, places) => Math.ceil(v * 10 ** places) / 10 ** places;
const METRIC_AUDITS = {
  'first-contentful-paint': ['fcp_ms', 0], 'largest-contentful-paint': ['lcp_ms', 0],
  'total-blocking-time': ['tbt_ms', 0], 'cumulative-layout-shift': ['cls', 4], 'speed-index': ['speed_index_ms', 0],
};
// Keys are omitted when the audit did not run (e.g. accessibility-only), never zeroed: 0 ms is a
// measurement, absence is not, and the Rust side must be able to tell them apart.
function metricsOf(audits) {
  const m = {};
  for (const [audit, [key, places]] of Object.entries(METRIC_AUDITS)) {
    const v = audits[audit]?.numericValue;
    if (typeof v === 'number') m[key] = ceilTo(v, places);
  }
  return m;
}

const worthReporting = (x) => typeof x?.score === 'number' && x.score < AUDIT_BAR
  && x.scoreDisplayMode !== 'informative' && x.scoreDisplayMode !== 'notApplicable' && x.scoreDisplayMode !== 'manual';

// Capped per category, not globally: one category's failures must not crowd another's out of the
// report, because the Rust finding names these audits as the things to fix.
function failingAudits(lhr, enabled, catsOf) {
  const picked = new Map();
  for (const cid of enabled) {
    for (const ref of lhr.categories?.[cid]?.auditRefs || []) {
      const a = lhr.audits?.[ref.id];
      if (worthReporting(a) && !picked.has(a.id)) picked.set(a.id, a);
    }
  }
  const listed = [];
  for (const cid of enabled) {
    const inCat = [...picked.values()].filter((a) => (catsOf.get(a.id) || []).includes(cid));
    for (const a of inCat.sort((x, y) => x.score - y.score).slice(0, MAX_AUDITS_PER_CATEGORY)) listed.push(a);
  }
  const uniq = [...new Set(listed)].sort((x, y) => x.score - y.score);
  return uniq.map((x) => ({
    id: x.id,
    title: (x.title || x.id).slice(0, 160),
    score: x.score,
    display_value: String(x.displayValue ?? '').slice(0, 120),
    categories: (catsOf.get(x.id) || []).filter((c) => enabled.includes(c)),
  }));
}

function normalize(lhr, url, reportPath, enabled) {
  const catsOf = new Map();
  for (const [cid, cat] of Object.entries(lhr.categories || {})) {
    if (!enabled.includes(cid)) continue;
    for (const ref of cat.auditRefs || []) catsOf.set(ref.id, [...(catsOf.get(ref.id) || []), cid]);
  }
  const categories = categoriesOf(lhr, enabled);
  const page = {
    url, final_url: lhr.finalDisplayedUrl || url, path: rowPath(url),
    categories, metrics: metricsOf(lhr.audits || {}), audits: [], error: null,
  };
  if (reportPath) page.report = reportPath;
  // Never only when *nothing* scored: a page whose accessibility category died mid-run must say
  // so instead of quietly reporting two categories and no third.
  const runtime = lhr.runtimeError;
  const incomplete = enabled.some((cid) => !(cid in categories));
  if (runtime?.code && runtime.code !== 'NO_ERROR') {
    page.error = `${runtime.code}: ${String(runtime.message ?? '').slice(0, 200)}`.trim();
  } else if (incomplete && Object.keys(categories).length) {
    page.error = `INCOMPLETE_AUDIT: categories did not return a score: ${enabled.filter((cid) => !(cid in categories)).join(', ')}`;
  } else if (!Object.keys(categories).length) {
    page.error = 'NO_SCORES: lighthouse returned no category scores';
  }
  if (!page.error) page.audits = failingAudits(lhr, enabled, catsOf);
  return page;
}

function collect(input) {
  if (!Number.isFinite(input.deadline_ms) || input.deadline_ms <= 0) {
    return { urls: [], enabled: [], deadline: Infinity, formFactor: 'mobile' };
  }
  const formFactor = input.form_factor === 'desktop' ? 'desktop' : 'mobile';
  const enabled = input.a11y_only === true ? ['accessibility'] : ['performance', 'accessibility', 'best-practices', 'seo'];
  const wanted = (Array.isArray(input.urls) && input.urls.length ? input.urls : [input.base_url])
    .filter((u) => typeof u === 'string' && /^https?:/i.test(u));
  const urls = wanted.slice(0, MAX_PAGES);
  if (urls.length < wanted.length) note(`auditing only the first ${MAX_PAGES} of ${wanted.length} urls`);
  return { urls, enabled, deadline: Date.now() + input.deadline_ms - SETUP_MS, formFactor };
}

async function auditAll(input, urls, enabled, formFactor, deadline) {
  const config = buildConfig(input, formFactor);
  const chrome = await launch({
    chromePath: chromePath(),
    chromeFlags: [
      '--headless=new', '--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu',
      '--disable-extensions', '--disable-component-update', '--disable-background-networking',
    ],
  });
  let written = 0;
  try {
    for (let i = 0; i < urls.length; i++) {
      const url = urls[i];
      if (Date.now() > deadline) {
        note(`stopped after ${i} page(s): audit deadline reached, ${urls.length - i} page(s) untested`);
        for (const rest of urls.slice(i)) out.pages.push({ url: rest, path: rowPath(rest), error: 'DEADLINE: not audited, the audit budget ran out' });
        break;
      }
      try {
        const runner = await lighthouse(url, { port: chrome.port, output: 'html', locale: 'en-US', onlyCategories: enabled }, config);
        const lhr = runner?.lhr;
        if (!lhr) throw new Error(`unexpected lighthouse result keys: ${Object.keys(runner ?? {}).join(',') || 'none'}`);
        // With output 'html' the runner hands back the report string; it is what a human opens.
        let report = null;
        const html = runner.report;
        if (typeof html === 'string' && html.length > 1000 && written < MAX_REPORTS) {
          report = `lh/${out.pages.length}.html`;
          fs.writeFileSync(path.join(OUT, report), html);
          written++;
        } else if (typeof html === 'string' && html.length > 1000) {
          // Under-coverage must be stated, not left for the reader to notice from a missing link.
          note(`no HTML report saved for ${rowPath(url)}: the run keeps reports for the first ${MAX_REPORTS} audited pages`);
        }
        if (!out.lh_version) out.lh_version = lhr.lighthouseVersion || '';
        const page = normalize(lhr, url, report, enabled);
        out.pages.push(page);
        note(`${page.path}: ${page.error ? `error: ${page.error}` : Object.entries(page.categories).map(([k, v]) => `${k} ${Math.round(v * 100)}`).join(', ')}`);
      } catch (e) {
        const msg = String(e?.message ?? e).split('\n')[0].slice(0, 200);
        // An unmeasured page is recorded as an error, never as an empty (therefore passing) page.
        out.pages.push({ url, path: rowPath(url), error: msg });
        note(`${url}: audit threw ${msg}`);
      }
      flush();
    }
  } finally {
    try { chrome.kill(); } catch { /* the container exits anyway */ }
  }
}

export async function main(inputPath = process.argv[2]) {
  out = empty();
  let input = {};
  try {
    input = JSON.parse(fs.readFileSync(inputPath, 'utf8'));
    if (!input || typeof input !== 'object' || Array.isArray(input)) input = {};
  } catch (e) {
    // A corrupt input is itself a finding; a crash here would look like "Lighthouse was not asked".
    out.pages.push({ url: inputPath || '(none)', path: '(none)', error: `INPUT_UNREADABLE: ${String(e?.message ?? e).slice(0, 200)}` });
    note(`input ${inputPath} unreadable`);
    flush();
    return;
  }
  out.form_factor = input.form_factor === 'desktop' ? 'desktop' : 'mobile';
  if (!Number.isFinite(input.deadline_ms)) input.deadline_ms = SETUP_MS + MAX_PAGES * PER_PAGE_MS;
  const { urls, enabled, deadline, formFactor } = collect(input);
  try {
    if (input.skip_audits !== undefined && !Array.isArray(input.skip_audits)) note('skip_audits ignored: must be an array of audit ids');
    fs.mkdirSync(path.join(OUT, 'lh'), { recursive: true });
    if (!urls.length) {
      note('no http(s) url to audit; Lighthouse needs the site reachable from the runner');
      out.pages.push({ url: '(none)', path: '(none)', error: 'NO_AUDITABLE_URL: the run gave Lighthouse no reachable http(s) page' });
    } else if (!chromePath()) {
      note('no Chrome binary in this image; cannot run Lighthouse');
      for (const u of urls) out.pages.push({ url: u, path: rowPath(u), error: 'NO_CHROME: no Chrome/Chromium binary available to Lighthouse' });
    } else {
      await auditAll(input, urls, enabled, formFactor, deadline);
      if (out.pages.some((p) => !p.error)) {
        if (formFactor === 'desktop') note('desktop emulation: scores are not comparable to Lighthouse mobile numbers');
        if (input.throttled === false) note("unthrottled: measured on this machine's connection, not on a simulated mobile profile");
        if (input.a11y_only === true) note('accessibility category only: performance, best-practices, SEO and Core Web Vitals were not measured, and their metric fields are absent rather than zero');
      }
    }
  } catch (e) {
    note(`lighthouse could not run: ${String(e?.message ?? e).split('\n')[0].slice(0, 200)}`);
    if (!out.pages.length) {
      for (const u of urls) out.pages.push({ url: u, path: rowPath(u), error: `LIGHTHOUSE_UNAVAILABLE: ${String(e?.message ?? e).split('\n')[0].slice(0, 200)}` });
    }
  } finally {
    flush();
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  await main();
}
