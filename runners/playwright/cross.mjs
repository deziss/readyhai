// Cross-browser matrix: drive the pages the crawl already found in every requested engine and
// compare them against Chromium. "Broken in Safari" and "looks different in Firefox" are exactly
// the defects a single-engine QA run cannot see.
//
// Called only when a matrix was requested. It reports the matrix even when an engine never
// started: those pages then carry an explicit per-engine `error`, which the Rust side turns into
// an untested cell instead of a pass.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';

// A rendered page differing by more than this fraction of pixels is a regression. Below it,
// font-hinting and sub-pixel rounding noise dominates and produces false positives.
export const MIN_DIFF_RATIO = 0.05;

// Measured at one desktop viewport per engine: the question is engine behaviour, not responsive
// layout, which the crawl already answers for every viewport.
export const crossViewport = (input) => (Array.isArray(input.cross?.viewport)
  ? { width: input.cross.viewport[0], height: input.cross.viewport[1] }
  : { width: 1366, height: 768 });

const measure = (page) => page.evaluate(() => {
  const se = document.scrollingElement || document.documentElement;
  let small = 0;
  for (const el of document.querySelectorAll('a[href],button')) {
    const r = el.getBoundingClientRect();
    if (r.width > 0 && r.height > 0 && (r.width < 24 || r.height < 24)) small++;
  }
  return {
    scroll_width: se.scrollWidth,
    inner_width: window.innerWidth,
    overflow: se.scrollWidth > window.innerWidth + 1,
    small_targets: small,
  };
});

async function crossPage(ctx, engine, url) {
  // `contextOn` is qa.mjs's helper: it makes a fresh context and falls back to the browser's own
  // only when attached to a build that will not create one over CDP, so an attached run does not
  // fail the whole matrix on the first page.
  const { OUT, browsers, vp, NAV_TIMEOUT, slug, trunc, INIT, contextOn, closeCtx, nav } = ctx;
  const res = { engine, overflow: false, small_targets: 0, console_errors: 0, page_errors: 0 };
  const samples = [];
  const remember = (m) => { if (samples.length < 3) samples.push(trunc(m, 200)); };
  const open = contextOn || (async (b, o) => { const c = await b.newContext(o); c.own = true; return { c, shared: false }; });
  const dispose = closeCtx || ((c) => c.close());
  const { c } = await open(browsers.get(engine), { viewport: vp });
  c.setDefaultNavigationTimeout(NAV_TIMEOUT);
  c.setDefaultTimeout(NAV_TIMEOUT);
  await c.addInitScript(INIT);
  const page = await c.newPage();
  page.on('console', (m) => { if (m.type() === 'error') { res.console_errors++; remember(`console: ${m.text()}`); } });
  page.on('pageerror', (e) => { res.page_errors++; remember(`exception: ${String(e?.message ?? e)}`); });
  try {
    // `nav` is identity except in the attached engine, which cannot resolve the container's
    // address for the target.
    await page.goto(nav ? nav(url) : url, { waitUntil: 'load' });
    await page.waitForTimeout(500);
    Object.assign(res, await measure(page));
    // Viewport-sized (not fullPage) and animation-free: identical pixel dimensions are what makes
    // a cross-engine diff mean "the page looks different", not "it scrolled differently".
    const name = `${slug(url)}-${vp.width}.png`;
    const file = `browsers/${engine}-${name}`;
    const buf = await page.screenshot({ path: `${OUT}/${file}`, animations: 'disabled', caret: 'hide', timeout: 15000 });
    res.shot = file;
    res._png = buf;
    res._ref = name;
  } catch (e) {
    res.error = trunc(String(e?.message ?? e).split('\n')[0], 200);
  }
  if (samples.length) res.samples = samples;
  await dispose(c);
  return res;
}

async function diffVsChromium(ctx, res, ref) {
  if (res.error || !ref || !res._png) return;
  const { OUT, vp, trunc } = ctx;
  try {
    const w = vp.width, h = vp.height;
    const { PNG } = await import('pngjs');
    const pixelmatch = (await import('pixelmatch')).default;
    const a = PNG.sync.read(readFileSync(ref.path));
    const b = PNG.sync.read(res._png);
    // Mismatched dimensions is the most damning result there is: the engine could not render the
    // page at the agreed viewport at all.
    if (a.width !== b.width || a.height !== b.height) {
      res.diff_ratio_vs_chromium = 1;
      return;
    }
    const d = new PNG({ width: w, height: h });
    const n = pixelmatch(a.data, b.data, d.data, w, h, { threshold: 0.2, alpha: 0.6 });
    const ratio = n / (w * h);
    res.diff_ratio_vs_chromium = +ratio.toFixed(4);
    if (ratio > MIN_DIFF_RATIO) {
      const dn = `browsers/${res.engine}-${res._ref.replace(/\.png$/, '.vs-chromium.diff.png')}`;
      writeFileSync(`${OUT}/${dn}`, PNG.sync.write(d));
      res.diff_file = dn;
    }
  } catch (e) { res.diff_error = trunc(e.message, 120); }
}

export async function crossBrowserMode(ctx) {
  const { OUT, result, browsers, engineOrder, wanted, expired, note } = ctx;
  mkdirSync(`${OUT}/browsers`, { recursive: true });
  const pages = result.pages.slice();
  const byUrl = new Map(pages.map((p) => [p.url, p]));
  const refs = new Map(); // "<slug>-<w>.png" -> { path }
  for (const engine of engineOrder) {
    if (!browsers.has(engine)) {
      // Untested in every page: recorded per page so the coverage matrix says so.
      const why = wanted.includes(engine) ? 'engine failed to start' : 'not a drivable engine';
      for (const p of pages) (p.browser_results ||= {})[engine] = { engine, error: why };
      continue;
    }
    if (engine !== 'chromium' && !browsers.has('chromium')) {
      note(`no chromium baseline (it did not start), so ${engine} is compared against nothing: only its own errors are reported`);
    }
    for (const p of pages) {
      if (expired()) break;
      const res = await crossPage(ctx, engine, p.url);
      if (engine === 'chromium') {
        if (res.shot) refs.set(res._ref, { path: `${OUT}/${res.shot}` });
      } else {
        await diffVsChromium(ctx, res, refs.get(res._ref));
      }
      delete res._png; delete res._ref;
      (byUrl.get(p.url).browser_results ||= {})[engine] = res;
    }
  }
  if (expired()) note('cross-browser pass stopped by the deadline; results partial');
}
