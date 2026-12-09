// Interactive UI testing mode for ReadyHai Playwright QA runner.
// Performs click/event discovery, scroll & sticky-header overlap verification,
// keyboard/focus-trap traversal, and hover/safe-search probes.

const DANGER = /logout|log-out|signout|delete|remove|destroy|\bpay\b|payment|checkout|purchase|unsubscribe/i;

const CLICK_SELECTOR = [
  'button',
  '[role="button"]',
  '[role="tab"]',
  '[aria-haspopup]',
  'summary',
  'input[type="checkbox"]',
  'input[type="radio"]',
].join(', ');

const defaultTrunc = (s, n = 300) => String(s ?? '').slice(0, n);

async function safeEvaluate(page, fn, arg, fallback = null) {
  try {
    return await page.evaluate(fn, arg);
  } catch {
    return fallback;
  }
}

async function snapshotDomState(page) {
  return safeEvaluate(page, () => {
    const dialogs = document.querySelectorAll('dialog[open], [role="dialog"]:not([hidden]), [aria-modal="true"]').length;
    const expanded = document.querySelectorAll('[aria-expanded="true"]').length;
    const selected = [...document.querySelectorAll('[aria-selected="true"], [role="tab"][aria-selected="true"]')]
      .map((el) => (el.id || el.textContent || '').trim().slice(0, 40))
      .join('|');
    const checked = document.querySelectorAll('input[type="checkbox"]:checked, input[type="radio"]:checked').length;
    const menus = document.querySelectorAll('[role="menu"]:not([hidden])').length;
    const textLen = (document.body?.innerText || '').trim().length;
    return {
      url: location.href,
      dialogs,
      expanded,
      selected,
      checked,
      menus,
      textLen,
    };
  }, undefined, null);
}

function diffDomState(before, after) {
  if (!before || !after) return [];
  const changes = [];
  if (before.url !== after.url) changes.push('url');
  if (before.dialogs !== after.dialogs) changes.push(`dialogs:${before.dialogs}->${after.dialogs}`);
  if (before.expanded !== after.expanded) changes.push(`aria-expanded:${before.expanded}->${after.expanded}`);
  if (before.selected !== after.selected) changes.push('aria-selected');
  if (before.checked !== after.checked) changes.push(`checked:${before.checked}->${after.checked}`);
  if (before.menus !== after.menus) changes.push(`menus:${before.menus}->${after.menus}`);
  if (Math.abs(before.textLen - after.textLen) > 0) changes.push('dom-text');
  return changes;
}

async function collectControls(page, maxClicks) {
  return safeEvaluate(page, ({ selector, limit }) => {
    const vis = (el) => {
      if (!el || !el.isConnected) return false;
      const cs = getComputedStyle(el);
      if (cs.display === 'none' || cs.visibility === 'hidden' || cs.opacity === '0') return false;
      if (el.disabled || el.getAttribute('aria-disabled') === 'true') return false;
      const r = el.getBoundingClientRect();
      return r.width > 1 && r.height > 1;
    };
    const out = [];
    const nodes = document.querySelectorAll(selector);
    for (let i = 0; i < nodes.length && out.length < limit * 2; i++) {
      const el = nodes[i];
      if (!vis(el)) continue;
      const label = (
        el.getAttribute('aria-label') ||
        el.innerText ||
        el.value ||
        el.getAttribute('title') ||
        el.id ||
        ''
      ).replace(/\s+/g, ' ').trim();
      const tag = el.tagName.toLowerCase();
      const role = el.getAttribute('role') || '';
      const id = el.id || '';
      el.setAttribute('data-rh-interact-idx', String(out.length));
      out.push({
        idx: out.length,
        tag,
        role,
        id,
        label: label.slice(0, 120),
        aria_haspopup: el.getAttribute('aria-haspopup') || null,
        aria_expanded: el.getAttribute('aria-expanded'),
        aria_selected: el.getAttribute('aria-selected'),
      });
    }
    return out;
  }, { selector: CLICK_SELECTOR, limit: maxClicks }, []);
}

async function closeOpenOverlays(page) {
  const hasOpen = await safeEvaluate(page, () => {
    const dialog = document.querySelector('dialog[open], [role="dialog"]:not([hidden]), [aria-modal="true"]');
    const menu = document.querySelector('[role="menu"]:not([hidden]), [aria-expanded="true"]');
    return Boolean(dialog || menu);
  }, undefined, false);
  if (!hasOpen) return false;
  try {
    await page.keyboard.press('Escape');
    await page.waitForTimeout(120);
  } catch {
    return false;
  }
  const stillOpen = await safeEvaluate(page, () => {
    return Boolean(document.querySelector('dialog[open], [role="dialog"]:not([hidden]), [aria-modal="true"]'));
  }, undefined, false);
  return !stillOpen;
}

async function restorePageIfNavigated(page, startUrl, sameTarget) {
  const current = page.url();
  if (current === startUrl) return false;
  if (!sameTarget(current)) {
    await page.goto(startUrl, { waitUntil: 'load', timeout: 10000 }).catch(() => {});
    await page.waitForTimeout(150);
    return true;
  }
  await page.goto(startUrl, { waitUntil: 'load', timeout: 10000 }).catch(() => {});
  await page.waitForTimeout(150);
  return true;
}

async function runClickDiscovery({ page, startUrl, sameTarget, expired, trunc, maxClicks, counters, failures }) {
  const clicks = [];
  const controls = await collectControls(page, maxClicks);
  let tested = 0;

  for (const ctrl of controls) {
    if (tested >= maxClicks || expired()) break;
    if (DANGER.test(ctrl.label) || DANGER.test(ctrl.id)) {
      clicks.push({
        label: trunc(ctrl.label || ctrl.tag, 80),
        tag: ctrl.tag,
        role: ctrl.role || undefined,
        skipped: true,
        reason: 'destructive-label',
      });
      continue;
    }

    tested++;
    const loc = page.locator(`[data-rh-interact-idx="${ctrl.idx}"]`).first();
    const visible = await loc.isVisible().catch(() => false);
    if (!visible) {
      // Re-index if DOM re-rendered, or record skipped if genuinely hidden now
      clicks.push({
        label: trunc(ctrl.label || ctrl.tag, 80),
        tag: ctrl.tag,
        role: ctrl.role || undefined,
        skipped: true,
        reason: 'not-visible-at-click',
      });
      continue;
    }

    const beforeState = await snapshotDomState(page);
    const ce0 = counters.consoleErrors.length;
    const pe0 = counters.pageErrors.length;
    const fr0 = counters.failedRequests.length;

    let clickErr = null;
    try {
      await loc.click({ timeout: 3000 });
      await page.waitForTimeout(150);
    } catch (e) {
      clickErr = trunc(String(e?.message ?? e).split('\n')[0], 160);
    }

    const afterState = await snapshotDomState(page);
    const changes = diffDomState(beforeState, afterState);
    const escapedOverlay = await closeOpenOverlays(page);
    if (escapedOverlay) changes.push('overlay-closed-by-escape');

    const newConsole = counters.consoleErrors.slice(ce0);
    const newPageErrs = counters.pageErrors.slice(pe0);
    const newFailedReqs = counters.failedRequests.slice(fr0);
    const ok = !clickErr && newConsole.length === 0 && newPageErrs.length === 0 && newFailedReqs.length === 0;

    const entry = {
      label: trunc(ctrl.label || ctrl.tag, 80),
      tag: ctrl.tag,
      role: ctrl.role || undefined,
      ok,
      state_changed: changes.length > 0,
      changes,
    };
    if (clickErr) entry.error = clickErr;
    if (newConsole.length) entry.console_errors = newConsole;
    if (newPageErrs.length) entry.page_errors = newPageErrs;
    if (newFailedReqs.length) entry.failed_requests = newFailedReqs;
    clicks.push(entry);

    if (!ok) {
      failures.push({
        kind: 'click',
        target: trunc(ctrl.label || ctrl.tag, 80),
        error: clickErr || newPageErrs[0] || newConsole[0] || (newFailedReqs[0] ? `HTTP ${newFailedReqs[0].status} ${newFailedReqs[0].url}` : 'interaction failed'),
      });
    }

    if (page.url() !== startUrl) {
      await restorePageIfNavigated(page, startUrl, sameTarget);
      await collectControls(page, maxClicks);
    }
  }

  return clicks;
}

async function checkStickyOverlap(page) {
  return safeEvaluate(page, () => {
    const overlaps = [];
    const stickyEls = [];
    for (const el of document.querySelectorAll('header, nav, [role="banner"], *')) {
      const cs = getComputedStyle(el);
      if (cs.display === 'none' || cs.visibility === 'hidden') continue;
      if (cs.position !== 'fixed' && cs.position !== 'sticky') continue;
      const r = el.getBoundingClientRect();
      if (r.width < 10 || r.height < 10) continue;
      stickyEls.push({ el, rect: r });
    }
    if (!stickyEls.length) return overlaps;

    const interactive = document.querySelectorAll('a[href], button, input, select, textarea, [role="button"], [role="tab"]');
    for (const ctrl of interactive) {
      if (overlaps.length >= 10) break;
      const cs = getComputedStyle(ctrl);
      if (cs.display === 'none' || cs.visibility === 'hidden') continue;
      const r = ctrl.getBoundingClientRect();
      if (r.width < 2 || r.height < 2) continue;
      if (r.bottom <= 0 || r.top >= window.innerHeight) continue;
      const cx = Math.min(window.innerWidth - 1, Math.max(0, r.left + r.width / 2));
      const cy = Math.min(window.innerHeight - 1, Math.max(0, r.top + r.height / 2));
      const hit = document.elementFromPoint(cx, cy);
      if (!hit || hit === ctrl || ctrl.contains(hit)) continue;
      for (const st of stickyEls) {
        if (st.el.contains(ctrl)) continue;
        if (st.el === hit || st.el.contains(hit)) {
          overlaps.push({
            control: (ctrl.getAttribute('aria-label') || ctrl.innerText || ctrl.tagName).trim().slice(0, 60),
            covered_by: (st.el.tagName.toLowerCase() + (st.el.id ? `#${st.el.id}` : '')),
          });
          break;
        }
      }
    }
    return overlaps;
  }, undefined, []);
}

async function runScrollVerification({ page, expired, failures }) {
  const scrolls = [];
  let overflowDetected = false;

  const winMetrics = await safeEvaluate(page, () => {
    const se = document.scrollingElement || document.documentElement;
    return {
      scrollHeight: se.scrollHeight,
      clientHeight: window.innerHeight,
      scrollWidth: se.scrollWidth,
      innerWidth: window.innerWidth,
    };
  }, undefined, { scrollHeight: 0, clientHeight: 0, scrollWidth: 0, innerWidth: 0 });

  if (winMetrics.scrollWidth > winMetrics.innerWidth + 1) {
    overflowDetected = true;
    failures.push({
      kind: 'scroll_overflow',
      target: 'window',
      error: `horizontal overflow: scrollWidth=${winMetrics.scrollWidth} > innerWidth=${winMetrics.innerWidth}`,
    });
  }

  const maxY = Math.max(0, winMetrics.scrollHeight - winMetrics.clientHeight);
  const stepsY = [0, Math.round(maxY * 0.5), maxY, 0];
  const visitedY = [];
  for (const y of stepsY) {
    if (expired()) break;
    const actualY = await safeEvaluate(page, (targetY) => {
      window.scrollTo(0, targetY);
      return Math.round(window.scrollY);
    }, y, 0);
    await page.waitForTimeout(50);
    visitedY.push(actualY);
  }
  const overlapsAtRest = await checkStickyOverlap(page);
  for (const ov of overlapsAtRest) {
    failures.push({
      kind: 'sticky_overlap',
      target: ov.control,
      error: `control covered by sticky/fixed ${ov.covered_by}`,
    });
  }

  scrolls.push({
    target: 'window',
    scroll_height: winMetrics.scrollHeight,
    client_height: winMetrics.clientHeight,
    scroll_width: winMetrics.scrollWidth,
    inner_width: winMetrics.innerWidth,
    overflow: winMetrics.scrollWidth > winMetrics.innerWidth + 1,
    positions: visitedY,
    sticky_overlaps: overlapsAtRest,
  });

  // Up to 3 scrollable containers (scrollHeight > clientHeight + 20)
  const containerMeta = await safeEvaluate(page, () => {
    const out = [];
    for (const el of document.querySelectorAll('*')) {
      if (out.length >= 3) break;
      if (el === document.documentElement || el === document.body) continue;
      const cs = getComputedStyle(el);
      if (cs.display === 'none' || cs.visibility === 'hidden') continue;
      if (!/(auto|scroll|overlay)/.test(cs.overflowY)) continue;
      if (el.scrollHeight > el.clientHeight + 20 && el.clientHeight > 0) {
        el.setAttribute('data-rh-scroll-idx', String(out.length));
        out.push({
          idx: out.length,
          tag: el.tagName.toLowerCase(),
          id: el.id || '',
          scrollHeight: el.scrollHeight,
          clientHeight: el.clientHeight,
        });
      }
    }
    return out;
  }, undefined, []);

  for (const c of containerMeta) {
    if (expired()) break;
    const moved = await safeEvaluate(page, (idx) => {
      const el = document.querySelector(`[data-rh-scroll-idx="${idx}"]`);
      if (!el) return null;
      const maxTop = Math.max(0, el.scrollHeight - el.clientHeight);
      const pts = [];
      for (const p of [0, Math.round(maxTop * 0.5), maxTop, 0]) {
        el.scrollTop = p;
        pts.push(Math.round(el.scrollTop));
      }
      return {
        positions: pts,
        scrollWidth: el.scrollWidth,
        clientWidth: el.clientWidth,
      };
    }, c.idx, null);
    if (moved) {
      const containerOverflow = moved.scrollWidth > moved.clientWidth + 1;
      scrolls.push({
        target: c.id ? `${c.tag}#${c.id}` : `${c.tag}[data-rh-scroll-idx="${c.idx}"]`,
        scroll_height: c.scrollHeight,
        client_height: c.clientHeight,
        overflow: containerOverflow,
        positions: moved.positions,
        moved: moved.positions.some((p) => p > 0),
      });
    }
  }

  return { scrolls, overflowDetected };
}

async function runKeyboardTraversal({ page, expired, trunc, failures }) {
  const keys = [];
  let focusTraps = 0;

  const focusableCount = await safeEvaluate(page, () => {
    return document.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"]), summary').length;
  }, undefined, 0);

  await safeEvaluate(page, () => {
    window.__rhPrevFocus = null;
  });

  let consecutiveSame = 0;
  let trapReportedForCurrent = false;
  for (let i = 0; i < 12; i++) {
    if (expired()) break;
    try {
      await page.keyboard.press('Tab');
      await page.waitForTimeout(40);
    } catch {
      break;
    }
    const info = await safeEvaluate(page, () => {
      const el = document.activeElement;
      if (!el) return { isBody: true, sameAsPrev: false, tag: 'none', id: '', role: '', label: '' };
      const isBody = el === document.body || el === document.documentElement;
      const sameAsPrev = window.__rhPrevFocus === el;
      window.__rhPrevFocus = el;
      return {
        isBody,
        sameAsPrev,
        tag: el.tagName.toLowerCase(),
        id: el.id || '',
        role: el.getAttribute('role') || '',
        label: (el.getAttribute('aria-label') || el.innerText || el.value || '').replace(/\s+/g, ' ').trim().slice(0, 60),
      };
    }, undefined, null);
    if (!info) continue;

    if (info.sameAsPrev && (!info.isBody || focusableCount >= 2)) {
      consecutiveSame++;
      if (consecutiveSame >= 4 && !trapReportedForCurrent) {
        focusTraps++;
        trapReportedForCurrent = true;
        failures.push({
          kind: 'focus_trap',
          target: trunc(info.label || info.id || info.tag, 80),
          error: `focus trapped on ${info.tag}${info.id ? '#' + info.id : ''} for >=4 consecutive Tab presses`,
        });
      }
    } else {
      consecutiveSame = 1;
      trapReportedForCurrent = false;
    }

    keys.push({
      key: 'Tab',
      step: i + 1,
      tag: info.tag,
      id: info.id || undefined,
      role: info.role || undefined,
      label: trunc(info.label, 60) || undefined,
      same_as_prev: info.sameAsPrev,
    });
  }

  // ArrowDown / ArrowRight on [role="menu"] / [role="tablist"]
  const arrowTargets = await safeEvaluate(page, () => {
    const targets = [];
    const tablist = document.querySelector('[role="tablist"]');
    if (tablist) {
      const firstTab = tablist.querySelector('[role="tab"]');
      if (firstTab) {
        firstTab.focus();
        targets.push({ kind: 'tablist', arrow: 'ArrowRight' });
      }
    }
    const menu = document.querySelector('[role="menu"]');
    if (menu) {
      const item = menu.querySelector('[role="menuitem"], a, button');
      if (item) {
        item.focus();
        targets.push({ kind: 'menu', arrow: 'ArrowDown' });
      }
    }
    return targets;
  }, undefined, []);

  for (const t of arrowTargets) {
    if (expired()) break;
    const before = await safeEvaluate(page, () => ({
      tag: document.activeElement?.tagName.toLowerCase(),
      text: (document.activeElement?.innerText || '').trim().slice(0, 60),
      selected: document.activeElement?.getAttribute('aria-selected'),
    }), undefined, null);
    await page.keyboard.press(t.arrow).catch(() => {});
    await page.waitForTimeout(80);
    const after = await safeEvaluate(page, () => ({
      tag: document.activeElement?.tagName.toLowerCase(),
      text: (document.activeElement?.innerText || '').trim().slice(0, 60),
      selected: document.activeElement?.getAttribute('aria-selected'),
    }), undefined, null);
    keys.push({
      key: t.arrow,
      context: t.kind,
      focus_moved: Boolean(before && after && (before.text !== after.text || before.selected !== after.selected)),
    });
  }

  // Escape check on open overlays/dialogs
  const closedByEsc = await closeOpenOverlays(page);
  if (closedByEsc) {
    keys.push({ key: 'Escape', context: 'overlay', closed: true });
  }

  return { keys, focusTraps };
}

async function runHoverAndSearch({ page, expired, trunc, nonprod, counters, failures }) {
  const hovers = [];
  const triggers = await safeEvaluate(page, () => {
    const out = [];
    const els = document.querySelectorAll('[aria-haspopup], nav a, button, [role="button"]');
    for (const el of els) {
      if (out.length >= 5) break;
      const cs = getComputedStyle(el);
      if (cs.display === 'none' || cs.visibility === 'hidden') continue;
      const r = el.getBoundingClientRect();
      if (r.width < 2 || r.height < 2) continue;
      el.setAttribute('data-rh-hover-idx', String(out.length));
      out.push({
        idx: out.length,
        label: (el.getAttribute('aria-label') || el.innerText || el.tagName).replace(/\s+/g, ' ').trim().slice(0, 60),
      });
    }
    return out;
  }, undefined, []);

  for (const tr of triggers) {
    if (expired()) break;
    try {
      const before = await snapshotDomState(page);
      await page.locator(`[data-rh-hover-idx="${tr.idx}"]`).first().hover({ timeout: 2000 });
      await page.waitForTimeout(80);
      const after = await snapshotDomState(page);
      const changes = diffDomState(before, after);
      hovers.push({
        target: trunc(tr.label, 60),
        ok: true,
        state_changed: changes.length > 0,
      });
    } catch (e) {
      hovers.push({
        target: trunc(tr.label, 60),
        ok: false,
        error: trunc(String(e?.message ?? e).split('\n')[0], 120),
      });
    }
  }

  if (nonprod && !expired()) {
    const searchCount = await page.locator('input[type="search"], [role="searchbox"]').count().catch(() => 0);
    for (let i = 0; i < Math.min(2, searchCount); i++) {
      if (expired()) break;
      const sb = page.locator('input[type="search"], [role="searchbox"]').nth(i);
      const visible = await sb.isVisible().catch(() => false);
      if (!visible) continue;
      const pe0 = counters.pageErrors.length;
      const fr0 = counters.failedRequests.length;
      try {
        await sb.fill('qa search probe', { timeout: 2000 });
        await sb.press('Enter').catch(() => {});
        await page.waitForTimeout(150);
        await sb.fill('', { timeout: 1500 }).catch(() => {});
        const newPe = counters.pageErrors.slice(pe0);
        const newFr = counters.failedRequests.slice(fr0);
        const ok = newPe.length === 0 && newFr.length === 0;
        hovers.push({
          target: `searchbox#${i}`,
          kind: 'search_probe',
          ok,
        });
        if (!ok) {
          failures.push({
            kind: 'search_probe',
            target: `searchbox#${i}`,
            error: newPe[0] || `HTTP ${newFr[0].status}`,
          });
        }
      } catch (e) {
        hovers.push({
          target: `searchbox#${i}`,
          kind: 'search_probe',
          ok: false,
          error: trunc(String(e?.message ?? e).split('\n')[0], 120),
        });
      }
    }
  }

  return hovers;
}

/**
 * Exercises interactive UI controls on the already-loaded `page`.
 */
export async function interactMode({
  page,
  sameTarget = () => true,
  expired = () => false,
  trunc = defaultTrunc,
  note = () => {},
  nonprod = false,
  maxClicks = 25,
}) {
  const startUrl = page.url();
  const counters = {
    consoleErrors: [],
    pageErrors: [],
    failedRequests: [],
  };

  const onConsole = (m) => {
    if (m.type() === 'error' && counters.consoleErrors.length < 50) {
      counters.consoleErrors.push(trunc(m.text(), 240));
    }
  };
  const onPageError = (e) => {
    if (counters.pageErrors.length < 50) {
      counters.pageErrors.push(trunc(e?.message ?? e, 240));
    }
  };
  const onResponse = (r) => {
    if (r.status() >= 400 && counters.failedRequests.length < 50) {
      counters.failedRequests.push({ url: trunc(r.url(), 240), status: r.status() });
    }
  };

  page.on('console', onConsole);
  page.on('pageerror', onPageError);
  page.on('response', onResponse);

  const failures = [];
  let clicks = [];
  let scrolls = [];
  let overflowDetected = false;
  let keys = [];
  let focusTraps = 0;
  let hovers = [];

  try {
    clicks = await runClickDiscovery({
      page,
      startUrl,
      sameTarget,
      expired,
      trunc,
      maxClicks,
      counters,
      failures,
    });

    if (!expired()) {
      const scrollRes = await runScrollVerification({ page, expired, failures });
      scrolls = scrollRes.scrolls;
      overflowDetected = scrollRes.overflowDetected;
    }

    if (!expired()) {
      const keyRes = await runKeyboardTraversal({ page, expired, trunc, failures });
      keys = keyRes.keys;
      focusTraps = keyRes.focusTraps;
    }

    if (!expired()) {
      hovers = await runHoverAndSearch({ page, expired, trunc, nonprod, counters, failures });
    }
  } catch (e) {
    const msg = trunc(String(e?.message ?? e).split('\n')[0], 180);
    note(`interactMode failed on ${trunc(startUrl, 120)}: ${msg}`);
    failures.push({ kind: 'interact_error', target: trunc(startUrl, 80), error: msg });
  } finally {
    page.off('console', onConsole);
    page.off('pageerror', onPageError);
    page.off('response', onResponse);
  }

  const clicksTested = clicks.filter((c) => !c.skipped).length;
  const clicksFailed = clicks.filter((c) => !c.skipped && c.ok === false).length;

  return {
    clicks,
    scrolls,
    keys,
    hovers,
    failures,
    summary: {
      clicks_tested: clicksTested,
      clicks_failed: clicksFailed,
      scroll_checks: scrolls.length,
      overflow_detected: overflowDetected,
      key_steps: keys.length,
      focus_traps: focusTraps,
    },
  };
}
