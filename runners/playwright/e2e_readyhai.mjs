#!/usr/bin/env node
/**
 * ReadyHai Full-Feature E2E Browser Verification Suite
 *
 * Usage:
 *   node runners/playwright/e2e_readyhai.mjs
 *
 * Environment variables:
 *   READYHAI_UI_URL   Frontend URL (default: http://localhost:3000)
 *   READYHAI_API_URL  Backend API URL (default: http://127.0.0.1:8080)
 *   READYHAI_TOKEN    Optional bearer token for authenticated API & queue checks
 *   READYHAI_HEADLESS Set to "0" to run headed (default: headless)
 */

import { chromium } from "playwright";

const UI_URL = (process.env.READYHAI_UI_URL || "http://localhost:3000").replace(/\/+$/, "");
const API_URL = (process.env.READYHAI_API_URL || "http://127.0.0.1:8080").replace(/\/+$/, "");
const TOKEN = (process.env.READYHAI_TOKEN || "").trim();
const HEADLESS = process.env.READYHAI_HEADLESS !== "0";

const results = [];
const consoleErrors = [];
const pageErrors = [];

function record(name, passed, detail = "") {
  results.push({ name, passed, detail });
  const tag = passed ? "PASS" : "FAIL";
  const suffix = detail ? ` — ${detail}` : "";
  console.log(`[${tag}] ${name}${suffix}`);
}

function assert(cond, message) {
  if (!cond) {
    throw new Error(message);
  }
}

async function runCheck(name, fn) {
  try {
    const detail = await fn();
    record(name, true, typeof detail === "string" ? detail : "");
    return true;
  } catch (err) {
    record(name, false, err instanceof Error ? err.message : String(err));
    return false;
  }
}

async function apiCall(path, { method = "GET", body } = {}) {
  const headers = {};
  if (TOKEN) {
    headers["Authorization"] = `Bearer ${TOKEN}`;
  }
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  const res = await fetch(`${API_URL}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { status: res.status, ok: res.ok, text, json };
}

async function checkHorizontalOverflow(page, label) {
  const dims = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  }));
  assert(
    dims.scrollWidth <= dims.innerWidth + 1,
    `${label}: horizontal overflow detected (scrollWidth=${dims.scrollWidth} > innerWidth=${dims.innerWidth})`
  );
  return `scrollWidth=${dims.scrollWidth} <= innerWidth=${dims.innerWidth}`;
}

async function exerciseScrollAndKeys(page) {
  const scrolled = await page.evaluate(() => {
    let count = 0;
    const candidates = Array.from(document.querySelectorAll("main, section, div, aside"));
    for (const el of candidates) {
      const style = window.getComputedStyle(el);
      const isVisible = el.offsetParent !== null || style.position === "fixed";
      if (!isVisible) continue;
      if (el.scrollHeight > el.clientHeight + 8 && (style.overflowY === "auto" || style.overflowY === "scroll" || el.tagName === "MAIN")) {
        el.scrollTop = Math.min(240, el.scrollHeight - el.clientHeight);
        el.scrollTop = 0;
        count += 1;
        if (count >= 4) break;
      }
    }
    return count;
  });
  await page.keyboard.press("Tab");
  await page.waitForTimeout(50);
  return scrolled;
}

async function openNavView(page, { id, isMore = false }) {
  if (isMore) {
    await page.locator("#nav-tab-more").click();
    await page.locator('[role="menu"][aria-label="More views"]').waitFor({ state: "visible", timeout: 5000 });
  }
  await page.locator(id).click();
  await page.waitForTimeout(150);
}

async function cleanupTasks(createdIdsBySection) {
  for (const [section, ids] of createdIdsBySection.entries()) {
    for (const id of ids) {
      try {
        await apiCall(`/api/sections/${encodeURIComponent(section)}/tasks/${encodeURIComponent(id)}`, {
          method: "DELETE",
        });
      } catch {
        // Best-effort cleanup
      }
    }
  }
}

async function main() {
  console.log(`ReadyHai E2E Suite`);
  console.log(`  UI : ${UI_URL}`);
  console.log(`  API: ${API_URL}`);
  console.log(`  Auth token: ${TOKEN ? "provided via READYHAI_TOKEN" : "not set"}\n`);

  const browser = await chromium.launch({
    headless: HEADLESS,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });

  const createdTasks = new Map();

  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    if (TOKEN) {
      await context.addInitScript((token) => {
        window.localStorage.setItem("readyhai_api_token", token);
      }, TOKEN);
    }

    const page = await context.newPage();

    page.on("console", (msg) => {
      if (msg.type() === "error") {
        const text = msg.text();
        consoleErrors.push(text);
      }
    });
    page.on("pageerror", (err) => {
      pageErrors.push(err?.stack || err?.message || String(err));
    });

    await runCheck("Initial page load & hydration", async () => {
      const resp = await page.goto(UI_URL, { waitUntil: "domcontentloaded", timeout: 30000 });
      assert(resp && resp.ok(), `Expected HTTP 2xx from ${UI_URL}, got ${resp?.status()}`);
      await page.locator("#nav-tab-dashboard").waitFor({ state: "visible", timeout: 15000 });
      await page.waitForTimeout(400);
      return `HTTP ${resp.status()}`;
    });

    // -----------------------------------------------------------------------
    // 1. Header & Spacing Checks
    // -----------------------------------------------------------------------
    await runCheck("Header: 5 primary nav tabs visible", async () => {
      const tabs = [
        ["#nav-tab-dashboard", "Dashboard"],
        ["#nav-tab-studio", "Agent studio"],
        ["#nav-tab-ui-ux", "UI & UX"],
        ["#nav-tab-scans-history", "Scans"],
        ["#nav-tab-vulns", "Vulns"],
      ];
      for (const [selector, label] of tabs) {
        const loc = page.locator(selector);
        await loc.waitFor({ state: "visible", timeout: 5000 });
        const txt = (await loc.textContent()) || "";
        assert(txt.includes(label), `Expected ${selector} text to include "${label}", got "${txt}"`);
        const box = await loc.boundingBox();
        assert(box && box.width > 0 && box.height > 0, `${selector} has empty bounding box`);
      }
      return "Dashboard, Agent studio, UI & UX, Scans, Vulns";
    });

    await runCheck("Header: More dropdown click, ArrowDown, Escape close", async () => {
      const moreBtn = page.locator("#nav-tab-more");
      await moreBtn.click();
      const menu = page.locator('[role="menu"][aria-label="More views"]');
      await menu.waitFor({ state: "visible", timeout: 5000 });
      for (const id of ["#nav-tab-network-lab", "#nav-tab-trends", "#nav-tab-settings", "#nav-link-docs"]) {
        await page.locator(id).waitFor({ state: "visible", timeout: 3000 });
      }
      await page.keyboard.press("ArrowDown");
      await page.waitForTimeout(50);
      await page.keyboard.press("Escape");
      await menu.waitFor({ state: "hidden", timeout: 5000 });
      const expanded = await moreBtn.getAttribute("aria-expanded");
      assert(expanded === "false", `Expected aria-expanded="false" after Escape, got ${expanded}`);
      return "opened, navigated via ArrowDown, closed via Escape";
    });

    await runCheck("Header: QuickToggles bounding boxes (w>=28, h>=28, gap>=6px) & toggle clicks", async () => {
      const themeBtn = page.locator('button[aria-label^="Colour theme:"]');
      const densityBtn = page.locator('button[aria-label^="Row density:"]');
      await themeBtn.waitFor({ state: "visible", timeout: 5000 });
      await densityBtn.waitFor({ state: "visible", timeout: 5000 });

      const tBox = await themeBtn.boundingBox();
      const dBox = await densityBtn.boundingBox();
      assert(tBox && dBox, "QuickToggles bounding boxes unavailable");
      assert(tBox.width >= 28 && tBox.height >= 28, `Theme button too small: ${tBox.width}x${tBox.height}`);
      assert(dBox.width >= 28 && dBox.height >= 28, `Density button too small: ${dBox.width}x${dBox.height}`);

      const gap = dBox.x >= tBox.x ? dBox.x - (tBox.x + tBox.width) : tBox.x - (dBox.x + dBox.width);
      assert(gap >= 6, `QuickToggles horizontal gap ${gap.toFixed(1)}px < 6px`);

      const initialTheme = await themeBtn.getAttribute("aria-label");
      await themeBtn.click();
      const nextTheme = await themeBtn.getAttribute("aria-label");
      assert(nextTheme !== initialTheme, `Theme aria-label did not change after click (${initialTheme})`);
      // Cycle back to restore original theme
      await themeBtn.click();
      await themeBtn.click();

      const initialDensity = await densityBtn.getAttribute("aria-label");
      await densityBtn.click();
      const nextDensity = await densityBtn.getAttribute("aria-label");
      assert(nextDensity !== initialDensity, `Density aria-label did not change after click (${initialDensity})`);
      await densityBtn.click();

      return `${Math.round(tBox.width)}x${Math.round(tBox.height)} & ${Math.round(dBox.width)}x${Math.round(dBox.height)}, gap=${gap.toFixed(1)}px`;
    });

    await runCheck("Header: Set API token modal open & Escape dismiss", async () => {
      const tokenBtn = page.locator("#btn-api-token-settings");
      await tokenBtn.click();
      const dialog = page.locator('[role="dialog"][aria-label="API token settings"]');
      await dialog.waitFor({ state: "visible", timeout: 5000 });
      await page.keyboard.press("Escape");
      await dialog.waitFor({ state: "hidden", timeout: 5000 });
      return "modal opened and dismissed via Escape";
    });

    // -----------------------------------------------------------------------
    // 2. Click, Scroll, Key Press across EVERY nav view
    // -----------------------------------------------------------------------
    const navViews = [
      { label: "Dashboard", id: "#nav-tab-dashboard", isMore: false },
      { label: "Agent studio", id: "#nav-tab-studio", isMore: false },
      { label: "UI & UX", id: "#nav-tab-ui-ux", isMore: false },
      { label: "Scans", id: "#nav-tab-scans-history", isMore: false },
      { label: "Vulns", id: "#nav-tab-vulns", isMore: false },
      { label: "Network lab", id: "#nav-tab-network-lab", isMore: true },
      { label: "Fleet", id: "#nav-tab-trends", isMore: true },
      { label: "Settings", id: "#nav-tab-settings", isMore: true },
    ];

    for (const view of navViews) {
      await runCheck(`Nav view [${view.label}]: click, scroll, key press & overflow check`, async () => {
        await openNavView(page, view);
        const overflowMsg = await checkHorizontalOverflow(page, view.label);
        const scrolledCount = await exerciseScrollAndKeys(page);

        if (view.label === "Agent studio") {
          const uiuxTab = page.getByRole("tab", { name: /UI\/UX/i });
          if (await uiuxTab.isVisible().catch(() => false)) {
            await uiuxTab.click();
            await page.waitForTimeout(80);
            const findingsTab = page.getByRole("tab", { name: /Test cases|Cases|Findings/i }).first();
            if (await findingsTab.isVisible().catch(() => false)) {
              await findingsTab.click();
            }
          }
        } else if (view.label === "Network lab") {
          for (const tabText of ["Deep Audit", "Multi-Region", "PR Gate", "Regress"]) {
            const btn = page.getByRole("button", { name: new RegExp(tabText, "i") }).first();
            if (await btn.isVisible().catch(() => false)) {
              await btn.click();
              await page.waitForTimeout(60);
            }
          }
        }

        return `${overflowMsg}, scrolled=${scrolledCount}`;
      });
    }

    // -----------------------------------------------------------------------
    // 3. Per-Section Queueing, Reorder, History & Reports + Policy Check
    // -----------------------------------------------------------------------
    const probeRes = await apiCall("/api/agent/sections/overview");
    const apiAccessible = probeRes.status === 200;

    await runCheck("Policy API: user simultaneous=true returns 403; agent orchestrate-sections returns 202", async () => {
      if (!apiAccessible) {
        assert(
          probeRes.status === 401,
          `Unexpected status ${probeRes.status} from /api/agent/sections/overview without token`
        );
        return "SKIPPED (API requires READYHAI_TOKEN; set READYHAI_TOKEN to verify 403/202 live)";
      }

      const denyRes = await apiCall("/api/sections/ui_ux/tasks", {
        method: "POST",
        body: { target: "https://example.com", simultaneous: true },
      });
      assert(
        denyRes.status === 403,
        `Expected 403 for simultaneous=true user enqueue, got ${denyRes.status}: ${denyRes.text}`
      );

      // User cannot inspect global /api/sections/queues or mutate another section with mismatched header
      const denyOverview = await apiCall("/api/sections/queues", { method: "GET" });
      assert(
        denyOverview.status === 403,
        `Expected 403 for user GET /api/sections/queues, got ${denyOverview.status}`
      );
      const mismatchRes = await fetch(`${API_URL}/api/sections/scans/tasks`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${TOKEN}`,
          "Content-Type": "application/json",
          "X-ReadyHai-Section": "ui_ux",
        },
        body: JSON.stringify({ target: "https://example.com" }),
      });
      assert(
        mismatchRes.status === 403,
        `Expected 403 for mismatched X-ReadyHai-Section header, got ${mismatchRes.status}`
      );

      // Agent Master Control endpoints work across all 5 sections
      const agentOv = await apiCall("/api/agent/sections/overview", { method: "GET" });
      assert(
        agentOv.status === 200 && Array.isArray(agentOv.json?.sections) && agentOv.json.sections.length === 5,
        `Expected 200 and 5 sections from /api/agent/sections/overview, got ${agentOv.status}`
      );
      const agentPause = await apiCall("/api/agent/sections/control", {
        method: "POST",
        body: { action: "pause", section: "vulns" },
      });
      assert(agentPause.status === 200 && agentPause.json?.paused === true, "Agent pause failed");
      const agentResume = await apiCall("/api/agent/sections/control", {
        method: "POST",
        body: { action: "resume", section: "vulns" },
      });
      assert(agentResume.status === 200 && agentResume.json?.paused === false, "Agent resume failed");

      const agentRes = await apiCall("/api/agent/orchestrate-sections", {
        method: "POST",
        body: {
          target: "https://example.com",
          sections: ["ui_ux", "network_lab"],
          profile: "quick",
        },
      });
      assert(
        agentRes.status === 202,
        `Expected 202 from /api/agent/orchestrate-sections, got ${agentRes.status}: ${agentRes.text}`
      );
      const dispatched = Array.isArray(agentRes.json?.dispatched) ? agentRes.json.dispatched : [];
      assert(dispatched.length >= 2, `Expected >=2 dispatched tasks, got ${dispatched.length}`);
      for (const task of dispatched) {
        if (task?.section && task?.id) {
          const arr = createdTasks.get(task.section) || [];
          arr.push(task.id);
          createdTasks.set(task.section, arr);
        }
      }
      await cleanupTasks(createdTasks);
      createdTasks.clear();

      return "403 enforced for user cross-section/simultaneous; 200/202 for Agent master control & orchestrate-sections";
    });

    for (const sec of [
      { section: "agent_studio", label: "Agent studio", nav: { id: "#nav-tab-studio", isMore: false } },
      { section: "ui_ux", label: "UI & UX", nav: { id: "#nav-tab-ui-ux", isMore: false } },
      { section: "scans", label: "Scans", nav: { id: "#nav-tab-scans-history", isMore: false } },
      { section: "network_lab", label: "Network lab", nav: { id: "#nav-tab-network-lab", isMore: true } },
      { section: "vulns", label: "Vulns", nav: { id: "#nav-tab-vulns", isMore: false } },
    ]) {
      await runCheck(`Section queue [${sec.label}]: enqueue 2+, reorder (#1<->#2), ArrowUp/Down, History & Reports`, async () => {
        await openNavView(page, sec.nav);

        const queuePanel = page.locator(`#section-tab-queue-${sec.section}`);
        const sectionPanel = page.locator("section").filter({ has: queuePanel });
        const uiPanelMounted = await queuePanel.isVisible().catch(() => false);

        if (uiPanelMounted) {
          const policyBanner = sectionPanel.getByText(/Only Agents run all sections simultaneously/i);
          await policyBanner.waitFor({ state: "visible", timeout: 5000 });
        }

        if (!apiAccessible) {
          if (!uiPanelMounted) {
            return "SKIPPED (API requires READYHAI_TOKEN and queue panel not yet mounted in view)";
          }
          const historyTab = page.locator(`#section-tab-history-${sec.section}`);
          await historyTab.click();
          await queuePanel.click();
          return "UI policy banner & queue/history tabs verified (API checks require READYHAI_TOKEN)";
        }

        // Enqueue 4 tasks in this section via API so >=2 remain queued even if the worker claims #1 immediately
        const enqRes = await apiCall(`/api/sections/${sec.section}/tasks`, {
          method: "POST",
          body: {
            tasks: [
              { title: `E2E ${sec.section} Task A`, target: "https://example.com" },
              { title: `E2E ${sec.section} Task B`, target: "https://example.org" },
              { title: `E2E ${sec.section} Task C`, target: "https://example.net" },
              { title: `E2E ${sec.section} Task D`, target: "https://example.edu" },
            ],
          },
        });
        assert(enqRes.status === 202, `Expected 202 enqueueing ${sec.section} tasks, got ${enqRes.status}: ${enqRes.text}`);
        const enqueued = Array.isArray(enqRes.json?.enqueued) ? enqRes.json.enqueued : [];
        assert(enqueued.length === 4, `Expected 4 enqueued tasks, got ${enqueued.length}`);
        createdTasks.set(sec.section, enqueued.map((t) => t.id));

        const titleOf = (aria) => (aria || "").replace(/^Queued task #\d+:\s*/, "");
        const waitFirstTitle = async (expected) => {
          for (let i = 0; i < 40; i++) {
            const lbl = await sectionPanel.locator('[aria-label^="Queued task #1:"]').first().getAttribute("aria-label").catch(() => null);
            if (lbl && lbl.includes(expected)) return;
            await page.waitForTimeout(125);
          }
          const cur = await sectionPanel.locator('[aria-label^="Queued task #1:"]').first().getAttribute("aria-label").catch(() => null);
          throw new Error(`Timed out waiting for #1 to become "${expected}" (saw "${cur}")`);
        };

        if (uiPanelMounted) {
          const refreshBtn = sectionPanel.locator('button[aria-label$=" queue"]').first();
          if (await refreshBtn.isVisible().catch(() => false)) {
            await refreshBtn.click();
          }
          const rows = sectionPanel.locator('[aria-label^="Queued task #"]');
          await rows.first().waitFor({ state: "visible", timeout: 5000 });
          const rowCount = await rows.count();
          assert(rowCount >= 2, `Expected >=2 queued rows in UI, found ${rowCount}`);

          const firstTitle = titleOf(await rows.nth(0).getAttribute("aria-label"));
          const secondTitle = titleOf(await rows.nth(1).getAttribute("aria-label"));

          // Click Move Down on row #1 -> swaps #1 <-> #2
          await rows.nth(0).locator('button[aria-label="Move task down"]').click();
          await waitFirstTitle(secondTitle);

          // Click Move Up on row #2 -> swaps back #1 <-> #2
          await rows.nth(1).locator('button[aria-label="Move task up"]').click();
          await waitFirstTitle(firstTitle);

          // Keyboard ArrowDown on focused row #1 -> swaps #1 <-> #2, then ArrowUp on row #2 restores
          await rows.nth(0).focus();
          await page.keyboard.press("ArrowDown");
          await waitFirstTitle(secondTitle);

          await rows.nth(1).focus();
          await page.keyboard.press("ArrowUp");
          await waitFirstTitle(firstTitle);

          // Switch to History & Reports tab
          const historyBtn = page.locator(`#section-tab-history-${sec.section}`);
          await historyBtn.click();
          await page.waitForTimeout(150);
          const hasReportBtn = await sectionPanel.locator('button[aria-label$=" report"]').first().isVisible().catch(() => false);
          const hasEmptyHistory = await sectionPanel.getByText(/No completed task history/i).isVisible().catch(() => false);
          assert(hasReportBtn || hasEmptyHistory, `History & Reports tab rendered unexpected empty/missing state`);
          await queuePanel.click();
        } else {
          // Verify reorder via API directly when UI panel is not mounted in this view
          const queuedSnap = await apiCall(`/api/sections/${sec.section}/tasks`);
          const q = queuedSnap.json?.queue || [];
          assert(q.length >= 2, `Expected >=2 queued tasks in ${sec.section}, got ${q.length}`);
          const firstId = q[0].id;
          const secondId = q[1].id;
          const reorderRes = await apiCall(`/api/sections/${sec.section}/queue/reorder`, {
            method: "POST",
            body: { task_id: firstId, direction: "down" },
          });
          assert(reorderRes.ok, `Reorder failed: ${reorderRes.status} ${reorderRes.text}`);
          const afterSnap = await apiCall(`/api/sections/${sec.section}/tasks`);
          const afterQ = afterSnap.json?.queue || [];
          assert(afterQ[0]?.id === secondId, `Expected ${secondId} at #1 after reorder, got ${afterQ[0]?.id}`);
        }

        await cleanupTasks(createdTasks);
        createdTasks.clear();
        return uiPanelMounted
          ? "UI + API enqueue, Move Up/Down, ArrowUp/Down, and History & Reports verified"
          : "API enqueue, #1<->#2 reorder, and cleanup verified";
      });
    }

    await runCheck("In-app Reasoning Browser Agent: POST /api/agent/browser/run (qwen3.8-flash-next)", async () => {
      if (!apiAccessible) {
        return "SKIPPED (no READYHAI_TOKEN for /api/agent/browser/run)";
      }
      const res = await apiCall("/api/agent/browser/run", {
        method: "POST",
        body: {
          target: "https://example.com",
          goal: "Inspect the landing page links, scroll the page, and report UI status.",
          browser_mode: "playwright",
          model: "qwen3.8-flash-next",
          max_steps: 3,
          vision: false,
        },
      });
      assert(res.status === 200, `Expected 200 from /api/agent/browser/run, got ${res.status}: ${res.text.slice(0, 300)}`);
      const steps = Array.isArray(res.json?.steps) ? res.json.steps : [];
      assert(steps.length >= 1, `Expected >=1 browser agent step, got ${steps.length}`);
      return `engine=${res.json?.engine_mode}, model=${res.json?.model}, source=${res.json?.source}, steps=${steps.length}, verdict=${res.json?.verdict}`;
    });

    // -----------------------------------------------------------------------
    // 4. Console & PageError gate (explicitly catching React #418 hydration)
    // -----------------------------------------------------------------------
    await runCheck("Zero console errors (incl. React #418) & zero uncaught page errors", async () => {
      const hydrationErrors = consoleErrors.filter((m) => /#418|418|hydrat/i.test(m));
      assert(
        hydrationErrors.length === 0,
        `React hydration error (#418) detected: ${hydrationErrors.join(" | ")}`
      );
      assert(
        consoleErrors.length === 0,
        `${consoleErrors.length} console error(s): ${consoleErrors.slice(0, 5).join(" | ")}`
      );
      assert(
        pageErrors.length === 0,
        `${pageErrors.length} uncaught pageerror(s): ${pageErrors.slice(0, 5).join(" | ")}`
      );
      return "0 console errors, 0 page errors";
    });
  } finally {
    await cleanupTasks(createdTasks);
    await browser.close();
  }

  const passed = results.filter((r) => r.passed).length;
  const failed = results.filter((r) => !r.passed).length;
  console.log(`\nSummary: ${passed}/${results.length} passed, ${failed} failed.`);
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error("Fatal E2E runner failure:", err);
  process.exit(1);
});
