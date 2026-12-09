// Integration tests for interact.mjs and browser_agent.mjs using node:test, node:http, and Playwright Chromium.
// Run: node --test interact.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { chromium } from 'playwright';
import { interactMode } from './interact.mjs';
import { parseAgentJson, runReasoningBrowserAgent, stripThink } from './browser_agent.mjs';

function startTestServer() {
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Interactive Test App</title>
  <style>
    body { font-family: sans-serif; margin: 20px; min-height: 1600px; }
    .panel { height: 120px; overflow-y: auto; border: 1px solid #999; padding: 8px; margin: 12px 0; }
    .panel-inner { height: 380px; }
    dialog { padding: 16px; border: 1px solid #333; }
    [role="tabpanel"][hidden] { display: none; }
  </style>
</head>
<body>
  <h1>Interactive QA Fixture</h1>
  <button id="inc-btn" type="button">Increment</button>
  <span id="counter">0</span>

  <button id="open-modal" type="button" aria-haspopup="dialog">Open Modal</button>
  <dialog id="test-dialog">
    <p>Modal content</p>
    <button id="inside-modal" type="button">Inside Modal</button>
  </dialog>

  <button id="delete-account" type="button">Delete Account</button>
  <button id="broken-btn" type="button">Broken Action</button>

  <div role="tablist" aria-label="Sample Tabs">
    <button id="tab-1" role="tab" aria-selected="true" aria-controls="panel-1">Tab One</button>
    <button id="tab-2" role="tab" aria-selected="false" aria-controls="panel-2">Tab Two</button>
  </div>
  <div id="panel-1" role="tabpanel">Panel 1</div>
  <div id="panel-2" role="tabpanel" hidden>Panel 2</div>

  <input type="search" aria-label="Site search" placeholder="Search..." />

  <div id="scroll-panel" class="panel">
    <div class="panel-inner">Scrollable panel content line 1 ... end</div>
  </div>

  <script>
    let count = 0;
    document.getElementById('inc-btn').addEventListener('click', () => {
      count += 1;
      document.getElementById('counter').textContent = String(count);
    });

    const dlg = document.getElementById('test-dialog');
    document.getElementById('open-modal').addEventListener('click', () => {
      if (typeof dlg.showModal === 'function') dlg.showModal();
      else dlg.setAttribute('open', '');
    });
    window.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && dlg.hasAttribute('open')) {
        if (typeof dlg.close === 'function') dlg.close();
        else dlg.removeAttribute('open');
      }
    });

    const tabs = [...document.querySelectorAll('[role="tab"]')];
    const selectTab = (idx) => {
      tabs.forEach((t, i) => {
        t.setAttribute('aria-selected', String(i === idx));
        const panel = document.getElementById(t.getAttribute('aria-controls'));
        if (panel) panel.hidden = i !== idx;
      });
    };
    tabs.forEach((tab, idx) => {
      tab.addEventListener('click', () => selectTab(idx));
      tab.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowRight') {
          const next = (idx + 1) % tabs.length;
          tabs[next].focus();
          selectTab(next);
        }
      });
    });

    document.getElementById('broken-btn').addEventListener('click', () => {
      fetch('/api/broken').catch(() => {});
      setTimeout(() => { throw new Error('uncaught broken button failure'); }, 10);
    });
  </script>
</body>
</html>`;

  const server = http.createServer((req, res) => {
    if (req.url === '/api/broken') {
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'internal server error' }));
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(html);
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, url: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function startMockLlmServer() {
  let step = 0;
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      step++;
      let replyObj;
      if (step === 1) {
        replyObj = {
          thought: 'Click Increment button to verify state change',
          action: 'click',
          ref: 'e1',
        };
      } else {
        replyObj = {
          thought: 'Counter updated cleanly; exploration complete.',
          action: 'done',
          summary: 'Verified Increment button updates counter.',
        };
      }
      const content = `<think>Reasoning step ${step}...</think>\n${JSON.stringify(replyObj)}`;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        choices: [{ message: { role: 'assistant', content } }],
      }));
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, url: `http://127.0.0.1:${addr.port}/v1` });
    });
  });
}

test('interactMode discovers controls, closes modal via Escape, scrolls panels, tabs, and catches broken 500/throw button', async () => {
  const { server, url } = await startTestServer();
  const browser = await chromium.launch({
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu'],
  });
  const notes = [];
  try {
    const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const page = await context.newPage();
    await page.goto(url, { waitUntil: 'load' });

    const res = await interactMode({
      page,
      sameTarget: (u) => u.startsWith(url),
      expired: () => false,
      trunc: (s, n = 300) => String(s ?? '').slice(0, n),
      note: (m) => notes.push(m),
      nonprod: true,
      maxClicks: 25,
    });

    assert.equal(notes.length, 0);
    assert.ok(res.summary.clicks_tested >= 4, `expected >=4 clicks tested, got ${res.summary.clicks_tested}`);
    assert.ok(res.summary.clicks_failed >= 1, `expected >=1 failed click, got ${res.summary.clicks_failed}`);
    assert.ok(res.summary.scroll_checks >= 2, `expected window + scrollable panel checks, got ${res.summary.scroll_checks}`);
    assert.equal(res.summary.overflow_detected, false);
    assert.ok(res.summary.key_steps >= 6, `expected keyboard steps, got ${res.summary.key_steps}`);
    assert.equal(res.summary.focus_traps, 0);

    const skippedDelete = res.clicks.find((c) => c.label === 'Delete Account');
    assert.ok(skippedDelete && skippedDelete.skipped === true && skippedDelete.reason === 'destructive-label');

    const modalClick = res.clicks.find((c) => c.label === 'Open Modal');
    assert.ok(modalClick && modalClick.changes.includes('overlay-closed-by-escape'), 'expected modal to be closed by Escape');

    const brokenClick = res.clicks.find((c) => c.label === 'Broken Action');
    assert.ok(brokenClick && brokenClick.ok === false, 'broken button must be marked failed');
    assert.ok(
      (brokenClick.failed_requests || []).some((r) => r.status === 500) ||
      (brokenClick.page_errors || []).length > 0,
      'broken button must record 500 response or pageerror',
    );

    const panelScroll = res.scrolls.find((s) => s.target.includes('scroll-panel'));
    assert.ok(panelScroll && panelScroll.moved === true, 'scrollable panel should scroll');

    const tabArrow = res.keys.find((k) => k.key === 'ArrowRight' && k.context === 'tablist');
    assert.ok(tabArrow && tabArrow.focus_moved === true, 'ArrowRight on tablist should move tab selection/focus');

    assert.ok(res.hovers.some((h) => h.kind === 'search_probe' && h.ok === true), 'nonprod should run safe search probe');

    await context.close();
  } finally {
    await browser.close();
    server.close();
  }
});

test('browser_agent strips <think> blocks and executes LLM Observe-Decide-Act loop', async () => {
  assert.equal(stripThink('<think>secret thoughts</think>{"action":"done"}'), '{"action":"done"}');
  assert.equal(stripThink('prefix<think>unclosed'), 'prefix');
  const parsed = parseAgentJson('<think>hmm</think>\n```json\n{"thought":"ok","action":"click","ref":"e2"}\n```');
  assert.equal(parsed.action, 'click');
  assert.equal(parsed.ref, 'e2');

  const app = await startTestServer();
  const llm = await startMockLlmServer();
  const outDir = mkdtempSync(join(tmpdir(), 'rh-agent-test-'));

  try {
    const report = await runReasoningBrowserAgent({
      input: {
        base_url: app.url,
        goal: 'Test Increment button',
        llm_url: llm.url,
        llm_model: 'qwen3.8-flash-next',
        max_steps: 5,
        nonprod: false,
      },
      outDir,
    });

    assert.equal(report.engine_mode, 'playwright');
    assert.equal(report.source, 'llm');
    assert.equal(report.model, 'qwen3.8-flash-next');
    assert.equal(report.verdict, 'pass');
    assert.equal(report.steps.length, 2);
    assert.equal(report.steps[0].action, 'click');
    assert.equal(report.steps[0].ok, true);
    assert.equal(report.steps[1].action, 'done');

    const written = JSON.parse(readFileSync(join(outDir, 'browser-agent.json'), 'utf8'));
    assert.equal(written.verdict, 'pass');
    assert.equal(written.steps.length, 2);
  } finally {
    app.server.close();
    llm.server.close();
    rmSync(outDir, { recursive: true, force: true });
  }
});
