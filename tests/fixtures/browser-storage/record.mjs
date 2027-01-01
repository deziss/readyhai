// Records the two replay reports for the `browser-storage` eval suites from the REAL code paths
// the shipped crawler uses, so the fixtures are a *recording* of what the runners decide, not a
// hand-written expectation of it:
//
//   * storage classification comes from runners/playwright/storage.mjs (scanStorageEntries),
//   * the navigation-failure record comes from runners/playwright/navigation.mjs (navFailureFields).
//
// `node --test runners/playwright/storage.test.mjs` proves those decisions are correct; these
// suites then grade that the *Rust* side (web::parse_playwright) turns the recording into the
// right findings at the right severity. After an intentional classifier change:
//
//   node tests/fixtures/browser-storage/record.mjs
//
// and read the diff before committing it -- a change that turns one of the lookalikes into a
// "leak" appears here as a new `storage_leaks` row, and the clean suite then fails, which is the
// point.
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { scanStorageEntries } from '../../../runners/playwright/storage.mjs';
import { navFailureFields } from '../../../runners/playwright/navigation.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, 'reports');

// Values a crawl of a shop's login page really meets. Two are genuine credentials (a JWT, a
// Slack-style token). The rest are the exact false-positive classes installment 21 removed, in the
// shapes they were measured in: prefix-only lookalike (no digit), Stripe *publishable* key (public
// per vendor docs), base64 of prose, a gzip stream, a Unix path, an address-shaped string. The
// check at the bottom refuses to write the fixture if any of them classifies as a leak, so a
// regression that resurrects a false positive fails here as loudly as it fails the eval suite.
const LOGIN = {
  accessToken:
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
  slack_token: 'xoxb-2f9a1b7c4d8e6a3b9c0d5e2f8a1b7c4d',
  apiKey: 'api-docs-getting-started',
  sessionStore: 'pk_live_51Hb9KvLmNoPqRsTuVwXyZaBcDeFgHiJkLmNoPqRsTuV',
  onboardingState: 'eyJzdGVwIjoyLCJkaXNtaXNzZWQiOnRydWV9',
  recentExport:
    'H4sIAAAAAAAAA6tWSinKz1OyUtJRSk9LLc7IzVPKz0nNVbJSKqhWyk8sLVbKzEtJLEnNK8lVstLLz0nMV7JS0lJy9u9O81fSBZJl+fkZqZmlqRlKukr6+Sl5+dVKunl5+ikKunnpqSWVSq4uSrrA4uI0JR9fxeKKfAil+fkZqZmlSvozQZBvYn5mSokSAP2Pu4sYAAAA',
  lastDownloadPath: '/Users/jdoe/Library/Application Support/MyApp/exports/report-2026-11-08.csv',
  pickup2goAddress: '221B Baker Street London',
  authMode: 'sso',
};

// A second page, because a SPA repeats credential-shaped keys on every route: this is also what
// proves the rows are per page and the parser does not collapse two pages into one finding.
const DASHBOARD = {
  sessionToken: 'eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYWRtaW4ifQ.6l5B1Vz0ZLpQ2hYXkKv7cJm8Gd3nRtWq5Zx2NpAeS0Y',
  authHint: 'password_reset_email_needed_for_account',
};

const LOOKALIKES = [
  'apiKey',
  'sessionStore',
  'onboardingState',
  'recentExport',
  'lastDownloadPath',
  'pickup2goAddress',
  'authMode',
  'authHint',
];

function pageRecord(url, seeded) {
  const rows = scanStorageEntries(seeded, 'localStorage');
  return {
    url,
    status: 200,
    nav_error: null,
    console_errors: [],
    page_errors: [],
    failed_requests: [],
    broken_links: [],
    storage_leaks: rows
      .filter((l) => l.kind !== 'name_only')
      .map((l) => ({ store: l.store, key: String(l.key).slice(0, 80), kind: l.kind, value_len: l.value_len })),
    storage_observations: rows
      .filter((l) => l.kind === 'name_only')
      .map((l) => ({ store: l.store, key: String(l.key).slice(0, 80), value_len: l.value_len })),
    cookie_issues: [],
    sourcemaps: [],
    postmessage_issues: [],
    screenshot: null,
  };
}

// Third-party widget page, deliberately NOT produced by scanStorageEntries: it carries the row
// shape an OLDER or version-mismatched runner emits -- `kind: "name_only"` inside `storage_leaks`
// instead of in `storage_observations`. The parser guards that shape (src/web/playwright.rs skips
// it and refuses to book it as a credential), and that guard is only gradeable if a report exists
// which contains the shape. This page adds ZERO findings, so the pinned verdict does not move while
// the guard does: delete the guard and the whole pair fails. That is what makes the guard load-bearing
// in eval rather than only in src/web/tests.rs.
const legacyWidgetsPage = {
  url: 'https://cdn.widget-vendor.example/embed/shop-badge',
  status: 200,
  nav_error: null,
  console_errors: [],
  page_errors: [],
  failed_requests: [],
  broken_links: [],
  storage_leaks: [{ store: 'localStorage', key: 'sessionStore', kind: 'name_only', value_len: 52 }],
  storage_observations: [],
  cookie_issues: [],
  sourcemaps: [],
  postmessage_issues: [],
  screenshot: null,
};

const nav = navFailureFields(
  new Error('net::ERR_NAME_NOT_RESOLVED at https://app.internal.invalid/checkout'),
);

function deadRecord(url) {
  return {
    url,
    status: nav.status,
    nav_error: nav.nav_error,
    console_errors: [],
    page_errors: [],
    failed_requests: [],
    broken_links: [],
    storage_leaks: [],
    storage_observations: [],
    cookie_issues: [],
    sourcemaps: [],
    postmessage_issues: [],
    screenshot: null,
  };
}

const start = '2027-01-02T00:00:00.000Z';
const buggy = {
  note: 'RECORDED fixture: replayed by `readyhai eval --suite browser-storage`. Regenerate with `node tests/fixtures/browser-storage/record.mjs`; do not hand-edit.',
  generated_by: 'tests/fixtures/browser-storage/record.mjs',
  start,
  pages: [
    pageRecord('https://shop.example.com/login', LOGIN),
    pageRecord('https://shop.example.com/account/dashboard', DASHBOARD),
    legacyWidgetsPage,
    deadRecord('https://app.internal.invalid/checkout'),
  ],
};

// The "fixed" target: the two credentials are gone (moved to an HttpOnly cookie, which is exactly
// what the finding's remediation advises), and the unreachable URL is excluded from the crawl.
// What is left is the residue every real app leaves behind: credential-NAMED keys holding
// non-secret values. This side must produce ZERO findings -- that is the false-positive gate.
const fixed = {
  note: 'RECORDED fixture (clean target): same routes, credentials gone, names still credential-shaped. `readyhai eval --suite browser-storage-clean` requires zero findings.',
  generated_by: 'tests/fixtures/browser-storage/record.mjs',
  start,
  pages: [
    pageRecord('https://shop.example.com/login', Object.fromEntries(Object.entries(LOGIN).filter(([k]) => !['accessToken', 'slack_token'].includes(k)))),
    pageRecord('https://shop.example.com/account/dashboard', { authHint: DASHBOARD.authHint, authMode: 'sso' }),
  ],
};

// Rows in `storage_leaks` that CLAIM a credential. A `name_only` row in that array is the legacy
// shape (an old/mismatched runner) and the parser refuses to book it, so it is not a claim and a
// lookalike appearing with that kind is not a regression -- hence the filter here.
const leaksOf = (doc) =>
  doc.pages
    .flatMap((p) => p.storage_leaks.map((l) => ({ ...l, url: p.url })))
    .filter((l) => l.kind !== 'name_only')
    .map((l) => `${l.url} ${l.store}/${l.key} kind=${l.kind}`);

console.log('buggy report storage_leaks rows (all kinds):');
for (const p of buggy.pages) for (const l of p.storage_leaks) console.log(`  ${p.url} ${l.store}/${l.key} kind=${l.kind} len=${l.value_len}`);
console.log('buggy report name-only observations:', buggy.pages.flatMap((p) => p.storage_observations).map((o) => o.key).join(', '));
console.log('buggy nav_error rows:', buggy.pages.filter((p) => p.nav_error).length);
console.log('legacy-shape name_only rows inside storage_leaks:', buggy.pages.flatMap((p) => p.storage_leaks).filter((l) => l.kind === 'name_only').length, '(must be 1; the parser must not book these)');

const leakedLookalikes = leaksOf(buggy).filter((l) => LOOKALIKES.some((k) => l.includes('/' + k + ' ')));
if (leakedLookalikes.length) {
  console.error('RECORD REFUSED: a known false-positive lookalike classified as a credential leak:\n  ' + leakedLookalikes.join('\n  '));
  console.error('This is the false-positive regression the fixture exists to catch. Fix the classifier before regenerating.');
  process.exit(1);
}
const realLeaks = buggy.pages.flatMap((p) => p.storage_leaks).filter((l) => l.kind !== 'name_only').length;
if (realLeaks !== 3) {
  console.error(`RECORD REFUSED: expected exactly 3 real credentials (2 jwt + 1 slack token), got ${realLeaks}.`);
  process.exit(1);
}
if (leaksOf(fixed).length) {
  console.error('RECORD REFUSED: the clean target still carries storage leaks: ' + leaksOf(fixed).join(', '));
  process.exit(1);
}
const cleanObs = fixed.pages.flatMap((p) => p.storage_observations).length;
if (cleanObs < 4) {
  console.error(
    `RECORD REFUSED: the clean target carries only ${cleanObs} name-only observations. With none, the clean suite would pass on an empty report and grade nothing (a vacuous pass).`,
  );
  process.exit(1);
}

writeFileSync(join(out, 'buggy.json'), JSON.stringify(buggy, null, 2) + '\n');
writeFileSync(join(out, 'clean.json'), JSON.stringify(fixed, null, 2) + '\n');
console.log(`\nwrote ${out}/buggy.json (${buggy.pages.length} pages, ${realLeaks} leaks, ${cleanObs} clean name-only rows retained)`);
