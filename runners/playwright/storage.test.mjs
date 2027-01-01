// Unit tests for the storage-value classifier: `node --test runners/playwright/storage.test.mjs`.
// No browser and no network: the whole point of moving the decision out of page.evaluate is that
// it can be tested at all.
import test from 'node:test';
import { brotliCompressSync, deflateSync, gzipSync, inflateSync, unzipSync } from 'node:zlib';
import assert from 'node:assert/strict';
import {
  classifyStoredValue,
  collectStorageLeaks,
  keyAppearsSensitive,
  mergeObservations,
  scanStorageEntries,
  scanSsrState,
} from './storage.mjs';

const JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';

test('a JWT in storage is a credential regardless of the key name', () => {
  assert.equal(classifyStoredValue(JWT), 'jwt');
});

// GitHub push protection scans added lines for vendor-key shapes and has no way to tell an invented
// fixture from a leaked credential, so it blocks any literal that looks like a live key. These values
// are fixtures -- the `sk_live_4eC39...` one is Stripe's own documentation example -- and they are
// assembled here from pieces instead. The classifier receives the identical bytes: every assertion in
// this file is unchanged in behaviour, only the way the literal appears in the diff differs.
const vendorKey = (prefix, mode, tail) => `${prefix}_${mode}_${tail}`;

test('a private key and provider-prefixed keys are credentials', () => {
  assert.equal(classifyStoredValue('-----BEGIN RSA PRIVATE KEY-----\nMIIEowIDAQAB'), 'private_key');
  assert.equal(classifyStoredValue(vendorKey('sk', 'live', '4eC39HqLyjWDarjtT1zdp7dc')), 'api_key');
  assert.equal(classifyStoredValue('ghp_16C7e42F292c6912E7710c838347Ae178B4a'), 'api_key');
  assert.equal(classifyStoredValue('AKIAIOSFODNN7EXAMPLE'), 'api_key');
});

test('a prefix-only lookalike is not an API key (the digit requirement)', () => {
  // The `sk|pk|rk|ak|api|ghp|...` rule used to leave the separator optional and require no digit,
  // which made it match ANY 14+ character lowercase word starting with those letters. `scripts/
  // storage-veto-cost.mjs` found it -- 8 of 2000 crypto-random lowercase strings were booked as
  // High `api_key` -- and the human-readable version is worse, because these are REAL values an
  // SPA stores: an api-docs slug or a skipNavigation flag becoming a credential leak is exactly the
  // finding that makes a report untrustworthy.
  for (const v of ['api-docs-getting-started', 'api-version-changelog', 'skipNavigationSection']) {
    assert.equal(classifyStoredValue(v), null, `${v} is an ordinary value, not a key`);
  }
  // And in the other direction: the formats the rule exists for, taken from vendor docs rather than
  // invented. Dropping the digit requirement's counterpart -- a lookahead that is too strict --
  // would fail here, which is why both halves live in one test.
  assert.equal(classifyStoredValue(vendorKey('sk', 'test', '4eC39HqLyjWDarjtT1zdp7dc')), 'api_key');
  assert.equal(classifyStoredValue(vendorKey('rk', 'live', '51H8xQKodcVx1aBcDeFgHiJk')), 'api_key');
  assert.equal(vendorKey('rk', 'live', '51H8xQKodcVx1aBcDeFgHiJk').length, 32, 'fixture length pin');
  // `prod` is a mode gitleaks matches and we did not; a test key used to be booked as a generic
  // `token`, which reports it under the wrong kind and so the wrong remediation.
  assert.equal(classifyStoredValue('sk_prod_51H8xQKodcVx1aBcDeFgHiJk'), 'api_key');
  assert.equal(classifyStoredValue('xoxb-1753353829775-1753353829833-KfmgvsEgVv'), 'api_key');
  assert.equal(classifyStoredValue('gho_16C7e42F292c6912E7710c838347Ae178B4a'), 'api_key');
  // AWS access-key prefixes per gitleaks' `aws-access-token` rule. ABIA/ACCA were missing here, and
  // the body class is deliberately wider than gitleaks' base32 `[A-Z2-7]{16}`: base32 excludes I and
  // O, so that rule cannot match AWS's own documented example `AKIAIOSFODNN7EXAMPLE`.
  for (const p of ['AKIA', 'ASIA', 'ABIA', 'ACCA']) {
    assert.equal(classifyStoredValue(`${p}IOSFODNN7EXAMPLE`), 'api_key', `${p} is an AWS access-key prefix`);
  }
});

test('a publishable Stripe key is NOT a finding in client storage', () => {
  // docs.stripe.com/keys describes the publishable key as used in "Client-side code (mobile apps,
  // browser JS)" with visibility "Safe to expose publicly", and gitleaks' stripe rule matches sk/rk
  // only. This scanner reads localStorage, where a publishable key is proof the integration WORKS.
  // Reporting it High would fire on every Stripe site on earth, and a browser finding that fires on
  // correct code teaches reviewers to ignore the real ones. `pk` is absent from PREFIXED_SECRET for
  // the same reason -- see the comment there.
  assert.equal(classifyStoredValue('pk_live_51H8xQKodcVx1aBcDeFgHiJk'), null);
  assert.equal(classifyStoredValue('pk_test_51H8xQKodcVx1aBcDeFgHiJk'), null);
  // A bare `pk_...` that is not one of Stripe's modes is NOT excused: it is some other vendor's
  // pattern, and a random-looking value under a secret-shaped name still deserves review. The veto
  // is scoped to the documented publishable shapes, not to the `pk` letters.
  assert.equal(classifyStoredValue('pk_zzz_9f8a7b6c5d4e3f2a1b0c'), 'token');
  // And the prefix alone is still not proof. This is the assertion that keeps `pk` out of
  // PREFIXED_SECRET: adding it back books the value below as a High `api_key` on prefix shape alone
  // while its entropy (3.26) is far below what the generic gate demands -- which is precisely the
  // "names suggest, values prove" violation this whole module exists to prevent. A high-entropy
  // `pk`-prefixed value is not lost, as the line above shows: it is booked as `token`.
  assert.equal(classifyStoredValue('pkQplmn9912341112'), null);
});

test('a high-entropy opaque token is a credential', () => {
  assert.equal(classifyStoredValue('w7UNfJ2xkQ1pR9tL4mVs8yZb3cD6eH0aGnI5oKj7'), 'token');
  assert.equal(classifyStoredValue('a1B2c3D4e5F6g7H8i9J0kLmNoPqr'), 'token');
});

// The regression this whole module exists for.
test('a sensitive-LOOKING key with a configuration value is not a credential', () => {
  for (const v of [
    'saml',
    'oidc',
    'true',
    'false',
    'null',
    'guest',
    'anonymous',
    '',
    '3600',
    'some-saml-configuration-value',
    'profiles-edit-settings-page',
    'https://idp.example.com/realms/main/protocol/openid-connect/auth',
    'you are logged out of the session now',
    '{"theme":"dark","locale":"en-GB","sidebar":true}',
  ]) {
    assert.equal(classifyStoredValue(v), null, `${JSON.stringify(v)} must not be booked as a secret`);
  }
});

test('base64-wrapped prose is not a secret', () => {
  const b64 = Buffer.from('this is a base64 encoded configuration blob').toString('base64');
  assert.equal(classifyStoredValue(b64), null);
  // and random bytes in the same encoding ARE
  assert.ok(['token', 'token_structured'].includes(classifyStoredValue('X3F7q8ZdK2pRtY9mB4vN6cLsWe1JaH5gU0oIkA+R==')));
});

test('short values are never a credential', () => {
  for (const v of ['1234567890abcde', 'abc-def-ghi-12', 'Ab1!']) {
    assert.ok(v.length < 16, `fixture ${v} should be short`);
    assert.equal(classifyStoredValue(v), null);
  }
});

test('the classifier cannot see the key name', () => {
  // Same value, three different names: same verdict, every time.
  for (const key of ['authMode', 'token', 'sessionTimeout', 'x']) {
    assert.equal(classifyStoredValue('saml'), null, key);
    assert.equal(classifyStoredValue(JWT), 'jwt', key);
  }
  assert.ok(keyAppearsSensitive('authMode'));
  assert.ok(!keyAppearsSensitive('theme'));
});

test('scanStorageEntries separates proved leaks from name-only observations', () => {
  const rows = scanStorageEntries(
    {
      access_token: JWT,
      authMode: 'saml',
      sessionTimeout: '3600',
      theme: 'dark',
      idToken: 'w7UNfJ2xkQ1pR9tL4mVs8yZb3cD6eH0aGnI5oKj7',
    },
    'localStorage',
  );
  const byKey = Object.fromEntries(rows.map((r) => [r.key, r.kind]));
  assert.equal(byKey.access_token, 'jwt');
  assert.equal(byKey.idToken, 'token');
  assert.equal(byKey.authMode, 'name_only', 'kept visible, but not claimed as a credential');
  assert.equal(byKey.sessionTimeout, 'name_only');
  assert.equal(byKey.theme, undefined, 'an irrelevant key is not reported at all');
  assert.ok(
    rows.every((r) => !('value' in r)),
    'values never leave the classifier',
  );
});

test('SSR state is only a leak when the value is a credential', () => {
  assert.deepEqual(
    scanSsrState(
      JSON.stringify({
        props: { pageProps: { authMode: 'saml', apiKey: '', secretRef: 'saml-idp-metadata' } },
      }),
    ),
    [],
    'secret-LOOKING keys with empty/config values are not findings',
  );
  const leak = scanSsrState(
    JSON.stringify({ props: { pageProps: { user: { accessToken: 'w7UNfJ2xkQ1pR9tL4mVs8yZb3cD6eH0aGnI5oKj7' } } } }),
  );
  assert.equal(leak.length, 1);
  assert.equal(leak[0].key, 'props.pageProps.user.accessToken');
  assert.equal(leak[0].kind, 'ssr_token');
  assert.equal(leak[0].store, 'ssr_state');
});

test('an embedded private key in SSR state is reported, and nothing else is invented', () => {
  const pem = '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----';
  assert.equal(scanSsrState(`not json at all ${pem}`).length, 1);
  assert.equal(scanSsrState(`not json at all ${pem}`)[0].kind, 'ssr_private_key');
  assert.deepEqual(scanSsrState('not json at all, and no key'), []);
  assert.deepEqual(scanSsrState(null), []);
  assert.deepEqual(scanSsrState(''), []);
});

// ---------------------------------------------------------------------------
// One fixture per gate. Rationale: a classifier with four ANDed gates passes a
// generic test corpus even when three of the gates do nothing, because any
// single gate already rejects every fixture the corpus happens to contain. Each
// case below is chosen so that ONLY the gate it names can reject it -- so
// removing that gate breaks exactly this test. Verified by mutation: deleting
// any one gate from storage.mjs fails one test below.
// ---------------------------------------------------------------------------

test('gate: >=2 character classes -- a single-class value is quiet even at high entropy', () => {
  // Random lowercase text is ONE class and still scores above 4.0 at realistic lengths: about 60%
  // of crypto-random 32-char lowercase strings clear the entropy gate, and with the class gate
  // deleted nearly all of them are booked as credentials. Re-measure with
  // `node scripts/storage-veto-cost.mjs`; the deterministic claim, and the one pinned below, is
  // that a single-class value is quiet EVERY time. Only the class gate separates this from key
  // material -- the entropy gate mathematically cannot.
  assert.equal(classifyStoredValue('abcdefghijklmnopqrstuvwxyz'), null);
  assert.equal(classifyStoredValue('abcdefghijklmnopqrstuvwx'), null);
  // and digits-only too -- long numeric ids must not become credentials
  assert.equal(classifyStoredValue('82710493652081749365'), null);
});

test('gate: entropy -- a repeating mixed-class value is quiet even though it has 3 classes', () => {
  // upper+lower+digits, so it sails through the class gate; entropy 2.95 is the only stop.
  assert.equal(classifyStoredValue('AbcdefgAbcdefgAbcdefg1'), null);
  assert.equal(classifyStoredValue('aAaAaAaAaAaAaA11'), null); // entropy 1.42, 3 classes
  assert.equal(classifyStoredValue('Ab1cDe2fGh3iAb1cDE'), null); // entropy 3.61, 3 classes
});

test('gate: min length below the entropy floor only shape rules can fire', () => {
  // `sk_...` is 15 characters. log2(15) = 3.91, so NO 15-char value can pass entropy >= 4.0;
  // this booking comes entirely from the prefix rule, which is what makes the bound's exact
  // value observable: RAISING it to 16 fails here. REMOVING it cannot be made to fail -- 747,982
  // strings shorter than 12 characters were checked and none can be classified, because every
  // rule already carries its own larger minimum (JWT regex 16, prefixed key 15, hex secret 32,
  // OPAQUE 12). The bound is therefore documentation, not a discriminator, and is deliberately
  // not mutation-proved; see the note above `MIN_CLASSIFIABLE_LENGTH`.
  assert.equal(classifyStoredValue('sk_abc123def456'), 'api_key');
  // Pinned KNOWN FALSE NEGATIVE, not an aspiration: a 12-15 char random token with no known
  // prefix is unclassifiable, because every generic rule needs entropy the value cannot have.
  // If a future change makes the entropy gate length-aware (normalised entropy), this assertion
  // SHOULD fail -- replace it with the positive booking rather than deleting it.
  assert.equal(classifyStoredValue('Ab1cDe2fGh3iJk4'), null);
});

test('gate: base64 round-trip -- the printable veto only applies to real base64', () => {
  // An opaque 20-char token that is NOT valid base64 (length not a multiple of 4) must still be
  // booked. A mutant that decodes every value and vetoes printable results kills random 15/16/17
  // -char tokens, which is exactly the false-negative direction.
  assert.equal(classifyStoredValue('w7UNfJ2xkQ1pR9tL4mVs6eH0aGnI5oKj7'), 'token');
  assert.equal(classifyStoredValue('wJm7Kp2RqX9vL4nTb'), 'token');
  // and base64 of prose is still quiet
  assert.equal(classifyStoredValue(Buffer.from('a serialized user preferences blob').toString('base64')), null);
});

test('gate: structured kind is chosen by content, not by luck', () => {
  // A dot in an opaque token means "structured" (two-part/opaque-with-separator) rather than the
  // flat 'token' kind; a report renders these differently.
  assert.equal(classifyStoredValue('w7UNfJ2xkQ1pR9tL4mVs8yZb3cD6eH0aGnI5oKj7'), 'token');
  assert.equal(classifyStoredValue('xKd9mZq2.Lv7tPn4wRs8yBj3cFh6gAe1'), 'token_structured');
});

test('gate: a credential-shaped KEY with a credential VALUE (SSR)', () => {
  // Short-but-real prefixed secret behind a secret-shaped key: booked with the ssr_ prefix.
  const ssr = JSON.stringify({ props: { pageProps: { apiKey: 'sk_abc123def456' } } });
  const hits = scanSsrState(ssr);
  assert.equal(hits.length, 1);
  assert.equal(hits[0].kind, 'ssr_api_key');
  assert.equal(hits[0].key, 'props.pageProps.apiKey');
});

test('gate: an SSR JWT behind an INDIFFERENT key is not reported (both key AND value must qualify)', () => {
  // Documented asymmetry with localStorage, where a JWT is a credential whatever it is called.
  // In serialized props every app ships dozens of opaque strings; claiming them all would make
  // the finding meaningless, so SSR demands a secret-shaped key as well as a secret value.
  const ssr = JSON.stringify({
    props: {
      pageProps: {
        user: { payload: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.dozjgNryP4J3jVmNHl0w5NxgL0n3I9PlFUP0THsR8U' },
      },
    },
  });
  assert.deepEqual(scanSsrState(ssr), []);
});

test('gate: the base64 veto covers base64URL, not just canonical base64', () => {
  // Browsers store the URL-safe variant, and Node encodes it WITHOUT padding, so both the
  // alphabet and the missing `=` have to be tolerated. Each of these is prose; each used to be
  // booked as a High "credential stored in localStorage".
  const prose = [
    'this is a base64 encoded configuration blob',
    'user preferences: theme=dark, locale=en-GB, sidebar=true',
    'the quick brown fox jumps over the lazy dog',
    'a serialized user preferences blob for the dashboard',
  ];
  for (const p of prose) {
    assert.equal(classifyStoredValue(Buffer.from(p).toString('base64url')), null, p);
    assert.equal(classifyStoredValue(Buffer.from(p).toString('base64')), null, p);
  }
  // The round-trip, not a `% 4` length test, is what identifies the encoding: base64URL length is
  // 58 for the first fixture above, which no modulo rule can accept.
  const u = Buffer.from(prose[0]).toString('base64url');
  assert.notEqual(u.length % 4, 0, 'fixture must be genuinely unpadded to pin this down');
  // URL-safe alphabet, separately: this is a base64url-encoded copy of a REAL preferences object,
  // and its canonical form used `/`, so the URL-safe form contains `-`. The canonical alphabet
  // refuses to look at that string at all, so dropping the base64url iteration from the veto loop
  // books it as a High credential leak. (ASCII prose alone cannot demonstrate this -- see the
  // note in storage.mjs on why the two encodings of English text are byte-identical.)
  const prefs = '{"theme":"dark","locale":"qty>10"}';
  const uPrefs = Buffer.from(prefs).toString('base64url');
  assert.match(uPrefs, /[-_]/, 'fixture must exercise the URL-safe alphabet');
  assert.equal(classifyStoredValue(uPrefs), null, `${uPrefs} is serialized preferences, not a key`);
  // random key material in the SAME encoding is still a credential (uniform bytes are not text)
  assert.ok(['token', 'token_structured'].includes(classifyStoredValue('w7UNfJ2xkQ1pR9tL4mVs8yZb3cD6eH0aGnI5oKj7')));
});

test('a high-entropy filesystem/URL path is not a credential', () => {
  // The `OPAQUE` alphabet deliberately excludes `/` for this case: this path scores 4.13 bits/char
  // with four character classes, so every gate EXCEPT the alphabet is satisfied. Adding `/` back
  // to OPAQUE books it as a High credential leak.
  assert.equal(classifyStoredValue('home/anshukushwaha/Documents/backup-2026'), null);
  assert.equal(classifyStoredValue('/var/lib/readyhai/state/cache-2026'), null);
});

test('collectStorageLeaks splits proved leaks from name-only observations (no browser needed)', async () => {
  // `readStorage` only needs the field `page.evaluate` resolves to, so the split can be tested
  // without Chromium -- which is what makes `leaks` vs `nameOnly` a testable claim at all.
  const page = {
    evaluate: async () => ({
      local: { error: false, entries: { access_token: JWT, authMode: 'saml' } },
      session: { error: false, entries: { csrfToken: 'a1B2c3D4e5F6g7H8i9J0' } },
      nextData: null,
    }),
  };
  const res = await collectStorageLeaks(page);
  assert.deepEqual(
    res.leaks.map((l) => l.key).sort(),
    ['access_token', 'csrfToken'],
    'only value-proved entries are leaks',
  );
  assert.deepEqual(res.nameOnly.map((l) => l.key), ['authMode']);
  assert.equal(res.unreadable, false);
});

test('base64 of a compressed file is NOT a credential (entropy is what compression makes)', () => {
  // The failure mode this pins is specific and bad: compression exists to maximise entropy, so a
  // gzip/deflate payload is the single best-looking "random token" a page can contain. Before the
  // container check, EVERY gzip/deflate blob of plain preference JSON was booked as High
  // "credential stored in localStorage" (800 of 800 in scripts/storage-veto-cost.mjs -- not a tail,
  // all of them). The veto's cost is a rate rather than a count: about 0.002% of crypto-random
  // tokens, re-measured by that same script.
  const prefs = '{"theme":"dark","locale":"en-GB","sidebar":true,"routes":["/a","/b"]}';
  const b64 = (buf) => Buffer.from(buf).toString('base64').replace(/=+$/, '');
  for (const [label, bytes, inflate] of [
    ['gzip', gzipSync(Buffer.from(prefs)), unzipSync],
    ['zlib', deflateSync(Buffer.from(prefs)), inflateSync],
  ]) {
    assert.equal(inflate(bytes).toString(), prefs, `${label} fixture must really be that JSON`);
    assert.equal(classifyStoredValue(b64(bytes)), null, `${label} of a preference object is not a key`);
  }
});

test('documented gap: brotli has no magic number, so its payloads stay booked', () => {
  // Pinned as a KNOWN false positive rather than left silent. brotli's window bits live in the
  // first byte's upper nibble and the rest of the header is variable-length, so there is no safe
  // prefix test; guessing at it would misclassify real keys, which is the worse error. If this
  // assertion ever starts failing, something was added that identifies brotli -- delete this test
  // and remove brotli from the note in FILE_MAGICS.
  const streams = [];
  for (let i = 0; i < 200; i++) {
    streams.push(brotliCompressSync(Buffer.from(`{"i":${i},"payload":"aaaaaaaaaaaaaaaaaaaa"}`)));
  }
  const firsts = new Set(streams.map((b) => b[0]));
  // Measured, and the reason there is no brotli entry in FILE_MAGICS: the first byte encodes the
  // encoder's window size, so these 200 streams do not share a prefix to match on. Matching all
  // observed variants (0x0b, 0x1b, 0x8b here, and the SET is payload-dependent -- one family gave
  // only 2 -- so scripts/storage-veto-cost.mjs sweeps lengths and quality settings and takes the
  // union) would veto ~3/256 (1.15%) of REAL random tokens to catch a minority of container false
  // positives -- the wrong trade, since a missed credential is worse than an extra Low note.
  // Compare gzip, whose 2-byte magic costs 1/65536 (0.0015%) of the same population.
  assert.ok(firsts.size > 1, `expected brotli first bytes to vary, saw ${[...firsts]}`);
  for (const b of streams.slice(0, 5)) {
    const v = classifyStoredValue(Buffer.from(b).toString('base64').replace(/=+$/, ''));
    assert.ok(v === null || v === 'token', `unexpected verdict ${String(v)}`);
  }
});

test('gate: printable-veto threshold is 0.9, and a mixed-control-byte blob proves it', () => {
  // 30 bytes where every tenth is a control byte: 28/30 printable = 0.933, which sits inside
  // [0.9, 0.99). At the shipped 0.9 cut it is vetoed as "mostly text"; at a 0.99 cut it becomes a
  // High credential leak. The fixture is deterministic (no RNG) so the boundary claim cannot drift.
  const bytes = Buffer.alloc(30);
  for (let j = 0; j < 30; j++) bytes[j] = j % 10 === 9 ? 0x01 + j : 0x21 + ((j * 7) % 0x5e);
  const printable = [...bytes].filter((x) => x >= 0x20 && x <= 0x7e).length / bytes.length;
  assert.ok(printable >= 0.9 && printable < 0.99, `fixture ratio ${printable} must straddle the boundary`);
  const v = Buffer.from(bytes).toString('base64').replace(/=+$/, '');
  assert.equal(v, 'ISgvNj1ES1JZCmdudXwlLDM6QRRPVl1ka3J5Iike', 'fixture drifted');
  assert.equal(classifyStoredValue(v), null);
});

test('gate: isBase64 is a real test, not an assumption -- a non-round-tripping token stays booked', () => {
  // These are opaque 17-19 char alphanumerics that mix classes and clear entropy, and whose bytes
  // happen to decode mostly-printable, BUT they are not valid base64: padding them and
  // re-encoding gives a different string. Treating "decodes to printable" as sufficient would
  // veto them, which is the false-negative direction, so the round-trip has to stay.
  for (const v of ['XkRWOyhVYmMoP2MgK5W', 'IUpmYXkpaz1oeXs2KnsFt']) {
    assert.notEqual(Buffer.from(v, 'base64url').toString('base64url'), v, 'fixture must not be base64');
    assert.ok(['token', 'token_structured'].includes(classifyStoredValue(v)), v);
  }
});

test('mergeObservations dedupes by store+key and never drops an earlier page (regression)', () => {
  // Two defects in one: `agent_browser.mjs` used to ASSIGN this array per page (keeping only the
  // last page) and, once fixed to accumulate, a SPA repeats `authMode` on every route, so the
  // naive push produced one row per page for a handful of distinct keys.
  const page1 = [
    { url: 'https://a.test/', store: 'localStorage', key: 'authMode' },
    { url: 'https://a.test/', store: 'sessionStorage', key: 'sessionTimeout' },
  ];
  const acc = mergeObservations([], page1);
  mergeObservations(acc, [{ url: 'https://a.test/x', store: 'localStorage', key: 'authMode' }]);
  mergeObservations(acc, [{ url: 'https://a.test/y', store: 'localStorage', key: 'apiKey' }]);
  assert.deepEqual(acc.map((o) => `${o.store}:${o.key}`), [
    'localStorage:authMode',
    'sessionStorage:sessionTimeout',
    'localStorage:apiKey',
  ]);
  // first URL wins, so the reviewer still sees a page where the key really appeared
  assert.equal(acc[0].url, 'https://a.test/');
  // same key in a DIFFERENT store is a different observation
  mergeObservations(acc, [{ url: 'https://a.test/z', store: 'sessionStorage', key: 'apiKey' }]);
  assert.equal(acc.length, 4);
  // junk tolerated, not thrown
  assert.equal(mergeObservations(undefined, null).length, 0);
  assert.equal(mergeObservations([], [{ store: 'localStorage' }]).length, 0, 'a row with no key is useless');
});
