// Which stored values are actually credentials.
//
// Why this exists: the crawler used to flag any key whose NAME contained auth/session/token
// without ever looking at the value. A React app storing {"authMode":"saml"} or a feature flag
// named `sessionTimeout` therefore became a High "Sensitive credential stored in localStorage",
// which is the kind of finding that makes a whole report untrustworthy. Names suggest; values prove.
//
// The scan runs in Node, not inside the page: `readStorage()` ships a bounded snapshot back to
// this process and only key + kind + length ever reach the caller, so a token's value never lands
// in /out. Being plain Node code, the classifier is testable with `node --test storage.test.mjs`
// -- no browser, which is the whole point of keeping the decision here.

const JWT = /^eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}/;
const HEX_SECRET = /^[0-9a-f]{32,}$/i;
// Provider-prefixed secrets: a shape test, so a key whose entropy happened to be low is still caught.
//
// Two defects here were found by a committed measurement script rather than by reading, and both are
// fixed against primary sources:
//
//  1. The `[0-9]` lookahead is load-bearing. With the separator optional and no digit required, the
//     first alternative matched ANY 14+ character value starting with `sk`, `api`, `ghp`, ... so
//     ordinary SPA values -- `api-docs-getting-started`, `api-version-changelog`,
//     `skipNavigationSection` -- were booked as High `api_key` leaks (measured: 8 of 2000
//     crypto-random lowercase strings hit it). Every documented format contains a digit, so
//     requiring one removes the prose class without touching a format anyone publishes. `pk` is
//     dropped from this list: the only `pk`-prefixed format that exists is Stripe's PUBLISHABLE key
//     (see the next constant), so its presence here made 12+ character words like `pickup2goAddress`
//     secrets. A genuinely random value that merely STARTS with `pk` is still caught below by the
//     opaque rule, so what changes is the label, not whether anything gets reported.
//  2. The mode list was `live` only, so a Stripe TEST key fell through and was booked as a generic
//     high-entropy `token` -- reported, but with the wrong kind and therefore the wrong remediation.
//     Prefixes and modes now mirror what the tools that matter match: Stripe documents `sk_`/`rk_`
//     as secret and `pk_` as publishable (https://docs.stripe.com/keys), and gitleaks'
//     `stripe-access-token` rule is `(?:sk|rk)_(?:test|live|prod)_[a-zA-Z0-9]{10,99}`
//     (config/gitleaks.toml @ 09242ce9c8a60d9b051fc2d166f9e849b88c7ac0). The AWS prefixes come from the same file's
//     `aws-access-token` rule (`A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA`); `AGPA` is kept as well because it
//     is harmless here -- the pattern is anchored and needs 20 consecutive uppercase/digits, which
//     prose cannot produce. Our body class is deliberately BROADER than gitleaks' `[A-Z2-7]{16}`:
//     base32 excludes `I` and `O`, so gitleaks cannot match AWS's own documented example key
//     `AKIAIOSFODNN7EXAMPLE`, and a rule that misses the canonical example is a false negative.
const PREFIXED_SECRET =
  /^(?:sk|rk|ak|api|ghp|gho|ghu|ghs|ghr|xox[baprs])[-_]?(?=.*\d)[A-Za-z0-9-]{12,}$|^(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA|AGPA)[0-9A-Z]{16}$|^(?:sk|rk)_(?:live|test|prod)[_-][A-Za-z0-9]{10,}$/;
// A Stripe PUBLISHABLE key is public by design and lives in browser code, so finding one in
// localStorage is what a working integration looks like, not a leak. Quoted from the vendor, because
// "is this a finding?" should not rest on opinion: docs.stripe.com/keys lists the publishable key as
// used in "Client-side code (mobile apps, browser JS)" with visibility "Safe to expose publicly",
// and gitleaks (above) matches `sk`/`rk` only. Booking it High in a CLIENT-STORAGE scanner would
// guarantee a false positive on every Stripe site, and a browser finding that fires on correct code
// is worse than no finding -- reviewers start discounting the real ones.
const PUBLISHABLE_KEY = /^pk_(?:live|test|prod)[_-][A-Za-z0-9]{10,}$/;
const PEM = /-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----/;
// A single opaque run of token-ish characters. `/` is deliberately EXCLUDED: filesystem and URL
// paths are common storage values, and a high-entropy path ("home/anshukushwaha/Documents/
// backup-2026" scores 4.13 bits/char) would otherwise be booked as a credential.
const OPAQUE = /^[A-Za-z0-9\-._~+]{12,}={0,2}$/;

/// Smallest value any rule below can judge. This is an EARLY OUT, not a discriminator: every
/// rule carries its own larger minimum (JWT 16, prefixed key 15, hex secret 32, OPAQUE 12), so no
/// value shorter than 12 could be classified anyway -- deleting this line changes no verdict,
/// which is why it is the one guard in this module with no mutation test. What it buys is a skip
/// past five regexes and an entropy pass for `saml` / `true` / `3600`, the overwhelmingly common
/// case. See `classifyStoredValue` for the entropy-floor arithmetic.
const MIN_CLASSIFIABLE_LENGTH = 12;

// Values that prove nothing however credential-shaped the key sounds.
const NON_SECRET_VALUE = /^(?:true|false|null|undefined|\[\]|\{\}|guest|anonymous|none|empty)$/i;

function shannonEntropy(s) {
  if (!s) return 0;
  const freq = new Map();
  for (const ch of s) freq.set(ch, (freq.get(ch) || 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

// Shape test for each encoding before the round-trip below. Padding is optional on BOTH, which is
// the part that was wrong first time: the old `% 4 !== 0` check rejected every base64url string,
// because Node (and every browser) emits that encoding WITHOUT padding -- so a URL-safe blob of
// length 58 was declared "not base64" and booked as a credential.
const B64STD_SHAPE = /^[A-Za-z0-9+/]{12,}={0,2}$/;
const B64URL_SHAPE = /^[A-Za-z0-9_-]{12,}={0,2}$/;

/// Classify a stored VALUE. Returns a credential kind, or null when the value is not a secret.
/// The key name is deliberately irrelevant here: nothing in this function can see it.
export function classifyStoredValue(value) {
  const v = String(value ?? '').trim();
  // The floor is 12 because that is what the SHAPE rules need, not the generic one. A prefixed
  // key like `sk_abc123def456` is 15 characters and is a real credential, so raising this bound
  // to 16 would silently miss it (measured, and the reason an earlier draft that did so was
  // reverted). The generic entropy gate further down can never fire below 16 characters anyway:
  // the Shannon entropy of an n-character string is at most log2(n), i.e. 3.91 at n = 15 and
  // 4.00 at n = 16, so a 12-15 character value is classifiable here only by shape. Random 12-15
  // character tokens without a known prefix are therefore a known, documented false negative --
  // closing it with a normalised-entropy gate was measured and rejected, because at ratio >= 0.95
  // the same rule books `jwt_expiry_1h`, `abcd-efgh-1234` and `user-id-123456` as High credential
  // leaks. Such a value under a credential-shaped key is still reported, as a Low key-review
  // observation, so the information is not thrown away -- it is just not over-claimed.
  if (v.length < MIN_CLASSIFIABLE_LENGTH) return null;
  if (NON_SECRET_VALUE.test(v)) return null;
  if (JWT.test(v)) return 'jwt';
  if (PEM.test(v)) return 'private_key';
  if (PUBLISHABLE_KEY.test(v)) return null;
  if (PREFIXED_SECRET.test(v)) return 'api_key';
  if (HEX_SECRET.test(v)) return 'secret_hex';
  if (!OPAQUE.test(v)) return null;
  // Two independent gates, each measured (crypto RNG, by deleting the other gate and re-running
  // the classifier) to catch what the other lets through:
  //  * Entropy alone is not enough. `abcdefghijklmnopqrstuvwxyz` is ONE class at 4.70 bits/char,
  //    and roughly 60% of crypto-random lowercase strings of length 32 clear 4.0 (1235 of 2000 in
  //    one run, 1217 in another -- treat that as a rate, not a fact). With the class gate deleted
  //    about 1200 of 2000 such strings get booked as credentials; WITH it, exactly zero, because a
  //    single-class value can never satisfy `classes >= 2` no matter what is sampled. Only the
  //    last figure is deterministic, so only the last figure is what the pin in the test asserts.
  //  * Classes alone are not enough. `AbcdefgAbcdefgAbcdefg1` is THREE classes at 2.95 bits/char,
  //    so without the entropy gate any repeating mixed-case pattern is booked.
  // The hyphenated config values this module exists to keep quiet -- `profiles-edit-settings-page`
  // (3.61) and `some-saml-configuration-value` (3.88) -- are TWO classes (the hyphen counts), so
  // they are stopped by entropy, not by the class gate; that is also why a threshold below ~3.9
  // would start reporting them, and why the cut lives just above them.
  const classes =
    (/[a-z]/.test(v) ? 1 : 0) + (/[A-Z]/.test(v) ? 1 : 0) + (/[0-9]/.test(v) ? 1 : 0) +
    (/[^A-Za-z0-9]/.test(v) ? 1 : 0);
  if (classes < 2) return null;
  if (shannonEntropy(v) < 4.0) return null;
  // base64 of readable English (a serialized config, a bookmark, a share link) has the shape of
  // a secret AND the high entropy of prose once base64-decoded, so no entropy rule can separate
  // it. Decode and look instead -- but only at values that really ARE base64, decided by an
  // encode/decode round-trip, because a random token whose bytes happen to land printable must
  // stay booked (that false-negative direction is pinned by a test).
  //
  // Both alphabets are tried, and the reason matters because the first reason I wrote down for it
  // was FALSE: I claimed ASCII prose never produces the 6-bit groups 62/63, so canonical and
  // URL-safe forms were "byte-identical". They are not -- a single `>` or `?` in the payload does
  // produce them (`a>b` encodes to `YT5i`, which contains `+`), and 500 of 2500 prose/HTML strings
  // in a re-run contained `+`. What is true is narrower: the two encodings differ only in the
  // alphabet and in padding, and a value stored in ONE of them fails the other's round-trip test,
  // so trying both can only ever broaden the veto -- never invent one. The measured benefit is
  // large and the cost is not zero: base64url-encoded JSON-with-HTML prose is booked as a
  // credential 500/500 times by a canonical-only classifier and 0/500 times by this one, while the
  // extra branch loses at most about 1 token in 20,000 crypto-random mixed-class tokens (runs
  // give 1..6 per 200,000). Uniform random bytes are almost never 90% printable, which is why the
  // loss is that small; the bound, not the exact count, is what `scripts/storage-veto-cost.mjs`
  // asserts, because insisting a nonzero cost reproduce exactly only measures sampling noise.
  for (const enc of ['base64', 'base64url']) {
    if (!isBase64(v, enc)) continue;
    const buf = Buffer.from(v, enc);
    // Mostly-text blob (serialized config, bookmark, share text): not key material.
    if (isPrintableText(buf)) return null;
    // Known file container: a compressed or binary asset that some library base64-ed into storage
    // (an offline draft, a pako-deflated state tree, a saved thumbnail). Compression maximises
    // entropy by design, so these are the WORST possible fit for a credential verdict and the
    // entropy gate cannot help -- with this veto deleted, EVERY gzip/deflate blob of ordinary
    // preference JSON is booked as a credential leak (800 of 800 in the committed measurement, and
    // the 100% is the point: this is not a tail, it is every single one), and 0 after. Benefit is
    // deterministic; the COST is a rate, measured at 1..6 losses per 200,000 crypto-random tokens,
    // i.e. about 0.002% -- and that bound, not the exact count, is what the script asserts. A
    // container header is proof of what the bytes are, the same standard the printable check uses.
    if (isFileContainer(buf)) return null;
  }
  return v.includes('.') ? 'token_structured' : 'token';
}

/// True when `v` survives an encode/decode round-trip in `enc`, i.e. it really is that encoding
/// and not merely a string that happens to use its characters.
function isBase64(v, enc) {
  if (!(enc === 'base64url' ? B64URL_SHAPE : B64STD_SHAPE).test(v)) return false;
  // No `% 4` length test, which the canonical-only version of this function required: Node's
  // base64url encoding OMITS padding, so a legitimate URL-safe blob has length 58, not 56, and a
  // modulo check silently un-base64-ed every one of them. The round-trip below is the real
  // discriminator -- a string that is not this encoding re-encodes to something different.
  const re = Buffer.from(v, enc).toString(enc);
  return re.replace(/=+$/, '') === v.replace(/=+$/, '');
}

// First bytes of file formats that legitimately appear base64-encoded in browser storage. A blob
// starting with one of these is a container, not a hand-generated key, whatever its entropy says.
// brotli is deliberately ABSENT. Its first byte encodes the encoder's window size, so streams do
// not share a prefix (measured: 3 distinct first bytes -- 0x1b, 0x0b, 0x8b -- over 2000 streams),
// and the byte SET is payload-dependent (one payload family gave 2 distinct bytes, another gave 3;
// sweeping lengths and quality settings gives the union 0x0b, 0x1b, 0x8b). Vetoing that union costs
// about 1.15-1.19% of REAL random tokens -- measured, because the number a single family produced
// once misled me into quoting a byte set that was not the general one. That is the wrong trade: a
// missed credential outranks an extra Low note, and ~1% is not a rounding error. gzip's 2-byte magic
// costs 1/65536 (0.0015%) of the same population, which is why gzip is in and brotli is out.
const FILE_MAGICS = [
  [0x1f, 0x8b], // gzip
  [0x78, 0x01], [0x78, 0x5e], [0x78, 0x9c], [0x78, 0xda], // zlib
  [0x50, 0x4b, 0x03, 0x04], // zip (and anything behind a ZIP local-header: docx, apk, jar)
  [0x89, 0x50, 0x4e, 0x47], // png
  [0xff, 0xd8, 0xff], // jpeg
  [0x47, 0x49, 0x46, 0x38], // gif
  [0x25, 0x50, 0x44, 0x46], // %PDF
  [0x00, 0x61, 0x73, 0x6d], // wasm
  [0x52, 0x61, 0x72, 0x21], // Rar!
  [0x37, 0x7a, 0xbc, 0xaf], // 7z
];

function isFileContainer(buf) {
  if (!buf || buf.length < 2) return false;
  return FILE_MAGICS.some((m) => m.every((b, i) => buf[i] === b));
}

/// True when decoded bytes are mostly printable text, i.e. the blob encodes something a human
/// wrote rather than random key material.
function isPrintableText(buf) {
  if (!buf || buf.length === 0) return false;
  let printable = 0;
  for (const b of buf) {
    if ((b >= 0x20 && b <= 0x7e) || b === 0x0a || b === 0x0d || b === 0x09) printable++;
  }
  return printable / buf.length >= 0.9;
}

const KEY_APPEARING_SENSITIVE =
  /(?:token|secret|api[_-]?key|password|private[_-]?key|jwt|session|auth|credential)/i;

/// True when a storage key merely LOOKS credential-shaped. Only used to keep such an entry
/// visible as a low-severity observation, never to claim a secret was stored.
export function keyAppearsSensitive(key) {
  return KEY_APPEARING_SENSITIVE.test(String(key ?? ''));
}

/// Scan a { key: value } snapshot of one storage area. Returns
/// [{ store, key, kind, value_len }] where `kind` is a credential kind proved by the value, or
/// 'name_only' when only the name looked sensitive. Values are never in the result.
export function scanStorageEntries(entries, store) {
  const out = [];
  for (const [key, value] of Object.entries(entries ?? {})) {
    const len = String(value ?? '').length;
    const kind = classifyStoredValue(value);
    if (kind) out.push({ store, key, kind, value_len: len });
    else if (keyAppearsSensitive(key) && len > 0) {
      out.push({ store, key, kind: 'name_only', value_len: len });
    }
  }
  return out;
}

/// Merge one page's name-only observations into the run-level list, keeping the first URL seen
/// for each (store, key). Exists as a function for the same reason the classifier does: the
/// alternative is a `.push` inline in page.evaluate-adjacent loop code, where an earlier version
/// of `agent_browser.mjs` silently REASSIGNED the array on every page and kept only the last
/// page's data. Deduplicating matters because a SPA repeats `authMode` on all of its routes.
export function mergeObservations(existing, incoming) {
  const list = Array.isArray(existing) ? existing : [];
  for (const obs of incoming ?? []) {
    if (!obs || !obs.key) continue;
    if (list.some((o) => o.store === obs.store && o.key === obs.key)) continue;
    list.push(obs);
  }
  return list;
}

/// Raw storage of the current document, bounded. Runs inside the page, so the callback must close
/// over nothing. Values are truncated because the classifier only needs a value's head to
/// recognise a JWT, a PEM header or a token's entropy.
export async function readStorage(page) {
  return page
    .evaluate(() => {
      const grab = (store) => {
        const entries = {};
        try {
          for (let i = 0; i < store.length && i < 100; i++) {
            const k = String(store.key(i));
            entries[k] = String(store.getItem(k) ?? '').slice(0, 2048);
          }
          return { error: false, entries };
        } catch {
          return { error: true, entries };
        }
      };
      let nextData = null;
      try {
        nextData = (document.getElementById('__NEXT_DATA__')?.textContent || '').slice(0, 200000) || null;
      } catch {}
      return { local: grab(localStorage), session: grab(sessionStorage), nextData };
    })
    .catch(() => null);
}

/// SSR state (`__NEXT_DATA__` and friends) is only a leak when a secret-LOOKING KEY carries a
/// secret-LOOKING value. Matching the whole blob for the word "secret" used to report every app
/// that merely had an `apiKey: ""` field or a key named `secret` in its serialized props.
export function scanSsrState(nextData) {
  const text = String(nextData ?? '');
  if (!text) return [];
  let doc;
  try {
    doc = JSON.parse(text);
  } catch {
    // Unparseable blob: the only shape we can still recognise is a literal private key.
    return PEM.test(text)
      ? [{ store: 'ssr_state', key: 'serialized_props', kind: 'ssr_private_key', value_len: text.length }]
      : [];
  }
  const hits = [];
  const walk = (node, path, depth) => {
    if (hits.length >= 10 || depth > 8 || node === null) return;
    if (typeof node !== 'object') return;
    for (const [k, v] of Object.entries(node)) {
      if (Array.isArray(v)) {
        walk(v, `${path}${k}.`, depth + 1);
      } else if (v !== null && typeof v === 'object') {
        walk(v, `${path}${k}.`, depth + 1);
      } else if (typeof v === 'string' && keyAppearsSensitive(k)) {
        const kind = classifyStoredValue(v);
        if (kind) hits.push({ store: 'ssr_state', key: `${path}${k}`.slice(0, 80), kind: `ssr_${kind}`, value_len: v.length });
      }
    }
  };
  walk(doc, '', 0);
  if (hits.length === 0 && PEM.test(text)) {
    hits.push({ store: 'ssr_state', key: 'serialized_props', kind: 'ssr_private_key', value_len: text.length });
  }
  return hits;
}

/// Full collection for one page: read storage, classify it, and split proved leaks from entries
/// whose NAME alone looked sensitive. The caller decides what to report; nothing here guesses.
export async function collectStorageLeaks(page) {
  const snap = await readStorage(page);
  if (!snap) return { leaks: [], nameOnly: [], unreadable: true };
  const all = [
    ...scanStorageEntries(snap.local?.entries, 'localStorage'),
    ...scanStorageEntries(snap.session?.entries, 'sessionStorage'),
    ...scanSsrState(snap.nextData),
  ];
  return {
    leaks: all.filter((l) => l.kind !== 'name_only'),
    nameOnly: all.filter((l) => l.kind === 'name_only'),
    unreadable: Boolean(snap.local?.error && snap.session?.error),
  };
}
