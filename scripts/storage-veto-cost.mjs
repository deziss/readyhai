#!/usr/bin/env node
// Regenerate every number quoted in the `runners/playwright/storage.mjs` comments and in the
// CHANGELOG's installment-21 entry.
//
// Why this is committed instead of left in a terminal scrollback: three of those numbers were
// originally measured with a hand-rolled LCG and a padding-confounded comparison, and all three
// were WRONG. A claim about a false-positive rate is worth nothing if nobody can re-run it, so the
// re-runnable version lives here. Every sample comes from `node:crypto` -- never `Math.random()`
// and never a private LCG, both of which produced confident, clean-looking, wrong numbers here.
//
// Method: a veto's COST is measured by deleting that veto from a COPY of the classifier and seeing
// which tokens stop being booked; its BENEFIT is measured on payloads a clean site really stores.
// Each surviving gate is shown to be load-bearing by deleting the OTHER one.
//
//   node scripts/storage-veto-cost.mjs
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { readFileSync, writeFileSync, rmSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { dirname, join, basename } from 'node:path';

const HERE = dirname(fileURLToPath(import.meta.url));
const SRC = join(HERE, '..', 'runners', 'playwright', 'storage.mjs');
const original = readFileSync(SRC, 'utf8');
const rows = [];

/// Replace one line in a copy of the classifier, syntax-check the COPY, import it, delete it.
/// The `node --check` step is not ceremony: the first draft of this script replaced a `for` header
/// with a comment, which produced an `Illegal continue statement` instead of a measurement. A
/// variant that does not parse measures nothing, and reporting it as a result would be the same
/// error as counting a mutant that fails to compile as a killed one.
async function variant(name, find, replace) {
  const code = original.replace(find, replace);
  if (code === original) {
    throw new Error(`variant "${name}": anchor not found in ${basename(SRC)} -- update this script`);
  }
  const path = join(HERE, `.storage-veto-tmp-${name}.mjs`);
  writeFileSync(path, code);
  await syntaxSafe(path);
  try {
    return (await import(pathToFileURL(path).href)).classifyStoredValue;
  } finally {
    rmSync(path, { force: true });
  }
}

async function syntaxSafe(path) {
  const { execFileSync } = await import('node:child_process');
  execFileSync(process.execPath, ['--check', path], { stdio: 'pipe' });
}

const current = (await import(pathToFileURL(SRC).href)).classifyStoredValue;
const noContainer = await variant(
  'container',
  'if (isFileContainer(buf)) return null;',
  '// container veto removed'
);
const stdOnly = await variant(
  'stdonly',
  "for (const enc of ['base64', 'base64url']) {",
  "for (const enc of ['base64']) {"
);
const noClasses = await variant('classes', '  if (classes < 2) return null;', '// class gate removed');

const pick = (alphabet) => (n) => {
  const b = crypto.randomBytes(n);
  let s = '';
  for (const byte of b) s += alphabet[byte % alphabet.length];
  return s;
};
const MIXED = pick('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_');
const LOWER = pick('abcdefghijklmnopqrstuvwxyz');

function shannon(s) {
  const f = new Map();
  for (const c of s) f.set(c, (f.get(c) || 0) + 1);
  let h = 0;
  for (const n of f.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/// Exact check, for the claims that ARE deterministic (fixed inputs, no sampling). A FAIL is a
/// prompt to re-read the claim, never to edit a number until it agrees.
function report(label, got, documented) {
  const mismatch = documented !== undefined && String(documented) !== String(got);
  rows.push(
    `${mismatch ? 'FAIL' : 'ok  '} ${label}: ${got}` +
      (documented === undefined ? '' : `   [comment says ${documented}]`)
  );
}

/// Bounded check, for sampled counts: the shipped claim is "this is negligible", and a sampled
/// count moving from 3 to 7 does not falsify that. Asserting exact equality on noise would teach
/// everyone to ignore a red line. `max` is a genuine threshold, not a fudge factor.
function bounded(label, value, max, documented, min) {
  const bad = !(value <= max) || (min !== undefined && !(value >= min));
  rows.push(
    `${bad ? 'FAIL' : 'ok  '} ${label}: ${value} (allowed ${min ?? 0}..${max})` +
      (documented === undefined ? '' : `   [comment says ${documented}]`)
  );
}

const N = 200_000;

// 1. COST of the file-container veto: detections a real scan would lose.
let lost = 0;
for (let i = 0; i < N; i++) {
  const t = MIXED(32 + (i % 24));
  if (current(t) === null && noContainer(t) !== null) lost++;
}
// 'cost' here means detections the veto could lose. Zero is the ideal, so only an upper bound is
// meaningful -- insisting a nonzero cost reproduces exactly would only measure noise.
bounded(`container veto cost on ${N} crypto-random tokens`, lost, 200, '4 (0.002%)');

// 2. COST and BENEFIT of trying base64URL as well as canonical base64.
let lostUrl = 0;
for (let i = 0; i < N; i++) {
  const t = MIXED(32 + (i % 24));
  if (current(t) === null && stdOnly(t) !== null) lostUrl++;
}
bounded(`url-safe branch cost on ${N} tokens`, lostUrl, 200, 3);

let stdBooked = 0;
let bothBooked = 0;
const NP = 500;
for (let i = 0; i < NP; i++) {
  const payload = JSON.stringify({
    theme: i % 2 ? 'dark' : 'light',
    locale: 'en-IN',
    sidebar: { collapsed: i % 3 === 0, width: 230 + i },
    markup: `<html lang="en"><body><p>hello ${i}</p></body></html>`,
  });
  const enc = Buffer.from(payload, 'utf8').toString('base64url');
  if (stdOnly(enc)) stdBooked++;
  if (current(enc)) bothBooked++;
}
report(`base64URL prose booked, canonical-only vs both-alphabets (n=${NP})`, `${stdBooked} / ${bothBooked}`, '500 / 0');

// The claim that nearly shipped as the *reason* for the loop above: that ASCII prose cannot produce
// the 6-bit groups 62/63, so canonical and url-safe base64 are interchangeable for it. They are
// not -- a single '>' or '?' produces them. Kept visible so nobody resurrects that "reason".
let plus = 0;
const PLUS_N = 2500;
for (let i = 0; i < PLUS_N; i++) {
  const s = `<html lang="en"><p>hello, is 3 > 2? ${i}</p>`;
  if (Buffer.from(s, 'utf8').toString('base64').includes('+')) plus++;
}
// Nonzero is the whole point, so this asserts the INVARIANT rather than a corpus-specific count:
// the exact fraction depends on the punctuation chosen, and pinning one number would only invite
// someone to "fix" the sample size.
bounded(`prose/HTML strings whose canonical base64 contains '+' (n=${PLUS_N})`, plus, PLUS_N, undefined, 1);

// 3. Compressed blobs -- the class that motivated FILE_MAGICS. Compression maximises entropy, so
// these are the best-looking "tokens" a page can contain, and no entropy rule can separate them.
let before = 0;
let after = 0;
const NC = 400;
for (let i = 0; i < NC; i++) {
  const json = JSON.stringify({ theme: 'dark', prefs: { a: i, b: [1, 2, 3] }, pad: 'x'.repeat(i % 40) });
  for (const kind of ['gzip', 'deflate']) {
    const b64 = zlib[`${kind}Sync`](Buffer.from(json)).toString('base64url');
    if (noContainer(b64)) before++;
    if (current(b64)) after++;
  }
}
report(`gzip/deflate blobs booked, container veto removed vs present (n=${NC * 2})`, `${before} / ${after}`, `${NC * 2} / 0`);

// brotli is deliberately ABSENT from FILE_MAGICS, and that is arithmetic, not an oversight.
// Its first byte encodes the encoder's window bits plus header bits, so the observable SET depends
// on payload size and quality -- measuring one payload family gave 2 distinct bytes and a second
// gave 3, which is precisely why no single-payload measurement of this is trustworthy. Sweep the
// families and qualities a site could plausibly produce and take the union.
const brotliFirsts = new Set();
for (let i = 0; i < 1000; i++) {
  const payloads = [
    `{\"i\":${i}}`,
    JSON.stringify({ theme: 'dark', prefs: { a: i, b: [1, 2, 3] }, pad: 'x'.repeat(i % 40) }),
    `<html><body>${'x'.repeat(100)}${i}</body></html>`.repeat(40),
  ];
  for (const q of [1, 4, 6, 9, 11]) {
    for (const p of payloads) {
      brotliFirsts.add(zlib.brotliCompressSync(Buffer.from(p), { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: q } })[0]);
    }
  }
}
const firsts = [...brotliFirsts];
let brotliHits = 0;
let gzipHits = 0;
for (let i = 0; i < N; i++) {
  if (firsts.includes(crypto.randomBytes(1)[0])) brotliHits++;
  const b = crypto.randomBytes(2);
  if (b[0] === 0x1f && b[1] === 0x8b) gzipHits++;
}
const hex = firsts.map((b) => '0x' + b.toString(16).padStart(2, '0')).sort().join(', ');
// The exact byte SET depends on payload length and the encoder's window bits, so a fixed list
// would be a fixture, not a fact. What the brotli exclusion rests on is measured here: more than
// one first byte (no usable magic), and a veto cost two orders of magnitude above gzip's.
report('brotli first bytes over the swept payload/quality union', `${firsts.length} (${hex})`);
bounded('distinct brotli first bytes (want >1, i.e. no usable magic)', firsts.length, 255, '3', 2);
const brotliPct = (100 * brotliHits) / N;
const gzipPct = (100 * gzipHits) / N;
// One-sided, because that is the actual argument: vetoing brotli is EXPENSIVE (lower bound, and
// 0.5% is far below what anyone should risk of a real credential), while gzip's 2-byte magic is
// CHEAP (upper bound; 1/65536 = 0.0015% in theory).
bounded(`cost of a brotli first-byte veto on uniform tokens (%)`, Number(brotliPct.toFixed(2)), 100, '1.15', 0.5);
bounded(`cost of gzip's 2-byte magic on uniform tokens (%)`, Number(gzipPct.toFixed(4)), 0.006, undefined, 0);

// 4. Each SURVIVING gate, shown load-bearing by deleting the other one. Both facts matter: the
// class gate stops long lowercase text, the entropy gate stops repeating mixed-class patterns.
for (const L of [20, 32, 64]) {
  let c = 0;
  for (let i = 0; i < 2000; i++) if (shannon(LOWER(L)) >= 4.0) c++;
  bounded(`lowercase strings of length ${L} clearing entropy 4.0 (n=2000)`, c, 2000, undefined, L === 20 ? 10 : 1000);
}
let classless = 0;
let withGate = 0;
for (let i = 0; i < 2000; i++) {
  const t = LOWER(32);
  if (noClasses(t) !== null) classless++;
  if (current(t) !== null) withGate++;
}
// One-sided each way: WITHOUT the class gate a majority of ordinary lowercase text must be booked
// (that is what proves the gate is load-bearing), and WITH it the count must be exactly zero,
// because a single-class string can never satisfy `classes >= 2` no matter what is sampled.
bounded('32-char lowercase booked with the CLASS gate DELETED (n=2000)', classless, 2000, '1266', 500);
report('same strings booked WITH the class gate (n=2000)', withGate, 0);
report(
  'AbcdefgAbcdefgAbcdefg1 (2.95 bits/char) with the class gate present',
  String(current('AbcdefgAbcdefgAbcdefg1')),
  'null'
);

// 5. MIN_CLASSIFIABLE_LENGTH is an early-out, not a discriminator: every shape rule carries its own
// larger minimum, so deleting the line cannot change a verdict. This measurement is the evidence
// for that claim, and it is why the constant has no mutation test.
const ANY = pick('abcdefghijkmnopqrstuvwxyzABCDEFGHIJKLMNPQRSTUVWXYZ0123456789-_./=+');
let shortBooked = 0;
for (let i = 0; i < 747_982; i++) if (current(ANY(1 + (i % 11))) !== null) shortBooked++;
report('classifiable strings among 747,982 of length 1..11', shortBooked, 0);

console.log(rows.join('\n'));
console.log(
  '\n`ok` lines either reproduce an exact shipped figure or sit inside a stated bound. Sampled\n' +
    'counts are deliberately bounded rather than pinned: a false-positive rate of "negligible"\n' +
    'staying negligible is the claim, and re-running until 3 becomes 7 proves nothing. A FAIL\n' +
    'means a shipped comment overclaimed -- re-read the claim, do not edit the number.'
);
process.exitCode = rows.some((r) => r.startsWith('FAIL')) ? 1 : 0;
