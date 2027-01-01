// Unit tests for the navigation-failure classifier: `node --test runners/playwright/navigation.test.mjs`.
import test from 'node:test';
import assert from 'node:assert/strict';
import { classifyNavError, navFailureFields } from './navigation.mjs';

const err = (message) => {
  const e = new Error(message);
  return e;
};

test('a goto timeout is a timeout, not an exception', () => {
  assert.equal(
    classifyNavError(err('page.goto: Timeout of 15000ms exceeded. Calling webFrame.url()')).kind,
    'timeout',
  );
  assert.equal(classifyNavError(err('Navigation timed out after 30s')).kind, 'timeout');
});

test('connection and DNS failures are network failures', () => {
  for (const m of [
    'page.goto: net::ERR_NAME_NOT_RESOLVED at http://nope.invalid/',
    'page.goto: net::ERR_CONNECTION_REFUSED at http://127.0.0.1:1/',
    'page.goto: net::ERR_EMPTY_RESPONSE at https://x/',
    'node:dns: getaddrinfo ENOTfound target.invalid',
    'connect ECONNREFUSED 127.0.0.1:8080',
    'unable to verify the first certificate; self-signed cert in chain',
  ]) {
    assert.equal(classifyNavError(err(m)).kind, 'net', m);
  }
});

test('crawler-caused aborts are their own kind', () => {
  for (const m of [
    'Target page, context or browser has been closed',
    'page.goto: Execution context was destroyed, most likely because of a navigation',
    'Navigating frame was detached; browser context closed down',
  ]) {
    assert.equal(classifyNavError(err(m)).kind, 'aborted', m);
  }
});

test('an unrecognised navigation error is reported as itself, never as a page exception', () => {
  const r = classifyNavError(err('page.goto: protocol error: Cannot find Context'));
  assert.equal(r.kind, 'other');
  assert.equal(r.message.includes('protocol error'), true);
});

// The regression this module exists for.
test('a navigation failure never produces a page_error entry', () => {
  for (const m of [
    'page.goto: Timeout of 15000ms exceeded.',
    'page.goto: net::ERR_CONNECTION_REFUSED at http://127.0.0.1:1/',
    'Target page, context or browser has been closed',
    'page.goto: protocol error: Cannot find Context',
  ]) {
    const f = navFailureFields(err(m));
    assert.equal(f.page_error, null, `${m} must not be counted as an uncaught exception`);
    assert.equal(f.status, 0, 'no response was received, so the status stays 0');
    assert.ok(f.nav_error.length > 0, 'but the report must say why');
    assert.ok(f.nav_error.startsWith('crawler: '), 'crawler-originated problems are marked as such');
    assert.ok(f.nav_error.length <= 300, 'bounded');
  }
});

test('the kind is carried in the message so the Rust side can classify without re-parsing prose', () => {
  assert.match(navFailureFields(err('page.goto: Timeout of 15000ms exceeded.')).nav_error, /kind=timeout/);
  assert.match(navFailureFields(err('connect ECONNREFUSED 127.0.0.1:80')).nav_error, /kind=net/);
});

test('malformed inputs do not throw', () => {
  assert.equal(classifyNavError(undefined).kind, 'other');
  assert.equal(classifyNavError(null).kind, 'other');
  assert.equal(navFailureFields(undefined).nav_error.includes('kind=other'), true);
  assert.equal(navFailureFields(null).nav_error.includes('kind=other'), true);
  assert.equal(navFailureFields('plain string').page_error, null);
  assert.equal(navFailureFields({}).nav_error.length > 0, true);
});
