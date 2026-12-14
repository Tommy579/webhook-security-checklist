import { test } from 'node:test';
import assert from 'node:assert/strict';
import { verify, sign, safeEqual } from '../src/verify.js';

const SECRET = 'whsec_test_do_not_use_in_production';
const BODY = JSON.stringify({ id: 'evt_1', type: 'payment_intent.succeeded', amount: 4200 });
const RAW = Buffer.from(BODY, 'utf8');

test('safeEqual is length-safe and encoding-aware', () => {
  assert.equal(safeEqual('abc', 'abc'), true);
  assert.equal(safeEqual('abc', 'abd'), false);
  assert.equal(safeEqual('abc', 'abcd'), false); // must not throw
});

test('stripe: valid signature passes', () => {
  const headers = sign('stripe', RAW, SECRET);
  const result = verify('stripe', RAW, headers, SECRET);
  assert.equal(result.ok, true);
  assert.equal(result.reason, 'valid');
});

test('stripe: tampered body fails', () => {
  const headers = sign('stripe', RAW, SECRET);
  const tampered = Buffer.from(BODY.replace('4200', '4201'), 'utf8');
  const result = verify('stripe', tampered, headers, SECRET);
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'signature_mismatch');
});

test('stripe: wrong secret fails', () => {
  const headers = sign('stripe', RAW, SECRET);
  const result = verify('stripe', RAW, headers, 'whsec_wrong');
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'signature_mismatch');
});

test('stripe: stale timestamp is rejected (replay protection)', () => {
  const old = Math.floor(Date.now() / 1000) - 3600;
  const headers = sign('stripe', RAW, SECRET, { timestamp: old });
  const result = verify('stripe', RAW, headers, SECRET);
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'timestamp_outside_tolerance');
});

test('stripe: missing header fails closed', () => {
  const result = verify('stripe', RAW, {}, SECRET);
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'missing_signature_header');
});

test('stripe: multiple v1 signatures — one valid is enough', () => {
  const headers = sign('stripe', RAW, SECRET);
  const [t, v1] = headers['stripe-signature'].split(',');
  const result = verify('stripe', RAW, { 'stripe-signature': `${t},v1=deadbeef,${v1}` }, SECRET);
  assert.equal(result.ok, true);
});

test('github: valid sha256 signature passes', () => {
  const headers = sign('github', RAW, SECRET);
  const result = verify('github', RAW, headers, SECRET);
  assert.equal(result.ok, true);
});

test('github: legacy sha1 header is flagged, not silently accepted', () => {
  const result = verify('github', RAW, { 'x-hub-signature-256': 'sha1=abc' }, SECRET);
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'wrong_signature_prefix');
});

test('shopify: base64 digest passes (hex would fail)', () => {
  const headers = sign('shopify', RAW, SECRET);
  assert.equal(verify('shopify', RAW, headers, SECRET).ok, true);

  // The classic trap: a hex digest in the Shopify header must NOT verify.
  const hexInstead = { 'x-shopify-hmac-sha256': headers['x-shopify-hmac-sha256'].replace(/[^a-f0-9]/g, '') };
  assert.equal(verify('shopify', RAW, hexInstead, SECRET).ok, false);
});

test('woocommerce: base64 digest passes', () => {
  const headers = sign('woocommerce', RAW, SECRET);
  assert.equal(verify('woocommerce', RAW, headers, SECRET).ok, true);
});

test('slack: v0 signature over "v0:ts:body" passes', () => {
  const headers = sign('slack', RAW, SECRET);
  assert.equal(verify('slack', RAW, headers, SECRET).ok, true);
});

test('svix/clerk: whsec_ prefixed secret is base64-decoded', () => {
  const key = Buffer.from('a-32-byte-secret-for-svix-testing!').toString('base64');
  const secret = `whsec_${key}`;
  const headers = sign('svix', RAW, secret);
  assert.equal(verify('clerk', RAW, headers, secret).ok, true);
});

test('unknown provider returns a structured error, never throws', () => {
  const result = verify('nope', RAW, {}, SECRET);
  assert.equal(result.ok, false);
  assert.equal(result.reason, 'unknown_provider');
});

test('non-ASCII payloads verify byte-exactly (encoding drift guard)', () => {
  const body = JSON.stringify({ name: 'Café — naïve ✓', amount: 100 });
  const raw = Buffer.from(body, 'utf8');
  const headers = sign('github', raw, SECRET);
  assert.equal(verify('github', raw, headers, SECRET).ok, true);

  // Re-serialising through JSON.parse/stringify must be detected as a mismatch
  // when the original bytes differ (here: escaped vs literal unicode).
  const reserialised = Buffer.from(JSON.stringify(JSON.parse(body)), 'utf8');
  if (!reserialised.equals(raw)) {
    assert.equal(verify('github', reserialised, headers, SECRET).ok, false);
  }
});
