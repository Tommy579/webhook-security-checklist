/**
 * webhook-security-checklist — zero-dependency signature verification.
 *
 * Every verifier takes the RAW request body (Buffer or string) and returns
 * a structured result: { ok, reason, expected, received, hint }.
 *
 * The `reason` values are stable machine-readable codes so they can be
 * asserted in tests and matched in CI.
 */

import crypto from 'node:crypto';

/** Constant-time comparison of two strings of arbitrary encoding. */
export function safeEqual(a, b, encoding = 'utf8') {
  const bufA = Buffer.from(String(a), encoding);
  const bufB = Buffer.from(String(b), encoding);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function toBuffer(raw) {
  if (Buffer.isBuffer(raw)) return raw;
  if (typeof raw === 'string') return Buffer.from(raw, 'utf8');
  throw new TypeError('raw body must be a Buffer or a string');
}

function hmac(secret, data, encoding) {
  return crypto.createHmac('sha256', secret).update(data).digest(encoding);
}

/* ------------------------------------------------------------------ *
 * Stripe — header: Stripe-Signature: t=<ts>,v1=<hex>[,v1=<hex>...]
 * Signed content: `${t}.${rawBody}`   Digest: hex
 * ------------------------------------------------------------------ */
export function verifyStripe(raw, header, secret, { tolerance = 300, now = Date.now() } = {}) {
  if (!header) return { ok: false, reason: 'missing_signature_header' };

  let timestamp = null;
  const signatures = [];
  for (const part of String(header).split(',')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (key === 't') timestamp = value;
    else if (key === 'v1') signatures.push(value);
  }

  if (!timestamp) return { ok: false, reason: 'missing_timestamp' };
  if (signatures.length === 0) return { ok: false, reason: 'missing_v1_signature' };

  const skew = Math.abs(Math.floor(now / 1000) - Number(timestamp));
  if (!Number.isFinite(skew)) return { ok: false, reason: 'invalid_timestamp' };
  if (skew > tolerance) {
    return {
      ok: false,
      reason: 'timestamp_outside_tolerance',
      skew,
      hint: `timestamp is ${skew}s away from now; tolerance is ${tolerance}s`,
    };
  }

  const body = toBuffer(raw).toString('utf8');
  const expected = hmac(secret, `${timestamp}.${body}`, 'hex');

  const ok = signatures.some((sig) => safeEqual(sig, expected, 'hex'));
  return ok
    ? { ok: true, reason: 'valid', expected }
    : {
        ok: false,
        reason: 'signature_mismatch',
        expected,
        received: signatures[0],
        hint: 'check that the body was not re-serialised and that the secret matches this endpoint',
      };
}

/* ------------------------------------------------------------------ *
 * GitHub — header: X-Hub-Signature-256: sha256=<hex>
 * Signed content: rawBody   Digest: hex
 * ------------------------------------------------------------------ */
export function verifyGitHub(raw, header, secret) {
  if (!header) return { ok: false, reason: 'missing_signature_header' };
  if (!String(header).startsWith('sha256=')) {
    return {
      ok: false,
      reason: 'wrong_signature_prefix',
      hint: 'X-Hub-Signature (sha1) is legacy — use X-Hub-Signature-256',
    };
  }

  const received = String(header).slice('sha256='.length).trim();
  const expected = hmac(secret, toBuffer(raw), 'hex');

  return safeEqual(received, expected, 'hex')
    ? { ok: true, reason: 'valid', expected }
    : {
        ok: false,
        reason: 'signature_mismatch',
        expected,
        received,
        hint: 'the secret must be the one configured on this exact webhook, not the OAuth client secret',
      };
}

/* ------------------------------------------------------------------ *
 * Shopify — header: X-Shopify-Hmac-Sha256: <base64>
 * Signed content: rawBody   Digest: base64  ← the classic trap
 * ------------------------------------------------------------------ */
export function verifyShopify(raw, header, secret) {
  if (!header) return { ok: false, reason: 'missing_signature_header' };

  const received = String(header).trim();
  const expected = hmac(secret, toBuffer(raw), 'base64');

  return safeEqual(received, expected, 'base64')
    ? { ok: true, reason: 'valid', expected }
    : {
        ok: false,
        reason: 'signature_mismatch',
        expected,
        received,
        hint: 'Shopify uses base64, not hex — and the secret is the app API secret key',
      };
}

/* ------------------------------------------------------------------ *
 * Svix / Clerk — header: svix-signature: v1,<base64> [v1,<base64>...]
 * Signed content: `${svix-id}.${svix-timestamp}.${rawBody}`   Digest: base64
 * ------------------------------------------------------------------ */
export function verifySvix(raw, headers, secret, { tolerance = 300, now = Date.now() } = {}) {
  const id = headers['svix-id'] ?? headers['Svix-Id'];
  const timestamp = headers['svix-timestamp'] ?? headers['Svix-Timestamp'];
  const signature = headers['svix-signature'] ?? headers['Svix-Signature'];

  if (!signature) return { ok: false, reason: 'missing_signature_header' };
  if (!id || !timestamp) return { ok: false, reason: 'missing_svix_headers' };

  const skew = Math.abs(Math.floor(now / 1000) - Number(timestamp));
  if (!Number.isFinite(skew)) return { ok: false, reason: 'invalid_timestamp' };
  if (skew > tolerance) {
    return { ok: false, reason: 'timestamp_outside_tolerance', skew };
  }

  // Svix secrets are prefixed with "whsec_" and base64-encoded after it.
  const key = String(secret).startsWith('whsec_')
    ? Buffer.from(String(secret).slice('whsec_'.length), 'base64')
    : Buffer.from(String(secret), 'utf8');

  const body = toBuffer(raw).toString('utf8');
  const expected = crypto
    .createHmac('sha256', key)
    .update(`${id}.${timestamp}.${body}`)
    .digest('base64');

  const candidates = String(signature)
    .split(' ')
    .map((entry) => entry.split(','))
    .filter((parts) => parts[0] === 'v1' && parts[1])
    .map((parts) => parts[1]);

  const ok = candidates.some((sig) => safeEqual(sig, expected, 'base64'));
  return ok
    ? { ok: true, reason: 'valid', expected }
    : { ok: false, reason: 'signature_mismatch', expected, received: candidates[0] };
}

/* ------------------------------------------------------------------ *
 * WooCommerce — header: X-WC-Webhook-Signature: <base64>
 * Signed content: rawBody   Digest: base64
 * ------------------------------------------------------------------ */
export function verifyWooCommerce(raw, header, secret) {
  if (!header) return { ok: false, reason: 'missing_signature_header' };
  const received = String(header).trim();
  const expected = hmac(secret, toBuffer(raw), 'base64');
  return safeEqual(received, expected, 'base64')
    ? { ok: true, reason: 'valid', expected }
    : { ok: false, reason: 'signature_mismatch', expected, received };
}

/* ------------------------------------------------------------------ *
 * Slack — header: X-Slack-Signature: v0=<hex>, X-Slack-Request-Timestamp
 * Signed content: `v0:${ts}:${rawBody}`   Digest: hex
 * ------------------------------------------------------------------ */
export function verifySlack(raw, headers, secret, { tolerance = 300, now = Date.now() } = {}) {
  const signature = headers['x-slack-signature'] ?? headers['X-Slack-Signature'];
  const timestamp = headers['x-slack-request-timestamp'] ?? headers['X-Slack-Request-Timestamp'];

  if (!signature) return { ok: false, reason: 'missing_signature_header' };
  if (!timestamp) return { ok: false, reason: 'missing_timestamp' };

  const skew = Math.abs(Math.floor(now / 1000) - Number(timestamp));
  if (!Number.isFinite(skew)) return { ok: false, reason: 'invalid_timestamp' };
  if (skew > tolerance) return { ok: false, reason: 'timestamp_outside_tolerance', skew };

  const body = toBuffer(raw).toString('utf8');
  const expected = 'v0=' + hmac(secret, `v0:${timestamp}:${body}`, 'hex');

  return safeEqual(String(signature).trim(), expected, 'utf8')
    ? { ok: true, reason: 'valid', expected }
    : { ok: false, reason: 'signature_mismatch', expected, received: signature };
}

/* ------------------------------------------------------------------ *
 * Registry + generic dispatcher
 * ------------------------------------------------------------------ */
export const PROVIDERS = {
  stripe: { header: 'stripe-signature', verify: verifyStripe, multiHeader: false },
  github: { header: 'x-hub-signature-256', verify: verifyGitHub, multiHeader: false },
  shopify: { header: 'x-shopify-hmac-sha256', verify: verifyShopify, multiHeader: false },
  svix: { header: 'svix-signature', verify: verifySvix, multiHeader: true },
  clerk: { header: 'svix-signature', verify: verifySvix, multiHeader: true },
  woocommerce: { header: 'x-wc-webhook-signature', verify: verifyWooCommerce, multiHeader: false },
  slack: { header: 'x-slack-signature', verify: verifySlack, multiHeader: true },
};

/** Normalise a header map so every key is lower-case. */
function normaliseHeaders(headers = {}) {
  const out = {};
  for (const [key, value] of Object.entries(headers)) out[String(key).toLowerCase()] = value;
  return out;
}

/**
 * Verify a webhook request for any supported provider.
 * @param {string} provider
 * @param {Buffer|string} raw  raw request body
 * @param {Record<string,string>} headers  header map (case-insensitive)
 * @param {string} secret
 */
export function verify(provider, raw, headers, secret, options = {}) {
  const entry = PROVIDERS[String(provider).toLowerCase()];
  if (!entry) {
    return { ok: false, reason: 'unknown_provider', hint: `supported: ${Object.keys(PROVIDERS).join(', ')}` };
  }
  const map = normaliseHeaders(headers);
  // Multi-header providers (Slack, Svix) need the whole map, not one value.
  if (entry.multiHeader) return entry.verify(raw, map, secret, options);
  return entry.verify(raw, map[entry.header], secret, options);
}

/** Build a valid signature header for a given provider (for tests and local replay). */
export function sign(provider, raw, secret, { timestamp = Math.floor(Date.now() / 1000), id = 'msg_1' } = {}) {
  const body = toBuffer(raw).toString('utf8');
  switch (String(provider).toLowerCase()) {
    case 'stripe':
      return { 'stripe-signature': `t=${timestamp},v1=${hmac(secret, `${timestamp}.${body}`, 'hex')}` };
    case 'github':
      return { 'x-hub-signature-256': `sha256=${hmac(secret, toBuffer(raw), 'hex')}` };
    case 'shopify':
      return { 'x-shopify-hmac-sha256': hmac(secret, toBuffer(raw), 'base64') };
    case 'woocommerce':
      return { 'x-wc-webhook-signature': hmac(secret, toBuffer(raw), 'base64') };
    case 'slack':
      return {
        'x-slack-request-timestamp': String(timestamp),
        'x-slack-signature': 'v0=' + hmac(secret, `v0:${timestamp}:${body}`, 'hex'),
      };
    case 'svix':
    case 'clerk': {
      const key = String(secret).startsWith('whsec_')
        ? Buffer.from(String(secret).slice('whsec_'.length), 'base64')
        : Buffer.from(String(secret), 'utf8');
      const sig = crypto.createHmac('sha256', key).update(`${id}.${timestamp}.${body}`).digest('base64');
      return { 'svix-id': id, 'svix-timestamp': String(timestamp), 'svix-signature': `v1,${sig}` };
    }
    default:
      throw new Error(`unknown provider: ${provider}`);
  }
}
