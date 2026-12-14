# Webhook signature verification — the 6 root causes, with a 10-second diagnostic

Every "webhook doesn't work" ticket I have ever seen is one of six root causes.
None of them is a cryptography problem. Here is the diagnostic order that
resolves them fastest, plus copy-paste verifiers for Stripe, GitHub, Shopify,
Svix/Clerk, WooCommerce and Slack.

**Free, zero-auth, in-browser auditor** (recomputes the HMAC exactly like the
provider does, secret never leaves the tab):
https://cronguard-webhook-audit.pages.dev/?utm_source=github&utm_medium=gist&utm_campaign=webhook-signature-verification

Full toolkit + 12-point checklist:
https://github.com/Tommy579/webhook-security-checklist

---

## The six root causes

| # | Cause | Tell |
|---|-------|------|
| 1 | Body parsed before verification | Fails on **every** request, even valid ones |
| 2 | Wrong secret (test vs live, endpoint vs account) | Fails in exactly one environment |
| 3 | Timestamp tolerance exceeded | Works in tests, fails after a retry storm |
| 4 | Encoding drift (UTF-8, `\n` vs `\r\n`, re-serialised JSON) | Fails only on non-ASCII payloads |
| 5 | Wrong header (`X-Hub-Signature` vs `-256`, `v1` vs `v0`) | Header present, never matches |
| 6 | Proxy/body-size middleware rewrote the body | Fails only behind a CDN or gateway |

## The 10-second diagnostic

1. **Byte length** — does the body you hashed have the same length as the one the provider sent? No → cause 1 or 6.
2. **Digest length** — 64 chars = hex, 44 chars ending in `=` = base64. Mismatch → cause 4.
3. **Header name** — `X-Hub-Signature-256`, `Stripe-Signature`, `X-Shopify-Hmac-Sha256`, `svix-signature`, `X-WC-Webhook-Signature`, `X-Slack-Signature`.
4. **Signed content** — body alone, or a composed string? (table below)
5. **Secret** — the *endpoint's* secret, not the account API key or OAuth client secret.
6. **Timestamp** — older than the tolerance? A retry can deliver a 10-minute-old event.

## Provider matrix

| Provider | Header | Digest | Signed content | Tolerance |
|---|---|---|---|---|
| Stripe | `Stripe-Signature` | HMAC-SHA256 **hex**, `v1=` | `"{t}.{rawBody}"` | 300 s |
| GitHub | `X-Hub-Signature-256` | HMAC-SHA256 **hex**, `sha256=` | `rawBody` | none → use delivery ID |
| Shopify | `X-Shopify-Hmac-Sha256` | HMAC-SHA256 **base64** | `rawBody` | none → use webhook ID |
| Svix / Clerk | `svix-signature` | HMAC-SHA256 **base64**, `v1,` | `"{id}.{ts}.{rawBody}"` | 300 s |
| WooCommerce | `X-WC-Webhook-Signature` | HMAC-SHA256 **base64** | `rawBody` | none |
| Slack | `X-Slack-Signature` | HMAC-SHA256 **hex**, `v0=` | `"v0:{ts}:{rawBody}"` | 300 s |

The three most common mistakes, in order: **base64 vs hex** (Shopify),
**the timestamp prefix** (Stripe/Slack/Svix), **the wrong header name** (GitHub's `-256`).

---

## Node.js — all six providers, zero dependencies

```js
import crypto from 'node:crypto';

const safeEqual = (a, b, enc = 'utf8') => {
  const A = Buffer.from(String(a), enc), B = Buffer.from(String(b), enc);
  return A.length === B.length && crypto.timingSafeEqual(A, B);
};

const hmac = (secret, data, enc) =>
  crypto.createHmac('sha256', secret).update(data).digest(enc);

// Stripe — signs "{t}.{body}", hex, 300s tolerance
export function verifyStripe(raw, header, secret, tolerance = 300) {
  if (!header) return { ok: false, reason: 'missing_signature_header' };
  let t = null; const sigs = [];
  for (const part of header.split(',')) {
    const i = part.indexOf('='); if (i === -1) continue;
    const k = part.slice(0, i).trim(), v = part.slice(i + 1).trim();
    if (k === 't') t = v; else if (k === 'v1') sigs.push(v);
  }
  if (!t) return { ok: false, reason: 'missing_timestamp' };
  if (Math.abs(Date.now() / 1000 - Number(t)) > tolerance)
    return { ok: false, reason: 'timestamp_outside_tolerance' };
  const expected = hmac(secret, `${t}.${raw.toString('utf8')}`, 'hex');
  return sigs.some((s) => safeEqual(s, expected, 'hex'))
    ? { ok: true, reason: 'valid' }
    : { ok: false, reason: 'signature_mismatch', expected, received: sigs[0] };
}

// GitHub — signs the body, hex, "sha256=" prefix
export function verifyGitHub(raw, header, secret) {
  if (!header) return { ok: false, reason: 'missing_signature_header' };
  if (!header.startsWith('sha256='))
    return { ok: false, reason: 'wrong_signature_prefix' }; // sha1 is legacy
  const expected = hmac(secret, raw, 'hex');
  return safeEqual(header.slice(7), expected, 'hex')
    ? { ok: true, reason: 'valid' }
    : { ok: false, reason: 'signature_mismatch', expected, received: header.slice(7) };
}

// Shopify — signs the body, BASE64 (the classic trap)
export function verifyShopify(raw, header, secret) {
  if (!header) return { ok: false, reason: 'missing_signature_header' };
  const expected = hmac(secret, raw, 'base64');
  return safeEqual(header.trim(), expected, 'base64')
    ? { ok: true, reason: 'valid' }
    : { ok: false, reason: 'signature_mismatch', expected, received: header.trim() };
}

// Svix / Clerk — signs "{id}.{ts}.{body}", base64, whsec_ secret
export function verifySvix(raw, headers, secret, tolerance = 300) {
  const id = headers['svix-id'], ts = headers['svix-timestamp'], sig = headers['svix-signature'];
  if (!sig) return { ok: false, reason: 'missing_signature_header' };
  if (!id || !ts) return { ok: false, reason: 'missing_svix_headers' };
  if (Math.abs(Date.now() / 1000 - Number(ts)) > tolerance)
    return { ok: false, reason: 'timestamp_outside_tolerance' };
  const key = secret.startsWith('whsec_')
    ? Buffer.from(secret.slice(6), 'base64') : Buffer.from(secret, 'utf8');
  const expected = crypto.createHmac('sha256', key)
    .update(`${id}.${ts}.${raw.toString('utf8')}`).digest('base64');
  const candidates = sig.split(' ').map((e) => e.split(',')).filter((p) => p[0] === 'v1').map((p) => p[1]);
  return candidates.some((s) => safeEqual(s, expected, 'base64'))
    ? { ok: true, reason: 'valid' }
    : { ok: false, reason: 'signature_mismatch', expected, received: candidates[0] };
}
```

## Python — FastAPI, raw body first

```python
import hmac, hashlib
from fastapi import FastAPI, Request, HTTPException

app = FastAPI()

@app.post("/webhooks/github")
async def github(request: Request):
    raw = await request.body()                       # never request.json()
    header = request.headers.get("x-hub-signature-256", "")
    if not header.startswith("sha256="):
        raise HTTPException(400, "missing_signature_header")
    expected = "sha256=" + hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, header):    # constant time
        raise HTTPException(400, "signature_mismatch")
    return {"received": True}
```

## Go — net/http, constant-time compare

```go
mac := hmac.New(sha256.New, []byte(secret))
mac.Write([]byte(ts + "." + string(raw)))
expected := hex.EncodeToString(mac.Sum(nil))

for _, sig := range sigs {
    if hmac.Equal([]byte(sig), []byte(expected)) { // constant time
        w.WriteHeader(http.StatusOK)
        return
    }
}
http.Error(w, "signature_mismatch", http.StatusBadRequest)
```

---

## Replay protection

A valid signature proves **who**, not **when**. Without a freshness check, one
captured request can be replayed forever.

- Stripe / Slack / Svix sign the timestamp → enforce a tolerance (300 s).
- GitHub / Shopify / WooCommerce sign only the body → the timestamp is *not*
  authenticated; deduplicate on the delivery/event ID instead.

```js
const skew = Math.abs(Date.now() / 1000 - Number(timestamp));
if (skew > 300) return reject('timestamp_outside_tolerance');
```

## Idempotency — retries are the normal case

Stripe retries for up to **3 days**, GitHub ~**24 h**, Shopify ~**48 h**. Any
non-idempotent handler will eventually double-charge someone.

```sql
INSERT INTO processed_events (id, provider, type, received_at)
VALUES ($1, $2, $3, now())
ON CONFLICT (id) DO NOTHING
RETURNING id;
```

Zero rows returned = already handled → return `200`, do nothing. Key on the
**provider event ID**, never a payload hash (two legitimate events can share a
payload). Make side effects idempotent by construction: `upsert` not `insert`,
`SET balance = $1` not `SET balance = balance + $1`.

## Dead-letter queue

A webhook that fails five times and vanishes is silent data loss.

```js
if (attempt >= 5) {
  await dlq.put({ event, attempt, error: err.message, failed_at: new Date().toISOString() });
  await alert(`webhook_dlq:${event.provider}:${event.type}`);
  return;
}
```

Alert on **depth**, not just on errors. Keep the full raw payload. Expose a
one-click replay endpoint. Review the queue weekly — a DLQ nobody reads is a
graveyard with extra steps.

---

## Debugging playbooks (exact error strings)

- Stripe — `No signatures found matching the expected signature for payload`
  https://cronguard-webhook-audit.pages.dev/debug-stripe-webhook-signature?utm_source=github&utm_medium=gist&utm_campaign=webhook-signature-verification
- GitHub — `X-Hub-Signature-256` mismatch
  https://cronguard-webhook-audit.pages.dev/debug-github-webhook-sha256?utm_source=github&utm_medium=gist&utm_campaign=webhook-signature-verification
- Shopify — `X-Shopify-Hmac-Sha256` mismatch (base64 trap)
  https://cronguard-webhook-audit.pages.dev/debug-shopify-webhook-hmac?utm_source=github&utm_medium=gist&utm_campaign=webhook-signature-verification
- Clerk / Svix — `webhook signature verification failed`
  https://cronguard-webhook-audit.pages.dev/clerk-svix-webhook-signature-verification-failed?utm_source=github&utm_medium=gist&utm_campaign=webhook-signature-verification
- WooCommerce — signature mismatch
  https://cronguard-webhook-audit.pages.dev/woocommerce-webhook-signature-mismatch?utm_source=github&utm_medium=gist&utm_campaign=webhook-signature-verification
- Supabase — webhook timeout & retry storms
  https://cronguard-webhook-audit.pages.dev/supabase-webhook-timeout-retry-fix?utm_source=github&utm_medium=gist&utm_campaign=webhook-signature-verification

## References

- Stripe — https://docs.stripe.com/webhooks/signatures
- GitHub — https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries
- Shopify — https://shopify.dev/docs/apps/build/webhooks/subscribe/https#step-5-verify-the-webhook
- Svix — https://docs.svix.com/receiving/verifying-payloads/how-manual
- Slack — https://api.slack.com/authentication/verifying-requests-from-slack

---

MIT. Corrections and new provider rows welcome:
https://github.com/Tommy579/webhook-security-checklist/blob/main/CONTRIBUTING.md
