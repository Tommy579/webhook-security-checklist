# Webhook Security Checklist

> A practical, provider-by-provider checklist and zero-dependency verification toolkit for receiving webhooks **safely**: HMAC signature verification, replay protection, idempotency, and dead-letter queues.

[![CI](https://github.com/Tommy579/webhook-security-checklist/actions/workflows/ci.yml/badge.svg)](https://github.com/Tommy579/webhook-security-checklist/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)
[![Node >= 18](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)](https://nodejs.org)
[![Zero dependencies](https://img.shields.io/badge/dependencies-0-blue.svg)](./package.json)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](./CONTRIBUTING.md)

**Stuck on a signature error right now?** Paste your headers, raw payload and signing secret into the free, zero-auth, in-browser auditor — it recomputes the HMAC exactly like Stripe, GitHub and Shopify do and tells you *why* it fails:

### 👉 [cronguard-webhook-audit.pages.dev](https://cronguard-webhook-audit.pages.dev/?utm_source=github&utm_medium=readme&utm_campaign=webhook-security-checklist)

No account, no upload — the secret never leaves your browser tab.

📄 Prefer to read first? **[The 6 root causes of webhook signature mismatches (public gist)](https://gist.github.com/Tommy579/060a80975373680f5005fd5aa5d465c2)** — the diagnostic order, the provider matrix, and copy-paste verifiers in Node, Python and Go.

---

## Table of contents

- [Why webhooks fail](#why-webhooks-fail)
- [The 12-point checklist](#the-12-point-checklist)
- [Provider matrix](#provider-matrix)
- [Quick start (CLI)](#quick-start-cli)
- [Verify in your language](#verify-in-your-language)
  - [Node.js / Express](#nodejs--express)
  - [Python / FastAPI](#python--fastapi)
  - [Go / net/http](#go--nethttp)
  - [PHP / Laravel](#php--laravel)
- [Replay protection](#replay-protection)
- [Idempotency](#idempotency)
- [Dead-letter queue](#dead-letter-queue)
- [Debugging playbooks](#debugging-playbooks)
- [Contributing](#contributing)

---

## Why webhooks fail

Almost every "webhook doesn't work" ticket is one of six root causes. They are boring, and they are almost always the answer:

| # | Root cause | Symptom |
|---|-----------|---------|
| 1 | **Body was parsed before verification** | Signature mismatch on *every* request, even valid ones |
| 2 | **Wrong secret** (test vs live, or the endpoint's secret vs the account's) | Mismatch only in one environment |
| 3 | **Timestamp tolerance exceeded** | Works in tests, fails in production after a retry storm |
| 4 | **Encoding drift** (UTF-8 vs latin-1, `\n` vs `\r\n`, re-serialised JSON) | Mismatch only on payloads with non-ASCII characters |
| 5 | **Wrong header** (`X-Hub-Signature` vs `X-Hub-Signature-256`, `v1` vs `v0`) | Header present but never matches |
| 6 | **Proxy/body-size middleware rewrote the body** | Mismatch only behind a CDN or API gateway |

> **The one rule that fixes half of them:** read the **raw bytes** first, verify the HMAC against those exact bytes, and only then parse JSON.

```js
// ❌ Wrong: express.json() already consumed and re-serialised the body
app.use(express.json());
app.post('/webhook', (req, res) => verify(JSON.stringify(req.body)));

// ✅ Right: keep the raw buffer for the verification step
app.use('/webhook', express.raw({ type: '*/*' }));
app.post('/webhook', (req, res) => verify(req.body)); // req.body is a Buffer
```

---

## The 12-point checklist

Copy this into your PR template or your on-call runbook.

### Signature verification

- [ ] **1. Raw body preserved.** The exact bytes received are what gets hashed — no `JSON.parse` → `JSON.stringify` round-trip, no charset transcoding.
- [ ] **2. Constant-time comparison.** Use `crypto.timingSafeEqual` / `hmac.compare_digest` / `hmac.Equal`. Never `===` on secrets or digests.
- [ ] **3. Secret from the environment.** Never hard-coded, never in the repo, rotated on a documented schedule, and *different* per environment.
- [ ] **4. Correct algorithm per provider.** Stripe = HMAC-SHA256 hex over `"{timestamp}.{body}"`. GitHub = HMAC-SHA256 hex over the body. Shopify = HMAC-SHA256 **base64** over the body. (See the [matrix](#provider-matrix).)
- [ ] **5. Reject on missing header.** A missing signature is a failure, not a pass. Fail closed.

### Replay protection

- [ ] **6. Timestamp tolerance enforced** (Stripe: 300 s default). Reject stale and future-dated requests.
- [ ] **7. Event-ID deduplication** with a TTL at least as long as the provider's retry window (Stripe retries for up to 3 days).
- [ ] **8. HTTPS only**, with HSTS. A webhook over plain HTTP is a webhook anyone can forge.

### Processing

- [ ] **9. Acknowledge fast, process async.** Return `2xx` in well under the provider timeout (Stripe: 20 s, GitHub: 10 s), then enqueue. A slow handler causes retries, and retries cause duplicates.
- [ ] **10. Idempotent handlers.** Every side effect keyed by the event ID, so a duplicate delivery is a no-op.
- [ ] **11. Dead-letter queue.** After N failed attempts, park the event with its full payload and error — never silently drop it.
- [ ] **12. Observability.** Log event ID, provider, signature verdict, latency and outcome. Alert on a spike in `signature_mismatch` — it is either a rotation gone wrong or an attack.

---

## Provider matrix

| Provider | Header | Digest | Signed content | Tolerance |
|---|---|---|---|---|
| **Stripe** | `Stripe-Signature` | HMAC-SHA256, **hex**, `v1=` | `"{t}.{rawBody}"` | 300 s (`t=`) |
| **GitHub** | `X-Hub-Signature-256` | HMAC-SHA256, **hex**, `sha256=` | `rawBody` | none (use event ID) |
| **Shopify** | `X-Shopify-Hmac-Sha256` | HMAC-SHA256, **base64** | `rawBody` | none (use `X-Shopify-Webhook-Id`) |
| **Svix / Clerk** | `svix-signature` | HMAC-SHA256, **base64**, `v1,<sig>` | `"{svix-id}.{svix-timestamp}.{rawBody}"` | 5 min |
| **WooCommerce** | `X-WC-Webhook-Signature` | HMAC-SHA256, **base64** | `rawBody` | none |
| **Slack** | `X-Slack-Signature` | HMAC-SHA256, **hex**, `v0=` | `"v0:{ts}:{rawBody}"` | 300 s |

The three most common mistakes, in order: **base64 vs hex** (Shopify), **the timestamp prefix** (Stripe, Slack, Svix), and **the wrong header name** (GitHub's `-256` suffix).

---

## Quick start (CLI)

Zero dependencies. Node 18+.

```bash
git clone https://github.com/Tommy579/webhook-security-checklist.git
cd webhook-security-checklist

# Verify a captured request
node bin/cronguard.js verify \
  --provider stripe \
  --secret "$STRIPE_WEBHOOK_SECRET" \
  --header "$(cat headers.txt | grep -i stripe-signature | cut -d' ' -f2-)" \
  --body-file payload.json

# → ✗ signature_mismatch  (expected v1=8f2c…, got v1=1a9b…)
# → hint: the body was re-serialised — compare byte lengths (expected 412, got 398)
```

```bash
# Generate a valid, replayable curl command for local testing
node bin/cronguard.js replay --provider stripe --secret "$SECRET" --body-file payload.json
```

Exit codes: `0` valid, `1` invalid, `2` usage error — so it drops straight into CI.

---

## Verify in your language

### Node.js / Express

```js
import crypto from 'node:crypto';
import express from 'express';

const app = express();

// 1. Raw body ONLY for the webhook route.
app.post('/webhooks/stripe',
  express.raw({ type: 'application/json' }),
  (req, res) => {
    const result = verifyStripe(req.body, req.get('stripe-signature'), process.env.STRIPE_WEBHOOK_SECRET);
    if (!result.ok) return res.status(400).json({ error: result.reason });
    res.status(200).json({ received: true });      // ack fast
    queue.push(JSON.parse(req.body.toString('utf8'))); // process async
  });

function verifyStripe(rawBody, header, secret, tolerance = 300) {
  if (!header) return { ok: false, reason: 'missing_signature_header' };

  let timestamp, signatures = [];
  for (const part of header.split(',')) {
    const i = part.indexOf('=');
    if (i === -1) continue;
    const k = part.slice(0, i).trim(), v = part.slice(i + 1).trim();
    if (k === 't') timestamp = v;
    else if (k === 'v1') signatures.push(v);
  }
  if (!timestamp) return { ok: false, reason: 'missing_timestamp' };

  const skew = Math.abs(Date.now() / 1000 - Number(timestamp));
  if (skew > tolerance) return { ok: false, reason: 'timestamp_outside_tolerance', skew };

  const expected = crypto.createHmac('sha256', secret)
    .update(`${timestamp}.${rawBody.toString('utf8')}`, 'utf8')
    .digest('hex');

  const ok = signatures.some((sig) => {
    const a = Buffer.from(sig, 'hex'), b = Buffer.from(expected, 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  });
  return ok ? { ok: true, reason: 'valid' } : { ok: false, reason: 'signature_mismatch' };
}
```

### Python / FastAPI

```python
import hmac, hashlib, time
from fastapi import FastAPI, Request, HTTPException

app = FastAPI()

@app.post("/webhooks/github")
async def github_webhook(request: Request):
    raw = await request.body()                      # raw bytes, not .json()
    header = request.headers.get("x-hub-signature-256", "")
    if not header.startswith("sha256="):
        raise HTTPException(400, "missing_signature_header")

    expected = "sha256=" + hmac.new(
        SECRET.encode(), raw, hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(expected, header):   # constant time
        raise HTTPException(400, "signature_mismatch")

    return {"received": True}
```

### Go / net/http

```go
func stripeHandler(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(r.Body) // raw bytes
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}

	header := r.Header.Get("Stripe-Signature")
	var ts string
	var sigs []string
	for _, part := range strings.Split(header, ",") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "t":
			ts = strings.TrimSpace(v)
		case "v1":
			sigs = append(sigs, strings.TrimSpace(v))
		}
	}
	if ts == "" {
		http.Error(w, "missing_timestamp", http.StatusBadRequest)
		return
	}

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
}
```

### PHP / Laravel

```php
// Laravel: exclude the webhook route from CSRF in VerifyCsrfToken::$except
$raw = $request->getContent();                       // raw body
$expected = base64_encode(hash_hmac('sha256', $raw, $secret, true));

if (!hash_equals($expected, $request->header('X-Shopify-Hmac-Sha256', ''))) {
    abort(401, 'signature_mismatch');
}
```

---

## Replay protection

A valid signature proves *who* sent the request. It does **not** prove *when*. Without replay protection, a captured request can be re-sent forever.

```js
// Stripe-style: the timestamp is inside the signed payload, so it cannot be forged.
const skew = Math.abs(Date.now() / 1000 - Number(timestamp));
if (skew > 300) return reject('timestamp_outside_tolerance');
```

For providers that sign only the body (GitHub, Shopify), the timestamp is not authenticated — use the **event ID** instead:

```js
const seen = await redis.set(`wh:${provider}:${eventId}`, '1', 'NX', 'EX', 3 * 24 * 3600);
if (seen === null) return ack('duplicate'); // already processed
```

TTL should exceed the provider's retry window. Stripe retries for up to **3 days**; GitHub for **~24 h**; Shopify for **~48 h** with backoff.

---

## Idempotency

Retries are normal, not exceptional. Design for duplicates from day one.

```js
async function handle(event) {
  // 1. Claim the event atomically — the unique index does the work.
  const claimed = await db.query(
    `INSERT INTO processed_events (id, provider, type, received_at)
     VALUES ($1, $2, $3, now()) ON CONFLICT (id) DO NOTHING RETURNING id`,
    [event.id, 'stripe', event.type]
  );
  if (claimed.rowCount === 0) return; // duplicate: no-op

  // 2. Do the work inside the same transaction where possible.
  await applySideEffects(event);
}
```

Rules that hold up in production:

- Key on the **provider event ID**, never on a hash of the payload (two legitimate events can share a payload).
- Make side effects **idempotent by construction** — `upsert`, not `insert`; `set balance = $1`, not `balance = balance + $1`.
- Store the raw payload alongside the outcome, so a replay can be re-run after a bug fix.

---

## Dead-letter queue

A webhook that fails 5 times and disappears is a silent data loss bug. Park it.

```js
async function processWithRetry(event, attempt = 1) {
  try {
    await handle(event);
  } catch (err) {
    if (attempt >= 5) {
      await dlq.put({
        event, attempt, error: err.message, stack: err.stack,
        failed_at: new Date().toISOString(),
      });
      await alert(`webhook_dlq:${event.provider}:${event.type}`);
      return;
    }
    await scheduleRetry(event, attempt + 1, backoff(attempt)); // 1s, 5s, 30s, 5m
  }
}
```

DLQ hygiene: alert on **depth**, not just on errors; keep the full payload; add a one-click replay endpoint; and review the queue weekly — a DLQ nobody reads is a graveyard.

---

## Debugging playbooks

Step-by-step diagnosis for the exact error strings people search for:

- **Stripe** — `No signatures found matching the expected signature for payload` → [playbook](https://cronguard-webhook-audit.pages.dev/debug-stripe-webhook-signature?utm_source=github&utm_medium=readme&utm_campaign=webhook-security-checklist)
- **GitHub** — `sha256` signature mismatch / `X-Hub-Signature-256` → [playbook](https://cronguard-webhook-audit.pages.dev/debug-github-webhook-sha256?utm_source=github&utm_medium=readme&utm_campaign=webhook-security-checklist)
- **Shopify** — `X-Shopify-Hmac-Sha256` mismatch (base64 trap) → [playbook](https://cronguard-webhook-audit.pages.dev/debug-shopify-webhook-hmac?utm_source=github&utm_medium=readme&utm_campaign=webhook-security-checklist)
- **Clerk / Svix** — `webhook signature verification failed` → [playbook](https://cronguard-webhook-audit.pages.dev/clerk-svix-webhook-signature-verification-failed?utm_source=github&utm_medium=readme&utm_campaign=webhook-security-checklist)
- **WooCommerce** — signature mismatch → [playbook](https://cronguard-webhook-audit.pages.dev/woocommerce-webhook-signature-mismatch?utm_source=github&utm_medium=readme&utm_campaign=webhook-security-checklist)
- **Supabase** — webhook timeout & retry storms → [playbook](https://cronguard-webhook-audit.pages.dev/supabase-webhook-timeout-retry-fix?utm_source=github&utm_medium=readme&utm_campaign=webhook-security-checklist)

Each playbook walks the same path: reproduce the digest locally → compare byte lengths → check the header name → check the secret's environment → check the timestamp.

---

## Contributing

Corrections, new provider rows and new playbooks are welcome — see [CONTRIBUTING.md](./CONTRIBUTING.md). Please include a **test vector** (secret, body, header, expected verdict) with any provider change; the test suite is the source of truth.

## License

[MIT](./LICENSE) — use it commercially, fork it, ship it.
