# Webhook signature verification: a deep dive

> Why `No signatures found matching the expected signature for payload` is almost never a crypto problem, and how to prove it in five minutes.

## The mental model

A webhook signature is an HMAC over a byte string. Three things can go wrong, and only three:

1. **The key is wrong** — different secret, different environment, or a secret that was rotated.
2. **The message is wrong** — the bytes you hashed are not the bytes the provider hashed.
3. **The comparison is wrong** — you compared the wrong field, the wrong encoding, or the wrong header.

Everything else — frameworks, proxies, CDNs, ORMs — is a mechanism for causing (2).

## Case 1: the message is wrong (90% of cases)

The provider computes `HMAC(secret, raw_body)`. Your framework hands you a **parsed object**. The moment you call `JSON.stringify(req.body)`, you have produced a *different byte string*:

| Original bytes | Re-serialised bytes | Same HMAC? |
|---|---|---|
| `{"a":1,"b":2}` | `{"a":1,"b":2}` | ✅ (lucky) |
| `{"b":2,"a":1}` | `{"a":1,"b":2}` | ❌ key order |
| `{"amount": 4200}` | `{"amount":4200}` | ❌ whitespace |
| `{"name":"Café"}` | `{"name":"Caf\u00e9"}` | ❌ escaping |
| `{"n":1.0}` | `{"n":1}` | ❌ number formatting |

This is why the fix is always the same: **capture the raw body before any parser touches it.**

```js
// Express: raw only on the webhook route
app.post('/webhooks/stripe', express.raw({ type: '*/*' }), handler);
```

```python
# FastAPI: await request.body() — never request.json()
raw = await request.body()
```

```php
// Laravel: $request->getContent() — never $request->all()
$raw = $request->getContent();
```

**Diagnostic:** compare the byte length of what you hashed with what the provider sent. If they differ, you have found the bug. The free in-browser auditor at [cronguard-webhook-audit.pages.dev](https://cronguard-webhook-audit.pages.dev/?utm_source=github&utm_medium=docs&utm_campaign=webhook-security-checklist) shows both lengths side by side.

## Case 2: the encoding is wrong

Every provider picks a digest encoding, and they disagree:

| Provider | Encoding | Prefix |
|---|---|---|
| Stripe | hex | `v1=` |
| GitHub | hex | `sha256=` |
| Shopify | **base64** | none |
| WooCommerce | **base64** | none |
| Svix / Clerk | **base64** | `v1,` |
| Slack | hex | `v0=` |

A hex digest is 64 characters; a base64 digest of the same 32 bytes is 44 characters ending in `=`. If your "expected" value is 64 chars and the header is 44, you have an encoding mismatch, not a secret mismatch. This single check resolves most Shopify tickets.

## Case 3: the signed content is wrong

Some providers sign the body alone; others sign a *composed* string:

```
Stripe:  "{t}.{rawBody}"
Slack:   "v0:{timestamp}:{rawBody}"
Svix:    "{svix-id}.{svix-timestamp}.{rawBody}"
GitHub:  "{rawBody}"
Shopify: "{rawBody}"
```

Getting this wrong produces a mismatch that looks exactly like a wrong secret. The tell: it fails on **every** request, including ones you are certain are legitimate.

## Replay protection is not optional

A valid signature proves *who*. It does not prove *when*. Without a freshness check, an attacker who captures one request (a log file, a proxy, a misconfigured CDN) can replay it forever.

- **Stripe, Slack, Svix** put the timestamp *inside* the signed payload, so it cannot be forged. Enforce a tolerance (300 s is the Stripe default).
- **GitHub, Shopify, WooCommerce** sign only the body. The timestamp is not authenticated — use the delivery/event ID for deduplication instead.

```js
const skew = Math.abs(Date.now() / 1000 - Number(timestamp));
if (skew > 300) return reject('timestamp_outside_tolerance');
```

## Idempotency: retries are the normal case

Providers retry. Stripe retries for up to **3 days** with exponential backoff; GitHub for roughly **24 hours**; Shopify for about **48 hours**. Any handler that is not idempotent will eventually double-charge someone.

The pattern that survives production:

```sql
INSERT INTO processed_events (id, provider, type, received_at)
VALUES ($1, $2, $3, now())
ON CONFLICT (id) DO NOTHING
RETURNING id;
```

Zero rows returned means "already handled" — return `200` and do nothing. Key on the **provider event ID**, never on a payload hash: two legitimate events can share a payload.

And make the side effects idempotent by construction:

- `upsert`, not `insert`
- `SET balance = $1`, not `SET balance = balance + $1`
- `SET status = 'paid'`, not `SET status = 'paid', attempts = attempts + 1`

## The dead-letter queue

A webhook that fails five times and vanishes is silent data loss. Park it:

```js
if (attempt >= 5) {
  await dlq.put({ event, attempt, error: err.message, failed_at: new Date().toISOString() });
  await alert(`webhook_dlq:${event.provider}:${event.type}`);
  return;
}
```

DLQ hygiene that actually works: alert on **depth** (not just on errors), keep the full raw payload, expose a one-click replay endpoint, and review the queue weekly. A DLQ nobody reads is a graveyard with extra steps.

## A five-minute diagnostic procedure

When a signature fails, do these in order. Stop at the first one that is wrong.

1. **Byte length.** Does the body you hashed have the same length as the one the provider sent? If not → Case 1.
2. **Digest length.** 64 chars = hex, 44 chars = base64. Does it match the provider's encoding? If not → Case 2.
3. **Header name.** `X-Hub-Signature` vs `X-Hub-Signature-256`; `Stripe-Signature` vs `X-Stripe-Signature`. A missing header fails closed.
4. **Signed content.** Body alone, or `timestamp.body`? → Case 3.
5. **Secret.** Is it the *endpoint's* secret, not the account's API key or the OAuth client secret? Is it the live one, not the test one?
6. **Timestamp.** Is the request older than the tolerance? A retry storm can deliver a 10-minute-old event.

Steps 1–4 can be done in ten seconds in a browser with no upload: [cronguard-webhook-audit.pages.dev](https://cronguard-webhook-audit.pages.dev/?utm_source=github&utm_medium=docs&utm_campaign=webhook-security-checklist). It recomputes the HMAC exactly as the provider does and reports which of the six causes applies.

## References

- Stripe — [Verify webhook signatures](https://docs.stripe.com/webhooks/signatures)
- GitHub — [Validating webhook deliveries](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries)
- Shopify — [Verify webhook deliveries](https://shopify.dev/docs/apps/build/webhooks/subscribe/https#step-5-verify-the-webhook)
- Svix — [Signature verification](https://docs.svix.com/receiving/verifying-payloads/how-manual)
- Slack — [Verifying requests from Slack](https://api.slack.com/authentication/verifying-requests-from-slack)
