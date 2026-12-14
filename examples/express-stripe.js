/**
 * Runnable example: a Stripe webhook endpoint that verifies signatures,
 * rejects replays, deduplicates events and parks failures in a DLQ.
 *
 *   npm i express
 *   STRIPE_WEBHOOK_SECRET=whsec_... node examples/express-stripe.js
 *
 * Then replay a signed request with:
 *   node bin/cronguard.js replay --provider stripe --secret $STRIPE_WEBHOOK_SECRET \
 *     --body-file payload.json --url http://localhost:3000/webhooks/stripe
 */

import express from 'express';
import { verifyStripe } from '../src/verify.js';

const app = express();
const SECRET = process.env.STRIPE_WEBHOOK_SECRET;
if (!SECRET) {
  console.error('STRIPE_WEBHOOK_SECRET is required');
  process.exit(1);
}

// In-memory stand-ins for Redis / your database.
const seenEvents = new Map();
const deadLetterQueue = [];

// 1. RAW body for this route only — never express.json() before verification.
app.post('/webhooks/stripe', express.raw({ type: '*/*' }), async (req, res) => {
  const started = Date.now();
  const result = verifyStripe(req.body, req.get('stripe-signature'), SECRET);

  if (!result.ok) {
    // 400 tells Stripe the delivery failed; it will retry with backoff.
    console.warn(`[stripe] rejected: ${result.reason}`);
    return res.status(400).json({ error: result.reason });
  }

  let event;
  try {
    event = JSON.parse(req.body.toString('utf8'));
  } catch {
    return res.status(400).json({ error: 'invalid_json' });
  }

  // 2. Acknowledge fast — Stripe times out at 20s and retries.
  res.status(200).json({ received: true });

  // 3. Deduplicate on the provider event ID (Stripe retries for up to 3 days).
  if (seenEvents.has(event.id)) {
    console.log(`[stripe] duplicate ${event.id} ignored`);
    return;
  }
  seenEvents.set(event.id, Date.now());

  // 4. Process asynchronously, with a DLQ after repeated failures.
  try {
    await handle(event);
    console.log(`[stripe] ${event.type} ${event.id} ok in ${Date.now() - started}ms`);
  } catch (err) {
    deadLetterQueue.push({ event, error: err.message, failedAt: new Date().toISOString() });
    console.error(`[stripe] ${event.id} moved to DLQ: ${err.message}`);
  }
});

async function handle(event) {
  switch (event.type) {
    case 'payment_intent.succeeded':
      // await db.orders.markPaid(event.data.object.id)  // must be idempotent
      break;
    default:
      // Unknown types are fine — acknowledge and ignore.
      break;
  }
}

// Operational endpoint: inspect the DLQ before replaying anything.
app.get('/admin/dlq', (_req, res) => res.json({ depth: deadLetterQueue.length, items: deadLetterQueue }));

app.listen(3000, () => console.log('listening on http://localhost:3000/webhooks/stripe'));
