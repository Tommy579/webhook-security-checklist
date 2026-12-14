# Contributing

Thanks for helping make webhook integrations less painful. This project is deliberately small and dependency-free — please keep it that way.

## What we want

- **New provider rows** (Discord, Twilio, Square, Linear, Paddle, Lemon Squeezy, Calendly, …) — with a test vector.
- **Corrections** to an existing provider's header name, digest encoding, signed-content format or tolerance.
- **New debugging playbooks** for real error strings people actually search for.
- **Translations** of the checklist.

## What we don't want

- Runtime dependencies. The whole point is `npm install` doing nothing.
- Framework-specific wrappers (Express middleware, Laravel package, …). Snippets in the README are enough; a wrapper per framework is a maintenance trap.
- Anything that phones home, collects telemetry, or requires an account.

## The rule for provider changes

Every change to a provider's verification logic **must** come with a test vector in `test/verify.test.js`:

```js
test('acme: valid signature passes', () => {
  const headers = sign('acme', RAW, SECRET);
  assert.equal(verify('acme', RAW, headers, SECRET).ok, true);
});

test('acme: tampered body fails', () => {
  const headers = sign('acme', RAW, SECRET);
  const tampered = Buffer.from(BODY.replace('4200', '4201'), 'utf8');
  assert.equal(verify('acme', tampered, headers, SECRET).reason, 'signature_mismatch');
});
```

A provider without a passing test vector will not be merged. If you can, cite the provider's official documentation in the PR description — that is what we verify against.

## Workflow

```bash
git clone https://github.com/Tommy579/webhook-security-checklist.git
cd webhook-security-checklist
npm test          # node --test, no install needed
```

1. Fork, branch (`feat/provider-acme`), commit.
2. `npm test` must be green.
3. Open a PR describing **what was wrong** and **how you verified it** (a link to the provider docs is ideal).

## Style

- ESM only, Node 18+, no build step.
- `reason` codes are a public API: `snake_case`, stable, never renamed without a major version bump.
- Fail closed. A missing header is a failure, never a pass.
- Constant-time comparison for anything secret-adjacent.

## Reporting a security issue

Please **do not** open a public issue for a vulnerability in this library. Email the maintainer listed in `package.json`, or open a private security advisory on GitHub. We aim to respond within 72 hours.

## Code of conduct

Be decent. Assume good faith. Critique code, not people.
