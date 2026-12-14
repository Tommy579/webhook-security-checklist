# Security policy

## Scope

This library implements HMAC signature verification. A bug here can mean an
attacker forges a webhook, so we treat verification defects as security issues.

In scope:

- A signature that verifies when it should not (forgery).
- A signature that fails to verify when it should (denial of service).
- Timing side channels in the comparison path.
- Replay-protection bypasses (timestamp tolerance, deduplication).
- Any path that logs or leaks a signing secret.

Out of scope:

- Vulnerabilities in the provider's own infrastructure.
- Misconfiguration in *your* integration (wrong secret, parsed body) — that is
  what the [checklist](../README.md#the-12-point-checklist) is for.
- The free in-browser auditor's client-side behaviour, unless it transmits the
  secret off-device (it does not — verification runs entirely in the tab).

## Reporting

Please **do not** open a public issue. Use GitHub's private
[security advisory](https://github.com/Tommy579/webhook-security-checklist/security/advisories/new)
flow, or email the maintainer address in `package.json`.

Include: affected version, a minimal reproduction (secret, body, header,
expected vs actual verdict), and the impact you believe it has.

We aim to acknowledge within 72 hours and to ship a fix within 14 days for
confirmed issues. Credit is given in the release notes unless you ask otherwise.

## Supported versions

The latest minor release receives security fixes. This project has no runtime
dependencies, which keeps the attack surface to the Node.js standard library.
