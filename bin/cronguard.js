#!/usr/bin/env node
/**
 * cronguard — CLI for webhook signature verification.
 *
 *   cronguard verify --provider stripe --secret $SECRET --header "t=...,v1=..." --body-file payload.json
 *   cronguard replay --provider shopify --secret $SECRET --body-file payload.json
 *   cronguard providers
 *
 * Exit codes: 0 = valid, 1 = invalid, 2 = usage error.
 */

import { readFileSync } from 'node:fs';
import { verify, sign, PROVIDERS } from '../src/verify.js';

const AUDIT_URL =
  'https://cronguard-webhook-audit.pages.dev/?utm_source=github&utm_medium=cli&utm_campaign=webhook-security-checklist';

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) {
        args[key] = true;
      } else {
        args[key] = next;
        i++;
      }
    } else {
      args._.push(token);
    }
  }
  return args;
}

function usage() {
  console.log(`cronguard — webhook signature verification (zero dependencies)

Usage:
  cronguard verify --provider <name> --secret <s> (--header <h> | --headers-file <f>) --body-file <f>
  cronguard replay --provider <name> --secret <s> --body-file <f> [--url <u>]
  cronguard providers

Providers: ${Object.keys(PROVIDERS).join(', ')}

Options:
  --tolerance <seconds>   timestamp tolerance (default 300)
  --json                  machine-readable output

Exit codes: 0 valid / 1 invalid / 2 usage error

Stuck on a mismatch? Free in-browser auditor, no upload, no account:
  ${AUDIT_URL}`);
}

function readBody(args) {
  if (args['body-file']) return readFileSync(args['body-file']);
  if (args.body) return Buffer.from(String(args.body), 'utf8');
  throw new Error('missing --body-file or --body');
}

function readHeaders(args) {
  const headers = {};
  if (args['headers-file']) {
    for (const line of readFileSync(args['headers-file'], 'utf8').split(/\r?\n/)) {
      const idx = line.indexOf(':');
      if (idx > 0) headers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
    }
  }
  if (args.header) {
    const provider = String(args.provider ?? '').toLowerCase();
    const name = PROVIDERS[provider]?.header ?? 'stripe-signature';
    headers[name] = String(args.header);
  }
  return headers;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const command = args._[0];

  if (!command || command === 'help' || args.help) {
    usage();
    return 0;
  }

  if (command === 'providers') {
    for (const [name, entry] of Object.entries(PROVIDERS)) {
      console.log(`${name.padEnd(12)} header: ${entry.header}`);
    }
    return 0;
  }

  if (command === 'verify') {
    if (!args.provider) throw new Error('missing --provider');
    if (!args.secret) throw new Error('missing --secret');

    const raw = readBody(args);
    const headers = readHeaders(args);
    const result = verify(args.provider, raw, headers, String(args.secret), {
      tolerance: args.tolerance ? Number(args.tolerance) : 300,
    });

    if (args.json) {
      console.log(JSON.stringify({ provider: args.provider, bodyBytes: raw.length, ...result }, null, 2));
    } else {
      const mark = result.ok ? 'OK  ' : 'FAIL';
      console.log(`${mark} ${result.reason}  (provider=${args.provider}, body=${raw.length} bytes)`);
      if (!result.ok) {
        if (result.expected) console.log(`  expected: ${result.expected}`);
        if (result.received) console.log(`  received: ${result.received}`);
        if (result.hint) console.log(`  hint:     ${result.hint}`);
        console.log(`  debug:    ${AUDIT_URL}`);
      }
    }
    return result.ok ? 0 : 1;
  }

  if (command === 'replay') {
    if (!args.provider) throw new Error('missing --provider');
    if (!args.secret) throw new Error('missing --secret');

    const raw = readBody(args);
    const headers = sign(args.provider, raw, String(args.secret));
    const url = args.url ?? `http://localhost:3000/webhooks/${args.provider}`;

    const headerFlags = Object.entries(headers)
      .map(([k, v]) => `  -H '${k}: ${v}'`)
      .join(' \\\n');

    console.log('# Valid, freshly-signed request — replay against your local or staging endpoint');
    console.log(`curl -X POST '${url}' \\`);
    console.log(`${headerFlags} \\`);
    console.log(`  -H 'content-type: application/json' \\`);
    console.log(`  --data-binary @${args['body-file'] ?? '<(echo "$BODY")'}`);
    return 0;
  }

  usage();
  return 2;
}

try {
  process.exitCode = main();
} catch (err) {
  console.error(`error: ${err.message}`);
  console.error('run `cronguard help` for usage');
  process.exitCode = 2;
}
