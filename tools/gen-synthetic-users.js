#!/usr/bin/env node
// Runbook W13: generates synthetic pilot users in the SAME shape as an Okta user export
// (GET /api/v1/users), so load-users.cmd runs the production migration transform on fake data.
// No passwords or secrets are generated here; the output is safe to file with the mapping evidence.
// Usage: gen-synthetic-users.cmd [--count 120] [--domain example.net | --mailbox qa.ciam@corp.example]
//                                [--orgs 10] [--seed pilot-2026] [--out 02-mapping\w13-synthetic-users.ndjson]
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { parseFlags, root } from '../setup/lib/common.js';

const HELP = `Usage: gen-synthetic-users.cmd [options]

  --count <n>        users to generate (default 120; the runbook plans 50-200)
  --domain <domain>  email domain for sign-in names (default example.net, reserved: never delivers mail)
  --mailbox <addr>   use plus addresses on ONE real test mailbox instead (qa.ciam+syn0001@corp.example),
                     so email one-time codes and password resets can be read. Needs plus addressing on.
  --orgs <n>         number of client organizations for clientOrgId (default 10)
  --seed <text>      same seed = same users, so reruns and other tenants get an identical set (default pilot-2026)
  --out <file>       default 02-mapping\\w13-synthetic-users.ndjson

Personas (share of --count, at least one each): standard 50%, premium 20%, MFA-SMS 10%, MFA-email 10%,
locked 5% (Okta LOCKED_OUT), federated 5% (Okta FEDERATION: created at first sign-in, not pre-loaded).
Two standard users are STAGED and one DEPROVISIONED, to prove the skip rules in the W13 transform.`;

const PERSONAS = [
  ['standard', 0.5],
  ['premium', 0.2],
  ['MFA-SMS', 0.1],
  ['MFA-email', 0.1],
  ['locked', 0.05],
  ['federated', 0.05],
];
const FIRST = ['Pat', 'Sam', 'Alex', 'Jordan', 'Taylor', 'Morgan', 'Casey', 'Riley', 'Jamie', 'Avery', 'Quinn', 'Drew', 'Reese', 'Rowan', 'Skyler', 'Emerson'];

const opts = parseFlags(process.argv.slice(2), { count: '120', domain: 'example.net', mailbox: '', orgs: '10', seed: 'pilot-2026', out: '', help: false });
if (opts.help) {
  console.log(HELP);
  process.exit(0);
}
const count = Number(opts.count);
if (!Number.isInteger(count) || count < PERSONAS.length + 3 || count > 2000) throw new Error(`--count must be a whole number from ${PERSONAS.length + 3} to 2000`);
if (count < 50 || count > 200) console.error(`NOTE --count ${count} is outside the runbook's 50-200 plan`);
const orgs = Math.max(1, Math.min(Number(opts.orgs) || 10, 999));
let mailFor;
if (opts.mailbox) {
  const m = opts.mailbox.match(/^([^@+\s]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})$/);
  if (!m) throw new Error('--mailbox must be a plain address such as qa.ciam@corp.example (no + in it)');
  mailFor = (n) => `${m[1]}+syn${n}@${m[2]}`.toLowerCase();
} else {
  if (!/^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(opts.domain)) throw new Error('--domain is not a domain name');
  mailFor = (first, last) => `${first}.${last}@${opts.domain}`.toLowerCase();
}

// Deterministic randomness from the seed: reruns produce the same people, so loads stay idempotent.
const rand = (label) => createHash('sha256').update(`${opts.seed}|${label}`).digest().readUInt32BE(0) / 2 ** 32;

// Persona counts: floor of each share, at least one each, remainder to standard.
const counts = Object.fromEntries(PERSONAS.map(([p, share]) => [p, Math.max(1, Math.floor(count * share))]));
counts.standard += count - Object.values(counts).reduce((a, b) => a + b, 0);
const plan = PERSONAS.flatMap(([p]) => Array(counts[p]).fill(p));

const created = new Date(Date.UTC(2025, 0, 6)).toISOString().replace('.000', '');
const users = plan.map((persona, i) => {
  const n = String(i + 1).padStart(4, '0');
  const first = FIRST[Math.floor(rand(`first${n}`) * FIRST.length)];
  const last = `Test${n}`;
  const email = opts.mailbox ? mailFor(n) : mailFor(first, last);
  const org = `ACME-${String(1 + Math.floor(rand(`org${n}`) * orgs)).padStart(3, '0')}`;
  let status = 'ACTIVE';
  if (persona === 'locked') status = 'LOCKED_OUT';
  const stdIndex = plan.slice(0, i + 1).filter((p) => p === 'standard').length;
  if (persona === 'standard' && stdIndex <= 2) status = 'STAGED';
  if (persona === 'standard' && stdIndex === 3) status = 'DEPROVISIONED';
  const id = `00uSYN${createHash('sha256').update(`${opts.seed}|id${n}`).digest('hex').slice(0, 14)}`;
  return {
    id,
    status,
    created,
    profile: {
      login: email,
      email,
      firstName: first,
      lastName: last,
      // Fictional numbers: +1 555 0100-0199 is reserved for fiction in the North American plan.
      ...(persona === 'MFA-SMS' ? { mobilePhone: `+1 555 01${String(i % 100).padStart(2, '0')}` } : {}),
      clientOrgId: org,
      accountTier: persona === 'premium' ? 'premium' : 'std',
    },
    credentials: { provider: persona === 'federated' ? { type: 'FEDERATION', name: 'Partner test IdP' } : { type: 'OKTA', name: 'OKTA' } },
    _synthetic: { persona, seed: opts.seed, generator: 'gen-synthetic-users/1' },
  };
});

const out = resolve(root, opts.out || '02-mapping/w13-synthetic-users.ndjson');
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, users.map((u) => JSON.stringify(u)).join('\n') + '\n');
const byStatus = users.reduce((a, u) => ({ ...a, [u.status]: (a[u.status] || 0) + 1 }), {});
console.log(`${users.length} synthetic users written to ${out}`);
console.log(`Personas: ${PERSONAS.map(([p]) => `${p} ${counts[p]}`).join(', ')}`);
console.log(`Okta status: ${Object.entries(byStatus).map(([k, v]) => `${k} ${v}`).join(', ')}; client orgs: ${orgs}`);
if (!opts.mailbox) console.log(`Sign-in names use ${opts.domain}, which never receives mail: email one-time codes and resets cannot be completed. Use --mailbox for MFA-email testing.`);
