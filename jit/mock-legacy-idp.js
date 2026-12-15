#!/usr/bin/env node
// Mock legacy IdP for the just-in-time demo: emulates Okta's classic POST /api/v1/authn on port 4600.
// Accepts the synthetic users' legacy passwords from certs\synthetic-credentials-<tenant>.csv (load-users.cmd).
// DEV/PILOT ONLY: holds synthetic credentials in memory, never real ones. Never expose it to the internet.
// Usage: jit-mock-legacy.cmd <credentials.csv> [--port 4600] [--expired <email>] [--locked <email>] [--delay-ms 0]
import { readFileSync } from 'node:fs';
import http from 'node:http';
import { timingSafeEqual } from 'node:crypto';

export function readCredentials(file) {
  const rows = readFileSync(file, 'utf8').replace(/^﻿/, '').trim().split(/\r?\n/);
  const header = rows.shift().split(',');
  const at = (name) => header.indexOf(name);
  const users = new Map();
  for (const row of rows) {
    const cells = row.match(/("([^"]|"")*"|[^,]*)(,|$)/g).map((c) => c.replace(/,$/, '').replace(/^"|"$/g, '').replace(/""/g, '"'));
    const legacy = cells[at('legacyPassword')];
    if (legacy) users.set(cells[at('email')].toLowerCase(), legacy);
  }
  return users;
}

export function startMockLegacy({ users, port = 4600, expired = [], locked = [], delayMs = 0, host = '127.0.0.1', quiet = false }) {
  const safeEq = (a, b) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
  const server = http.createServer(async (req, res) => {
    let raw = '';
    for await (const c of req) raw += c;
    const send = (status, body) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
    if (req.method !== 'POST' || req.url !== '/api/v1/authn') return send(404, { errorCode: 'E0000022', errorSummary: 'Not found' });
    if (delayMs) await new Promise((r) => setTimeout(r, delayMs));
    let body;
    try {
      body = JSON.parse(raw);
    } catch {
      return send(400, { errorCode: 'E0000003', errorSummary: 'The request body was not well-formed.' });
    }
    const user = String(body.username || '').toLowerCase();
    const known = users.get(user);
    const ok = known !== undefined && typeof body.password === 'string' && safeEq(body.password, known);
    if (!quiet) console.log(JSON.stringify({ ts: new Date().toISOString(), event: 'mock-legacy.authn', user, result: ok ? 'valid' : 'invalid' })); // never the password
    if (!ok) return send(401, { errorCode: 'E0000004', errorSummary: 'Authentication failed', errorCauses: [] });
    if (locked.includes(user)) return send(200, { status: 'LOCKED_OUT' });
    if (expired.includes(user)) return send(200, { status: 'PASSWORD_EXPIRED' });
    send(200, { status: 'SUCCESS', expiresAt: new Date(Date.now() + 300_000).toISOString(), sessionToken: 'mock-session-token' });
  });
  return new Promise((ok) => server.listen(port, host, () => ok(server)));
}

if (process.argv[1]?.replace(/\\/g, '/').endsWith('jit/mock-legacy-idp.js')) {
  const [file, ...rest] = process.argv.slice(2);
  if (!file) {
    console.log('Usage: jit-mock-legacy.cmd <synthetic-credentials.csv> [--port 4600] [--expired <email>] [--locked <email>] [--delay-ms 0]');
    process.exit(1);
  }
  const opt = (name, def) => {
    const i = rest.indexOf(`--${name}`);
    return i >= 0 ? rest[i + 1] : def;
  };
  const many = (name) => rest.flatMap((a, i) => (a === `--${name}` ? [rest[i + 1].toLowerCase()] : []));
  const users = readCredentials(file);
  const port = Number(opt('port', 4600));
  await startMockLegacy({ users, port, expired: many('expired'), locked: many('locked'), delayMs: Number(opt('delay-ms', 0)) });
  console.log(`Mock legacy IdP on http://127.0.0.1:${port}/api/v1/authn with ${users.size} synthetic user(s). Ctrl+C to stop.`);
}
