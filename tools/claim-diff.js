#!/usr/bin/env node
// Compares decoded Okta and Entra claims through a name mapping (Node port of the runbook's claim_diff.py).
// Usage: claim-diff.cmd <okta.json> <entra.json> <claim_map.json>
// Inputs are the JSON exports from the test app (decoded claims, never raw tokens).
import { readFileSync } from 'node:fs';

const [oktaFile, entraFile, mapFile] = process.argv.slice(2);
if (!mapFile) {
  console.log('Usage: claim-diff.cmd <okta.json> <entra.json> <claim_map.json>');
  console.log('claim_map.json example: {"email": "email", "clientOrgId": "extn.clientOrgId"}');
  process.exit(1);
}
const load = (f) => JSON.parse(readFileSync(f, 'utf8').replace(/^﻿/, '')); // tolerate a BOM from Notepad
const okta = load(oktaFile);
const entra = load(entraFile);
const map = load(mapFile);
const IGNORE = new Set(['iss', 'aud', 'iat', 'exp', 'nbf', 'jti', 'uid', 'cid', 'ver', 'sub', 'auth_time', 'nonce', 'at_hash', 'idp', 'amr', 'issuer', 'nameIDFormat', 'tid', 'oid', 'aio', 'rh', 'uti']);
let diffs = 0;
for (const [o, e] of Object.entries(map)) {
  const same = JSON.stringify(okta[o]) === JSON.stringify(entra[e]);
  if (!same) diffs++;
  console.log(`${same ? 'MATCH' : 'DIFF '} ${o} -> ${e}: okta=${JSON.stringify(okta[o])} entra=${JSON.stringify(entra[e])}`);
}
for (const extra of Object.keys(okta).filter((k) => !(k in map) && !IGNORE.has(k)).sort()) console.log(`UNMAPPED okta claim: ${extra}`);
console.log(`\n${diffs} difference(s)`);
process.exitCode = diffs ? 2 : 0;
