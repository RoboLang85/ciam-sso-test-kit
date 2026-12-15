#!/usr/bin/env node
// Builds the MOCK_LEGACY_USERS setting for the Azure Function (LEGACY_MODE=mock-hashes) from the synthetic
// credentials file: scrypt hashes only, never the passwords. Store the output in Key Vault, not in plain settings.
// Usage: jit-mock-users.cmd <synthetic-credentials.csv> [--expired <email>]... [--out certs\jit-mock-legacy-users.json]
import { randomBytes } from 'node:crypto';
import { resolve } from 'node:path';
import { writeSecretFile, root } from '../setup/lib/common.js';
import { hashForMock } from './function/src/lib/handler.js';
import { readCredentials } from './mock-legacy-idp.js';

const [file, ...rest] = process.argv.slice(2);
if (!file) {
  console.log('Usage: jit-mock-users.cmd <synthetic-credentials.csv> [--expired <email>]... [--out certs\\jit-mock-legacy-users.json]');
  process.exit(1);
}
const expired = rest.flatMap((a, i) => (a === '--expired' ? [rest[i + 1].toLowerCase()] : []));
const outIdx = rest.indexOf('--out');
const out = outIdx >= 0 ? rest[outIdx + 1] : 'certs/jit-mock-legacy-users.json';
const users = readCredentials(file);
if (!users.size) throw new Error(`${file} has no legacyPassword rows: load users with --jit-count first`);
const setting = {};
for (const [email, pw] of users) {
  const salt = randomBytes(16).toString('base64');
  setting[email] = `scrypt$${salt}$${hashForMock(pw, salt)}${expired.includes(email) ? '$expired' : ''}`;
}
const path = writeSecretFile(out, JSON.stringify(setting) + '\n', { dryRun: false });
console.log(`${users.size} user(s) -> ${resolve(root, path)} (hashes only). Put its content in Key Vault secret jit-mock-legacy-users.`);
