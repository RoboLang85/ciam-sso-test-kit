#!/usr/bin/env node
// Throwaway keys for local testing only (mock IdPs, private_key_jwt test, optional localhost TLS).
// Output: devtools/.keys (git-ignored). Never use these against a real tenant. No OpenSSL needed.
import { mkdirSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { selfSignedCert } from '../setup/lib/x509.js';

export function genDevKeys() {
  const dir = new URL('./.keys/', import.meta.url);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  for (const [name, cn, dnsNames] of [['mock-saml-idp', 'Mock SAML IdP', []], ['client-assertion', 'sso-test-app client assertion', []], ['localhost', 'localhost', ['localhost']]]) {
    const c = selfSignedCert(cn, { days: 30, dnsNames });
    writeFileSync(new URL(`${name}.key`, dir), c.keyPem, { mode: 0o600 });
    writeFileSync(new URL(`${name}.crt`, dir), c.certPem);
  }
  return fileURLToPath(dir);
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  console.log(`Test keys written to ${genDevKeys()}`);
}
