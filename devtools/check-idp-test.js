// Tests for tools/check-idp.js against the local mock OIDC IdP and the mock SAML certificate. DEV ONLY.
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { genDevKeys } from './gen-dev-keys.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const keys = `${root}devtools/.keys`;
if (!existsSync(`${keys}/localhost.crt`)) genDevKeys();
const dir = mkdtempSync(join(tmpdir(), 'check-idp-'));
let n = 0;
let failures = 0;
const check = (name, ok, detail = '') => {
  n++;
  if (!ok) failures++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || !detail ? '' : `  -> ${detail}`}`);
};
const SECRET = 'mock-secret-not-for-real-use-0123456789';
const base = {
  BASE_URL: 'http://localhost:3000',
  SESSION_SECRET: 'x'.repeat(40),
  OIDC_DISCOVERY_URL: 'http://127.0.0.1:4000/.well-known/openid-configuration',
  OIDC_ISSUER: 'http://localhost:4000',
  OIDC_CLIENT_ID: 'sso-test-secret',
  OIDC_CLIENT_SECRET: SECRET,
  OIDC_SCOPES: 'openid profile email offline_access app.read',
};
const run = (vars, flags = []) =>
  new Promise((ok) => {
    const f = join(dir, `.env.t${n}-${Math.random().toString(36).slice(2, 7)}`);
    writeFileSync(f, Object.entries(vars).map(([k, v]) => `${k}=${v}`).join('\n') + '\n');
    const p = spawn(process.execPath, ['tools/check-idp.js', f, ...flags], { cwd: root });
    let out = '';
    p.stdout.on('data', (d) => (out += d));
    p.stderr.on('data', (d) => (out += d));
    p.on('close', (code) => ok({ code, out }));
  });

const idp = spawn(process.execPath, ['devtools/mock-oidc-idp.js'], { cwd: root, stdio: 'ignore' });
try {
  for (let i = 0; i < 60; i++) {
    try {
      await fetch('http://localhost:4000/.well-known/openid-configuration');
      break;
    } catch {
      await sleep(250);
    }
  }
  let r = await run(base);
  check('valid copy: issuer, client auth and JWKS pass, exit 0', r.code === 0 && /PASS  issuer matches/.test(r.out) && /PASS  JWKS has/.test(r.out), r.out);
  r = await run(base, ['--probe']);
  check('probe: authorization request accepted and secret accepted', r.code === 0 && /authorization request accepted/.test(r.out) && /client credential accepted \(client_secret_basic\)/.test(r.out), r.out);
  check('probe output never contains the secret', !r.out.includes(SECRET));
  r = await run({ ...base, OIDC_CLIENT_SECRET: 'wrong-secret-0123456789abcdef' }, ['--probe']);
  check('probe: wrong secret reported as rejected, exit 1', r.code === 1 && /FAIL  client credential rejected/.test(r.out) && !r.out.includes('wrong-secret-0123456789abcdef'), r.out);
  r = await run({ ...base, BASE_URL: 'http://localhost:3999' }, ['--probe']);
  check('probe: unregistered redirect URI reported', r.code === 1 && /FAIL  authorization request rejected/.test(r.out), r.out);
  r = await run({ ...base, OIDC_ISSUER: 'http://localhost:4001' });
  check('issuer mismatch reported', r.code === 1 && /FAIL  issuer mismatch/.test(r.out), r.out);
  r = await run({ ...base, OIDC_CLIENT_ID: 'sso-test-pkjwt', OIDC_CLIENT_SECRET: '', OIDC_CLIENT_AUTH: 'private_key_jwt', OIDC_PRIVATE_KEY_FILE: `${keys}/client-assertion.key`, OIDC_CERT_FILE: `${keys}/client-assertion.crt`, OIDC_KEY_ID: 'mock-client-key' }, ['--probe']);
  check('probe: private_key_jwt assertion accepted', r.code === 0 && /client credential accepted \(private_key_jwt\)/.test(r.out), r.out);
  r = await run({ ...base, OIDC_CLIENT_ID: 'sso-test-public', OIDC_CLIENT_SECRET: '', OIDC_CLIENT_AUTH: 'none' }, ['--probe']);
  check('probe: public client (none) accepted, with a public-client WARN', r.code === 0 && /client credential accepted \(none\)/.test(r.out) && /WARN  OIDC_CLIENT_AUTH=none/.test(r.out), r.out);
  r = await run(
    {
      ...base,
      OIDC_DISCOVERY_URL: 'https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/v2.0/.well-known/openid-configuration',
      OIDC_ISSUER: 'https://contoso.ciamlogin.com/00000000-0000-0000-0000-000000000001/v2.0',
      OIDC_CLIENT_SECRET: '3f2a9c1e-5b7d-4e8a-9c21-7d4e5f6a8b90',
    },
    ['--no-network'],
  );
  check('copy mistakes caught offline: workforce host, Secret ID instead of Value', r.code === 1 && /login\.microsoftonline\.com \(workforce endpoint\)/.test(r.out) && /looks like a GUID: that is the Secret ID/.test(r.out), r.out);
  r = await run({ ...base, OIDC_DISCOVERY_URL: 'https://contoso.ciamlogin.com/00000000-0000-0000-0000-000000000001/v2.0/.well-known/openid-configuration', OIDC_ISSUER: 'https://contoso.ciamlogin.com/00000000-0000-0000-0000-000000000001/v2.0', OIDC_CLIENT_ID: 'not-a-guid' }, ['--no-network']);
  check('Entra issuer host must be the tenant ID; client ID must be a GUID', r.code === 1 && /issuer host must be the tenant ID/i.test(r.out) && /OIDC_CLIENT_ID for Entra is a GUID/.test(r.out), r.out);
  r = await run({ ...base, OIDC_DISCOVERY_URL: 'https://acme-admin.okta.com/oauth2/default/.well-known/openid-configuration', OIDC_ISSUER: 'https://acme-admin.okta.com/oauth2/default' }, ['--no-network']);
  check('Okta admin host caught', r.code === 1 && /Okta Admin Console/.test(r.out), r.out);
  r = await run({ BASE_URL: 'http://localhost:3001', SAML_IDP_SSO_URL: 'http://localhost:4100/sso', SAML_IDP_ISSUER: 'http://localhost:4100/metadata', SAML_IDP_CERT_FILE: `${keys}/mock-saml-idp.crt` }, ['--no-network']);
  check('SAML: certificate parsed with days to expiry', r.code === 0 && /(PASS|WARN)  IdP certificate .* (valid for \d+ more days|expires in \d+ day)/.test(r.out), r.out);
} finally {
  idp.kill();
}
console.log(`\n${n - failures}/${n} checks passed`);
process.exit(failures ? 1 : 0);
