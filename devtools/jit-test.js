// Offline tests for the just-in-time password migration handler (runbook W13 step 4): Entra token checks,
// JWE decryption, legacy outcomes in both modes, fail-closed paths, and no password in logs. DEV ONLY.
import { CompactEncrypt, createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from 'jose';
import { createPublicKey, randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { selfSignedCert } from '../setup/lib/x509.js';
import { handlePasswordSubmit, hashForMock, loadConfig, setJwks, ENTRA_AUTH_EVENTS_APP_ID } from '../jit/function/src/lib/handler.js';
import { startMockLegacy } from '../jit/mock-legacy-idp.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const tmp = mkdtempSync(join(tmpdir(), 'sso-jit-test-'));
const results = [];
const check = (name, ok, detail = '') => {
  results.push(ok);
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || !detail ? '' : `  -> ${String(detail).slice(0, 400)}`}`);
};

const TENANT = 'aaaaaaaa-1111-2222-3333-444444444444';
const APP = 'bbbbbbbb-5555-6666-7777-888888888888';
const ISS = `https://pilotcontoso.ciamlogin.com/${TENANT}/v2.0`;
const enc = selfSignedCert('JitMigration', { days: 30, usage: 'encrypt' });
const encPub = createPublicKey(enc.keyPem);
const signer = await generateKeyPair('RS256');
const jwk = { ...(await exportJWK(signer.publicKey)), kid: 'k1', alg: 'RS256', use: 'sig' };
setJwks(createLocalJWKSet({ keys: [jwk] }));

const token = (claims = {}, { exp = '5m' } = {}) =>
  new SignJWT({ azp: ENTRA_AUTH_EVENTS_APP_ID, tid: TENANT, ver: '2.0', ...claims }).setProtectedHeader({ alg: 'RS256', kid: 'k1' }).setIssuer(claims.iss || ISS).setAudience(claims.aud || APP).setIssuedAt().setExpirationTime(exp).sign(signer.privateKey);
const jwe = (claims, alg = 'RSA-OAEP-256') => new CompactEncrypt(new TextEncoder().encode(JSON.stringify(claims))).setProtectedHeader({ alg, enc: 'A256GCM' }).encrypt(encPub);
const event = async ({ username = 'pat.test0010@example.net', password, nonce = randomUUID(), mail = 'pat.test0010@example.net', alg, tenantId = TENANT } = {}) => ({
  type: 'microsoft.graph.authenticationEvent.passwordSubmit',
  source: `/tenants/${TENANT}/applications/${APP}`,
  data: {
    '@odata.type': 'microsoft.graph.onPasswordSubmitCalloutData',
    tenantId,
    authenticationEventListenerId: randomUUID(),
    customAuthenticationExtensionId: randomUUID(),
    encryptedPasswordContext: await jwe({ username, 'user-password': password, nonce }, alg),
    authenticationContext: { correlationId: randomUUID(), protocol: 'OAUTH2.0', user: { id: randomUUID(), mail, userPrincipalName: `${randomUUID()}@pilotcontoso.onmicrosoft.com`, userType: 'Member' } },
  },
});
const action = (r) => r.body?.data?.actions?.[0]?.['@odata.type']?.split('.').pop();

const GOOD = 'Legacy#Pass2026';
const salt = randomBytes(16).toString('base64');
const mockUsers = {
  'pat.test0010@example.net': `scrypt$${salt}$${hashForMock(GOOD, salt)}`,
  'sam.test0011@example.net': `scrypt$${salt}$${hashForMock(GOOD, salt)}$expired`,
  'weak.test0012@example.net': `scrypt$${salt}$${hashForMock('password', salt)}`,
};
const baseEnv = { TENANT_ID: TENANT, TENANT_SUBDOMAIN: 'pilotcontoso', EXTENSION_APP_ID: APP, DECRYPT_KEY_PEM: enc.keyPem, LEGACY_MODE: 'mock-hashes', MOCK_LEGACY_USERS: JSON.stringify(mockUsers) };
const cfg = loadConfig(baseEnv);
const allLogs = [];
const call = async (body, auth) => {
  const r = await handlePasswordSubmit(cfg, { authorization: auth === undefined ? `Bearer ${await token()}` : auth, body });
  allLogs.push(JSON.stringify(r.log));
  return r;
};

try {
  // ---- Outcomes (mock-hashes) ----
  let ev = await event({ password: GOOD });
  let r = await call(ev);
  check('valid legacy password -> MigratePassword, nonce echoed, response type set', r.status === 200 && action(r) === 'MigratePassword' && r.body.data['@odata.type'] === 'microsoft.graph.onPasswordSubmitResponseData' && typeof r.body.data.nonce === 'string' && r.body.data.nonce.length === 36, JSON.stringify(r));
  r = await call(await event({ password: 'Wrong#Pass2026' }));
  check('wrong password -> Retry', action(r) === 'Retry');
  r = await call(await event({ username: 'sam.test0011@example.net', mail: 'sam.test0011@example.net', password: GOOD }));
  check('expired legacy password -> UpdatePassword', action(r) === 'UpdatePassword');
  r = await call(await event({ username: 'weak.test0012@example.net', mail: 'weak.test0012@example.net', password: 'password' }));
  check('valid but weak legacy password -> UpdatePassword (not migrated)', action(r) === 'UpdatePassword');
  r = await call(await event({ username: 'nobody@example.net', mail: 'nobody@example.net', password: GOOD }));
  check('unknown user -> Retry', action(r) === 'Retry');
  r = await call(await event({ username: 'sam.test0011@example.net', mail: 'pat.test0010@example.net', password: GOOD }));
  check('typed username differs from the user being signed in -> Block', action(r) === 'Block' && r.body.data.actions[0].message);

  // ---- Caller authentication ----
  const ev2 = await event({ password: GOOD });
  r = await call(ev2, '');
  check('no bearer token -> 401', r.status === 401 && !r.body.data);
  r = await call(ev2, `Bearer ${await token({ azp: '11111111-2222-3333-4444-555555555555' })}`);
  check('token from another client app (azp) -> 403', r.status === 403);
  r = await call(ev2, `Bearer ${await token({ aud: 'cccccccc-0000-0000-0000-000000000000' })}`);
  check('token for another audience -> 401', r.status === 401);
  r = await call(ev2, `Bearer ${await token({ iss: `https://login.microsoftonline.com/${TENANT}/v2.0` })}`);
  check('token from an unexpected issuer -> 401', r.status === 401);
  r = await call(ev2, `Bearer ${await token({}, { exp: Math.floor(Date.now() / 1000) - 600 })}`);
  check('expired token -> 401', r.status === 401);
  const other = await generateKeyPair('RS256');
  const forged = await new SignJWT({ azp: ENTRA_AUTH_EVENTS_APP_ID, tid: TENANT }).setProtectedHeader({ alg: 'RS256', kid: 'k1' }).setIssuer(ISS).setAudience(APP).setIssuedAt().setExpirationTime('5m').sign(other.privateKey);
  r = await call(ev2, `Bearer ${forged}`);
  check('token signed by a key not in the tenant JWKS -> 401', r.status === 401);
  r = await call(await event({ password: GOOD, tenantId: '99999999-9999-9999-9999-999999999999' }));
  check('event for another tenant -> 403', r.status === 403);

  // ---- Payload protection ----
  r = await call(await event({ password: GOOD, alg: 'RSA-OAEP-512' }));
  check('JWE with a key algorithm outside the allow-list -> 400, nothing migrated', r.status === 400 && !r.body.data);
  const bad = await event({ password: GOOD });
  bad.data.encryptedPasswordContext = bad.data.encryptedPasswordContext.replace(/\.([^.]+)\./, '.AAAA$1.');
  r = await call(bad);
  check('tampered JWE -> 400', r.status === 400);
  check('logs carry outcome and JWE alg, never the password', allLogs.every((l) => !l.includes(GOOD) && !l.includes('Wrong#Pass2026')) && allLogs.some((l) => l.includes('RSA-OAEP-256/A256GCM')), allLogs[0]);

  // ---- okta-authn mode against the mock legacy IdP ----
  const creds = join(tmp, 'creds.csv');
  writeFileSync(creds, 'email,persona,password,legacyPassword,note\r\n"pat.test0010@example.net","standard","","Legacy#Pass2026","jit"\r\n"lee.test0013@example.net","standard","","Legacy#Pass2026","jit"\r\n');
  const { readCredentials } = await import('../jit/mock-legacy-idp.js');
  const legacy = await startMockLegacy({ users: readCredentials(creds), port: 4600, locked: ['lee.test0013@example.net'], quiet: true });
  const slow = await startMockLegacy({ users: readCredentials(creds), port: 4601, delayMs: 3000, quiet: true });
  const oktaCfg = loadConfig({ ...baseEnv, LEGACY_MODE: 'okta-authn', LEGACY_AUTHN_URL: 'http://127.0.0.1:4600/api/v1/authn' });
  const callOkta = async (c, body) => handlePasswordSubmit(c, { authorization: `Bearer ${await token()}`, body });
  r = await callOkta(oktaCfg, await event({ password: GOOD }));
  check('okta-authn: SUCCESS -> MigratePassword', action(r) === 'MigratePassword', JSON.stringify(r.log));
  r = await callOkta(oktaCfg, await event({ password: 'nope' }));
  check('okta-authn: 401 E0000004 -> Retry', action(r) === 'Retry');
  r = await callOkta(oktaCfg, await event({ username: 'lee.test0013@example.net', mail: 'lee.test0013@example.net', password: GOOD }));
  check('okta-authn: LOCKED_OUT -> Block', action(r) === 'Block');
  const t0 = Date.now();
  r = await callOkta(loadConfig({ ...baseEnv, LEGACY_MODE: 'okta-authn', LEGACY_AUTHN_URL: 'http://127.0.0.1:4601/api/v1/authn', LEGACY_TIMEOUT_MS: '800' }), await event({ password: GOOD }));
  check('okta-authn: legacy timeout -> Block within the Entra time budget (fail closed)', action(r) === 'Block' && Date.now() - t0 < 1900, `${Date.now() - t0} ms`);
  r = await callOkta(loadConfig({ ...baseEnv, LEGACY_MODE: 'okta-authn', LEGACY_AUTHN_URL: 'http://127.0.0.1:4699/api/v1/authn' }), await event({ password: GOOD }));
  check('okta-authn: legacy unreachable -> Block (fail closed)', action(r) === 'Block');
  legacy.close();
  slow.close();
  let threw = false;
  try {
    loadConfig({ ...baseEnv, LEGACY_MODE: 'okta-authn', LEGACY_AUTHN_URL: 'http://okta.example.test/api/v1/authn' });
  } catch {
    threw = true;
  }
  check('config refuses a non-https legacy URL', threw);

  // ---- jit-mock-users tool: hashes only ----
  const out = join(tmp, 'mock-users.json');
  const t = spawnSync(process.execPath, ['jit/mock-users-setting.js', creds, '--expired', 'lee.test0013@example.net', '--out', out], { cwd: root, encoding: 'utf8' });
  const setting = JSON.parse(readFileSync(out, 'utf8'));
  check('jit-mock-users: scrypt hashes, no plaintext, expired flag kept', t.status === 0 && Object.keys(setting).length === 2 && !readFileSync(out, 'utf8').includes(GOOD) && setting['lee.test0013@example.net'].endsWith('$expired'), t.stderr);
  const cfg2 = loadConfig({ ...baseEnv, MOCK_LEGACY_USERS: JSON.stringify(setting) });
  r = await handlePasswordSubmit(cfg2, { authorization: `Bearer ${await token()}`, body: await event({ password: GOOD }) });
  check('jit-mock-users output works as MOCK_LEGACY_USERS', action(r) === 'MigratePassword');
} catch (e) {
  check('jit tests completed', false, e.stack);
} finally {
  rmSync(tmp, { recursive: true, force: true });
  const failed = results.filter((x) => !x).length;
  console.log(`\n${results.length - failed}/${results.length} checks passed`);
  process.exitCode = failed ? 1 : 0;
}
