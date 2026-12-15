// Tests the tenant setup scripts against mock Graph and Okta APIs. Run: npm run test:setup. DEV ONLY.
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { genDevKeys } from './gen-dev-keys.js';
import { setTimeout as sleep } from 'node:timers/promises';

const root = fileURLToPath(new URL('..', import.meta.url));
if (!existsSync(`${root}devtools/.keys/client-assertion.key`)) genDevKeys();
const logDir = mkdtempSync(join(tmpdir(), 'sso-setup-test-'));
const TENANT = '11111111-2222-3333-4444-555555555555';
const results = [];
const check = (name, ok, detail = '') => {
  results.push(ok);
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || !detail ? '' : `  -> ${String(detail).slice(0, 400)}`}`);
};
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const fakeJwt = (claims) => `${b64({ alg: 'none', typ: 'JWT' })}.${b64(claims)}.`;
const run = (script, args, env) => spawnSync(process.execPath, [script, ...args], { cwd: root, env: { ...process.env, SETUP_LOG_DIR: logDir, ...env }, encoding: 'utf8' });
const readEnvFile = (f) => Object.fromEntries(readFileSync(`${root}${f}`, 'utf8').split('\n').map((l) => l.match(/^([A-Z_0-9]+)=(.*)$/)).filter(Boolean).map((m) => [m[1], m[2]]));
const cleanup = () => {
  for (const f of ['.env.entra.test', '.env.entra.test.bak', '.env.okta.test', '.env.okta.test.bak', `setup/state/entra-${TENANT}.json`, 'setup/state/okta-localhost.json', 'certs/entra-contosopilot-saml-signing.cer', 'certs/okta-localhost-saml-signing.cert']) rmSync(`${root}${f}`, { force: true });
};

cleanup();
const mock = spawn(process.execPath, ['devtools/mock-admin-apis.js'], { cwd: root, stdio: 'ignore' });
await sleep(800);
try {
  // ---------------- Entra ----------------
  const entraEnv = { ENTRA_ACCESS_TOKEN: fakeJwt({ tid: TENANT, upn: 'setup.admin@contosopilot.onmicrosoft.com' }), GRAPH_BASE: 'http://localhost:4200/v1.0', ENTRA_METADATA_URL_OVERRIDE: 'http://localhost:4200/federationmetadata.xml' };
  const entraArgs = ['--tenant-id', TENANT, '--user-flow', 'SignUpSignIn', '--env-out', '.env.entra.test'];

  let r = run('setup/entra-setup.js', [...entraArgs, '--dry-run'], entraEnv);
  let st = await (await fetch('http://localhost:4200/v1.0/_state', { headers: { authorization: 'Bearer x' } })).json();
  check('Entra --dry-run: plan printed, nothing created', r.status === 0 && /plan POST \/applications/.test(r.stdout) && st.apps.length === 0 && !existsSync(`${root}.env.entra.test`), r.stderr || r.stdout);

  r = run('setup/entra-setup.js', [...entraArgs, '--tenant-id', '99999999-2222-3333-4444-555555555555'], entraEnv);
  check('Entra: token for another tenant is refused', r.status !== 0 && /Refusing to write to the wrong tenant/.test(r.stderr), r.stderr);

  r = run('setup/entra-setup.js', entraArgs, entraEnv);
  check('Entra: setup completes', r.status === 0, r.stderr || r.stdout);
  st = await (await fetch('http://localhost:4200/v1.0/_state', { headers: { authorization: 'Bearer x' } })).json();
  const oidcApp = st.apps.find((a) => a.displayName === 'SSO Test App - Entra OIDC');
  const samlApp = st.apps.find((a) => a.displayName === 'SSO Test App - Entra SAML');
  check('Entra: OIDC app has callback + post-logout redirect URIs, implicit off', JSON.stringify(oidcApp?.web?.redirectUris) === JSON.stringify(['http://localhost:3000/oidc/callback', 'http://localhost:3000/']) && oidcApp.web.implicitGrantSettings.enableIdTokenIssuance === false);
  check('Entra: API scope app.read exposed, v2 tokens', oidcApp?.api?.oauth2PermissionScopes?.[0]?.value === 'app.read' && oidcApp.api.requestedAccessTokenVersion === 2 && oidcApp.identifierUris[0] === `api://${oidcApp.appId}`);
  check('Entra: admin consent for Graph scopes and app.read', st.grants.length === 2 && st.grants.some((x) => /offline_access/.test(x.scope)) && st.grants.some((x) => x.scope === 'app.read'));
  check('Entra: both apps linked to the user flow', st.links.length === 2 && st.links.every((l) => l.flow === 'flow-1'));
  check('Entra: SAML identifier fell back to api://<appId> after the http identifier was refused', samlApp?.identifierUris?.[0] === `api://${samlApp?.appId}` && /refused/.test(r.stdout));
  const samlSp = st.sps.find((s) => s.appId === samlApp?.appId);
  check('Entra: SAML SP in saml mode with active signing cert (after replication retry)', samlSp?.preferredSingleSignOnMode === 'saml' && /^[0-9A-F]{40}$/.test(samlSp?.preferredTokenSigningKeyThumbprint || ''));
  const ee = readEnvFile('.env.entra.test');
  check('Entra env: OIDC discovery/issuer use subdomain and tenant-ID hosts', ee.OIDC_DISCOVERY_URL === `https://contosopilot.ciamlogin.com/${TENANT}/v2.0/.well-known/openid-configuration` && ee.OIDC_ISSUER === `https://${TENANT}.ciamlogin.com/${TENANT}/v2.0`);
  check('Entra env: client ID, secret, API audience, SAML values from metadata', ee.OIDC_CLIENT_ID === oidcApp?.appId && ee.OIDC_CLIENT_SECRET === 'mock-entra-secret-value-0123456789' && ee.API_AUDIENCE === oidcApp?.appId && ee.SAML_IDP_ISSUER === `https://${TENANT}.ciamlogin.com/${TENANT}/` && ee.SAML_IDP_SSO_URL.endsWith('/saml2') && ee.SAML_SP_ENTITY_ID === `api://${samlApp?.appId}`);
  check('Entra env: file mode 0600 and 48-byte session secret', (process.platform === 'win32' || (statSync(`${root}.env.entra.test`).mode & 0o777) === 0o600) && Buffer.from(ee.SESSION_SECRET, 'base64').length === 48);
  check('Entra: summary lists the remaining manual step (SAML NameID)', /manual step\(s\) left/.test(r.stdout) && /Unique User Identifier/.test(r.stdout.split('manual step(s) left')[1] || ''));
  check('Entra: secret never printed', !r.stdout.includes('mock-entra-secret-value') && !r.stderr.includes('mock-entra-secret-value'));
  const entraLogs = readdirSync(logDir).filter((f) => /^setup-entra-11111111-\d{8}-\d{6}\.txt$/.test(f));
  const entraLog = entraLogs.map((f) => readFileSync(join(logDir, f), 'utf8')).join('');
  check('Entra: run log written to the evidence folder, no secrets in it', entraLogs.length >= 1 && /ok\s+Tenant /.test(entraLog) && !entraLog.includes('mock-entra-secret-value') && !entraLog.includes('\x1b['), entraLogs.join(','));
  check('Entra: SAML signing cert written', /BEGIN CERTIFICATE/.test(readFileSync(`${root}certs/entra-contosopilot-saml-signing.cer`, 'utf8')));

  r = run('setup/entra-setup.js', entraArgs, entraEnv);
  check('Entra: second run refuses to create duplicates', r.status !== 0 && /already exists/.test(r.stderr), r.stderr);
  r = run('setup/entra-setup.js', [...entraArgs, '--teardown'], entraEnv);
  check('Entra: teardown without --yes is refused', r.status !== 0 && /--yes/.test(r.stderr));
  r = run('setup/entra-setup.js', [...entraArgs, '--teardown', '--yes'], entraEnv);
  st = await (await fetch('http://localhost:4200/v1.0/_state', { headers: { authorization: 'Bearer x' } })).json();
  check('Entra: teardown deletes both apps and their service principals', r.status === 0 && st.apps.length === 0 && st.sps.length === 1, r.stderr || r.stdout);

  // Partial failure: the signing-certificate call fails after both apps exist
  await fetch('http://localhost:4200/_failnext', { method: 'POST', headers: { authorization: 'Bearer x', 'content-type': 'application/json' }, body: JSON.stringify({ match: 'addTokenSigningCertificate' }) });
  r = run('setup/entra-setup.js', entraArgs, entraEnv);
  const pe = readEnvFile('.env.entra.test');
  const ps = JSON.parse(readFileSync(`${root}setup/state/entra-${TENANT}.json`, 'utf8'));
  check('Entra partial run: stops, saves secret + client ID with SETUP_INCOMPLETE=true', r.status !== 0 && /Setup stopped part-way/.test(r.stderr) && pe.SETUP_INCOMPLETE === 'true' && pe.OIDC_CLIENT_SECRET === 'mock-entra-secret-value-0123456789' && pe.OIDC_CLIENT_ID === ps.oidcApp.appId, r.stderr.slice(-400));
  check('Entra partial run: state records both apps and marks the run incomplete', ps.incomplete === true && ps.oidcApp && ps.samlApp);
  r = run('setup/entra-setup.js', [...entraArgs, '--teardown', '--yes'], entraEnv);
  st = await (await fetch('http://localhost:4200/v1.0/_state', { headers: { authorization: 'Bearer x' } })).json();
  check('Entra partial run: teardown removes what was created', r.status === 0 && st.apps.length === 0);

  // ---------------- Okta ----------------
  const oktaEnv = { OKTA_API_TOKEN: 'mock-okta-token' };
  const oktaArgs = ['--org-url', 'http://localhost:4300', '--group', 'CIAM Pilot Testers', '--auth-policy', 'Pilot MFA', '--claim', 'clientOrgId=user.clientOrgId', '--env-out', '.env.okta.test'];
  r = run('setup/okta-setup.js', [...oktaArgs, '--dry-run'], oktaEnv);
  let os = await (await fetch('http://localhost:4300/api/v1/_state', { headers: { authorization: 'SSWS mock-okta-token' } })).json();
  check('Okta --dry-run: plan printed, nothing created', r.status === 0 && /plan POST \/api\/v1\/apps/.test(r.stdout) && os.apps.length === 0, r.stderr || r.stdout);
  r = run('setup/okta-setup.js', oktaArgs, oktaEnv);
  check('Okta: setup completes', r.status === 0, r.stderr || r.stdout);
  os = await (await fetch('http://localhost:4300/api/v1/_state', { headers: { authorization: 'SSWS mock-okta-token' } })).json();
  const oApp = os.apps.find((a) => a.signOnMode === 'OPENID_CONNECT');
  const sApp = os.apps.find((a) => a.signOnMode === 'SAML_2_0');
  check('Okta: OIDC app requires PKCE, code + refresh grants, exact redirect URIs', oApp?.credentials.oauthClient.pkce_required === true && JSON.stringify(oApp.settings.oauthClient.grant_types) === '["authorization_code","refresh_token"]' && oApp.settings.oauthClient.redirect_uris[0] === 'http://localhost:3001/oidc/callback');
  check('Okta: both apps assigned to the group and the MFA policy', os.groups[oApp?.id] === '00gTESTERS' && os.groups[sApp?.id] === '00gTESTERS' && oApp.accessPolicy === 'rstPILOTMFA' && sApp.accessPolicy === 'rstPILOTMFA');
  check('Okta: scope, ID + access claims, client-scoped policy created', os.scopes[0]?.name === 'app.read' && os.claims.length === 2 && os.policies[0]?.conditions.clients.include[0] === oApp?.credentials.oauthClient.client_id && os.policies[0].rules[0].conditions.people.groups.include[0] === '00gTESTERS');
  check('Okta: SAML app signed response + assertion, persistent NameID, username fallback used', sApp?.settings.signOn.responseSigned && sApp.settings.signOn.assertionSigned && /persistent/.test(sApp.settings.signOn.subjectNameIdFormat) && sApp.credentials.userNameTemplate.type === 'BUILT_IN' && /refused/.test(r.stdout));
  const oe = readEnvFile('.env.okta.test');
  check('Okta env: issuer, audience, client, SAML values from metadata', oe.OIDC_ISSUER === 'https://mock-org.okta.com/oauth2/default' && oe.API_AUDIENCE === 'api://default' && oe.OIDC_CLIENT_SECRET === 'mock-okta-secret-value-0123456789' && /^http:\/\/www\.okta\.com\/exk/.test(oe.SAML_IDP_ISSUER) && oe.SAML_WANT_RESPONSE_SIGNED === 'true');
  check('Okta: secret never printed', !r.stdout.includes('mock-okta-secret-value'));
  r = run('setup/okta-setup.js', [...oktaArgs, '--teardown', '--yes'], oktaEnv);
  os = await (await fetch('http://localhost:4300/api/v1/_state', { headers: { authorization: 'SSWS mock-okta-token' } })).json();
  check('Okta: teardown deactivates and deletes apps, removes scope/claims/policy', r.status === 0 && os.apps.length === 0 && os.scopes.length === 0 && os.claims.length === 0 && os.policies.length === 0, r.stderr || r.stdout);
  // OAuth service-app path: private_key_jwt + DPoP against a local OAuth server standing in for Okta's org server
  const op = spawn(process.execPath, ['devtools/mock-oidc-idp.js'], { cwd: root, stdio: 'ignore' });
  await sleep(1500);
  r = run('setup/okta-setup.js', ['--org-url', 'http://localhost:4000', '--env-out', '.env.okta.test'], { OKTA_SETUP_CLIENT_ID: 'okta-setup-service', OKTA_SETUP_KEY_FILE: 'devtools/.keys/client-assertion.key', OKTA_SETUP_KEY_ID: 'mock-client-key' });
  op.kill();
  check('Okta OAuth mode: private_key_jwt token is DPoP-bound and API calls carry a DPoP proof', /Scoped OAuth token \(DPoP-bound\)/.test(r.stdout) && /DPoP-bound token and proof received/.test(r.stderr), r.stderr.slice(0, 300));
  r = run('setup/okta-setup.js', ['--org-url', 'http://okta.example.com'], oktaEnv);
  check('Okta: non-https org URL refused', r.status !== 0 && /https/.test(r.stderr));
} catch (e) {
  check('setup tests completed', false, e.stack);
} finally {
  mock.kill();
  cleanup();
  rmSync(logDir, { recursive: true, force: true });
  const failed = results.filter((x) => !x).length;
  console.log(`\n${results.length - failed}/${results.length} checks passed`);
  process.exitCode = failed ? 1 : 0;
}
