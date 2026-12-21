// Self-contained smoke test: starts both mock IdPs and three app copies, drives the flows like a browser,
// and checks positive and negative cases. Run: npm run test:e2e (test keys are created automatically). DEV ONLY.
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { genDevKeys } from './gen-dev-keys.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const keys = `${root}devtools/.keys`;
if (!existsSync(`${keys}/localhost.crt`)) genDevKeys();
const procs = [];
const results = [];
const check = (name, ok, detail = '') => {
  results.push({ name, ok });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || !detail ? '' : `  -> ${detail}`}`);
};

function start(name, script, env) {
  const p = spawn(process.execPath, [script], { cwd: root, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  p.logs = [];
  p.stdout.on('data', (d) => p.logs.push(String(d)));
  p.stderr.on('data', (d) => p.logs.push(String(d)));
  procs.push(p);
  return p;
}
async function waitFor(url) {
  for (let i = 0; i < 60; i++) {
    try {
      await fetch(url);
      return;
    } catch {
      await sleep(250);
    }
  }
  throw new Error('timeout waiting for ' + url);
}

// Minimal browser: cookie jar keyed by hostname (browsers share cookies across ports), manual redirects.
class Browser {
  jar = new Map();
  cookieHeader(url) {
    const host = new URL(url).hostname;
    return [...(this.jar.get(host) || new Map())].map(([k, v]) => `${k}=${v}`).join('; ');
  }
  store(url, res) {
    const host = new URL(url).hostname;
    const m = this.jar.get(host) || new Map();
    for (const c of res.headers.getSetCookie()) {
      const [pair, ...attrs] = c.split(';');
      const i = pair.indexOf('=');
      const k = pair.slice(0, i).trim();
      const v = pair.slice(i + 1).trim();
      const expired = attrs.some((a) => /expires=thu, 01 jan 1970/i.test(a) || /max-age=0/i.test(a.trim()));
      if (expired || v === '') m.delete(k);
      else m.set(k, v);
    }
    this.jar.set(host, m);
  }
  async go(url, opts = {}, maxHops = 20) {
    let method = opts.method || 'GET';
    let body = opts.body;
    for (let hop = 0; hop < maxHops; hop++) {
      const headers = { cookie: this.cookieHeader(url) };
      if (body) headers['content-type'] = 'application/x-www-form-urlencoded';
      const res = await fetch(url, { method, body, headers, redirect: 'manual' });
      this.store(url, res);
      if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
        url = new URL(res.headers.get('location'), url).href;
        if (res.status !== 307 && res.status !== 308) {
          method = 'GET';
          body = undefined;
        }
        continue;
      }
      return { url, status: res.status, text: await res.text() };
    }
    throw new Error('too many redirects');
  }
  // Submit the first form on a page, optionally overriding fields.
  async submit(page, overrides = {}) {
    const form = page.text.match(/<form[^>]*action="([^"]*)"[^>]*>([\s\S]*?)<\/form>/i);
    if (!form) throw new Error('no form on ' + page.url + ': ' + page.text.slice(0, 200));
    const fields = new URLSearchParams();
    for (const tag of form[2].match(/<input[^>]*>/gi) || []) {
      const name = tag.match(/\bname="([^"]+)"/i)?.[1];
      if (name) fields.set(name, decode(tag.match(/\bvalue="([^"]*)"/i)?.[1] || ''));
    }
    for (const [k, v] of Object.entries(overrides)) fields.set(k, v);
    return this.go(new URL(decode(form[1]), page.url).href, { method: 'POST', body: fields.toString() });
  }
}
const decode = (s) => s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
const csrfOf = (page) => decode(page.text.match(/name="csrf" value="([^"]+)"/)?.[1] || '');

const logDir = mkdtempSync(join(tmpdir(), 'sso-e2e-'));
const appLogFile = join(logDir, 'evidence', 'oidc-app.log'); // folder does not exist yet: the app creates it
const common = { SESSION_SECRET: 'e2e-session-secret-not-for-real-use-0123456789abcdef', APP_LABEL: 'e2e' };
const oidcEnv = {
  ...common,
  BASE_URL: 'http://localhost:3000',
  // Discovery fetched from 127.0.0.1 while the issuer is localhost: same split as Entra's ciamlogin.com hosts.
  OIDC_DISCOVERY_URL: 'http://127.0.0.1:4000/.well-known/openid-configuration',
  OIDC_ISSUER: 'http://localhost:4000',
  OIDC_CLIENT_ID: 'sso-test-secret',
  OIDC_CLIENT_SECRET: 'mock-secret-not-for-real-use-0123456789',
  OIDC_SCOPES: 'openid profile email offline_access app.read',
  API_AUDIENCE: 'api://sso-test-api',
  API_REQUIRED_SCOPE: 'app.read',
  // V06: the mock IdP issues no acr, so this expectation must be reported as FAILED (fail-closed reporting).
  OIDC_STEPUP_AUTH_PARAMS: '{"acr_values":"urn:mock:loa:2fa"}',
  OIDC_STEPUP_EXPECT: 'acr=urn:mock:loa:2fa',
};

try {
  start('mock-oidc', 'devtools/mock-oidc-idp.js', {});
  start('mock-saml', 'devtools/mock-saml-idp.js', {});
  await waitFor('http://localhost:4000/.well-known/openid-configuration');
  await waitFor('http://localhost:4100/');
  const appOidc = start('app-oidc', 'src/server.js', { ...oidcEnv, APP_LOG_FILE: appLogFile });
  const appSaml = start('app-saml', 'src/server.js', {
    ...common,
    BASE_URL: 'http://localhost:3001',
    SAML_IDP_SSO_URL: 'http://localhost:4100/sso',
    SAML_IDP_ISSUER: 'http://localhost:4100/metadata',
    SAML_IDP_CERT_FILE: `${keys}/mock-saml-idp.crt`,
  });
  await waitFor('http://localhost:3000/healthz');
  await waitFor('http://localhost:3001/healthz');

  // ---- OIDC, client secret ----
  const b = new Browser();
  let page = await b.go('http://localhost:3000/oidc/login');
  check('OIDC: redirected to the IdP login form', /interaction/.test(page.url), page.url);
  page = await b.submit(page, { login: 'pat.test01', password: 'anything' });
  if (/interaction/.test(page.url) && /<form/.test(page.text)) page = await b.submit(page); // consent, if shown
  check('OIDC: signed in after code exchange', page.text.includes('Signed in with OIDC'), page.text.slice(0, 300));
  check('OIDC: custom claim visible (clientOrgId)', page.text.includes('ACME-001'));
  check('OIDC: PKCE + state + nonce used (no error page)', !page.text.includes('Sign-in error'));
  const exp = await b.go('http://localhost:3000/export/id_token.json');
  check('OIDC: ID token claims export is JSON with sub', exp.status === 200 && JSON.parse(exp.text).sub === 'pat.test01', exp.text.slice(0, 200));
  // ---- Refresh test (W8 lifetimes, rotation) ----
  page = await b.go('http://localhost:3000/');
  check('OIDC: token lifetimes shown (access and ID token)', /access_token_lifetime_s<\/th><td>3600/.test(page.text) && /id_token_lifetime_s<\/th><td>3600/.test(page.text), page.text.match(/access_token_lifetime_s[^\n]{0,60}/)?.[0]);
  const noCsrfRefresh = await b.go('http://localhost:3000/oidc/refresh', { method: 'POST', body: 'csrf=wrong' });
  check('Refresh without CSRF token is refused (403)', noCsrfRefresh.status === 403);
  let ref = await b.go('http://localhost:3000/oidc/refresh', { method: 'POST', body: new URLSearchParams({ csrf: csrfOf(page) }).toString() });
  check('OIDC: refresh_token grant succeeds and reports rotation', /Refresh succeeded: new access token valid 3600 s; refresh token rotated/.test(ref.text), ref.text.match(/flash [a-z]+">([^<]*)/)?.[1]);
  ref = await b.go('http://localhost:3000/oidc/refresh', { method: 'POST', body: new URLSearchParams({ csrf: csrfOf(ref) }).toString() });
  check('OIDC: second refresh uses the rotated token; history recorded', ref.text.includes('Refresh succeeded') && (ref.text.match(/<td class="ok">OK<\/td>/g) || []).length === 2, ref.text.match(/flash [a-z]+">([^<]*)/)?.[1]);
  page = await b.go('http://localhost:3000/');
  const apiPage = await b.go('http://localhost:3000/api/check', { method: 'POST', body: new URLSearchParams({ csrf: csrfOf(page) }).toString() });
  check('API: access token validated (signature, iss, aud, scope)', apiPage.text.includes('API check passed'), apiPage.text.match(/API check[^<]*/)?.[0]);
  const noCsrf = await b.go('http://localhost:3000/logout', { method: 'POST', body: 'csrf=wrong' });
  check('Logout without CSRF token is refused (403)', noCsrf.status === 403);
  page = await b.go('http://localhost:3000/');
  let out = await b.go('http://localhost:3000/logout', { method: 'POST', body: new URLSearchParams({ csrf: csrfOf(page) }).toString() });
  check('OIDC: logout sent to IdP end_session endpoint', /(localhost|127\.0\.0\.1):4000\/session\/end/.test(out.url), out.url.split('?')[0]);
  if (/<form/.test(out.text)) out = await b.submit(out, { logout: 'yes' });
  page = await b.go('http://localhost:3000/');
  check('OIDC: back on the app signed out', page.text.includes('Sign in with OIDC'));

  // ---- V06 step-up: parameters sent, expectation checked ----
  const st = new Browser();
  const stepLoc = (await fetch('http://localhost:3000/oidc/login?stepup=1', { redirect: 'manual' })).headers.get('location') || '';
  check('Step-up: OIDC_STEPUP_AUTH_PARAMS sent on the authorization request', new URL(stepLoc).searchParams.get('acr_values') === 'urn:mock:loa:2fa', stepLoc.slice(0, 200));
  const plainLoc = (await fetch('http://localhost:3000/oidc/login', { redirect: 'manual' })).headers.get('location') || '';
  check('Step-up: parameters not sent on a normal sign-in', !new URL(plainLoc).searchParams.has('acr_values'));
  page = await st.go('http://localhost:3000/oidc/login?stepup=1');
  page = await st.submit(page, { login: 'pat.test03', password: 'anything' });
  if (/interaction/.test(page.url) && /<form/.test(page.text)) page = await st.submit(page);
  check('Step-up: missing acr reported as FAILED, not passed', page.text.includes('Step-up FAILED: expected acr = urn:mock:loa:2fa') && page.text.includes('Signed in with OIDC'), page.text.match(/flash [a-z]+">([^<]*)/)?.[1]);

  // ---- OIDC negative: forged state ----
  const b2 = new Browser();
  await b2.go('http://localhost:3000/oidc/login');
  const forged = await b2.go('http://localhost:3000/oidc/callback?code=abc&state=forged&iss=http%3A%2F%2Flocalhost%3A4000');
  check('OIDC: forged state is rejected', forged.status === 400 && forged.text.includes('Sign-in error'), forged.text.match(/flash bad">([^<]*)/)?.[1]);
  const noPending = await new Browser().go('http://localhost:3000/oidc/callback?code=abc&state=x');
  check('OIDC: callback without a pending sign-in is rejected', noPending.status === 400);

  // ---- SAML ----
  const s = new Browser();
  let sp = await s.go('http://localhost:3001/saml/login');
  check('SAML: IdP returned an auto-post form', /SAMLResponse/.test(sp.text), sp.text.slice(0, 200));
  const samlResponse = decode(sp.text.match(/name="SAMLResponse" value="([^"]+)"/)[1]);
  const relay = decode(sp.text.match(/name="RelayState" value="([^"]*)"/)[1]);
  let acs = await s.submit(sp);
  check('SAML: signed in after assertion validation', acs.text.includes('Signed in with SAML'), acs.text.match(/flash bad">([^<]*)/)?.[1]);
  check('SAML: attributes visible (clientOrgId, email)', acs.text.includes('ACME-001') && acs.text.includes('pat.test01@example.net'));
  const replay = await new Browser().go('http://localhost:3001/saml/acs', { method: 'POST', body: new URLSearchParams({ SAMLResponse: samlResponse, RelayState: relay }).toString() });
  check('SAML: replayed response is rejected (InResponseTo single-use)', replay.status === 400, replay.text.match(/flash bad">([^<]*)/)?.[1]);
  const t = new Browser();
  // Ask the mock IdP to alter an attribute after signing (tamper=1) for a fresh request.
  const loginRedirect = await fetch('http://localhost:3001/saml/login', { redirect: 'manual' });
  const idpUrl = new URL(loginRedirect.headers.get('location'));
  idpUrl.searchParams.set('tamper', '1');
  const tamperPage = await t.go(idpUrl.href);
  const tamperRes = await t.submit(tamperPage);
  check('SAML: tampered assertion is rejected (signature)', tamperRes.status === 400 && /signature/i.test(tamperRes.text), tamperRes.text.match(/flash bad">([^<]*)/)?.[1]);
  const meta = await s.go('http://localhost:3001/saml/metadata');
  check('SAML: SP metadata served with ACS URL', meta.text.includes('http://localhost:3001/saml/acs'));

  // ---- Headers ----
  const h = await fetch('http://localhost:3000/', { redirect: 'manual' });
  const csp = h.headers.get('content-security-policy') || '';
  check('Headers: CSP default-src none, frame-ancestors none', csp.includes("default-src 'none'") && csp.includes("frame-ancestors 'none'"), csp);
  check('Headers: no-store, nosniff, no-referrer', h.headers.get('cache-control') === 'no-store' && h.headers.get('x-content-type-options') === 'nosniff' && h.headers.get('referrer-policy') === 'no-referrer');
  check('Cookies: two copies on one host use different cookie names', [...(b.jar.get('localhost') || new Map()).keys()].every((k) => k !== 'ssotest_3001'));

  // ---- OIDC, private_key_jwt (restart the 3000 copy with the second client) ----
  appOidc.kill();
  await sleep(500);
  start('app-pkjwt', 'src/server.js', {
    ...oidcEnv,
    OIDC_CLIENT_ID: 'sso-test-pkjwt',
    OIDC_CLIENT_SECRET: '',
    OIDC_CLIENT_AUTH: 'private_key_jwt',
    OIDC_PRIVATE_KEY_FILE: `${keys}/client-assertion.key`,
    OIDC_CERT_FILE: `${keys}/client-assertion.crt`,
    OIDC_KEY_ID: 'mock-client-key',
    OIDC_STEPUP_EXPECT: 'clientOrgId=ACME-001', // expectation the mock can meet: proves the PASS path
  });
  await sleep(300);
  await waitFor('http://localhost:3000/healthz');
  const k = new Browser();
  page = await k.go('http://localhost:3000/oidc/login');
  page = await k.submit(page, { login: 'pat.test02', password: 'anything' });
  if (/interaction/.test(page.url) && /<form/.test(page.text)) page = await k.submit(page);
  check('OIDC private_key_jwt: signed in (client assertion accepted)', page.text.includes('Signed in with OIDC'), page.text.match(/flash bad">([^<]*)/)?.[1]);
  page = await k.go('http://localhost:3000/oidc/login?stepup=1');
  if (/interaction/.test(page.url) && /<form/.test(page.text)) page = await k.submit(page, { login: 'pat.test02', password: 'anything' });
  if (/interaction/.test(page.url) && /<form/.test(page.text)) page = await k.submit(page);
  check('Step-up: expectation met is reported as PASSED', page.text.includes('Step-up PASSED: expected clientOrgId = ACME-001'), page.text.match(/flash [a-z]+">([^<]*)/)?.[1]);

  // ---- OIDC public client (OIDC_CLIENT_AUTH=none: mobile/desktop app emulation) ----
  procs.at(-1).kill();
  await sleep(500);
  start('app-public', 'src/server.js', { ...oidcEnv, OIDC_CLIENT_ID: 'sso-test-public', OIDC_CLIENT_SECRET: '', OIDC_CLIENT_AUTH: 'none' });
  await sleep(300);
  await waitFor('http://localhost:3000/healthz');
  const pub = new Browser();
  page = await pub.go('http://localhost:3000/oidc/login');
  page = await pub.submit(page, { login: 'pat.test04', password: 'anything' });
  if (/interaction/.test(page.url) && /<form/.test(page.text)) page = await pub.submit(page);
  check('OIDC public client: signed in with PKCE only (no client credential)', page.text.includes('Signed in with OIDC') && page.text.includes('<code>none</code>'), page.text.match(/flash bad">([^<]*)/)?.[1]);

  // ---- Logs never contain tokens ----
  const allLogs = procs.slice(2).map((p) => p.logs.join('')).join('');
  check('Logs: no JWTs or SAML responses written', !/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\./.test(allLogs) && !allLogs.includes('SAMLResponse'));
  const fileLog = existsSync(appLogFile) ? readFileSync(appLogFile, 'utf8') : '';
  check('Logs: APP_LOG_FILE gets the audit events as JSON lines, without tokens', /"event":"oidc\.login\.success"/.test(fileLog) && fileLog.trim().split('\n').every((l) => JSON.parse(l).ts) && !/eyJ[A-Za-z0-9_-]{10,}\./.test(fileLog), appLogFile);
  void appSaml;
} catch (e) {
  check('e2e run completed', false, e.stack);
  for (const p of procs) console.error(p.logs.join('').slice(-2000));
} finally {
  for (const p of procs) p.kill();
  rmSync(logDir, { recursive: true, force: true });
  const failed = results.filter((r) => !r.ok).length;
  console.log(`\n${results.length - failed}/${results.length} checks passed`);
  process.exitCode = failed ? 1 : 0;
}
