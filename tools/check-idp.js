#!/usr/bin/env node
// Pre-flight for one app copy against its tenant, before (or instead of) a failed browser sign-in.
// Usage: check-idp.cmd <env file> [--probe] [--no-network]
//   default       reads the env file, checks values for common copy mistakes, fetches discovery and JWKS (public, read-only)
//   --probe       also sends one authorization request (no sign-in) and one token request with a fake code:
//                 the IdP's error tells whether the client ID, redirect URI and client credential are accepted
//   --no-network  value checks only
// Never prints secrets, tokens or keys. Exit code 1 when any check FAILs.
import { createHash, createPrivateKey, randomBytes, randomUUID, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { SignJWT } from 'jose';

const args = process.argv.slice(2);
const file = args.find((a) => !a.startsWith('--'));
const probe = args.includes('--probe');
const offline = args.includes('--no-network');
if (!file || args.includes('--help')) {
  console.log('Usage: check-idp.cmd <env file> [--probe] [--no-network]');
  console.log('  --probe       one authorization request + one token request with a fake code (no sign-in, no tokens issued)');
  console.log('  --no-network  check the values only');
  process.exit(file ? 0 : 1);
}

let failed = 0;
let warned = 0;
const pass = (m) => console.log(`PASS  ${m}`);
const warn = (m) => (warned++, console.log(`WARN  ${m}`));
const fail = (m) => (failed++, console.log(`FAIL  ${m}`));
const info = (m) => console.log(`      ${m}`);

// ---- Read the env file the way Node's --env-file does (KEY=value, optional quotes, # comments) ----
let buf;
try {
  buf = readFileSync(file);
} catch {
  console.log(`FAIL  ${file}: cannot read the file`);
  process.exit(1);
}
if ((buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff)) {
  console.log(`FAIL  ${file} is saved as UTF-16; save it as UTF-8 in Notepad`);
  process.exit(1);
}
const env = {};
for (const line of buf.toString('utf8').replace(/^\uFEFF/, '').split(/\r?\n/)) {
  const m = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
  if (!m) continue;
  let v = m[2];
  if (/^(['"`]).*\1$/.test(v)) v = v.slice(1, -1);
  else v = v.replace(/\s+#.*$/, '');
  env[m[1]] = v;
}
const readMaybe = (name) => {
  if (!env[name]) return undefined;
  try {
    return readFileSync(env[name], 'utf8');
  } catch {
    fail(`${name}: cannot read ${env[name]} (paths are relative to the kit folder)`);
    return undefined;
  }
};
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const url = (name) => {
  try {
    return new URL(env[name]);
  } catch {
    return null;
  }
};
const isLocal = (u) => ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);

console.log(`check-idp: ${file}${probe ? ' (with probe)' : ''}${offline ? ' (no network)' : ''}`);
const base = url('BASE_URL');
if (!base) fail('BASE_URL is missing or not an absolute URL');
else pass(`BASE_URL ${base.origin}`);

// ---- OIDC values ----
if (env.OIDC_DISCOVERY_URL) {
  const disc = url('OIDC_DISCOVERY_URL');
  const iss = url('OIDC_ISSUER');
  const auth = env.OIDC_CLIENT_AUTH || (env.OIDC_CLIENT_SECRET ? 'client_secret_basic' : 'private_key_jwt');
  if (!disc) fail('OIDC_DISCOVERY_URL is not an absolute URL');
  if (!iss) fail('OIDC_ISSUER is missing or not an absolute URL');
  if (!env.OIDC_CLIENT_ID) fail('OIDC_CLIENT_ID is missing');
  const entra = disc && /\.ciamlogin\.com$/i.test(disc.hostname);
  const okta = disc && /\.(okta|oktapreview|okta-emea)\.com$/i.test(disc.hostname);

  // Mistakes seen when values are copied by hand from the portals
  if (disc?.hostname === 'login.microsoftonline.com') fail('OIDC_DISCOVERY_URL uses login.microsoftonline.com (workforce endpoint). An external tenant uses https://<subdomain>.ciamlogin.com/<tenant-id>/v2.0/.well-known/openid-configuration');
  if (disc && /b2clogin\.com$/i.test(disc.hostname)) fail('OIDC_DISCOVERY_URL is an Azure AD B2C host (b2clogin.com), not Entra External ID (ciamlogin.com)');
  if (disc && /-admin\./i.test(disc.hostname)) fail(`OIDC_DISCOVERY_URL host ${disc.hostname} is the Okta Admin Console. Remove "-admin" (https://<org>.okta.com)`);
  if (entra && iss) {
    const [label] = iss.hostname.split('.');
    if (!GUID.test(label)) fail(`OIDC_ISSUER host must be the tenant ID for Entra (https://<tenant-id>.ciamlogin.com/<tenant-id>/v2.0), not "${label}"`);
    if (!/\/v2\.0\/?$/.test(iss.pathname)) fail('OIDC_ISSUER for Entra must end in /v2.0');
  }
  if (entra && env.OIDC_CLIENT_ID && !GUID.test(env.OIDC_CLIENT_ID)) fail('OIDC_CLIENT_ID for Entra is a GUID: App registration > Overview > Application (client) ID');
  if (auth.startsWith('client_secret')) {
    if (!env.OIDC_CLIENT_SECRET) fail(`OIDC_CLIENT_SECRET is required for ${auth}`);
    else if (GUID.test(env.OIDC_CLIENT_SECRET)) fail('OIDC_CLIENT_SECRET looks like a GUID: that is the Secret ID. Copy the secret Value (shown once when created; make a new one if lost)');
    else if (env.OIDC_CLIENT_SECRET.trim() !== env.OIDC_CLIENT_SECRET || env.OIDC_CLIENT_SECRET.length < 16) warn('OIDC_CLIENT_SECRET is unusually short or has spaces; check the paste');
    else pass(`OIDC_CLIENT_SECRET set (${auth}; value not shown)`);
  }
  let privateKey;
  if (auth === 'private_key_jwt') {
    const pem = readMaybe('OIDC_PRIVATE_KEY_FILE');
    if (!env.OIDC_PRIVATE_KEY_FILE) fail('OIDC_PRIVATE_KEY_FILE is required for private_key_jwt');
    if (pem) {
      try {
        privateKey = createPrivateKey(pem);
        pass('OIDC_PRIVATE_KEY_FILE readable (key not shown)');
      } catch {
        fail('OIDC_PRIVATE_KEY_FILE is not a PEM private key');
      }
    }
    if (entra && !env.OIDC_CERT_FILE) fail('Entra private_key_jwt needs OIDC_CERT_FILE (the thumbprint goes in the x5t header)');
    if (okta && !env.OIDC_KEY_ID) fail('Okta private_key_jwt needs OIDC_KEY_ID (the kid of the public key added to the app)');
  }
  if (auth === 'none') warn('OIDC_CLIENT_AUTH=none: public client. Entra: Authentication > "Allow public client flows" = Yes with a Mobile and desktop redirect URI. Okta: Native app, PKCE, no secret');
  const certPem = readMaybe('OIDC_CERT_FILE');
  const redirectUri = base ? new URL(env.OIDC_REDIRECT_PATH || '/oidc/callback', base.origin).href : null;
  if (redirectUri) info(`register redirect URI ${redirectUri} and post-logout URI ${new URL(env.OIDC_POST_LOGOUT_PATH || '/', base.origin).href}`);
  const scopes = env.OIDC_SCOPES || 'openid profile email offline_access';
  for (const name of ['OIDC_EXTRA_AUTH_PARAMS', 'OIDC_STEPUP_AUTH_PARAMS']) {
    if (!env[name]) continue;
    try {
      const v = JSON.parse(env[name]);
      if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error();
      pass(`${name} is a JSON object (${Object.keys(v).join(', ')})`);
    } catch {
      fail(`${name} must be a JSON object, e.g. {"acr_values":"urn:okta:loa:2fa:any"}`);
    }
  }

  // ---- Discovery and JWKS ----
  let meta;
  if (!offline && disc && iss) {
    try {
      const res = await fetch(disc.href, { headers: { accept: 'application/json' }, redirect: 'error', signal: AbortSignal.timeout(10_000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      meta = await res.json();
      pass(`discovery reachable (${disc.host})`);
    } catch (e) {
      fail(`discovery not reachable: ${e.cause?.code || e.message}. Check the URL, then proxy settings (HTTPS_PROXY, NODE_OPTIONS=--use-system-ca --use-env-proxy)`);
    }
    if (meta) {
      if (meta.issuer === env.OIDC_ISSUER) pass(`issuer matches OIDC_ISSUER (${meta.issuer})`);
      else fail(`issuer mismatch: discovery says "${meta.issuer}", OIDC_ISSUER is "${env.OIDC_ISSUER}". Copy the discovery value after confirming the URL is the right tenant`);
      for (const k of ['authorization_endpoint', 'token_endpoint', 'jwks_uri']) if (!meta[k]) fail(`discovery has no ${k}`);
      const listed = (k, v) => !Array.isArray(meta[k]) || meta[k].includes(v);
      if (!listed('code_challenge_methods_supported', 'S256')) fail('IdP does not list PKCE S256');
      if (!listed('token_endpoint_auth_methods_supported', auth)) fail(`IdP does not list ${auth} in token_endpoint_auth_methods_supported (${meta.token_endpoint_auth_methods_supported.join(', ')})`);
      else pass(`client authentication ${auth} supported by the IdP`);
      if (!meta.end_session_endpoint) warn('no end_session_endpoint: "Sign out (app + IdP)" signs out of the app only');
      if (Array.isArray(meta.scopes_supported)) {
        const missing = scopes.split(/\s+/).filter((s) => s && !s.includes('/') && !s.startsWith('api://') && !meta.scopes_supported.includes(s));
        if (missing.length) warn(`scopes not listed by the IdP: ${missing.join(', ')} (custom scopes must exist on the authorization server)`);
      }
      try {
        const jwks = await (await fetch(meta.jwks_uri, { signal: AbortSignal.timeout(10_000) })).json();
        if (Array.isArray(jwks.keys) && jwks.keys.length) pass(`JWKS has ${jwks.keys.length} signing key(s)`);
        else fail('JWKS has no keys');
      } catch (e) {
        fail(`JWKS not reachable: ${e.message}`);
      }
    }
  }

  // ---- Probe: authorization request (no sign-in) and token request with a fake code ----
  if (probe && meta && redirectUri && env.OIDC_CLIENT_ID) {
    const verifier = randomBytes(32).toString('base64url');
    const az = new URL(meta.authorization_endpoint);
    Object.entries({
      client_id: env.OIDC_CLIENT_ID,
      response_type: 'code',
      redirect_uri: redirectUri,
      scope: scopes,
      state: 'check-idp-probe',
      nonce: randomUUID(),
      code_challenge: createHash('sha256').update(verifier).digest('base64url'),
      code_challenge_method: 'S256',
    }).forEach(([k, v]) => az.searchParams.set(k, v));
    try {
      const res = await fetch(az, { redirect: 'manual', signal: AbortSignal.timeout(15_000) });
      const loc = res.headers.get('location') || '';
      const body = res.status >= 300 && res.status < 400 ? '' : await res.text();
      const aad = (loc + ' ' + body).match(/AADSTS\d+/)?.[0];
      const err = loc.startsWith(redirectUri) ? new URL(loc).searchParams.get('error') : null;
      const AAD = {
        AADSTS50011: 'redirect URI not registered on the app (add it exactly under Authentication > Web)',
        AADSTS700016: 'application not found in this tenant (wrong client ID or wrong tenant)',
        AADSTS650053: 'a requested scope does not exist on the resource',
        AADSTS90014: 'a required parameter is missing',
        AADSTS500113: 'no reply address registered for the app',
      };
      if (aad) fail(`authorization request rejected: ${aad}${AAD[aad] ? `, ${AAD[aad]}` : ''}`);
      else if (err) fail(`authorization request returned error=${err}: ${new URL(loc).searchParams.get('error_description') || ''}`.trim());
      else if (res.status >= 400 || /redirect_uri/i.test(body)) {
        const text = body.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
        fail(`authorization request rejected (HTTP ${res.status}): ${text.match(/[^.]*(redirect_uri|client|invalid|not (allowed|whitelisted|found))[^.]*\./i)?.[0]?.trim() || text.slice(0, 160)}`);
      } else pass(`authorization request accepted: client ID and redirect URI known to the IdP (HTTP ${res.status}, sign-in page next)`);
    } catch (e) {
      fail(`authorization endpoint not reachable: ${e.message}`);
    }

    const form = new URLSearchParams({ grant_type: 'authorization_code', code: 'check-idp-probe-not-a-real-code', redirect_uri: redirectUri, code_verifier: verifier });
    const headers = { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' };
    if (auth === 'client_secret_basic') headers.authorization = 'Basic ' + Buffer.from(`${encodeURIComponent(env.OIDC_CLIENT_ID)}:${encodeURIComponent(env.OIDC_CLIENT_SECRET || '')}`).toString('base64');
    else form.set('client_id', env.OIDC_CLIENT_ID);
    if (auth === 'client_secret_post') form.set('client_secret', env.OIDC_CLIENT_SECRET || '');
    if (auth === 'private_key_jwt' && privateKey) {
      const header = { alg: 'RS256', typ: 'JWT', ...(env.OIDC_KEY_ID ? { kid: env.OIDC_KEY_ID } : {}) };
      if (certPem) header.x5t = createHash('sha1').update(new X509Certificate(certPem).raw).digest('base64url');
      const assertion = await new SignJWT({})
        .setProtectedHeader(header)
        .setIssuer(env.OIDC_CLIENT_ID)
        .setSubject(env.OIDC_CLIENT_ID)
        .setAudience(meta.token_endpoint)
        .setJti(randomUUID())
        .setIssuedAt()
        .setExpirationTime('2m')
        .sign(privateKey);
      form.set('client_assertion_type', 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer');
      form.set('client_assertion', assertion);
    }
    try {
      const res = await fetch(meta.token_endpoint, { method: 'POST', headers, body: form, signal: AbortSignal.timeout(15_000) });
      let j = {};
      try {
        j = await res.json();
      } catch {
        /* non-JSON error page */
      }
      const desc = String(j.error_description || '').split(/\r?\n/)[0].slice(0, 200);
      const aad = desc.match(/AADSTS\d+/)?.[0];
      if (j.error === 'invalid_grant') pass(`client credential accepted (${auth}): the IdP rejected only the fake code${aad ? ` (${aad})` : ''}`);
      else if (j.error === 'invalid_client' || res.status === 401) {
        const hint = { AADSTS7000215: 'wrong secret: the Secret ID was copied instead of the Value, or the secret expired', AADSTS7000222: 'the client secret has expired', AADSTS700027: 'client assertion rejected: certificate not uploaded to the app, or x5t/kid mismatch', AADSTS7000218: 'the app expects a client credential: set OIDC_CLIENT_AUTH, or allow public client flows for a public client' }[aad];
        fail(`client credential rejected (${auth}): ${j.error || `HTTP ${res.status}`}${hint ? `, ${hint}` : desc ? `: ${desc}` : ''}`);
      } else if (j.error === 'unauthorized_client') fail(`client not allowed to use the authorization code grant: ${desc}`);
      else if (aad === 'AADSTS7000218') fail('token request needs a client credential: the app is not a public client. Set a secret or certificate, or allow public client flows');
      else warn(`token endpoint answered ${res.status} ${j.error || ''} ${desc}`.trim());
    } catch (e) {
      fail(`token endpoint not reachable: ${e.message}`);
    }
  } else if (probe && !meta) {
    fail('probe skipped: discovery did not load');
  }
}

// ---- SAML values ----
if (env.SAML_IDP_SSO_URL) {
  const sso = url('SAML_IDP_SSO_URL');
  if (!sso) fail('SAML_IDP_SSO_URL is not an absolute URL');
  else if (sso.protocol !== 'https:' && !isLocal(sso)) fail('SAML_IDP_SSO_URL must use https');
  else pass(`SAML_IDP_SSO_URL ${sso.origin}${sso.pathname}`);
  if (!env.SAML_IDP_ISSUER) fail('SAML_IDP_ISSUER is missing (Entra: Microsoft Entra Identifier; Okta: Issuer)');
  const raw = env.SAML_IDP_CERT || readMaybe('SAML_IDP_CERT_FILE') || '';
  const certs = raw.split(',').map((c) => c.replace(/-----(BEGIN|END) CERTIFICATE-----/g, '').replace(/\s+/g, '')).filter(Boolean);
  if (!certs.length) fail('no IdP signing certificate (SAML_IDP_CERT or SAML_IDP_CERT_FILE)');
  for (const b64 of certs) {
    try {
      const c = new X509Certificate(Buffer.from(b64, 'base64'));
      const days = Math.floor((Date.parse(c.validTo) - Date.now()) / 864e5);
      const name = c.subject.replace(/\n/g, ', ');
      if (days < 0) fail(`IdP certificate "${name}" expired ${-days} day(s) ago`);
      else if (days < 30) warn(`IdP certificate "${name}" expires in ${days} day(s): plan the rollover`);
      else pass(`IdP certificate "${name}" valid for ${days} more days`);
    } catch {
      fail('SAML IdP certificate is not valid base64 DER/PEM (copy the Certificate (Base64) download)');
    }
  }
  if (base) info(`register SP entity ID ${env.SAML_SP_ENTITY_ID || new URL('/saml/metadata', base.origin).href} and ACS ${new URL('/saml/acs', base.origin).href}`);
}
if (!env.OIDC_DISCOVERY_URL && !env.SAML_IDP_SSO_URL) fail('neither OIDC_DISCOVERY_URL nor SAML_IDP_SSO_URL is set');

console.log(failed ? `\n${failed} FAIL, ${warned} WARN. Fix the FAIL lines, then run again.` : `\nNo failures${warned ? ` (${warned} WARN)` : ''}.${probe ? '' : ' Add --probe to test the client ID, redirect URI and credential.'}`);
process.exit(failed ? 1 : 0);
