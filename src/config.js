// Configuration loader. Every value comes from environment variables (see .env.example).
// Fails fast on missing or unsafe settings so a misconfigured copy never starts.
// OWASP A05 (Security Misconfiguration): insecure combinations are refused, not warned about.
import { readFileSync } from 'node:fs';

const env = process.env;
const errors = [];
const warnings = [];

const bool = (v, d = false) => (v === undefined || v === '' ? d : /^(1|true|yes)$/i.test(v));
const req = (name) => {
  const v = env[name];
  if (!v) errors.push(`${name} is required`);
  return v;
};
const isLocalHost = (u) => ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
const readFile = (name) => {
  const p = env[name];
  if (!p) return undefined;
  try {
    return readFileSync(p, 'utf8');
  } catch {
    errors.push(`${name}: cannot read file ${p}`);
    return undefined;
  }
};

// ---- App and session ----
const baseUrlRaw = req('BASE_URL');
let baseUrl;
try {
  baseUrl = new URL(baseUrlRaw);
} catch {
  errors.push('BASE_URL must be an absolute URL, e.g. http://localhost:3000');
  baseUrl = new URL('http://localhost:3000');
}
if (baseUrl.protocol !== 'https:' && !isLocalHost(baseUrl)) {
  errors.push('BASE_URL must use https unless the host is localhost (tokens and cookies must not cross the network in clear text)');
}
const port = Number(env.PORT || baseUrl.port || (baseUrl.protocol === 'https:' ? 443 : 80));
const sessionSecret = req('SESSION_SECRET');
if (sessionSecret && sessionSecret.length < 32) errors.push('SESSION_SECRET must be at least 32 characters (generate one: new-secret.cmd on Windows, node setup/new-secret.js elsewhere)');

const app = {
  label: env.APP_LABEL || 'SSO Test App',
  baseUrl: baseUrl.origin,
  port,
  https: baseUrl.protocol === 'https:',
  // Two copies on localhost share cookies across ports, so the cookie name includes the port by default.
  cookieName: env.SESSION_COOKIE_NAME || `ssotest_${port}`,
  sessionSecret,
  sessionMaxAgeMs: Number(env.SESSION_MAX_AGE_MIN || 60) * 60_000,
  trustProxy: bool(env.TRUST_PROXY),
  tlsCert: readFile('TLS_CERT_FILE'),
  tlsKey: readFile('TLS_KEY_FILE'),
  showRawTokens: bool(env.SHOW_RAW_TOKENS),
  // Optional copy of the audit log (JSON lines) on disk, e.g. evidence\\entra-app.log; the start-*.cmd launchers set it.
  logFile: env.APP_LOG_FILE || undefined,
};
if (!app.https) warnings.push('BASE_URL is http://localhost: cookies are not marked Secure. Use only on your own machine.');
if (app.showRawTokens) warnings.push('SHOW_RAW_TOKENS=true: raw tokens appear in the page. Synthetic users only.');

// ---- OIDC (enabled when OIDC_DISCOVERY_URL is set) ----
let oidc = null;
if (env.OIDC_DISCOVERY_URL) {
  const auth = env.OIDC_CLIENT_AUTH || (env.OIDC_CLIENT_SECRET ? 'client_secret_basic' : 'private_key_jwt');
  oidc = {
    discoveryUrl: env.OIDC_DISCOVERY_URL,
    issuer: req('OIDC_ISSUER'),
    clientId: req('OIDC_CLIENT_ID'),
    clientAuth: auth,
    clientSecret: env.OIDC_CLIENT_SECRET,
    privateKeyPem: readFile('OIDC_PRIVATE_KEY_FILE'),
    certPem: readFile('OIDC_CERT_FILE'),
    keyId: env.OIDC_KEY_ID,
    scopes: env.OIDC_SCOPES || 'openid profile email offline_access',
    extraAuthParams: {},
    stepUpAuthParams: {},
    stepUpExpect: null,
    redirectUri: new URL(env.OIDC_REDIRECT_PATH || '/oidc/callback', app.baseUrl).href,
    postLogoutRedirectUri: new URL(env.OIDC_POST_LOGOUT_PATH || '/', app.baseUrl).href,
  };
  if (!['client_secret_basic', 'client_secret_post', 'private_key_jwt', 'none'].includes(auth)) {
    errors.push('OIDC_CLIENT_AUTH must be client_secret_basic, client_secret_post, private_key_jwt or none');
  }
  if (auth.startsWith('client_secret') && !oidc.clientSecret) errors.push('OIDC_CLIENT_SECRET is required for ' + auth);
  if (auth === 'none') warnings.push('OIDC_CLIENT_AUTH=none: public client (PKCE only, no client credential), the way a mobile or desktop app signs in. Register it as a public client.');
  if (auth === 'private_key_jwt' && !oidc.privateKeyPem) errors.push('OIDC_PRIVATE_KEY_FILE is required for private_key_jwt');
  if (!oidc.scopes.split(/\s+/).includes('openid')) errors.push('OIDC_SCOPES must include openid');
  // The app sets these itself; letting config override them would weaken state/nonce/PKCE protection.
  const reserved = ['state', 'nonce', 'code_challenge', 'code_challenge_method', 'redirect_uri', 'client_id', 'response_type'];
  const authParams = (name, target) => {
    if (!env[name]) return;
    let extra;
    try {
      extra = JSON.parse(env[name]);
    } catch {
      errors.push(`${name} must be a JSON object`);
      return;
    }
    if (!extra || typeof extra !== 'object' || Array.isArray(extra)) return errors.push(`${name} must be a JSON object`);
    for (const [k, v] of Object.entries(extra)) {
      if (reserved.includes(k)) errors.push(`${name} may not set ${k}`);
      else target[k] = typeof v === 'string' ? v : JSON.stringify(v);
    }
  };
  authParams('OIDC_EXTRA_AUTH_PARAMS', oidc.extraAuthParams);
  // V06 step-up: sent only by the "Step up" button. Okta: {"acr_values":"urn:okta:loa:2fa:any"}.
  // Entra authentication context: {"claims":{"access_token":{"acrs":{"essential":true,"value":"c1"}}}}.
  authParams('OIDC_STEPUP_AUTH_PARAMS', oidc.stepUpAuthParams);
  if (env.OIDC_STEPUP_EXPECT) {
    const m = env.OIDC_STEPUP_EXPECT.match(/^\s*([A-Za-z0-9_.:-]+)\s*=\s*(.+?)\s*$/);
    if (!m) errors.push('OIDC_STEPUP_EXPECT must look like claim=value, e.g. acr=urn:okta:loa:2fa:any or acrs=c1');
    else oidc.stepUpExpect = { claim: m[1], value: m[2] };
    if (!env.OIDC_STEPUP_AUTH_PARAMS) warnings.push('OIDC_STEPUP_EXPECT is set without OIDC_STEPUP_AUTH_PARAMS: the step-up request asks for nothing extra.');
  }
  for (const [name, value] of [['OIDC_DISCOVERY_URL', oidc.discoveryUrl], ['OIDC_ISSUER', oidc.issuer]]) {
    try {
      const u = new URL(value);
      if (u.protocol !== 'https:' && !isLocalHost(u)) errors.push(`${name} must use https`);
    } catch {
      if (value) errors.push(`${name} must be an absolute URL`);
    }
  }
}

// Optional protected-API check: validates the access token the way a resource server would.
let api = null;
if (oidc && env.API_AUDIENCE) {
  api = {
    audience: env.API_AUDIENCE,
    requiredScope: env.API_REQUIRED_SCOPE || '',
    issuer: env.API_ISSUER || oidc.issuer,
    jwksUri: env.API_JWKS_URI || '', // empty = use jwks_uri from discovery
  };
}

// ---- SAML (enabled when SAML_IDP_SSO_URL is set) ----
let saml = null;
if (env.SAML_IDP_SSO_URL) {
  const certs = (env.SAML_IDP_CERT || readFile('SAML_IDP_CERT_FILE') || '')
    .split(',') // comma-separated list allows a rollover pair (old and new certificate)
    .map((c) => c.replace(/-----(BEGIN|END) CERTIFICATE-----/g, '').replace(/\s+/g, ''))
    .filter(Boolean);
  if (!certs.length) errors.push('SAML_IDP_CERT or SAML_IDP_CERT_FILE is required (the IdP signing certificate)');
  saml = {
    spEntityId: env.SAML_SP_ENTITY_ID || new URL('/saml/metadata', app.baseUrl).href,
    acsUrl: new URL('/saml/acs', app.baseUrl).href,
    sloCallbackUrl: new URL('/saml/slo', app.baseUrl).href,
    idpSsoUrl: env.SAML_IDP_SSO_URL,
    idpSloUrl: env.SAML_IDP_SLO_URL || '',
    idpIssuer: req('SAML_IDP_ISSUER'),
    idpCerts: certs,
    nameIdFormat: env.SAML_NAMEID_FORMAT || null, // null = let the IdP choose (avoids format mismatch errors)
    wantResponseSigned: bool(env.SAML_WANT_RESPONSE_SIGNED, false), // assertion signature is always required
    allowIdpInitiated: bool(env.SAML_ALLOW_IDP_INITIATED, false),
    spSigningKey: readFile('SAML_SP_SIGNING_KEY_FILE'),
    spSigningCert: readFile('SAML_SP_SIGNING_CERT_FILE'),
  };
  try {
    const u = new URL(saml.idpSsoUrl);
    if (u.protocol !== 'https:' && !isLocalHost(u)) errors.push('SAML_IDP_SSO_URL must use https');
  } catch {
    errors.push('SAML_IDP_SSO_URL must be an absolute URL');
  }
  if (saml.allowIdpInitiated) warnings.push('SAML_ALLOW_IDP_INITIATED=true: unsolicited responses are accepted (test FED-12 only, then turn off).');
  if (saml.idpSloUrl && !saml.spSigningKey) warnings.push('SAML_IDP_SLO_URL set without an SP signing key: IdPs that require signed LogoutRequests (Okta) will reject logout.');
}

if (!oidc && !saml) errors.push('Configure at least one protocol: OIDC_DISCOVERY_URL and/or SAML_IDP_SSO_URL');

if (errors.length) {
  console.error('Configuration errors:\n - ' + errors.join('\n - '));
  process.exit(1);
}

export const config = { app, oidc, api, saml, warnings };
