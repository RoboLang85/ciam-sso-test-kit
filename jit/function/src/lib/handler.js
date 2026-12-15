// Just-in-time password migration: handler for the Entra External ID OnPasswordSubmit custom authentication
// extension (runbook W13 step 4). Framework-independent: the Azure Function and the local tests call it.
//
// Request (Entra -> this API): Authorization: Bearer <Entra-issued token>; body
//   { type: "microsoft.graph.authenticationEvent.passwordSubmit",
//     data: { "@odata.type": "microsoft.graph.onPasswordSubmitCalloutData", tenantId, encryptedPasswordContext: <JWE>,
//             authenticationContext: { correlationId, user: { id, mail, ... }, ... } } }
//   The JWE (encrypted to the extension app's "Encrypt" certificate) carries username, user-password and nonce.
// Response: { data: { "@odata.type": "microsoft.graph.onPasswordSubmitResponseData",
//                     actions: [ { "@odata.type": "microsoft.graph.passwordSubmit.<Action>" } ], nonce } }
//   MigratePassword | UpdatePassword | Retry | Block (Block carries title + message).
// Source: learn.microsoft.com/entra/external-id/customers/how-to-migrate-passwords-just-in-time
//
// Security: the password is never logged, stored or returned. MigratePassword is returned ONLY on an explicit
// success from the legacy system; every error path returns Retry or Block (fail closed).
import { createPrivateKey, scryptSync, timingSafeEqual } from 'node:crypto';
import { compactDecrypt, createRemoteJWKSet, decodeJwt, jwtVerify } from 'jose';

export const ENTRA_AUTH_EVENTS_APP_ID = '99045fe1-7639-4a75-9d4a-577b6ca3810f'; // azp/appid of Entra's caller
const ACTION = (name, extra = {}) => ({ '@odata.type': `microsoft.graph.passwordSubmit.${name}`, ...extra });

export function loadConfig(env = process.env) {
  const need = (k) => {
    if (!env[k]) throw new Error(`Setting ${k} is required`);
    return env[k];
  };
  const tenantId = need('TENANT_ID');
  const subdomain = need('TENANT_SUBDOMAIN'); // <subdomain>.ciamlogin.com
  const cfg = {
    tenantId,
    issuer: env.TOKEN_ISSUER || `https://${subdomain}.ciamlogin.com/${tenantId}/v2.0`,
    jwksUri: env.JWKS_URI || `https://${subdomain}.ciamlogin.com/${tenantId}/discovery/v2.0/keys`,
    audiences: need('EXTENSION_APP_ID').split(',').map((s) => s.trim()), // the extension app's appId (and identifier URI, if used)
    callerAppId: env.ALLOWED_CALLER_APP_ID || ENTRA_AUTH_EVENTS_APP_ID,
    decryptKey: createPrivateKey(need('DECRYPT_KEY_PEM').replace(/\\n/g, '\n')), // Key Vault reference in Azure
    jweAlgs: (env.JWE_ALLOWED_ALGS || 'RSA-OAEP-256,RSA-OAEP').split(',').map((s) => s.trim()),
    legacyMode: env.LEGACY_MODE || 'okta-authn', // okta-authn | mock-hashes
    legacyAuthnUrl: env.LEGACY_AUTHN_URL, // https://<okta-org>/api/v1/authn
    legacyTimeoutMs: Math.min(Number(env.LEGACY_TIMEOUT_MS) || 1500, 1800), // Entra waits about 2 s
    mockUsers: env.MOCK_LEGACY_USERS ? JSON.parse(env.MOCK_LEGACY_USERS) : {}, // { email: "scrypt$<salt>$<hash>" }
    strictUsername: env.STRICT_USERNAME_MATCH !== 'false',
    minPolicy: env.MIN_PASSWORD_POLICY !== 'off',
    blockTitle: env.BLOCK_TITLE || 'Sign-in unavailable',
    blockMessage: env.BLOCK_MESSAGE || 'We could not complete your sign-in right now. Please try again in a few minutes or contact support.',
  };
  if (cfg.legacyMode === 'okta-authn') {
    const u = new URL(cfg.legacyAuthnUrl || 'missing:');
    if (u.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(u.hostname)) throw new Error('LEGACY_AUTHN_URL must be https');
  } else if (cfg.legacyMode !== 'mock-hashes') throw new Error('LEGACY_MODE must be okta-authn or mock-hashes');
  return cfg;
}

// ---- Legacy credential check: returns 'valid' | 'expired' | 'invalid' | 'locked' | 'error' ----
export function hashForMock(password, salt) {
  return scryptSync(password, Buffer.from(salt, 'base64'), 32, { N: 16384, r: 8, p: 1 }).toString('base64');
}
async function checkLegacy(cfg, username, password) {
  if (cfg.legacyMode === 'mock-hashes') {
    const rec = cfg.mockUsers[username.toLowerCase()];
    if (!rec) return 'invalid';
    const [scheme, salt, hash, status] = rec.split('$');
    if (scheme !== 'scrypt') return 'error';
    const ok = timingSafeEqual(Buffer.from(hashForMock(password, salt), 'base64'), Buffer.from(hash, 'base64'));
    if (!ok) return 'invalid';
    return status === 'expired' ? 'expired' : 'valid';
  }
  // Okta classic Authentication API: a correct password yields SUCCESS, or an MFA/expiry state (password still proven).
  let res;
  try {
    res = await fetch(cfg.legacyAuthnUrl, {
      method: 'POST',
      headers: { accept: 'application/json', 'content-type': 'application/json' },
      body: JSON.stringify({ username, password, options: { warnBeforePasswordExpired: true, multiOptionalFactorEnroll: false } }),
      redirect: 'error',
      signal: AbortSignal.timeout(cfg.legacyTimeoutMs),
    });
  } catch {
    return 'error';
  }
  const body = await res.json().catch(() => ({}));
  if (res.status === 200) {
    if (['SUCCESS', 'MFA_REQUIRED', 'MFA_ENROLL', 'MFA_CHALLENGE', 'PASSWORD_WARN'].includes(body.status)) return 'valid';
    if (body.status === 'PASSWORD_EXPIRED') return 'expired';
    if (body.status === 'LOCKED_OUT') return 'locked';
    return 'error'; // unknown state: do not migrate
  }
  if (res.status === 401) return 'invalid'; // E0000004 Authentication failed
  if (res.status === 403 && /locked/i.test(body.errorSummary || '')) return 'locked';
  return 'error'; // 429, 5xx, anything unexpected
}

// Basic floor so a weak legacy password is not carried over (the user resets instead).
function meetsPolicy(pw) {
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(pw)).length;
  return pw.length >= 8 && pw.length <= 256 && classes >= 3;
}

let jwks;
export function setJwks(fn) {
  jwks = fn; // tests inject a local key set
}

// Returns { status, body, log }: log is a redacted record for the caller to write (never contains the password).
export async function handlePasswordSubmit(cfg, { authorization, body }) {
  const started = Date.now();
  const log = { event: 'jit.passwordSubmit', correlationId: body?.data?.authenticationContext?.correlationId, userId: body?.data?.authenticationContext?.user?.id };
  const done = (status, respBody, outcome, detail) => ({ status, body: respBody, log: { ...log, outcome, detail, ms: Date.now() - started } });

  // 1. Caller authentication: Entra-issued token, right tenant, our app as audience, Entra's event service as caller.
  const token = /^Bearer (.+)$/i.exec(authorization || '')?.[1];
  if (!token) return done(401, { error: 'unauthorized' }, 'rejected', 'no bearer token');
  try {
    jwks ||= createRemoteJWKSet(new URL(cfg.jwksUri));
    const { payload } = await jwtVerify(token, jwks, { issuer: cfg.issuer, audience: cfg.audiences, algorithms: ['RS256'], clockTolerance: 60 });
    const caller = payload.azp || payload.appid;
    if (caller !== cfg.callerAppId) return done(403, { error: 'forbidden' }, 'rejected', `caller ${caller} is not the Entra authentication events app`);
    if (payload.tid && payload.tid !== cfg.tenantId) return done(403, { error: 'forbidden' }, 'rejected', 'wrong tenant');
  } catch (e) {
    return done(401, { error: 'unauthorized' }, 'rejected', `token: ${e.code || e.message}`);
  }

  // 2. Request shape.
  const data = body?.data;
  if (body?.type !== 'microsoft.graph.authenticationEvent.passwordSubmit' || data?.['@odata.type'] !== 'microsoft.graph.onPasswordSubmitCalloutData') return done(400, { error: 'bad request' }, 'rejected', 'not a passwordSubmit event');
  if (data.tenantId !== cfg.tenantId) return done(403, { error: 'forbidden' }, 'rejected', 'event tenant mismatch');

  // 3. Decrypt the password context (JWE to our encryption certificate). Algorithms are allow-listed.
  let claims;
  try {
    const { plaintext, protectedHeader } = await compactDecrypt(data.encryptedPasswordContext, cfg.decryptKey, { keyManagementAlgorithms: cfg.jweAlgs });
    log.jwe = `${protectedHeader.alg}/${protectedHeader.enc}`;
    const text = new TextDecoder().decode(plaintext);
    claims = text.trim().startsWith('{') ? JSON.parse(text) : decodeJwt(text); // JSON claims, or a nested JWT
  } catch (e) {
    return done(400, { error: 'bad request' }, 'rejected', `decrypt: ${e.code || e.message}`);
  }
  const nonce = claims.nonce;
  const username = String(claims.username || '').trim();
  const password = claims['user-password'];
  if (!nonce || typeof password !== 'string') return done(400, { error: 'bad request' }, 'rejected', 'password context incomplete');
  const respond = (action, outcome, detail) => done(200, { data: { '@odata.type': 'microsoft.graph.onPasswordSubmitResponseData', actions: [action], nonce } }, outcome, detail);
  const block = (outcome, detail) => respond(ACTION('Block', { title: cfg.blockTitle, message: cfg.blockMessage }), outcome, detail);

  // 4. The typed sign-in name must be the account Entra is signing in (defense against a confused deputy).
  const user = data.authenticationContext?.user || {};
  const known = [user.mail, user.userPrincipalName].filter(Boolean).map((s) => s.toLowerCase());
  if (!username) return block('blocked', 'no username in password context');
  if (cfg.strictUsername && known.length && !known.includes(username.toLowerCase())) return block('blocked', 'username does not match the user being signed in');

  // 5. Legacy check. Only an explicit success migrates; everything else fails closed.
  const result = await checkLegacy(cfg, username, password);
  switch (result) {
    case 'valid':
      if (cfg.minPolicy && !meetsPolicy(password)) return respond(ACTION('UpdatePassword'), 'update', 'legacy password valid but below the policy floor');
      return respond(ACTION('MigratePassword'), 'migrated');
    case 'expired':
      return respond(ACTION('UpdatePassword'), 'update', 'legacy password expired');
    case 'invalid':
      return respond(ACTION('Retry'), 'retry', 'legacy rejected the password');
    case 'locked':
      return block('blocked', 'legacy account locked');
    default:
      return block('blocked', 'legacy system unavailable or unexpected answer (fail closed)');
  }
}
