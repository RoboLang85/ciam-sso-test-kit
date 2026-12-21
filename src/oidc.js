// OIDC relying party: authorization code flow + PKCE (S256), state and nonce, RP-initiated logout.
// OWASP A07 (Identification and Authentication Failures): ID token signature, iss, aud, exp, nonce
// and state are validated by openid-client; issuer is pinned to OIDC_ISSUER rather than trusted from discovery.
import { createHash, createPrivateKey, X509Certificate } from 'node:crypto';
import * as client from 'openid-client';
import { config } from './config.js';

const cfg = config.oidc;
let configuration; // openid-client Configuration, built once at startup

const isLocal = (u) => ['localhost', '127.0.0.1', '[::1]'].includes(new URL(u).hostname);

// Discovery is fetched from OIDC_DISCOVERY_URL, then its issuer must equal OIDC_ISSUER.
// Entra external tenants serve metadata from <subdomain>.ciamlogin.com but issue tokens as
// https://<tenant-id>.ciamlogin.com/<tenant-id>/v2.0, so the two URLs are configured separately.
async function loadServerMetadata() {
  const res = await fetch(cfg.discoveryUrl, { headers: { accept: 'application/json' }, redirect: 'error' });
  if (!res.ok) throw new Error(`Discovery failed: HTTP ${res.status} from ${cfg.discoveryUrl}`);
  const meta = await res.json();
  if (meta.issuer !== cfg.issuer) {
    throw new Error(`Issuer mismatch: discovery says "${meta.issuer}", OIDC_ISSUER is "${cfg.issuer}". Fix OIDC_ISSUER after confirming the metadata is genuine.`);
  }
  for (const k of ['authorization_endpoint', 'token_endpoint', 'jwks_uri']) {
    if (!meta[k]) throw new Error(`Discovery document has no ${k}`);
  }
  return meta;
}

function clientAuthentication(meta) {
  switch (cfg.clientAuth) {
    case 'client_secret_basic':
      return client.ClientSecretBasic(cfg.clientSecret);
    case 'client_secret_post':
      return client.ClientSecretPost(cfg.clientSecret);
    case 'none':
      return client.None();
    case 'private_key_jwt': {
      const key = createPrivateKey(cfg.privateKeyPem).toCryptoKey({ name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
      // Entra identifies the key by certificate thumbprint (x5t); Okta by kid. Both expect aud = token endpoint.
      const x5t = cfg.certPem
        ? Buffer.from(createHash('sha1').update(new X509Certificate(cfg.certPem).raw).digest()).toString('base64url')
        : undefined;
      return client.PrivateKeyJwt(
        { key, kid: cfg.keyId },
        {
          [client.modifyAssertion]: (header, payload) => {
            if (x5t) header.x5t = x5t;
            payload.aud = meta.token_endpoint;
          },
        },
      );
    }
    default:
      throw new Error('Unsupported OIDC_CLIENT_AUTH');
  }
}

export async function initOidc() {
  const meta = await loadServerMetadata();
  configuration = new client.Configuration(meta, cfg.clientId, {}, clientAuthentication(meta));
  if (isLocal(cfg.discoveryUrl)) client.allowInsecureRequests(configuration); // local mock IdP only
  return meta;
}

export const serverMetadata = () => configuration.serverMetadata();

// Step 1: build the authorization request and keep the one-time values in the server-side session.
// stepUp adds OIDC_STEPUP_AUTH_PARAMS (Okta acr_values, Entra claims={"access_token":{"acrs":...}}) for V06.
export async function startLogin(session, { forceReauth = false, stepUp = false } = {}) {
  const codeVerifier = client.randomPKCECodeVerifier();
  const params = {
    ...cfg.extraAuthParams,
    ...(stepUp ? cfg.stepUpAuthParams : {}),
    redirect_uri: cfg.redirectUri,
    scope: cfg.scopes,
    code_challenge: await client.calculatePKCECodeChallenge(codeVerifier),
    code_challenge_method: 'S256',
    state: client.randomState(),
    nonce: client.randomNonce(),
  };
  if (forceReauth) {
    params.prompt = 'login';
    params.max_age = '0';
  }
  session.oidcPending = { codeVerifier, state: params.state, nonce: params.nonce, forceReauth, stepUp, startedAt: Date.now() };
  return client.buildAuthorizationUrl(configuration, params).href;
}

// Step 2: redeem the code. The pending values are single-use and expire after 10 minutes.
export async function finishLogin(session, currentUrl) {
  const pending = session.oidcPending;
  delete session.oidcPending;
  if (!pending) throw new Error('No sign-in in progress for this browser session (expired, replayed, or started in another tab).');
  if (Date.now() - pending.startedAt > 10 * 60_000) throw new Error('Sign-in took longer than 10 minutes; start again.');

  const tokens = await client.authorizationCodeGrant(configuration, currentUrl, {
    pkceCodeVerifier: pending.codeVerifier,
    expectedState: pending.state,
    expectedNonce: pending.nonce,
    idTokenExpected: true,
    ...(pending.forceReauth ? { maxAge: 0 } : {}),
  });
  const idClaims = tokens.claims();
  let userinfo = null;
  let userinfoError = null;
  if (configuration.serverMetadata().userinfo_endpoint) {
    try {
      userinfo = await client.fetchUserInfo(configuration, tokens.access_token, idClaims.sub);
    } catch (e) {
      // Entra: an access token issued for a custom API scope cannot call the Graph userinfo endpoint.
      userinfoError = e.message;
    }
  }
  return {
    protocol: 'oidc',
    idToken: tokens.id_token,
    accessToken: tokens.access_token,
    // Kept only in the server-side session (memory store) for the refresh test; never shown, exported or logged.
    refreshToken: tokens.refresh_token || null,
    refreshTokenIssued: Boolean(tokens.refresh_token),
    grantedScope: tokens.scope || null,
    expiresIn: tokens.expires_in ?? null,
    idClaims,
    userinfo,
    userinfoError,
    stepUp: Boolean(pending.stepUp),
  };
}

// Refresh test (W8 token lifetimes, revocation): redeems the stored refresh token once and reports what changed.
// A refresh that fails with invalid_grant after the admin revoked sessions is the expected result of the revocation test.
export async function refresh(user) {
  if (!user?.refreshToken) throw new Error('No refresh token in this session (request offline_access, and allow refresh tokens on the app).');
  const tokens = await client.refreshTokenGrant(configuration, user.refreshToken);
  let idClaims = null;
  try {
    idClaims = tokens.id_token ? tokens.claims() : null; // openid-client validates a returned ID token (iss, aud, sub unchanged)
  } catch {
    idClaims = null;
  }
  return {
    accessToken: tokens.access_token,
    refreshToken: tokens.refresh_token || user.refreshToken, // no new refresh token = the old one stays valid (no rotation)
    rotated: Boolean(tokens.refresh_token && tokens.refresh_token !== user.refreshToken),
    idToken: tokens.id_token || null,
    idClaims,
    grantedScope: tokens.scope || null,
    expiresIn: tokens.expires_in ?? null,
  };
}

export function logoutUrl(idToken) {
  if (!configuration.serverMetadata().end_session_endpoint) return null;
  return client.buildEndSessionUrl(configuration, {
    post_logout_redirect_uri: cfg.postLogoutRedirectUri,
    ...(idToken ? { id_token_hint: idToken } : {}),
  }).href;
}
