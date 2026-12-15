// Protected-API check: validates the session's access token exactly as a resource server should
// (signature via JWKS, iss, aud, exp/nbf, required scope or role). Shows what each tenant puts in
// access tokens (aud format, scp vs roles, extn.* claims) without building a separate API.
// OWASP A01 (Broken Access Control): authorization is decided on validated claims only.
import { createRemoteJWKSet, jwtVerify, decodeProtectedHeader, decodeJwt } from 'jose';
import { config } from './config.js';

let jwks;

export function initApi(serverMetadata) {
  if (!config.api) return;
  jwks = createRemoteJWKSet(new URL(config.api.jwksUri || serverMetadata.jwks_uri), { timeoutDuration: 5000 });
}

export async function checkAccessToken(accessToken) {
  const api = config.api;
  const result = { configured: Boolean(api), passed: false, checks: [], claims: null, error: null };
  if (!api) return result;
  if (!accessToken) {
    result.error = 'No access token in this session (SAML sign-in, or the IdP returned none).';
    return result;
  }
  try {
    const header = decodeProtectedHeader(accessToken);
    if (header.nonce) {
      // Microsoft Graph access tokens carry a nonce header and are not meant to be validated by third parties.
      throw new Error('This is a Microsoft Graph access token (nonce header). Request a scope on your own API (API_REQUIRED_SCOPE) to test API validation.');
    }
    const { payload } = await jwtVerify(accessToken, jwks, {
      issuer: api.issuer,
      audience: api.audience,
      algorithms: ['RS256', 'RS384', 'RS512', 'PS256', 'ES256'],
      clockTolerance: 60,
    });
    result.claims = payload;
    result.checks.push(['Signature (JWKS)', true], ['Issuer = ' + api.issuer, true], ['Audience = ' + api.audience, true], ['Not expired', true]);
    if (api.requiredScope) {
      // Entra: scp is a space-separated string; roles is an array. Okta: scp is an array.
      // RFC 9068 resource servers use "scope" (space-separated); accepted too.
      const raw = payload.scp ?? payload.scope ?? '';
      const scp = Array.isArray(raw) ? raw : String(raw).split(' ').filter(Boolean);
      const roles = Array.isArray(payload.roles) ? payload.roles : [];
      const ok = scp.includes(api.requiredScope) || roles.includes(api.requiredScope);
      result.checks.push([`Scope or role "${api.requiredScope}" present`, ok]);
      if (!ok) throw new Error(`Token is valid but lacks "${api.requiredScope}" (scp=${JSON.stringify(payload.scp ?? payload.scope ?? null)}, roles=${JSON.stringify(payload.roles ?? null)})`);
    }
    result.passed = true;
  } catch (e) {
    result.error = e.code ? `${e.code}: ${e.message}` : e.message;
    try {
      result.unverifiedClaims = decodeJwt(accessToken); // shown labelled as NOT verified, for diagnosis only
    } catch {
      result.unverifiedClaims = null; // opaque (non-JWT) access token
    }
  }
  return result;
}
