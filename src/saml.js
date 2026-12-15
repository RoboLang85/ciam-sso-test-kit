// SAML 2.0 service provider: SP-initiated SSO (HTTP-Redirect request, HTTP-POST response), optional SLO.
// OWASP A07/A08: the assertion signature is always required and checked against the pinned IdP certificate;
// issuer, audience, timestamps (60 s skew) and InResponseTo are validated by node-saml. XML parsing in
// node-saml does not resolve external entities (XXE).
import { SAML, ValidateInResponseTo, generateServiceProviderMetadata } from '@node-saml/node-saml';
import { config } from './config.js';

const cfg = config.saml;

const saml = new SAML({
  callbackUrl: cfg.acsUrl,
  logoutCallbackUrl: cfg.sloCallbackUrl,
  entryPoint: cfg.idpSsoUrl,
  logoutUrl: cfg.idpSloUrl || undefined,
  issuer: cfg.spEntityId,
  audience: cfg.spEntityId,
  idpIssuer: cfg.idpIssuer,
  idpCert: cfg.idpCerts,
  identifierFormat: cfg.nameIdFormat,
  wantAssertionsSigned: true,
  wantAuthnResponseSigned: cfg.wantResponseSigned,
  signatureAlgorithm: 'sha256',
  digestAlgorithm: 'sha256',
  acceptedClockSkewMs: 60_000,
  // 'always' rejects unsolicited (IdP-initiated) responses and replays; request IDs are single-use and expire.
  validateInResponseTo: cfg.allowIdpInitiated ? ValidateInResponseTo.ifPresent : ValidateInResponseTo.always,
  requestIdExpirationPeriodMs: 10 * 60_000,
  disableRequestedAuthnContext: true, // let the IdP's own policy decide MFA; RequestedAuthnContext causes AADSTS75011-type mismatches
  privateKey: cfg.spSigningKey || undefined, // signs AuthnRequest/LogoutRequest only when provided
});

export async function startLogin(relayState) {
  return saml.getAuthorizeUrlAsync(relayState, {});
}

export async function finishLogin(body) {
  const { profile, loggedOut } = await saml.validatePostResponseAsync(body);
  if (loggedOut || !profile) throw new Error('SAML response did not contain a sign-in assertion');
  const { issuer, nameID, nameIDFormat, sessionIndex, attributes, ...rest } = profile;
  // node-saml flattens attributes onto the profile; collect everything that is not a protocol field.
  const attrs = { ...(attributes || {}) };
  for (const [k, v] of Object.entries(rest)) {
    if (!['getAssertionXml', 'getAssertion', 'getSamlResponseXml', 'inResponseTo', 'nameQualifier', 'spNameQualifier', 'ID'].includes(k) && typeof v !== 'function') attrs[k] = v;
  }
  return {
    protocol: 'saml',
    issuer,
    nameID,
    nameIDFormat,
    sessionIndex: sessionIndex || null,
    attributes: attrs,
    // Keep the fields node-saml needs to build a LogoutRequest later.
    logoutProfile: { issuer, nameID, nameIDFormat, sessionIndex, nameQualifier: profile.nameQualifier, spNameQualifier: profile.spNameQualifier },
  };
}

export async function logoutUrl(logoutProfile, relayState) {
  if (!cfg.idpSloUrl) return null;
  return saml.getLogoutUrlAsync(logoutProfile, relayState, {});
}

// LogoutResponse over HTTP-Redirect (must be signed) or HTTP-POST. Used only to record the outcome:
// the local session is already destroyed before the browser is sent to the IdP.
export async function finishLogoutRedirect(rawQuery) {
  return saml.validateRedirectAsync(rawQuery);
}
export async function finishLogoutPost(body) {
  return saml.validatePostResponseAsync(body);
}

export function metadataXml() {
  return generateServiceProviderMetadata({
    issuer: cfg.spEntityId,
    callbackUrl: cfg.acsUrl,
    logoutCallbackUrl: cfg.sloCallbackUrl,
    identifierFormat: cfg.nameIdFormat,
    wantAssertionsSigned: true,
    publicCerts: cfg.spSigningCert || undefined,
    privateKey: cfg.spSigningKey || undefined,
  });
}
