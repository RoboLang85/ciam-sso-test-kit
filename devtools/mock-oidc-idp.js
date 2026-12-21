// Local mock OpenID Provider for smoke-testing the app without a tenant. DEV ONLY.
// Issuer http://localhost:4000. Clients: client_secret_basic, private_key_jwt, and a public client (none).
// Access tokens are JWTs for the resource api://sso-test-api with scope "app.read".
import { readFileSync } from 'node:fs';
import { createPublicKey } from 'node:crypto';
import Provider from 'oidc-provider';

const port = Number(process.env.MOCK_OIDC_PORT || 4000);
const issuer = `http://localhost:${port}`;
const app = process.env.MOCK_APP_BASE || 'http://localhost:3000';
const keyDir = new URL('./.keys/', import.meta.url);
const clientJwk = { ...createPublicKey(readFileSync(new URL('client-assertion.crt', keyDir))).export({ format: 'jwk' }), use: 'sig', kid: 'mock-client-key' };

const shared = {
  redirect_uris: [`${app}/oidc/callback`],
  post_logout_redirect_uris: [`${app}/`],
  grant_types: ['authorization_code', 'refresh_token'],
  response_types: ['code'],
};
const provider = new Provider(issuer, {
  clients: [
    { client_id: 'sso-test-secret', client_secret: 'mock-secret-not-for-real-use-0123456789', token_endpoint_auth_method: 'client_secret_basic', ...shared },
    { client_id: 'sso-test-pkjwt', token_endpoint_auth_method: 'private_key_jwt', jwks: { keys: [clientJwk] }, ...shared },
    // Public client (PKCE only, no credential): stands in for a mobile or desktop app registration.
    { client_id: 'sso-test-public', token_endpoint_auth_method: 'none', ...shared },
    // Stands in for an Okta OAuth service app (client credentials, private_key_jwt, DPoP-bound tokens)
    { client_id: 'okta-setup-service', token_endpoint_auth_method: 'private_key_jwt', jwks: { keys: [clientJwk] }, grant_types: ['client_credentials'], response_types: [], redirect_uris: [], dpop_bound_access_tokens: true },
  ],
  pkce: { required: () => true },
  // Entra and Okta issue a refresh token for offline_access without a consent prompt; oidc-provider would not by default.
  issueRefreshToken: async (ctx, client) => client.grantTypeAllowed('refresh_token'),
  rotateRefreshToken: () => true, // rotation on every use, as Okta does with rotation enabled
  features: {
    devInteractions: { enabled: true },
    clientCredentials: { enabled: true },
    dPoP: { enabled: true },
    rpInitiatedLogout: { enabled: true },
    resourceIndicators: {
      enabled: true,
      defaultResource: () => 'api://sso-test-api',
      useGrantedResource: () => true,
      getResourceServerInfo: () => ({ scope: 'app.read okta.apps.manage okta.groups.read okta.authorizationServers.manage okta.policies.read', audience: 'api://sso-test-api', accessTokenFormat: 'jwt', jwt: { sign: { alg: 'RS256' } } }),
    },
  },
  scopes: ['openid', 'profile', 'email', 'offline_access', 'app.read', 'okta.apps.manage', 'okta.groups.read', 'okta.authorizationServers.manage', 'okta.policies.read'],
  claims: { openid: ['sub'], email: ['email', 'email_verified'], profile: ['name', 'given_name', 'family_name'], app: ['clientOrgId'] },
  conformIdTokenClaims: false, // put profile claims in the ID token, as Entra and Okta can
  findAccount: async (ctx, id) => ({
    accountId: id,
    claims: async () => ({ sub: id, email: `${id}@example.net`, email_verified: true, name: 'Pat Test01', given_name: 'Pat', family_name: 'Test01', clientOrgId: 'ACME-001' }),
  }),
  extraTokenClaims: () => ({ clientOrgId: 'ACME-001' }),
  cookies: { keys: ['mock-cookie-key-not-secret-0123456789'] },
  ttl: { AccessToken: 3600, IdToken: 3600, Session: 3600, Interaction: 600, Grant: 3600, RefreshToken: 86400 },
  loadExistingGrant: async (ctx) => {
    // auto-consent for the mock so tests do not stop on a consent page
    const grantId = ctx.oidc.result?.consent?.grantId || ctx.oidc.session.grantIdFor(ctx.oidc.client.clientId);
    if (grantId) return ctx.oidc.provider.Grant.find(grantId);
    const grant = new ctx.oidc.provider.Grant({ clientId: ctx.oidc.client.clientId, accountId: ctx.oidc.session.accountId });
    grant.addOIDCScope('openid profile email offline_access');
    grant.addOIDCClaims(['clientOrgId']);
    grant.addResourceScope('api://sso-test-api', 'app.read');
    await grant.save();
    return grant;
  },
});
provider.use(async (ctx, next) => {
  if (ctx.path.startsWith('/api/v1/')) {
    const ok = /^DPoP /.test(ctx.get('authorization')) && ctx.get('dpop').split('.').length === 3;
    ctx.status = ok ? 418 : 401;
    ctx.body = { mock: ok ? 'DPoP-bound token and proof received' : 'missing DPoP' };
    return;
  }
  await next();
});
provider.on('server_error', (ctx, err) => console.error('mock server_error:', err));
provider.listen(port, () => console.log(`Mock OIDC IdP on ${issuer} (discovery ${issuer}/.well-known/openid-configuration)`));
