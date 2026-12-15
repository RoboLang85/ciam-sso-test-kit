#!/usr/bin/env node
// Registers the dummy SSO app in an Okta org through the Okta Management API and writes .env.okta.
// Creates: OIDC web app (PKCE required), SAML 2.0 app, group assignments, the app.read scope on the
// authorization server (and a policy if none covers all clients), optional sign-on policy assignment.
// Run with --dry-run first. Undo with --teardown. Test data only.
import {
  cmd, httpClient, isLocal, log, makeJwkKeyPair, newSessionSecret, optional, parseFlags, parseIdpMetadata, pemFromBase64Der,
  printSummary, readEnv, requireHttps, saveOnUnexpectedExit, startRunLog, stateFile, writeEnv, writeSecretFile,
} from './lib/common.js';
import { oktaTransport } from './lib/okta-auth.js';

const HELP = `Usage: ${cmd.setupOkta} --org-url https://<org>.okta.com --group "<test group>" [options]

Auth (one of):
  OKTA_API_TOKEN=<SSWS token>                 token of a dedicated admin with App Admin + API Access Management Admin
  OKTA_SETUP_CLIENT_ID, OKTA_SETUP_KEY_FILE, OKTA_SETUP_KEY_ID   OAuth service app (private_key_jwt + DPoP), scopes:
      okta.apps.manage okta.groups.read okta.authorizationServers.manage okta.policies.read
  --gen-service-key        create certs/okta-service.key and print the public JWK to add to the service app

Options:
  --org-url <url>          Okta org URL (required)
  --group <name>           group to assign both apps to (recommended; else nobody can sign in)
  --auth-server <name>     authorization server (default "default"; "org" = org server, no custom scopes)
  --auth-policy <name>     authentication policy to assign to both apps (e.g. the pilot MFA policy)
  --base-url <url>         app copy URL (default http://localhost:3001)
  --name <text>            label prefix (default "SSO Test App")
  --client-auth <m>        secret | private_key_jwt (default secret)
  --claim <name=expr>      add a custom claim to ID and access tokens, e.g. clientOrgId=user.clientOrgId
  --saml-nameid <m>        login | id (default id: immutable Okta user ID; falls back to login)
  --no-api --no-saml       skip the API scope / the SAML app
  --env-out <path>         default .env.okta
  --dry-run                print the plan, change nothing
  --teardown --yes         delete what a previous run created (from setup/state)`;

const opts = parseFlags(process.argv.slice(2), {
  orgUrl: '', group: '', authServer: 'default', authPolicy: '', baseUrl: 'http://localhost:3001', name: 'SSO Test App', clientAuth: 'secret',
  claim: '', samlNameid: 'id', api: true, saml: true, envOut: '.env.okta', dryRun: false, teardown: false, yes: false, genServiceKey: false, help: false,
});
if (opts.help) {
  console.log(HELP);
  process.exit(0);
}
if (opts.genServiceKey) {
  const { privatePem, publicJwk } = makeJwkKeyPair(`sso-setup-${Date.now()}`);
  writeSecretFile('certs/okta-service.key', privatePem, { dryRun: false });
  console.log('Private key: certs/okta-service.key (owner-only). Add this public key to the service app, then set OKTA_SETUP_KEY_ID:');
  console.log(JSON.stringify(publicJwk, null, 2));
  process.exit(0);
}
const org = requireHttps('--org-url', opts.orgUrl).origin;
const base = requireHttps('--base-url', opts.baseUrl).origin;
if (!['secret', 'private_key_jwt'].includes(opts.clientAuth)) throw new Error('--client-auth must be secret or private_key_jwt');
const dryRun = opts.dryRun;
const state = stateFile(`okta-${new URL(org).hostname}`);
startRunLog(`setup-okta-${new URL(org).hostname.split('.')[0]}${opts.teardown ? '-teardown' : ''}${dryRun ? '-dryrun' : ''}`);

// ---------- Authentication to the Okta Management API ----------
const okta = httpClient({
  base: org,
  ...(await oktaTransport(org, ['okta.apps.manage', 'okta.groups.read', 'okta.authorizationServers.manage', 'okta.policies.read'], {
    sswsWarning: 'Using an SSWS API token: it carries the full rights of the admin who created it. Revoke it after setup.',
  })),
  dryRun,
  label: 'Okta',
});

// ---------- Teardown ----------
if (opts.teardown) {
  const s = state.read();
  if (!s) throw new Error(`No state file at ${state.path}; nothing to tear down.`);
  if (!opts.yes && !dryRun) throw new Error('Teardown deletes the apps listed in the state file. Re-run with --yes to confirm.');
  for (const app of [s.oidcApp, s.samlApp].filter(Boolean)) {
    log.step(`Delete ${app.label}`);
    await optional('deactivate', `Deactivate "${app.label}" in the Admin Console`, () => okta('POST', `/api/v1/apps/${app.id}/lifecycle/deactivate`, undefined, { allowStatus: [404] }));
    await optional('delete', `Delete "${app.label}" in the Admin Console`, async () => {
      await okta('DELETE', `/api/v1/apps/${app.id}`, undefined, { allowStatus: [404] });
      log.ok('deleted');
    });
  }
  for (const [kind, id] of s.authServerObjects || []) {
    await optional(`delete ${kind}`, `Security > API > ${s.authServer?.name} > remove ${kind} ${id}`, () => okta('DELETE', `/api/v1/authorizationServers/${s.authServer.id}/${kind}/${id}`, undefined, { allowStatus: [404] }));
  }
  log.info(`Secrets and keys in ${opts.envOut} and certs/ are now useless; delete them from the laptop.`);
  if (!dryRun) state.write({ ...s, tornDownAt: new Date().toISOString() });
  process.exit(0);
}

// ---------- Preflight ----------
log.step('Preflight');
const oidcLabel = `${opts.name} - Okta OIDC`;
const samlLabel = `${opts.name} - Okta SAML`;
for (const l of [oidcLabel, ...(opts.saml ? [samlLabel] : [])]) {
  const found = (await okta('GET', `/api/v1/apps?q=${encodeURIComponent(l)}&limit=20`)).data.filter((a) => a.label === l && a.status !== 'DELETED');
  if (found.length) throw new Error(`An app labelled "${l}" already exists. Run --teardown, or pass a different --name.`);
}
let group = null;
if (opts.group) {
  group = (await okta('GET', `/api/v1/groups?q=${encodeURIComponent(opts.group)}&limit=50`)).data.find((g) => g.profile?.name === opts.group);
  if (!group) throw new Error(`Group "${opts.group}" not found`);
  log.ok(`Group ${opts.group} (${group.id})`);
} else {
  log.warn('No --group given: assign users or groups to both apps before testing.');
}
let as = null;
if (opts.authServer !== 'org') {
  as = (await okta('GET', `/api/v1/authorizationServers?q=${encodeURIComponent(opts.authServer)}`)).data.find((a) => a.name.toLowerCase() === opts.authServer.toLowerCase());
  if (!as) throw new Error(`Authorization server "${opts.authServer}" not found (no API Access Management?). Use --auth-server org.`);
  log.ok(`Authorization server ${as.name}: issuer ${as.issuer}, audience ${as.audiences?.[0]}`);
} else if (opts.api) {
  log.warn('Org authorization server has no custom scopes: API check disabled.');
  opts.api = false;
}
let signOnPolicy = null;
if (opts.authPolicy) {
  // Reading policies needs okta.policies.read and an admin role that can see them; if refused, carry on and
  // leave the assignment as a manual step rather than stopping before anything is created.
  const list = await optional('read authentication policies', `Each app > Sign On > User authentication: choose "${opts.authPolicy}"`, async () => (await okta('GET', '/api/v1/policies?type=ACCESS_POLICY')).data);
  if (list) {
    signOnPolicy = list.find((p) => p.name === opts.authPolicy);
    if (!signOnPolicy) throw new Error(`Authentication policy "${opts.authPolicy}" not found. Existing: ${list.map((p) => p.name).join(', ')}`);
    log.ok(`Authentication policy ${signOnPolicy.name} (${signOnPolicy.id})`);
  }
}

const result = { org, createdAt: new Date().toISOString(), baseUrl: base, authServer: as ? { id: as.id, name: as.name } : null, authServerObjects: [] };
const certPrefix = `certs/okta-${new URL(org).hostname.split('.')[0]}`; // per org, so a pilot run never overwrites test-org files
const env = {
  APP_LABEL: `Okta - ${new URL(org).hostname}`,
  BASE_URL: base,
  SESSION_SECRET: readEnv(opts.envOut).SESSION_SECRET || newSessionSecret(),
};

async function assign(appId, label) {
  if (group) {
    await optional(`assign ${opts.group}`, `${label} > Assignments > assign ${opts.group}`, async () => {
      await okta('PUT', `/api/v1/apps/${appId}/groups/${group.id}`, {});
      log.ok(`Assigned to ${opts.group}`);
    });
  }
  if (signOnPolicy) {
    await optional('assign authentication policy', `${label} > Sign On > User authentication > ${signOnPolicy.name}`, async () => {
      await okta('PUT', `/api/v1/apps/${appId}/policies/${signOnPolicy.id}`);
      log.ok(`Authentication policy ${signOnPolicy.name}`);
    });
  } else if (!opts.authPolicy) {
    log.manual(`${label} > Sign On > User authentication: choose the pilot MFA policy (or pass --auth-policy)`);
  }
}

let finished = false;
if (!dryRun) saveOnUnexpectedExit({ isFinished: () => finished, hasCreated: () => Boolean(result.oidcApp), envOut: opts.envOut, getEnv: () => env, state, getResult: () => result });

// ---------- OIDC app ----------
log.step(`Create OIDC web app "${oidcLabel}"`);
let clientKey = null;
if (opts.clientAuth === 'private_key_jwt') {
  clientKey = makeJwkKeyPair(`sso-test-app-${Date.now()}`);
  writeSecretFile(`${certPrefix}-client.key`, clientKey.privatePem, { dryRun });
}
const oidcRes = await okta('POST', '/api/v1/apps', {
  name: 'oidc_client',
  label: oidcLabel,
  signOnMode: 'OPENID_CONNECT',
  credentials: { oauthClient: { autoKeyRotation: true, token_endpoint_auth_method: opts.clientAuth === 'secret' ? 'client_secret_basic' : 'private_key_jwt', pkce_required: true } },
  settings: {
    oauthClient: {
      client_uri: base,
      redirect_uris: [`${base}/oidc/callback`],
      post_logout_redirect_uris: [`${base}/`],
      response_types: ['code'],
      grant_types: ['authorization_code', 'refresh_token'],
      application_type: 'web',
      consent_method: 'TRUSTED',
      ...(clientKey ? { jwks: { keys: [clientKey.publicJwk] } } : {}),
    },
  },
});
const oidcApp = dryRun ? { id: 'DRY-RUN-APP-ID', credentials: { oauthClient: { client_id: 'DRY-RUN-CLIENT-ID' } } } : oidcRes.data;
const clientId = oidcApp.credentials.oauthClient.client_id;
result.oidcApp = { id: oidcApp.id, clientId, label: oidcLabel };
if (!dryRun) state.write(result);
log.ok(`client_id ${clientId}; PKCE required; redirect ${base}/oidc/callback`);

if (opts.clientAuth === 'secret') {
  let secret = oidcApp.credentials.oauthClient.client_secret;
  if (!secret && !dryRun) secret = (await okta('POST', `/api/v1/apps/${oidcApp.id}/credentials/secrets`, {})).data.client_secret;
  Object.assign(env, { OIDC_CLIENT_AUTH: 'client_secret_basic', OIDC_CLIENT_SECRET: dryRun ? '<dry-run>' : secret, OIDC_PRIVATE_KEY_FILE: null, OIDC_KEY_ID: null });
  log.ok(`Client secret written to ${opts.envOut} only`);
} else {
  Object.assign(env, { OIDC_CLIENT_AUTH: 'private_key_jwt', OIDC_CLIENT_SECRET: null, OIDC_PRIVATE_KEY_FILE: `${certPrefix}-client.key`, OIDC_KEY_ID: clientKey.publicJwk.kid });
  log.ok(`Public key ${clientKey.publicJwk.kid} registered; private key stays in ${certPrefix}-client.key`);
}
await assign(oidcApp.id, oidcLabel);

// ---------- Authorization server ----------
if (as) {
  log.step(`Authorization server "${as.name}"`);
  if (opts.api) {
    await optional('create scope app.read', `Security > API > ${as.name} > Scopes > Add Scope app.read`, async () => {
      const existing = (await okta('GET', `/api/v1/authorizationServers/${as.id}/scopes?q=app.read`)).data.find((s) => s.name === 'app.read');
      if (existing) return log.ok('Scope app.read already exists');
      const r = await okta('POST', `/api/v1/authorizationServers/${as.id}/scopes`, { name: 'app.read', description: 'Dummy SSO test app API check', consent: 'IMPLICIT', metadataPublish: 'NO_CLIENTS' });
      if (!dryRun) {
        result.authServerObjects.push(['scopes', r.data.id]);
        state.write(result);
      }
      log.ok('Scope app.read created');
    });
  }
  if (opts.claim) {
    const [claimName, expr] = opts.claim.split('=');
    if (!claimName || !expr) throw new Error('--claim must look like name=expression');
    for (const claimType of ['IDENTITY', 'RESOURCE']) {
      await optional(`create ${claimType} claim ${claimName}`, `Security > API > ${as.name} > Claims > Add Claim ${claimName}`, async () => {
        const r = await okta('POST', `/api/v1/authorizationServers/${as.id}/claims`, { name: claimName, status: 'ACTIVE', claimType, valueType: 'EXPRESSION', value: expr, conditions: { scopes: [] }, alwaysIncludeInToken: true });
        if (!dryRun) {
        result.authServerObjects.push(['claims', r.data.id]);
        state.write(result);
      }
        log.ok(`${claimType} claim ${claimName} = ${expr}`);
      });
    }
  }
  await optional('check access policies', `Security > API > ${as.name} > Access Policies: add a policy for ${oidcLabel} with an Authorization Code rule`, async () => {
    const policies = (await okta('GET', `/api/v1/authorizationServers/${as.id}/policies`)).data;
    if (policies.some((p) => p.status === 'ACTIVE' && p.conditions?.clients?.include?.includes('ALL_CLIENTS'))) return log.ok('An active policy covers all clients');
    const pol = await okta('POST', `/api/v1/authorizationServers/${as.id}/policies`, { type: 'OAUTH_AUTHORIZATION_POLICY', status: 'ACTIVE', name: `${opts.name} test policy`, description: 'Dummy SSO test app', priority: 1, conditions: { clients: { include: [clientId] } } });
    const polId = dryRun ? 'DRY' : pol.data.id;
    if (!dryRun) {
        result.authServerObjects.push(['policies', polId]);
        state.write(result);
      }
    await okta('POST', `/api/v1/authorizationServers/${as.id}/policies/${polId}/rules`, {
      type: 'RESOURCE_ACCESS', name: 'Authorization code', priority: 1,
      conditions: { people: { groups: { include: [group ? group.id : 'EVERYONE'] } }, grantTypes: { include: ['authorization_code'] }, scopes: { include: ['*'] } },
      actions: { token: { accessTokenLifetimeMinutes: 60, refreshTokenLifetimeMinutes: 0, refreshTokenWindowMinutes: 10080 } },
    });
    log.ok('Created a policy and Authorization Code rule for this client only');
  });
}
Object.assign(env, {
  OIDC_DISCOVERY_URL: as ? `${as.issuer}/.well-known/openid-configuration` : `${org}/.well-known/openid-configuration`,
  OIDC_ISSUER: as ? as.issuer : org,
  OIDC_CLIENT_ID: clientId,
  OIDC_SCOPES: opts.api ? 'openid profile email offline_access app.read' : 'openid profile email offline_access',
  API_AUDIENCE: opts.api ? as.audiences?.[0] || 'api://default' : null,
  API_REQUIRED_SCOPE: opts.api ? 'app.read' : null,
});

// ---------- SAML app ----------
if (opts.saml) {
  log.step(`Create SAML 2.0 app "${samlLabel}"`);
  const acs = `${base}/saml/acs`;
  const entityId = `${base}/saml/metadata`;
  const attr = (name, value, ns = 'urn:oasis:names:tc:SAML:2.0:attrname-format:uri') => ({ type: 'EXPRESSION', name, namespace: ns, values: [value] });
  const samlBody = (userNameTemplate) => ({
    label: samlLabel,
    signOnMode: 'SAML_2_0',
    credentials: { userNameTemplate },
    settings: {
      signOn: {
        defaultRelayState: '', ssoAcsUrl: acs, recipient: acs, destination: acs, audience: entityId,
        subjectNameIdTemplate: '${user.userName}', subjectNameIdFormat: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
        responseSigned: true, assertionSigned: true, signatureAlgorithm: 'RSA_SHA256', digestAlgorithm: 'SHA256',
        honorForceAuthn: true, authnContextClassRef: 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport',
        attributeStatements: [
          attr('http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress', 'user.email'),
          attr('http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname', 'user.firstName'),
          attr('http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname', 'user.lastName'),
          ...(opts.claim ? [attr(opts.claim.split('=')[0], opts.claim.split('=')[1], 'urn:oasis:names:tc:SAML:2.0:attrname-format:basic')] : []),
        ],
      },
    },
  });
  let samlRes;
  if (opts.samlNameid === 'id') {
    try {
      samlRes = await okta('POST', '/api/v1/apps', samlBody({ template: '${user.getInternalProperty("id")}', type: 'CUSTOM' }));
      log.ok('NameID = immutable Okta user ID');
    } catch (e) {
      if (e.status !== 400) throw e;
      log.warn(`Custom username template refused (${e.message.split(': ').pop()}); using the Okta username`);
    }
  }
  if (!samlRes) samlRes = await okta('POST', '/api/v1/apps', samlBody({ template: '${source.login}', type: 'BUILT_IN' }));
  const samlApp = dryRun ? { id: 'DRY-RUN-SAML-ID' } : samlRes.data;
  result.samlApp = { id: samlApp.id, label: samlLabel };
  if (!dryRun) state.write(result);
  log.ok(`App ${samlApp.id}; ACS ${acs}; audience ${entityId}`);
  await assign(samlApp.id, samlLabel);

  let meta = null;
  if (!dryRun) {
    const metaUrl = process.env.OKTA_METADATA_URL_OVERRIDE || `${org}/app/${samlApp.id}/sso/saml/metadata`;
    const r = await fetch(metaUrl, { redirect: 'error' });
    if (!r.ok) throw new Error(`SAML metadata HTTP ${r.status} from ${metaUrl}`);
    meta = parseIdpMetadata(await r.text());
    log.ok(`Metadata: issuer ${meta.entityId}`);
  }
  writeSecretFile(`${certPrefix}-saml-signing.cert`, dryRun ? '' : pemFromBase64Der(meta.cert), { dryRun });
  Object.assign(env, {
    SAML_IDP_SSO_URL: meta?.sso || '<from metadata>',
    SAML_IDP_ISSUER: meta?.entityId || '<from metadata>',
    SAML_IDP_CERT: null,
    SAML_IDP_CERT_FILE: `${certPrefix}-saml-signing.cert`,
    SAML_SP_ENTITY_ID: entityId,
    SAML_WANT_RESPONSE_SIGNED: 'true',
  });
}

log.step('Write configuration');
const envPath = writeEnv(opts.envOut, env, { dryRun });
if (!dryRun) state.write(result);
log.ok(`${envPath} (mode 0600)`);
if (!dryRun) log.ok(`State for --teardown: ${state.path}`);
finished = true;
printSummary();
log.info(`Next: run ${opts.envOut === '.env.okta' ? cmd.start('okta') : `start-copy.cmd ${opts.envOut}`}`);
