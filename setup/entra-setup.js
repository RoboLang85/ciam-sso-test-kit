#!/usr/bin/env node
// Registers the dummy SSO app in an Entra External ID (external) tenant through Microsoft Graph and writes .env.entra.
// Creates: OIDC app registration (+ optional API scope), client secret or certificate, admin consent,
// SAML enterprise app (non-gallery) with a signing certificate, and links both apps to a user flow.
// Run with --dry-run first. Undo with --teardown. Test data only.
import { createHash, createPrivateKey, randomUUID, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as oidcClient from 'openid-client';
import { decodeJwt } from 'jose';
import {
  cmd, httpClient, isLocal, log, makeKeyAndCert, newSessionSecret, optional, parseFlags, parseIdpMetadata, pemFromBase64Der,
  printSummary, readEnv, requireHttps, saveOnUnexpectedExit, startRunLog, stateFile, writeEnv, writeSecretFile,
} from './lib/common.js';
import { connectGraph } from './lib/graph-auth.js';

const GRAPH_APP_ID = '00000003-0000-0000-c000-000000000000';
// Microsoft Graph delegated permission IDs (stable, documented)
const GRAPH_SCOPES = {
  openid: '37f7f235-527c-4136-accd-4a02d197296e',
  profile: '14dad69e-099b-42c9-810b-d002981feec1',
  email: '64a6cdd6-aab1-4aaf-94b8-3cc8405e90d0',
  offline_access: '7427e0e9-2fba-42fe-b0c0-848c9e6a8182',
  'User.Read': 'e1fe6dd8-ba31-4d61-89e7-88639da4683d',
};
const NON_GALLERY_TEMPLATE = '8adf8e6e-67b2-4cf2-a259-e3dc5476c621';

const HELP = `Usage: ${cmd.setupEntra} --tenant-id <id> --user-flow "<flow name>" [options]

Auth (one of):
  ENTRA_ACCESS_TOKEN=<Graph token>            delegated admin token, e.g. in PowerShell:
      $env:ENTRA_ACCESS_TOKEN = az account get-access-token --resource-type ms-graph --tenant <id> --query accessToken -o tsv
  ENTRA_SETUP_CLIENT_ID, ENTRA_SETUP_KEY_FILE, ENTRA_SETUP_CERT_FILE   app-only, certificate credential (ciam-config-automation)

Options:
  --tenant-id <id>          external tenant ID (required)
  --user-flow <name>        sign-up/sign-in user flow to link both apps to (recommended)
  --base-url <url>          app copy URL (default http://localhost:3000)
  --name <text>             display name prefix (default "SSO Test App")
  --client-auth <m>         secret | private_key_jwt (default secret)
  --secret-days <n>         client secret lifetime, max 90 (default 30)
  --no-api                  skip the app.read API scope
  --no-saml                 skip the SAML enterprise app
  --saml-claims-policy      set SAML NameID = object ID via a claims mapping policy (locks portal claim editing)
  --subdomain <name>        tenant subdomain if Domain.Read.All is not granted
  --env-file <path>         default .env.entra
  --dry-run                 print the plan, change nothing
  --teardown --yes          delete what a previous run created (from setup/state)
  --allow-workforce         run against a non-external tenant (not recommended)`;

const opts = parseFlags(process.argv.slice(2), {
  tenantId: '', userFlow: '', baseUrl: 'http://localhost:3000', name: 'SSO Test App', clientAuth: 'secret', secretDays: '30',
  api: true, saml: true, samlClaimsPolicy: false, subdomain: '', envOut: '.env.entra', dryRun: false, teardown: false, yes: false,
  allowWorkforce: false, help: false,
});
if (opts.help) {
  console.log(HELP);
  process.exit(0);
}
if (!/^[0-9a-f-]{36}$/i.test(opts.tenantId)) throw new Error('--tenant-id must be the tenant GUID');
if (!['secret', 'private_key_jwt'].includes(opts.clientAuth)) throw new Error('--client-auth must be secret or private_key_jwt');
const secretDays = Math.min(Number(opts.secretDays) || 30, 90);
const base = requireHttps('--base-url', opts.baseUrl).origin;
const dryRun = opts.dryRun;
const state = stateFile(`entra-${opts.tenantId}`);
startRunLog(`setup-entra-${opts.tenantId.slice(0, 8)}${opts.teardown ? '-teardown' : ''}${dryRun ? '-dryrun' : ''}`);

// ---------- Authentication to Microsoft Graph ----------
const { graph } = await connectGraph(opts.tenantId, { dryRun });

// ---------- Teardown ----------
if (opts.teardown) {
  const s = state.read();
  if (!s) throw new Error(`No state file at ${state.path}; nothing to tear down.`);
  if (!opts.yes && !dryRun) throw new Error('Teardown deletes the apps listed in the state file. Re-run with --yes to confirm.');
  for (const app of [s.oidcApp, s.samlApp].filter(Boolean)) {
    log.step(`Delete ${app.displayName}`);
    await optional('delete application', `Delete "${app.displayName}" in App registrations`, async () => {
      await graph('DELETE', `/applications/${app.objectId}`, undefined, { allowStatus: [404] });
      log.ok('deleted (soft-deleted for 30 days; purge it in Deleted applications if required)');
    });
  }
  if (s.claimsPolicyId) await optional('delete claims mapping policy', 'Delete it with Graph', () => graph('DELETE', `/policies/claimsMappingPolicies/${s.claimsPolicyId}`, undefined, { allowStatus: [404] }));
  log.info(`Client secrets and keys in ${opts.envOut} and certs are now useless; delete them from the laptop.`);
  if (!dryRun) state.write({ ...s, tornDownAt: new Date().toISOString() });
  process.exit(0);
}

// ---------- Preflight ----------
log.step('Preflight');
const org = await optional('read organization', 'Confirm in the admin center that this is the external tenant', async () => (await graph('GET', '/organization?$select=id,displayName,tenantType,verifiedDomains')).data.value[0]);
if (org) {
  log.ok(`Tenant ${org.displayName} (${org.id}), type ${org.tenantType || 'unknown'}`);
  if (org.id !== opts.tenantId) throw new Error('Organization ID does not match --tenant-id');
  if (org.tenantType && org.tenantType !== 'CIAM' && !opts.allowWorkforce) throw new Error(`Tenant type is ${org.tenantType}, not an external tenant (CIAM). Use --allow-workforce only if you mean it.`);
}
let subdomain = opts.subdomain || org?.verifiedDomains?.find((d) => d.isInitial)?.name?.replace(/\.onmicrosoft\.com$/i, '');
if (!subdomain) throw new Error('Tenant subdomain unknown: pass --subdomain <name> (the part before .onmicrosoft.com)');
log.ok(`Subdomain ${subdomain}`);

let flow = null;
if (opts.userFlow) {
  const flows = (await graph('GET', '/identity/authenticationEventsFlows')).data.value;
  flow = flows.find((f) => f.displayName === opts.userFlow);
  if (!flow) throw new Error(`User flow "${opts.userFlow}" not found. Existing: ${flows.map((f) => f.displayName).join(', ') || 'none'}`);
  log.ok(`User flow ${flow.displayName} (${flow.id})`);
} else {
  log.warn('No --user-flow given: customers cannot sign in until the apps are added to a user flow.');
}

const oidcName = `${opts.name} - Entra OIDC`;
const samlName = `${opts.name} - Entra SAML`;
for (const n of [oidcName, ...(opts.saml ? [samlName] : [])]) {
  const found = (await graph('GET', `/applications?$filter=displayName eq '${n.replace(/'/g, "''")}'&$select=id`)).data.value;
  if (found.length) throw new Error(`An app named "${n}" already exists. Run --teardown, or pass a different --name.`);
}
const graphSp = (await graph('GET', `/servicePrincipals?$filter=appId eq '${GRAPH_APP_ID}'&$select=id`)).data.value[0];
if (!graphSp) throw new Error('Microsoft Graph service principal not found in the tenant');

const result = { tenantId: opts.tenantId, subdomain, createdAt: new Date().toISOString(), baseUrl: base };
const certPrefix = `certs/entra-${subdomain}`; // per tenant, so a pilot run never overwrites the dev files
const env = {
  APP_LABEL: `Entra External ID - ${subdomain}`,
  BASE_URL: base,
  SESSION_SECRET: readEnv(opts.envOut).SESSION_SECRET || newSessionSecret(),
};

let finished = false;
if (!dryRun) saveOnUnexpectedExit({ isFinished: () => finished, hasCreated: () => Boolean(result.oidcApp), envOut: opts.envOut, getEnv: () => env, state, getResult: () => result });

// ---------- OIDC app registration ----------
log.step(`Create OIDC app registration "${oidcName}"`);
const callback = `${base}/oidc/callback`;
const created = await graph('POST', '/applications', {
  displayName: oidcName,
  signInAudience: 'AzureADMyOrg',
  web: { redirectUris: [callback, `${base}/`], implicitGrantSettings: { enableIdTokenIssuance: false, enableAccessTokenIssuance: false } },
  api: { requestedAccessTokenVersion: 2 },
  optionalClaims: { idToken: [{ name: 'email', essential: false }] },
  requiredResourceAccess: [{ resourceAppId: GRAPH_APP_ID, resourceAccess: Object.values(GRAPH_SCOPES).map((id) => ({ id, type: 'Scope' })) }],
});
const app = dryRun ? { id: 'DRY-RUN-OBJECT-ID', appId: 'DRY-RUN-APP-ID' } : created.data;
result.oidcApp = { objectId: app.id, appId: app.appId, displayName: oidcName };
if (!dryRun) state.write(result); // record early so teardown works even if a later step fails
log.ok(`appId ${app.appId}; redirect URIs ${callback}, ${base}/`);

let apiScopeId = null;
if (opts.api) {
  apiScopeId = randomUUID();
  await graph('PATCH', `/applications/${app.id}`, {
    identifierUris: [`api://${app.appId}`],
    api: {
      requestedAccessTokenVersion: 2,
      oauth2PermissionScopes: [{ id: apiScopeId, value: 'app.read', type: 'Admin', isEnabled: true, adminConsentDisplayName: 'Read the SSO test API', adminConsentDescription: 'Lets the dummy SSO app call its own test API.' }],
    },
  }, { retry404: 10 });
  await graph('PATCH', `/applications/${app.id}`, {
    requiredResourceAccess: [
      { resourceAppId: GRAPH_APP_ID, resourceAccess: Object.values(GRAPH_SCOPES).map((id) => ({ id, type: 'Scope' })) },
      { resourceAppId: app.appId, resourceAccess: [{ id: apiScopeId, type: 'Scope' }] },
    ],
  }, { retry404: 10 });
  log.ok(`Exposed scope api://${app.appId}/app.read (v2 access tokens)`);
}

const sp = dryRun ? { id: 'DRY-RUN-SP-ID' } : (await graph('POST', '/servicePrincipals', { appId: app.appId, appRoleAssignmentRequired: false }, { retry404: 10 })).data;
if (dryRun) await graph('POST', '/servicePrincipals', { appId: app.appId });
result.oidcApp.spId = sp.id;
log.ok(`Service principal ${sp.id}`);

log.step(`Client credential (${opts.clientAuth})`);
if (opts.clientAuth === 'secret') {
  const end = new Date(Date.now() + secretDays * 864e5).toISOString();
  const pw = await graph('POST', `/applications/${app.id}/addPassword`, { passwordCredential: { displayName: 'sso-test-app setup', endDateTime: end } }, { retry404: 10 });
  Object.assign(env, { OIDC_CLIENT_AUTH: 'client_secret_basic', OIDC_CLIENT_SECRET: dryRun ? '<dry-run>' : pw.data.secretText, OIDC_PRIVATE_KEY_FILE: null, OIDC_CERT_FILE: null });
  log.ok(`Secret created, expires ${end.slice(0, 10)}; written to ${opts.envOut} only`);
} else {
  const kc = makeKeyAndCert(`${certPrefix}-client`, `${oidcName} client assertion`, { dryRun });
  await graph('PATCH', `/applications/${app.id}`, { keyCredentials: [{ type: 'AsymmetricX509Cert', usage: 'Verify', key: kc.certDerB64, displayName: 'CN=sso-test-app client assertion' }] }, { retry404: 10 });
  Object.assign(env, { OIDC_CLIENT_AUTH: 'private_key_jwt', OIDC_CLIENT_SECRET: null, OIDC_PRIVATE_KEY_FILE: `${certPrefix}-client.key`, OIDC_CERT_FILE: `${certPrefix}-client.crt` });
  log.ok(`Certificate ${kc.thumbprint} uploaded; private key stays in ${certPrefix}-client.key`);
}

log.step('Admin consent (customers cannot consent in an external tenant)');
await optional('consent to Microsoft Graph scopes', 'App registrations > API permissions > Grant admin consent', async () => {
  await graph('POST', '/oauth2PermissionGrants', { clientId: sp.id, consentType: 'AllPrincipals', resourceId: graphSp.id, scope: 'openid profile email offline_access User.Read' }, { retry404: 10 });
  log.ok('Granted openid profile email offline_access User.Read');
});
if (opts.api) {
  await optional('consent to app.read', 'API permissions > Grant admin consent (app.read)', async () => {
    await graph('POST', '/oauth2PermissionGrants', { clientId: sp.id, consentType: 'AllPrincipals', resourceId: sp.id, scope: 'app.read' }, { retry404: 10 });
    log.ok('Granted app.read');
  });
}

async function linkToFlow(appId, label) {
  if (!flow) return;
  await optional(`link ${label} to user flow`, `External Identities > User flows > ${flow.displayName} > Applications > Add application > ${label}`, async () => {
    await graph('POST', `/identity/authenticationEventsFlows/${flow.id}/conditions/applications/includeApplications`, { '@odata.type': '#microsoft.graph.authenticationConditionApplication', appId }, { retry404: 10 });
    log.ok(`${label} linked to ${flow.displayName}`);
  });
}
await linkToFlow(app.appId, oidcName);

Object.assign(env, {
  OIDC_DISCOVERY_URL: `https://${subdomain}.ciamlogin.com/${opts.tenantId}/v2.0/.well-known/openid-configuration`,
  OIDC_ISSUER: `https://${opts.tenantId}.ciamlogin.com/${opts.tenantId}/v2.0`,
  OIDC_CLIENT_ID: app.appId,
  OIDC_SCOPES: opts.api ? `openid profile email offline_access api://${app.appId}/app.read` : 'openid profile email offline_access',
  API_AUDIENCE: opts.api ? app.appId : null,
  API_REQUIRED_SCOPE: opts.api ? 'app.read' : null,
});

// ---------- SAML enterprise app ----------
if (opts.saml) {
  log.step(`Create SAML enterprise app "${samlName}"`);
  const inst = await graph('POST', `/applicationTemplates/${NON_GALLERY_TEMPLATE}/instantiate`, { displayName: samlName });
  const samlApp = dryRun ? { id: 'DRY-RUN-SAML-OBJECT-ID', appId: 'DRY-RUN-SAML-APP-ID' } : inst.data.application;
  const samlSp = dryRun ? { id: 'DRY-RUN-SAML-SP-ID' } : inst.data.servicePrincipal;
  result.samlApp = { objectId: samlApp.id, appId: samlApp.appId, spId: samlSp.id, displayName: samlName };
  if (!dryRun) state.write(result);
  log.ok(`appId ${samlApp.appId}`);

  await graph('PATCH', `/servicePrincipals/${samlSp.id}`, { preferredSingleSignOnMode: 'saml', appRoleAssignmentRequired: false, loginUrl: `${base}/saml/login` }, { retry404: 10 });
  const acs = `${base}/saml/acs`;
  let entityId = `${base}/saml/metadata`;
  try {
    await graph('PATCH', `/applications/${samlApp.id}`, { identifierUris: [entityId], web: { redirectUris: [acs], logoutUrl: `${base}/saml/slo` } }, { retry404: 10 });
  } catch (e) {
    if (e.status !== 400) throw e;
    // Tenant policy can refuse http identifiers on unverified domains; api://<appId> is always accepted.
    entityId = `api://${samlApp.appId}`;
    log.warn(`Identifier ${base}/saml/metadata refused (${e.message.split(': ').pop()}); using ${entityId}`);
    await graph('PATCH', `/applications/${samlApp.id}`, { identifierUris: [entityId], web: { redirectUris: [acs], logoutUrl: `${base}/saml/slo` } }, { retry404: 10 });
  }
  log.ok(`Identifier ${entityId}; Reply URL ${acs}`);

  const certRes = await graph('POST', `/servicePrincipals/${samlSp.id}/addTokenSigningCertificate`, { displayName: `CN=${samlName}`, endDateTime: new Date(Date.now() + 365 * 864e5).toISOString() }, { retry404: 10 });
  const signing = dryRun ? { key: 'DRY', thumbprint: 'DRY' } : certRes.data;
  await graph('PATCH', `/servicePrincipals/${samlSp.id}`, { preferredTokenSigningKeyThumbprint: signing.thumbprint }, { retry404: 10 });
  log.ok(`Signing certificate ${signing.thumbprint} active`);

  if (opts.samlClaimsPolicy) {
    await optional('SAML NameID claims mapping policy', 'Single sign-on > Attributes & Claims > Unique User Identifier = user.objectid, Persistent', async () => {
      const def = { ClaimsMappingPolicy: { Version: 1, IncludeBasicClaimSet: 'true', ClaimsSchema: [{ Source: 'user', ID: 'objectid', SamlClaimType: 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier', SamlNameIdFormat: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent' }] } };
      const pol = await graph('POST', '/policies/claimsMappingPolicies', { displayName: `${samlName} NameID`, definition: [JSON.stringify(def)] });
      const polId = dryRun ? 'DRY' : pol.data.id;
      result.claimsPolicyId = polId;
      if (!dryRun) state.write(result);
      await graph('POST', `/servicePrincipals/${samlSp.id}/claimsMappingPolicies/$ref`, { '@odata.id': `https://graph.microsoft.com/v1.0/policies/claimsMappingPolicies/${polId}` });
      log.ok('NameID = object ID (verify with test V08)');
    });
  } else {
    log.manual(`Single sign-on > Attributes & Claims for "${samlName}": set Unique User Identifier to user.objectid, format Persistent (default is the UPN)`);
  }

  await linkToFlow(samlApp.appId, samlName);

  // Read the IdP values from Entra's own metadata; fall back to the documented URL shapes.
  let meta = null;
  if (!dryRun) {
    const urls = [
      process.env.ENTRA_METADATA_URL_OVERRIDE,
      `https://${subdomain}.ciamlogin.com/${opts.tenantId}/federationmetadata/2007-06/federationmetadata.xml?appid=${samlApp.appId}`,
      `https://login.microsoftonline.com/${opts.tenantId}/federationmetadata/2007-06/federationmetadata.xml?appid=${samlApp.appId}`,
    ].filter(Boolean);
    for (const u of urls) {
      try {
        const r = await fetch(u, { redirect: 'error' });
        if (r.ok) {
          meta = parseIdpMetadata(await r.text());
          log.ok(`Metadata read from ${new URL(u).host}`);
          break;
        }
      } catch {
        /* try the next URL */
      }
    }
  }
  const certB64 = meta?.cert || signing.key;
  writeSecretFile(`${certPrefix}-saml-signing.cer`, dryRun ? '' : pemFromBase64Der(certB64), { dryRun });
  const ssoUrl = meta && /ciamlogin\.com/.test(meta.sso) ? meta.sso : `https://${subdomain}.ciamlogin.com/${opts.tenantId}/saml2`;
  const idpIssuer = meta?.entityId || `https://${opts.tenantId}.ciamlogin.com/${opts.tenantId}/`;
  if (!meta || !/ciamlogin\.com/.test(meta.sso)) {
    log.warn('Login URL / Identifier derived from the documented format, not read from metadata.');
    log.manual(`Compare with Single sign-on > "Set up ${samlName}": Login URL ${ssoUrl}, Microsoft Entra Identifier ${idpIssuer}`);
  }
  Object.assign(env, {
    SAML_IDP_SSO_URL: ssoUrl,
    SAML_IDP_ISSUER: idpIssuer,
    SAML_IDP_CERT: null,
    SAML_IDP_CERT_FILE: `${certPrefix}-saml-signing.cer`,
    SAML_SP_ENTITY_ID: entityId,
  });
}

// ---------- Write outputs ----------
log.step('Write configuration');
const envPath = writeEnv(opts.envOut, env, { dryRun });
if (!dryRun) state.write(result);
log.ok(`${envPath} (mode 0600)`);
if (!dryRun) log.ok(`State for --teardown: ${state.path}`);
finished = true;
printSummary();
log.info(`Next: check that the user flow has MFA through Conditional Access (runbook W5), then run ${opts.envOut === '.env.entra' ? cmd.start('entra') : `start-copy.cmd ${opts.envOut}`}`);
