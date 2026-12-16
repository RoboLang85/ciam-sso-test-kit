#!/usr/bin/env node
// Registers the just-in-time password migration objects in an Entra External ID tenant (runbook W13 step 4,
// jit/README.md step 7): extension app registration + encryption certificate + Graph app-role grant,
// the OnPasswordSubmit custom authentication extension, and the listener scoped to the pilot apps.
// Graph calls follow learn.microsoft.com/entra/external-id/customers/how-to-migrate-passwords-just-in-time.
// The extension and listener are BETA endpoints.
// Usage: setup-jit.cmd --tenant-id <id> --function-host <app>.azurewebsites.net --app-ids <id1,id2> [--dry-run]
//        setup-jit.cmd --tenant-id <id> --teardown --yes
import { randomUUID, X509Certificate } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { isWindows, log, makeKeyAndCert, parseFlags, printSummary, root, startRunLog, stateFile } from './lib/common.js';
import { connectGraph } from './lib/graph-auth.js';

const HELP = `Usage: ${isWindows ? '.\\setup-jit.cmd' : 'node setup/jit-setup.js'} --tenant-id <id> --function-host <app>.azurewebsites.net --app-ids <appId,...> [options]

  --tenant-id <id>          external tenant ID (required)
  --function-host <host>    host name of the deployed Function App (https only)
  --app-ids <list>          client (application) IDs of the pilot apps the listener covers
  --cert <file>             encryption certificate (default certs\\jit-encryption.crt; created if missing)
  --name <text>             display name prefix (default "JIT password migration")
  --migration-property <f>  how to pass the toBeMigrated attribute: id (default) or name  [unverified, see README]
  --timeout-ms <n>          extension timeout (default 2000), --retries <n> (default 1)
  --dry-run                 read the tenant and print the plan; change nothing
  --teardown --yes          delete the listener, extension and app registration this tool created

Function key: set JIT_FUNCTION_KEY in this window (it goes into the extension's targetUrl and is never printed).
Auth: ENTRA_ACCESS_TOKEN, or ENTRA_SETUP_CLIENT_ID + ENTRA_SETUP_KEY_FILE + ENTRA_SETUP_CERT_FILE. Graph permissions:
Application.ReadWrite.All, AppRoleAssignment.ReadWrite.All, CustomAuthenticationExtension.ReadWrite.All,
EventListener.ReadWrite.All, Organization.Read.All (or the Application Administrator and
Authentication Extensibility Administrator roles for a delegated token).`;

const GRAPH_APP_ID = '00000003-0000-0000-c000-000000000000';
const RECEIVE_PAYLOAD = 'CustomAuthenticationExtension.Receive.Payload';

const opts = parseFlags(process.argv.slice(2), { tenantId: '', functionHost: '', appIds: '', cert: 'certs/jit-encryption.crt', name: 'JIT password migration', migrationProperty: 'id', timeoutMs: '2000', retries: '1', dryRun: false, teardown: false, yes: false, help: false });
if (opts.help || !opts.tenantId || (!opts.teardown && (!opts.functionHost || !opts.appIds))) {
  console.log(HELP);
  process.exit(opts.help ? 0 : 1);
}
if (!/^[0-9a-f-]{36}$/i.test(opts.tenantId)) throw new Error('--tenant-id must be the tenant GUID');
const dryRun = opts.dryRun;
const state = stateFile(`jit-${opts.tenantId}`);
startRunLog(`setup-jit-${opts.tenantId.slice(0, 8)}${opts.teardown ? '-teardown' : ''}${dryRun ? '-dryrun' : ''}`);
const { graph } = await connectGraph(opts.tenantId, { dryRun });
const beta = (process.env.GRAPH_BASE || 'https://graph.microsoft.com/v1.0').replace(/\/v1\.0\/?$/, '/beta');
const s = state.read() || { tenantId: opts.tenantId };
const save = () => !dryRun && state.write(s);

// ---------- Preflight ----------
log.step('Preflight');
const org = (await graph('GET', '/organization?$select=id,displayName,tenantType,verifiedDomains')).data.value[0];
if (org.id !== opts.tenantId) throw new Error('Organization ID does not match --tenant-id');
if (org.tenantType !== 'CIAM') throw new Error(`Tenant type is ${org.tenantType}, not an external tenant (CIAM). Refusing.`);
const subdomain = org.verifiedDomains.find((d) => d.isInitial).name.replace(/\.onmicrosoft\.com$/i, '');
log.ok(`Tenant ${org.displayName} (${subdomain}), type CIAM`);

// ---------- Teardown ----------
if (opts.teardown) {
  if (!opts.yes && !dryRun) throw new Error('Teardown deletes the listener, the extension and the app registration. Re-run with --yes.');
  log.step('Teardown');
  for (const [key, path, what] of [['listenerId', `${beta}/identity/authenticationEventListeners/`, 'listener'], ['extensionId', `${beta}/identity/customAuthenticationExtensions/`, 'custom extension'], ['appObjectId', '/applications/', 'app registration']]) {
    if (!s[key]) continue;
    const r = await graph('DELETE', path + s[key], undefined, { allowStatus: [404] });
    log.ok(`${what} ${r.status === 404 ? 'already gone' : 'deleted'}`);
    if (!dryRun) delete s[key];
  }
  save();
  log.info('Also remove the Key Vault secret jit-decrypt-key and certs\\jit-encryption.* from the laptop.');
  printSummary();
  process.exit(0);
}

const host = opts.functionHost.replace(/^https?:\/\//, '').replace(/\/.*$/, '').toLowerCase();
if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host)) throw new Error('--function-host must be a host name such as myapp.azurewebsites.net');
const appIds = opts.appIds.split(',').map((x) => x.trim()).filter(Boolean);
if (!appIds.length || appIds.some((id) => !/^[0-9a-f-]{36}$/i.test(id))) throw new Error('--app-ids must be client (application) IDs, comma-separated');
const fnKey = process.env.JIT_FUNCTION_KEY || '';
if (!fnKey) log.warn('JIT_FUNCTION_KEY is not set: the targetUrl will carry no function key, so the Function must use authLevel anonymous. The Entra token check still applies.');

for (const id of appIds) {
  const found = (await graph('GET', `/applications?$filter=appId eq '${id}'&$select=id,displayName`)).data.value[0];
  if (found) log.ok(`Pilot app ${found.displayName} (${id})`);
  else log.manual(`Pilot app ${id} not found in this tenant; the listener will not fire for it until it exists.`);
}

// toBeMigrated lives on the b2c-extensions-app.
const extApp = (await graph('GET', "/applications?$filter=startswith(displayName,'b2c-extensions-app')&$select=id,appId")).data.value[0];
if (!extApp) throw new Error('b2c-extensions-app not found in the tenant');
const extProps = (await graph('GET', `/applications/${extApp.id}/extensionProperties?$select=id,name`)).data.value;
const migrationProp = extProps.find((p) => p.name.endsWith('_toBeMigrated'));
if (!migrationProp) throw new Error('Directory extension toBeMigrated not found: create it (runbook W1 / W13 step 4) first.');
const migrationPropertyId = opts.migrationProperty === 'name' ? migrationProp.name : migrationProp.id;
log.ok(`toBeMigrated extension: ${migrationProp.name}`);

// ---------- Encryption certificate ----------
log.step('Encryption certificate');
const certPath = resolve(root, opts.cert);
if (!existsSync(certPath)) {
  if (dryRun) log.plan(`create ${opts.cert} and its key (RSA 2048, usage encrypt, 365 days)`);
  else {
    makeKeyAndCert(opts.cert.replace(/\.(crt|cer|pem)$/i, ''), 'JitMigration', { dryRun, days: 365, usage: 'encrypt' });
    log.ok(`Created ${opts.cert} and its .key (owner-only). Put the .key in Key Vault as jit-decrypt-key, then delete it here.`);
  }
}
let cert = null;
if (existsSync(certPath)) {
  cert = new X509Certificate(readFileSync(certPath));
  if (!cert.keyUsage || !cert.keyUsage.length) log.info('Certificate has no key usage list (accepted).');
  const days = (new Date(cert.validTo) - Date.now()) / 864e5;
  if (days < 30) throw new Error(`${opts.cert} expires in ${Math.floor(days)} day(s); make a new one`);
  log.ok(`${opts.cert}: ${cert.subject.replace(/\n/g, ', ')}, valid to ${new Date(cert.validTo).toISOString().slice(0, 10)}`);
}

// ---------- Extension app registration ----------
log.step('Extension app registration');
const graphSp = (await graph('GET', `/servicePrincipals?$filter=appId eq '${GRAPH_APP_ID}'&$select=id,appRoles`)).data.value[0];
const role = graphSp?.appRoles?.find((r) => r.value === RECEIVE_PAYLOAD);
if (!role) throw new Error(`Graph app role ${RECEIVE_PAYLOAD} not found`);
let app = s.appObjectId ? (await graph('GET', `/applications/${s.appObjectId}?$select=id,appId,identifierUris,keyCredentials`, undefined, { allowStatus: [404] })).data : null;
if (app?.error) app = null;
if (!app) {
  const created = await graph('POST', '/applications', {
    displayName: `${opts.name} extension`,
    signInAudience: 'AzureADMyOrg',
    requiredResourceAccess: [{ resourceAppId: GRAPH_APP_ID, resourceAccess: [{ id: role.id, type: 'Role' }] }],
  });
  app = created.data || { id: '<new-app-object-id>', appId: '<new-app-id>' };
  if (!dryRun) {
    s.appObjectId = app.id;
    s.appId = app.appId;
    save();
  }
  log.ok(`Created app ${app.appId}`);
} else log.ok(`Existing app ${app.appId}`);
const identifierUri = `api://${host}/${app.appId}`;
if (!app.identifierUris?.includes(identifierUri)) {
  await graph('PATCH', `/applications/${app.id}`, { identifierUris: [identifierUri] }, { retry404: 5 });
  log.ok(`Identifier URI ${identifierUri}`);
}
if (cert) {
  const der = cert.raw.toString('base64');
  const thumb = cert.fingerprint256.replace(/:/g, '');
  if (s.certThumbprint !== thumb || !(app.keyCredentials || []).some((k) => k.usage === 'Encrypt')) {
    const keyId = randomUUID();
    await graph('PATCH', `/applications/${app.id}`, {
      keyCredentials: [{ endDateTime: new Date(cert.validTo).toISOString(), keyId, startDateTime: new Date(cert.validFrom).toISOString(), type: 'AsymmetricX509Cert', usage: 'Encrypt', key: der, displayName: 'CN=JitMigration' }],
      tokenEncryptionKeyId: keyId,
    }, { retry404: 5 });
    if (!dryRun) {
      s.certThumbprint = thumb;
      save();
    }
    log.ok('Encryption certificate attached (keyId = tokenEncryptionKeyId)');
  } else log.ok('Encryption certificate already attached');
}

// Service principal + Graph application permission CustomAuthenticationExtension.Receive.Payload (admin consent).
let sp = dryRun && !s.appObjectId ? null : (await graph('GET', `/servicePrincipals?$filter=appId eq '${app.appId}'&$select=id`)).data?.value?.[0];
if (!sp) {
  sp = (await graph('POST', '/servicePrincipals', { appId: app.appId }, { retry404: 5 })).data || { id: '<new-sp-id>' };
  log.ok('Service principal created');
}
const grants = dryRun && sp.id.startsWith('<') ? [] : (await graph('GET', `/servicePrincipals/${sp.id}/appRoleAssignments`)).data?.value || [];
if (!grants.some((g) => g.appRoleId === role.id && g.resourceId === graphSp.id)) {
  await graph('POST', `/servicePrincipals/${graphSp.id}/appRoleAssignedTo`, { principalId: sp.id, resourceId: graphSp.id, appRoleId: role.id }, { retry404: 5 });
  log.ok(`Admin consent: ${RECEIVE_PAYLOAD}`);
} else log.ok(`${RECEIVE_PAYLOAD} already granted`);

// ---------- Custom authentication extension (beta) ----------
log.step('OnPasswordSubmit custom extension (beta)');
const targetUrl = `https://${host}/api/onPasswordSubmit${fnKey ? `?code=${encodeURIComponent(fnKey)}` : ''}`;
const extBody = {
  '@odata.type': '#microsoft.graph.onPasswordSubmitCustomExtension',
  displayName: `${opts.name}`,
  description: 'Validate password against the legacy IdP',
  endpointConfiguration: { '@odata.type': '#microsoft.graph.httpRequestEndpoint', targetUrl: dryRun ? `https://${host}/api/onPasswordSubmit${fnKey ? '?code=***' : ''}` : targetUrl },
  authenticationConfiguration: { '@odata.type': '#microsoft.graph.azureAdTokenAuthentication', resourceId: identifierUri },
  clientConfiguration: { timeoutInMilliseconds: Number(opts.timeoutMs), maximumRetries: Number(opts.retries) },
};
const existingExt = s.extensionId ? (await graph('GET', `${beta}/identity/customAuthenticationExtensions/${s.extensionId}`, undefined, { allowStatus: [404] })).data : null;
if (existingExt && !existingExt.error) {
  await graph('PATCH', `${beta}/identity/customAuthenticationExtensions/${s.extensionId}`, extBody);
  log.ok('Custom extension updated (target URL, resource, timeouts)');
} else {
  const ext = (await graph('POST', `${beta}/identity/customAuthenticationExtensions`, extBody)).data;
  if (!dryRun) {
    s.extensionId = ext.id;
    save();
  }
  log.ok('Custom extension created');
}

// ---------- Listener (beta) ----------
log.step('OnPasswordSubmit listener (beta)');
const listenerBody = {
  '@odata.type': '#microsoft.graph.onPasswordSubmitListener',
  conditions: { applications: { includeAllApplications: false, includeApplications: appIds.map((appId) => ({ appId })) } },
  priority: 500,
  handler: { '@odata.type': '#microsoft.graph.onPasswordMigrationCustomExtensionHandler', migrationPropertyId, customExtension: { id: s.extensionId || '<new-extension-id>' } },
};
const existingListener = s.listenerId ? (await graph('GET', `${beta}/identity/authenticationEventListeners/${s.listenerId}`, undefined, { allowStatus: [404] })).data : null;
if (existingListener && !existingListener.error) {
  await graph('PATCH', `${beta}/identity/authenticationEventListeners/${s.listenerId}`, listenerBody);
  log.ok(`Listener updated: ${appIds.length} app(s)`);
} else {
  const l = (await graph('POST', `${beta}/identity/authenticationEventListeners`, listenerBody)).data;
  if (!dryRun) {
    s.listenerId = l.id;
    save();
  }
  log.ok(`Listener created: ${appIds.length} app(s)`);
}

log.step('Done');
log.info(`Function app settings: TENANT_ID=${opts.tenantId}  TENANT_SUBDOMAIN=${subdomain}  EXTENSION_APP_ID=${s.appId || '<from this run>'}`);
log.info(`For example: az functionapp config appsettings set -g <rg> -n ${host.split('.')[0]} --settings EXTENSION_APP_ID=${s.appId || '<app id>'}`);
log.info('Test: sign in as a user flagged toBeMigrated (credentials file) and check the function log for "migrated".');
if (opts.migrationProperty === 'id') log.info('If Entra rejects the listener or never calls the function, rerun with --migration-property name (format not documented).');
printSummary();
