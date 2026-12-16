// Offline tests for setup/jit-setup.js against a mock Microsoft Graph (v1.0 + beta) on port 4700. DEV ONLY.
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { selfSignedCert } from '../setup/lib/x509.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const tmp = mkdtempSync(join(tmpdir(), 'sso-jitsetup-test-'));
const TENANT = 'cccccccc-1111-2222-3333-444444444444';
const PILOT = 'dddddddd-1111-2222-3333-444444444444';
const KEY = 'fn-key-SECRET-value_123==';
const statePath = join(root, 'setup', 'state', `jit-${TENANT}.json`);
rmSync(statePath, { force: true });
const cert = selfSignedCert('JitMigration', { days: 365, usage: 'encrypt' });
const certFile = join(tmp, 'jit.crt');
writeFileSync(certFile, cert.certPem);

const results = [];
const check = (name, ok, detail = '') => {
  results.push(ok);
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || !detail ? '' : `  -> ${String(detail).slice(0, 500)}`}`);
};
const run = (args, env = {}) =>
  new Promise((done) => {
    const p = spawn(process.execPath, ['setup/jit-setup.js', ...args], { cwd: root, env: { ...process.env, SETUP_LOG_DIR: join(tmp, 'logs'), GRAPH_BASE: 'http://localhost:4700/v1.0', ENTRA_ACCESS_TOKEN: 'mock-token', ...env } });
    let out = '';
    p.stdout.on('data', (d) => (out += d));
    p.stderr.on('data', (d) => (out += d));
    p.on('close', (status) => done({ status, out }));
  });

// ---- Mock Graph ----
const db = { apps: new Map(), sps: new Map(), grants: [], exts: new Map(), listeners: new Map() };
const writes = [];
let tenantType = 'CIAM';
const ROLE = 'aaaa0000-role-0000-0000-receivepayload';
const server = http.createServer(async (req, res) => {
  let raw = '';
  for await (const c of req) raw += c;
  const body = raw ? JSON.parse(raw) : undefined;
  const url = new URL(req.url, 'http://x');
  const p = url.pathname;
  const f = url.searchParams.get('$filter') || '';
  const send = (status, b) => res.writeHead(status, { 'content-type': 'application/json' }).end(b === undefined ? '' : JSON.stringify(b));
  if (req.method !== 'GET') writes.push({ method: req.method, path: p, body });
  if (req.headers.authorization !== 'Bearer mock-token') return send(401, { error: { message: 'auth' } });
  if (p === '/v1.0/organization') return send(200, { value: [{ id: TENANT, displayName: 'Pilot', tenantType, verifiedDomains: [{ name: 'pilotco.onmicrosoft.com', isInitial: true }] }] });
  if (p === '/v1.0/applications' && req.method === 'GET') {
    if (f.includes('b2c-extensions-app')) return send(200, { value: [{ id: 'ext-obj', appId: 'e0e0e0e0-0000-0000-0000-000000000000' }] });
    const appId = f.match(/appId eq '([^']+)'/)?.[1];
    if (appId === PILOT) return send(200, { value: [{ id: 'pilot-obj', displayName: 'App A' }] });
    return send(200, { value: [...db.apps.values()].filter((a) => a.appId === appId) });
  }
  if (p === '/v1.0/applications/ext-obj/extensionProperties') return send(200, { value: [{ id: 'prop-guid-1', name: 'extension_e0e0e0e00000000000000000000000000_toBeMigrated' }] });
  if (p === '/v1.0/applications' && req.method === 'POST') {
    const a = { id: randomUUID(), appId: randomUUID(), ...body, identifierUris: [], keyCredentials: [] };
    db.apps.set(a.id, a);
    return send(201, a);
  }
  let m = p.match(/^\/v1\.0\/applications\/([^/]+)$/);
  if (m) {
    const a = db.apps.get(m[1]);
    if (!a) return send(404, { error: { message: 'not found' } });
    if (req.method === 'GET') return send(200, a);
    if (req.method === 'PATCH') {
      if (body.identifierUris && !body.identifierUris.every((u) => u.startsWith('api://'))) return send(400, { error: { message: 'bad uri' } });
      Object.assign(a, body);
      return send(204);
    }
    if (req.method === 'DELETE') {
      db.apps.delete(m[1]);
      for (const [k, sp] of db.sps) if (sp.appId === a.appId) db.sps.delete(k);
      return send(204);
    }
  }
  if (p === '/v1.0/servicePrincipals' && req.method === 'GET') {
    const appId = f.match(/appId eq '([^']+)'/)?.[1];
    if (appId === '00000003-0000-0000-c000-000000000000') return send(200, { value: [{ id: 'graph-sp', appRoles: [{ id: 'other', value: 'User.Read.All' }, { id: ROLE, value: 'CustomAuthenticationExtension.Receive.Payload' }] }] });
    return send(200, { value: [...db.sps.values()].filter((s) => s.appId === appId) });
  }
  if (p === '/v1.0/servicePrincipals' && req.method === 'POST') {
    const sp = { id: randomUUID(), appId: body.appId };
    db.sps.set(sp.id, sp);
    return send(201, sp);
  }
  m = p.match(/^\/v1\.0\/servicePrincipals\/([^/]+)\/appRoleAssignments$/);
  if (m) return send(200, { value: db.grants.filter((g) => g.principalId === m[1]) });
  if (p === '/v1.0/servicePrincipals/graph-sp/appRoleAssignedTo') {
    db.grants.push(body);
    return send(201, { id: randomUUID(), ...body });
  }
  for (const [kind, map] of [['customAuthenticationExtensions', db.exts], ['authenticationEventListeners', db.listeners]]) {
    if (p === `/beta/identity/${kind}` && req.method === 'POST') {
      const o = { id: randomUUID(), ...body };
      map.set(o.id, o);
      return send(201, o);
    }
    m = p.match(new RegExp(`^/beta/identity/${kind}/([^/]+)$`));
    if (m) {
      const o = map.get(m[1]);
      if (!o) return send(404, { error: { message: 'not found' } });
      if (req.method === 'GET') return send(200, o);
      if (req.method === 'PATCH') return send(204, Object.assign(o, body) && undefined);
      if (req.method === 'DELETE') return send(204, map.delete(m[1]) && undefined);
    }
  }
  send(404, { error: { message: `mock: no route ${req.method} ${p}` } });
});
await new Promise((ok) => server.listen(4700, 'localhost', ok));

const base = ['--tenant-id', TENANT, '--function-host', 'jit-pilot.azurewebsites.net', '--app-ids', PILOT, '--cert', certFile];
try {
  let r = await run([...base, '--dry-run'], { JIT_FUNCTION_KEY: KEY });
  check('dry run: plans app, grant, extension and listener; writes nothing', r.status === 0 && writes.length === 0 && /plan POST \/applications/.test(r.out) && /plan POST .*customAuthenticationExtensions/.test(r.out) && /plan POST .*authenticationEventListeners/.test(r.out), r.out.slice(-1200));
  check('dry run: function key never printed', !r.out.includes(KEY) && !r.out.includes('SECRET'));

  r = await run(base, { JIT_FUNCTION_KEY: KEY });
  const app = [...db.apps.values()][0];
  const ext = [...db.exts.values()][0];
  const lis = [...db.listeners.values()][0];
  check('creates the extension app with the Graph Receive.Payload role requested', r.status === 0 && db.apps.size === 1 && app.requiredResourceAccess[0].resourceAccess[0].id === ROLE && app.signInAudience === 'AzureADMyOrg', r.out.slice(-1500));
  check('identifier URI is api://<function host>/<appId>', app.identifierUris[0] === `api://jit-pilot.azurewebsites.net/${app.appId}`);
  const kc = app.keyCredentials[0];
  check('encryption certificate: usage Encrypt, DER key, keyId = tokenEncryptionKeyId', kc?.usage === 'Encrypt' && kc.type === 'AsymmetricX509Cert' && kc.key === cert.certDerB64 && kc.keyId === app.tokenEncryptionKeyId);
  check('admin consent: app role assignment to Graph for the extension service principal', db.grants.length === 1 && db.grants[0].appRoleId === ROLE && db.grants[0].resourceId === 'graph-sp' && [...db.sps.values()].some((s) => s.id === db.grants[0].principalId && s.appId === app.appId));
  check('custom extension matches the documented body (target URL with key, resourceId, 2000 ms, 1 retry)', ext['@odata.type'] === '#microsoft.graph.onPasswordSubmitCustomExtension' && ext.endpointConfiguration.targetUrl === `https://jit-pilot.azurewebsites.net/api/onPasswordSubmit?code=${encodeURIComponent(KEY)}` && ext.authenticationConfiguration.resourceId === app.identifierUris[0] && ext.clientConfiguration.timeoutInMilliseconds === 2000 && ext.clientConfiguration.maximumRetries === 1);
  check('listener: pilot apps only, priority 500, handler with migrationPropertyId and extension id', lis['@odata.type'] === '#microsoft.graph.onPasswordSubmitListener' && lis.conditions.applications.includeAllApplications === false && lis.conditions.applications.includeApplications[0].appId === PILOT && lis.priority === 500 && lis.handler['@odata.type'] === '#microsoft.graph.onPasswordMigrationCustomExtensionHandler' && lis.handler.migrationPropertyId === 'prop-guid-1' && lis.handler.customExtension.id === ext.id);
  const logs = readdirSync(join(tmp, 'logs')).map((f) => readFileSync(join(tmp, 'logs', f), 'utf8')).join('');
  check('function key never in output, run log or state file', !r.out.includes(KEY) && !logs.includes(KEY) && !readFileSync(statePath, 'utf8').includes(KEY));
  check('prints the Function app settings to set', new RegExp(`EXTENSION_APP_ID=${app.appId}`).test(r.out) && /TENANT_SUBDOMAIN=pilotco/.test(r.out));

  const before = writes.filter((w) => w.method === 'POST').length;
  r = await run([...base, '--migration-property', 'name'], { JIT_FUNCTION_KEY: KEY });
  check('rerun is idempotent: no new app, extension, listener or grant (only updates)', r.status === 0 && writes.filter((w) => w.method === 'POST').length === before && db.apps.size === 1 && db.exts.size === 1 && db.listeners.size === 1 && db.grants.length === 1, r.out.slice(-800));
  check('--migration-property name passes the extension name', [...db.listeners.values()][0].handler.migrationPropertyId.endsWith('_toBeMigrated'));

  r = await run(['--tenant-id', TENANT, '--teardown']);
  check('teardown refused without --yes', r.status !== 0 && db.listeners.size === 1);
  r = await run(['--tenant-id', TENANT, '--teardown', '--yes']);
  check('teardown deletes listener, extension and app registration', r.status === 0 && db.listeners.size === 0 && db.exts.size === 0 && db.apps.size === 0, r.out.slice(-600));

  tenantType = 'AAD';
  r = await run(base);
  check('refuses a workforce (non-CIAM) tenant', r.status !== 0 && /not an external tenant/.test(r.out));
  tenantType = 'CIAM';
  r = await run(['--tenant-id', TENANT, '--function-host', 'bad host!', '--app-ids', PILOT, '--cert', certFile]);
  check('refuses a malformed function host', r.status !== 0 && /--function-host/.test(r.out));
} catch (e) {
  check('jit setup tests completed', false, e.stack);
} finally {
  server.close();
  rmSync(tmp, { recursive: true, force: true });
  rmSync(statePath, { force: true });
  const failed = results.filter((x) => !x).length;
  console.log(`\n${results.length - failed}/${results.length} checks passed`);
  process.exitCode = failed ? 1 : 0;
}
void existsSync;
