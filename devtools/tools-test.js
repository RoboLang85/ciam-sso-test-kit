// Offline tests for the runbook tools: okta-export (against a local mock Okta), schema-to-attributes,
// range-to-cidr and claim-diff. Run: node devtools/tools-test.js. DEV ONLY.
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const tmp = mkdtempSync(join(tmpdir(), 'sso-tools-test-'));
const results = [];
const check = (name, ok, detail = '') => {
  results.push(ok);
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || !detail ? '' : `  -> ${String(detail).slice(0, 400)}`}`);
};
// Async spawn: the mock Okta below runs in this process, so a blocking spawnSync would deadlock.
const run = (script, args, env = {}) =>
  new Promise((done) => {
    const p = spawn(process.execPath, [script, ...args], { cwd: root, env: { ...process.env, SETUP_LOG_DIR: join(tmp, 'logs'), ...env } });
    let stdout = '';
    let stderr = '';
    p.stdout.on('data', (d) => (stdout += d));
    p.stderr.on('data', (d) => (stderr += d));
    const timer = setTimeout(() => p.kill(), 60_000);
    p.on('close', (status) => {
      clearTimeout(timer);
      done({ status, stdout, stderr });
    });
  });

// ---- Mock Okta (read-only endpoints the export uses) ----
const PORT = 4400;
const ORG = `http://localhost:${PORT}`;
let brands429 = true;
const routes = {
  '/api/v1/meta/schemas/user/default': () => ({
    definitions: {
      base: { properties: { login: { type: 'string' } } },
      custom: {
        properties: {
          clientOrgId: { title: 'Client Org ID', type: 'string', maxLength: 36, pattern: '^[A-Z0-9-]+$' },
          accountTier: { title: 'Account tier', type: 'string', oneOf: [{ const: 'std', title: 'Standard' }] },
          marketingOptIn: { title: 'Marketing opt-in', type: 'boolean' },
          loyaltyPoints: { type: 'integer' },
          discountRate: { title: 'Discount', type: 'number' },
          tags: { title: 'Tags', type: 'array', items: { type: 'string' } },
        },
      },
    },
  }),
  '/api/v1/idps': () => [{ id: '0oaIdp', name: 'Partner', protocol: { credentials: { client: { client_id: 'abc', client_secret: 'super-secret-idp' } } } }],
  '/api/v1/eventHooks': () => [{ id: 'who1', channel: { config: { uri: 'https://hooks.example.test', authScheme: { type: 'HEADER', key: 'Authorization', value: 'super-secret-hook' }, headers: [{ key: 'X-Extra', value: 'super-secret-header' }] } } }],
  '/api/v1/authorizationServers': () => [{ id: 'aus1', name: 'default', policyRule: { actions: { token: { accessTokenLifetimeMinutes: 60 } } } }],
  '/api/v1/zones': () => [
    { name: 'Office', type: 'IP', gateways: [{ type: 'CIDR', value: '203.0.113.0/24' }, { type: 'RANGE', value: '10.0.0.1-10.0.0.254' }] },
    { name: 'V6 lab', type: 'IP', gateways: [{ type: 'RANGE', value: '2001:db8::-2001:db8::ffff' }] },
    { name: 'US only', type: 'DYNAMIC', locations: [{ country: 'US' }] },
  ],
  '/api/v1/logStreams': () => ({ status: 403, body: { errorSummary: 'You do not have permission' } }),
  '/api/v1/trustedOrigins': () => ({ link: '<https://attacker.example.test/api/v1/trustedOrigins?after=x>; rel="next"', body: [{ id: 'tos1' }] }),
};
const server = http.createServer((req, res) => {
  const url = new URL(req.url, ORG);
  const send = (status, body, headers = {}) => res.writeHead(status, { 'content-type': 'application/json', ...headers }).end(JSON.stringify(body));
  if (req.headers.authorization !== 'SSWS mock-readonly-token') return send(401, { errorSummary: 'Invalid token' });
  if (url.pathname === '/api/v1/apps') {
    // Two pages, joined Link header as fetch presents it.
    if (!url.searchParams.get('after')) return send(200, [{ id: 'app1' }, { id: 'app2' }], { link: `<${ORG}/api/v1/apps>; rel="self", <${ORG}/api/v1/apps?after=app2>; rel="next"` });
    return send(200, [{ id: 'app3' }], { link: `<${ORG}/api/v1/apps?after=app2>; rel="self"` });
  }
  if (url.pathname === '/api/v1/brands' && brands429) {
    brands429 = false;
    return send(429, { errorSummary: 'rate limited' }, { 'x-rate-limit-reset': String(Math.ceil(Date.now() / 1000)) });
  }
  const r = routes[url.pathname]?.();
  if (r?.status) return send(r.status, r.body);
  if (r?.link) return send(200, r.body, { link: r.link });
  send(200, r ?? []);
});
await new Promise((ok) => server.listen(PORT, 'localhost', ok));

try {
  // ---- okta-export ----
  const out = join(tmp, 'export');
  const r = await run('tools/okta-export.js', ['--org-url', ORG, '--out', out], { OKTA_API_TOKEN: 'mock-readonly-token' });
  const files = existsSync(out) ? readdirSync(out) : [];
  const all = files.map((f) => readFileSync(join(out, f), 'utf8')).join('\n');
  check('okta-export: one NDJSON file per exported type (16 of 18; 2 refused) plus a summary', files.filter((f) => f.endsWith('.ndjson')).length === 16 && files.includes('_export-summary.json'), files.join(','));
  check('okta-export: follows Link rel="next" (3 apps over 2 pages)', readFileSync(join(out, 'apps.ndjson'), 'utf8').trim().split('\n').length === 3);
  check('okta-export: secrets redacted (IdP client secret, hook auth value, header value)', !all.includes('super-secret') && (all.match(/\[REDACTED\]/g) || []).length === 3, all.slice(0, 300));
  check('okta-export: settings objects named "token" are kept', readFileSync(join(out, 'authorization-servers.ndjson'), 'utf8').includes('accessTokenLifetimeMinutes'));
  check('okta-export: retries after a 429 with X-Rate-Limit-Reset', /brands: 0 object/.test(r.stdout), r.stdout);
  check('okta-export: refuses a next link to another host and lists it as a TODO', /trusted-origins: not exported \(refusing a next link to https:\/\/attacker/.test(r.stdout), r.stdout);
  check('okta-export: a 403 type becomes a TODO, the rest still exported', /log-streams: not exported/.test(r.stdout) && /Done: 2 manual step/.test(r.stdout), r.stdout);
  check('okta-export: token never printed or logged', !r.stdout.includes('mock-readonly-token') && !readdirSync(join(tmp, 'logs')).some((f) => readFileSync(join(tmp, 'logs', f), 'utf8').includes('mock-readonly-token')));
  const bad = await run('tools/okta-export.js', ['--org-url', 'http://okta.example.test'], { OKTA_API_TOKEN: 'x' });
  check('okta-export: non-https org URL refused', bad.status !== 0 && /https/.test(bad.stderr + bad.stdout));

  // ---- schema-to-attributes ----
  const attrs = await run('tools/schema-to-attributes.js', [join(out, 'user-schema.ndjson'), join(tmp, '02-mapping', 'w1.ndjson')]);
  const a = readFileSync(join(tmp, '02-mapping', 'w1.ndjson'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  const byName = Object.fromEntries(a.map((x) => [x.displayName, x]));
  check('schema-to-attributes: custom attributes only, types mapped (integer->int64, number->string, array->stringCollection)', a.length === 6 && byName.loyaltyPoints.dataType === 'int64' && byName.discountRate.dataType === 'string' && byName.tags.dataType === 'stringCollection' && byName.marketingOptIn.dataType === 'boolean' && byName.clientOrgId.description === 'Client Org ID' && !byName.login, JSON.stringify(a));
  check('schema-to-attributes: notes what does not carry (pattern, enum, decimal)', /clientOrgId: pattern, maxLength/.test(attrs.stderr) && /accountTier: oneOf/.test(attrs.stderr) && /discountRate: decimal/.test(attrs.stderr), attrs.stderr);

  // ---- range-to-cidr ----
  const z = await run('tools/range-to-cidr.js', [join(out, 'network-zones.ndjson')]);
  const locs = z.stdout.trim().split('\n').map((l) => JSON.parse(l));
  const office = locs.find((l) => l.displayName === 'Office');
  check('range-to-cidr: CIDR kept, RANGE split (10.0.0.1-254 = 14 blocks), isTrusted false', office.ipRanges.length === 15 && office.ipRanges[0].cidrAddress === '203.0.113.0/24' && office.ipRanges[1].cidrAddress === '10.0.0.1/32' && office.isTrusted === false, JSON.stringify(office));
  const v6 = locs.find((l) => l.displayName === 'V6 lab');
  check('range-to-cidr: IPv6 range -> one /112 with the iPv6CidrRange type', v6.ipRanges.length === 1 && v6.ipRanges[0].cidrAddress === '2001:db8::/112' && v6.ipRanges[0]['@odata.type'] === '#microsoft.graph.iPv6CidrRange', JSON.stringify(v6));
  check('range-to-cidr: DYNAMIC zone skipped with a note', locs.length === 2 && /SKIP US only/.test(z.stderr), z.stderr);

  // ---- claim-diff ----
  writeFileSync(join(tmp, 'o.json'), JSON.stringify({ sub: '00u1', email: 'pat@example.net', clientOrgId: 'A1', locale: 'en' }));
  writeFileSync(join(tmp, 'e.json'), '﻿' + JSON.stringify({ sub: 'guid', email: 'pat@example.net', 'extn.clientOrgId': 'A1' }));
  writeFileSync(join(tmp, 'm.json'), JSON.stringify({ email: 'email', clientOrgId: 'extn.clientOrgId' }));
  let d = await run('tools/claim-diff.js', [join(tmp, 'o.json'), join(tmp, 'e.json'), join(tmp, 'm.json')]);
  check('claim-diff: MATCH through the map (BOM tolerated), unmapped claim listed, exit 0', d.status === 0 && /MATCH clientOrgId -> extn.clientOrgId/.test(d.stdout) && /UNMAPPED okta claim: locale/.test(d.stdout), d.stdout + d.stderr);
  writeFileSync(join(tmp, 'e.json'), JSON.stringify({ email: 'other@example.net', 'extn.clientOrgId': 'A1' }));
  d = await run('tools/claim-diff.js', [join(tmp, 'o.json'), join(tmp, 'e.json'), join(tmp, 'm.json')]);
  check('claim-diff: DIFF reported, exit code 2', d.status === 2 && /DIFF  email/.test(d.stdout), d.stdout);
} catch (e) {
  check('tools tests completed', false, e.stack);
} finally {
  server.close();
  rmSync(tmp, { recursive: true, force: true });
  const failed = results.filter((x) => !x).length;
  console.log(`\n${results.length - failed}/${results.length} checks passed`);
  process.exitCode = failed ? 1 : 0;
}
