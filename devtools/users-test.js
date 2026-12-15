// Offline tests for runbook W13 tools: gen-synthetic-users and load-users against a mock Microsoft Graph
// (port 4500, in this process). Run: node devtools/users-test.js. DEV ONLY.
import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const tmp = mkdtempSync(join(tmpdir(), 'sso-users-test-'));
const TENANT = 'aaaaaaaa-1111-2222-3333-444444444444';
const ISSUER = 'pilotcontoso.onmicrosoft.com';
const EXT = 'extension_0f1e2d3c4b5a69788796a5b4c3d2e1f0_';
const credFile = join(root, 'certs', `synthetic-credentials-${TENANT.slice(0, 8)}.csv`);
const stateFilePath = join(root, 'setup', 'state', `users-${TENANT}.json`);
rmSync(credFile, { force: true });
rmSync(stateFilePath, { force: true });

const results = [];
const check = (name, ok, detail = '') => {
  results.push(ok);
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || !detail ? '' : `  -> ${String(detail).slice(0, 500)}`}`);
};
const run = (script, args, env = {}) =>
  new Promise((done) => {
    const p = spawn(process.execPath, [script, ...args], { cwd: root, env: { ...process.env, SETUP_LOG_DIR: join(tmp, 'evidence'), GRAPH_BASE: 'http://localhost:4500/v1.0', ENTRA_ACCESS_TOKEN: 'mock-graph-token', ...env } });
    let stdout = '';
    let stderr = '';
    p.stdout.on('data', (d) => (stdout += d));
    p.stderr.on('data', (d) => (stderr += d));
    const timer = setTimeout(() => p.kill(), 120_000);
    p.on('close', (status) => {
      clearTimeout(timer);
      done({ status, stdout, stderr });
    });
  });
const lines = (f) => readFileSync(f, 'utf8').trim().split('\n').map((l) => JSON.parse(l));

// ---- Mock Microsoft Graph ----
const users = new Map();
const seed = (email, companyName) => {
  const id = randomUUID();
  users.set(id, { id, companyName, identities: [{ signInType: 'emailAddress', issuer: ISSUER, issuerAssignedId: email }] });
  return id;
};
const created = [];
let throttled = 0;
let posts = 0;
function handle(method, path, body) {
  const url = new URL(path, 'http://x');
  if (method === 'POST' && url.pathname === '/users') {
    posts++;
    if (posts === 7 && !throttled++) return { status: 429, headers: { 'Retry-After': '1' }, body: { error: { code: 'TooManyRequests', message: 'throttled' } } };
    const email = body.identities?.[0]?.issuerAssignedId;
    if (body.identities?.[0]?.issuer !== ISSUER || !body.passwordProfile?.password) return { status: 400, body: { error: { message: 'bad body' } } };
    if ([...users.values()].some((u) => u.identities[0].issuerAssignedId === email)) return { status: 400, body: { error: { code: 'Request_BadRequest', message: 'Another object with the same value for property identities already exists.' } } };
    const u = { ...body, id: randomUUID() };
    users.set(u.id, u);
    created.push(u);
    return { status: 201, body: { id: u.id } };
  }
  let m = url.pathname.match(/^\/users\/([^/]+)$/);
  if (m && method === 'GET') return users.has(m[1]) ? { status: 200, body: { id: m[1], companyName: users.get(m[1]).companyName ?? null } } : { status: 404, body: { error: { message: 'not found' } } };
  if (m && method === 'DELETE') return users.delete(m[1]) ? { status: 204 } : { status: 404, body: { error: { message: 'not found' } } };
  return { status: 404, body: { error: { message: `mock: no route ${method} ${path}` } } };
}
let batchCalls = 0;
const server = http.createServer(async (req, res) => {
  let raw = '';
  for await (const c of req) raw += c;
  const url = new URL(req.url, 'http://localhost:4500');
  const send = (status, body) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
  if (req.headers.authorization !== 'Bearer mock-graph-token') return send(401, { error: { message: 'no auth' } });
  const p = url.pathname.replace(/^\/v1\.0/, '');
  if (p === '/organization') return send(200, { value: [{ id: TENANT, displayName: 'Contoso Pilot', tenantType: 'CIAM', verifiedDomains: [{ name: ISSUER, isInitial: true }] }] });
  if (p === '/applications' && /startswith\(displayName,'b2c-extensions-app'\)/.test(url.searchParams.get('$filter'))) return send(200, { value: [{ id: 'ext-obj', appId: '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0', displayName: 'b2c-extensions-app. Do not modify.' }] });
  if (p === '/applications/ext-obj/extensionProperties') return send(200, { value: ['clientOrgId', 'legacyOktaId', 'toBeMigrated'].map((n) => ({ name: EXT + n })) });
  if (p === '/users' && req.method === 'GET') {
    const email = url.searchParams.get('$filter')?.match(/issuerAssignedId eq '([^']+)'/)?.[1];
    return send(200, { value: [...users.values()].filter((u) => u.identities?.[0]?.issuerAssignedId === email).map((u) => ({ id: u.id, companyName: u.companyName ?? null })) });
  }
  if (p === '/$batch' && req.method === 'POST') {
    batchCalls++;
    const { requests } = JSON.parse(raw);
    if (requests.length > 20) return send(400, { error: { message: 'more than 20 requests' } });
    return send(200, { responses: requests.map((r) => ({ id: r.id, ...handle(r.method, r.url, r.body) })) });
  }
  send(404, { error: { message: `mock: no route ${req.method} ${p}` } });
});
await new Promise((ok) => server.listen(4500, 'localhost', ok));

try {
  // ---- Generator ----
  const genOut = join(tmp, '02-mapping', 'w13.ndjson');
  const g1 = await run('tools/gen-synthetic-users.js', ['--count', '120', '--out', genOut]);
  const gen = lines(genOut);
  const by = (k) => gen.reduce((a, u) => ({ ...a, [k(u)]: (a[k(u)] || 0) + 1 }), {});
  const personas = by((u) => u._synthetic.persona);
  check('gen: 120 Okta-shaped users, persona mix 60/24/12/12/6/6', gen.length === 120 && personas.standard === 60 && personas.premium === 24 && personas['MFA-SMS'] === 12 && personas['MFA-email'] === 12 && personas.locked === 6 && personas.federated === 6, JSON.stringify(personas) + g1.stderr);
  const statuses = by((u) => u.status);
  check('gen: statuses cover the W13 rules (STAGED 2, DEPROVISIONED 1, LOCKED_OUT 6), federated provider 6', statuses.STAGED === 2 && statuses.DEPROVISIONED === 1 && statuses.LOCKED_OUT === 6 && gen.filter((u) => u.credentials.provider.type === 'FEDERATION').length === 6, JSON.stringify(statuses));
  const genText = readFileSync(genOut, 'utf8');
  check('gen: no passwords in the output; reserved domain; fictional 555-01xx phones', !/password/i.test(genText) && gen.every((u) => u.profile.email.endsWith('@example.net')) && gen.filter((u) => u.profile.mobilePhone).every((u) => /^\+1 555 01\d\d$/.test(u.profile.mobilePhone)));
  const genOut2 = join(tmp, 'w13-again.ndjson');
  await run('tools/gen-synthetic-users.js', ['--count', '120', '--out', genOut2]);
  const h = (f) => createHash('sha256').update(readFileSync(f)).digest('hex');
  check('gen: same seed gives an identical set (idempotent reloads)', h(genOut) === h(genOut2));
  const genMail = join(tmp, 'w13-mailbox.ndjson');
  await run('tools/gen-synthetic-users.js', ['--count', '60', '--mailbox', 'qa.ciam@corp.example', '--out', genMail]);
  check('gen: --mailbox gives plus addresses on one test mailbox', lines(genMail).every((u, i) => u.profile.email === `qa.ciam+syn${String(i + 1).padStart(4, '0')}@corp.example`));

  // ---- Loader guards ----
  const realFile = join(tmp, 'real.ndjson');
  writeFileSync(realFile, gen.slice(0, 3).map(({ _synthetic, ...u }) => JSON.stringify(u)).join('\n') + '\n');
  let r = await run('tools/load-users.js', ['--tenant-id', TENANT, '--input', realFile]);
  check('load: synthetic mode refuses records without the generator marker', r.status !== 0 && /no synthetic marker/.test(r.stderr + r.stdout) && posts === 0, r.stderr + r.stdout);
  const fakeJwt = ['{"alg":"none"}', JSON.stringify({ tid: '99999999-9999-9999-9999-999999999999' }), ''].map((s) => Buffer.from(s).toString('base64url')).join('.');
  r = await run('tools/load-users.js', ['--tenant-id', TENANT, '--input', genOut], { ENTRA_ACCESS_TOKEN: fakeJwt });
  check('load: refuses a token issued for another tenant', r.status !== 0 && /Refusing to write to the wrong tenant/.test(r.stderr + r.stdout), r.stderr + r.stdout);

  // Pre-existing users: one real (no marker) and one synthetic left by an interrupted run.
  const realEmail = gen.find((u) => u._synthetic.persona === 'premium').profile.email;
  const realId = seed(realEmail, null);
  const strayEmail = gen.find((u) => u._synthetic.persona === 'MFA-SMS').profile.email;
  seed(strayEmail, 'CIAM-SYNTHETIC');

  // ---- Dry run ----
  r = await run('tools/load-users.js', ['--tenant-id', TENANT, '--input', genOut, '--dry-run']);
  const evid = () => readdirSync(join(tmp, 'evidence'));
  check('load --dry-run: plans 111, creates nothing, writes a reconciliation log, no credentials file', r.status === 0 && posts === 0 && /111 to create, 9 skipped/.test(r.stdout) && evid().some((f) => /^w13-load-aaaaaaaa-.*-dryrun\.csv$/.test(f)) && !existsSync(credFile), r.stdout + r.stderr);
  check('load: missing attribute and extensions become TODOs (accountTier)', /Custom attribute "accountTier" is not defined/.test(r.stdout), r.stdout);

  // ---- Real run ----
  r = await run('tools/load-users.js', ['--tenant-id', TENANT, '--input', genOut]);
  check('load: stops before creating anything when a custom attribute is missing in the tenant', r.status !== 0 && posts === 0 && /--skip-missing/.test(r.stderr + r.stdout), r.stderr);
  r = await run('tools/load-users.js', ['--tenant-id', TENANT, '--input', genOut, '--skip-missing']);
  const out = r.stdout + r.stderr;
  if (process.env.USERS_TEST_VERBOSE) console.log(out);
  const recLine = out.match(/input 120 = [^\n]*/)?.[0] || '';
  check('load: 109 created + 2 exists + 9 skipped = 120 (balanced)', r.status === 0 && created.length === 109 && /created 109/.test(recLine) && /exists 2/.test(recLine) && /skipped 9/.test(recLine) && /\(balanced\)/.test(recLine), `${r.status} ${recLine}`);
  check('load: $batch of at most 20, and a throttled request is retried after Retry-After', throttled === 1 && batchCalls >= 6 && /retrying in 1s/.test(out), `batches ${batchCalls}, throttled ${throttled}`);
  const locked = created.filter((u) => u.accountEnabled === false);
  const jit = created.filter((u) => u[`${EXT}toBeMigrated`] === true);
  check('load: W13 transform (LOCKED_OUT disabled, legacyOktaId kept, clientOrgId mapped, marker set, no accountTier)', locked.length === 6 && created.every((u) => /^00uSYN/.test(u[`${EXT}legacyOktaId`]) && /^ACME-\d{3}$/.test(u[`${EXT}clientOrgId`]) && u.companyName === 'CIAM-SYNTHETIC' && !Object.keys(u).some((k) => k.endsWith('accountTier')) && u.passwordPolicies === 'DisablePasswordExpiration'), JSON.stringify(created[0]));
  check('load: 5 users flagged toBeMigrated for the just-in-time demo', jit.length === 5);
  check('load: real (unmarked) user left untouched and reported', users.has(realId) && users.get(realId).companyName === null && /NOT a synthetic user/.test(readFileSync(join(tmp, 'evidence', evid().find((f) => /^w13-load-aaaaaaaa-\d{8}-\d{6}\.csv$/.test(f))), 'utf8')));
  const cred = readFileSync(credFile, 'utf8').trim().split(/\r?\n/);
  const passwords = created.map((u) => u.passwordProfile.password);
  const testerPw = cred.slice(1).map((l) => l.split(',')[2].replace(/"/g, '')).filter(Boolean);
  check('load: credentials file has the 109 created users; JIT users get a legacy password, not their Entra one', cred.length === 110 && testerPw.length === 104 && testerPw.every((p) => passwords.includes(p)) && jit.every((u) => !testerPw.includes(u.passwordProfile.password)), `lines ${cred.length}, pw ${testerPw.length}`);
  const allEvidence = evid().map((f) => readFileSync(join(tmp, 'evidence', f), 'utf8')).join('\n') + out;
  check('load: no password in stdout, run log or reconciliation CSV', !passwords.some((p) => allEvidence.includes(p)));
  const st = JSON.parse(readFileSync(stateFilePath, 'utf8'));
  check('load: state records 110 synthetic users (109 created + 1 adopted from an interrupted run)', st.created.length === 110 && st.created.some((c) => c.email === strayEmail) && !st.created.some((c) => c.email === realEmail));

  // ---- Rerun is idempotent ----
  const before = readFileSync(credFile, 'utf8');
  r = await run('tools/load-users.js', ['--tenant-id', TENANT, '--input', genOut, '--skip-missing']);
  check('load rerun: nothing new, 111 exists, credentials file unchanged', created.length === 109 && /exists 111/.test(r.stdout) && readFileSync(credFile, 'utf8') === before, r.stdout.slice(-800));

  // ---- Teardown ----
  r = await run('tools/load-users.js', ['--tenant-id', TENANT, '--teardown']);
  check('teardown: refused without --yes', r.status !== 0 && /--yes/.test(r.stderr + r.stdout) && users.size === 111);
  r = await run('tools/load-users.js', ['--tenant-id', TENANT, '--teardown', '--yes']);
  check('teardown: deletes the 110 marked users, keeps the real one, empties the state', /110 user\(s\) deleted/.test(r.stdout) && users.size === 1 && users.has(realId) && JSON.parse(readFileSync(stateFilePath, 'utf8')).created.length === 0, r.stdout.slice(-800) + r.stderr);
} catch (e) {
  check('users tests completed', false, e.stack);
} finally {
  server.close();
  rmSync(tmp, { recursive: true, force: true });
  rmSync(credFile, { force: true });
  rmSync(stateFilePath, { force: true });
  const failed = results.filter((x) => !x).length;
  console.log(`\n${results.length - failed}/${results.length} checks passed`);
  process.exitCode = failed ? 1 : 0;
}
