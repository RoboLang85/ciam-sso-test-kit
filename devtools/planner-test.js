// Offline tests for tools/planner-import.js against a mock Microsoft Graph Planner API (port 4800). DEV ONLY.
// Optional: node devtools/planner-test.js <your tasks.csv> also imports that file into the mock.
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseCsv } from '../tools/planner-import.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const tmp = mkdtempSync(join(tmpdir(), 'sso-planner-test-'));
const PLAN = 'plan-123';
const TOKEN = 'planner-token-SECRET';
const results = [];
const check = (name, ok, detail = '') => {
  results.push(ok);
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || !detail ? '' : `  -> ${String(detail).slice(0, 500)}`}`);
};
const run = (args, env = {}) =>
  new Promise((done) => {
    const p = spawn(process.execPath, ['tools/planner-import.js', ...args], { cwd: root, env: { ...process.env, SETUP_LOG_DIR: join(tmp, 'logs'), GRAPH_BASE: 'http://localhost:4800/v1.0', PLANNER_TOKEN: TOKEN, ...env } });
    let out = '';
    p.stdout.on('data', (d) => (out += d));
    p.stderr.on('data', (d) => (out += d));
    p.on('close', (status) => done({ status, out }));
  });

// ---- Mock Planner ----
let db;
const reset = () => (db = { buckets: [{ id: 'b-existing', name: 'Existing bucket', planId: PLAN, seq: 0 }], tasks: [], details: new Map(), seq: 1, writes: 0, badIfMatch: 0 });
reset();
const server = http.createServer(async (req, res) => {
  let raw = '';
  for await (const c of req) raw += c;
  const body = raw ? JSON.parse(raw) : undefined;
  const url = new URL(req.url, 'http://x');
  const p = url.pathname.replace(/^\/v1\.0/, '');
  const send = (status, b, headers = {}) => res.writeHead(status, { 'content-type': 'application/json', ...headers }).end(b === undefined ? '' : JSON.stringify(b));
  if (req.headers.authorization !== `Bearer ${TOKEN}`) return send(401, { error: { message: 'auth' } });
  if (req.method !== 'GET') db.writes++;
  if (p === `/planner/plans/${PLAN}`) return send(200, { id: PLAN, title: 'CIAM pilot' });
  if (p === `/planner/plans/${PLAN}/buckets`) return send(200, { value: db.buckets });
  if (p === `/planner/plans/${PLAN}/tasks`) {
    // two pages to exercise @odata.nextLink
    const page = Number(url.searchParams.get('page') || 0);
    const slice = db.tasks.slice(page * 5, page * 5 + 5).map(({ id, title }) => ({ id, title }));
    return send(200, { value: slice, ...(db.tasks.length > (page + 1) * 5 ? { '@odata.nextLink': `http://localhost:4800/v1.0/planner/plans/${PLAN}/tasks?page=${page + 1}` } : {}) });
  }
  if (p === '/planner/buckets' && req.method === 'POST') {
    if (body.planId !== PLAN || !body.name) return send(400, { error: { message: 'bad bucket' } });
    // No orderHint: Planner puts the new bucket first.
    const b = { id: randomUUID(), name: body.name, planId: PLAN, seq: -db.seq++ };
    db.buckets.push(b);
    return send(201, b);
  }
  let m = p.match(/^\/users\/(.+)$/);
  if (m) return decodeURIComponent(m[1]) === 'pat@contoso.example' ? send(200, { id: 'user-pat' }) : send(404, { error: { message: 'not found' } });
  if (p === '/planner/tasks' && req.method === 'POST') {
    if (!db.buckets.some((b) => b.id === body.bucketId)) return send(400, { error: { message: 'unknown bucket' } });
    if (![1, 3, 5, 9].includes(body.priority)) return send(400, { error: { message: 'bad priority' } });
    const t = { id: randomUUID(), ...body };
    db.tasks.push(t);
    db.details.set(t.id, { etag: `W/"${randomUUID()}"`, description: '', checklist: {} });
    return send(201, t);
  }
  m = p.match(/^\/planner\/tasks\/([^/]+)\/details$/);
  if (m) {
    const d = db.details.get(m[1]);
    if (!d) return send(404, { error: { message: 'not found' } });
    if (req.method === 'GET') return send(200, { id: m[1], '@odata.etag': d.etag, description: d.description, checklist: d.checklist });
    if (req.method === 'PATCH') {
      if (req.headers['if-match'] !== d.etag) {
        db.badIfMatch++;
        return send(412, { error: { message: 'precondition failed' } });
      }
      if (Object.keys(body.checklist || {}).length > 20) return send(400, { error: { message: 'too many checklist items' } });
      Object.assign(d, body, { etag: `W/"${randomUUID()}"` });
      return send(204);
    }
  }
  send(404, { error: { message: `mock: no route ${req.method} ${p}` } });
});
await new Promise((ok) => server.listen(4800, 'localhost', ok));

const csv = (rows) => ['"Bucket","Title","Start","Due","Priority","AssignedTo","Description","Checklist"', ...rows.map((r) => r.map((c) => `"${String(c).replace(/"/g, '""')}"`).join(','))].join('\r\n') + '\r\n';
const good = join(tmp, 'tasks.csv');
writeFileSync(good, csv([
  ['A · Readiness', 'Install package', '2027-01-04', '2027-01-05', 'Urgent', 'pat@contoso.example', 'Run the self-test, "quoted", with commas', 'Hash matches | Extract | run-tests.cmd passes'],
  ['A · Readiness', 'Proxy check', '2027-01-04', '2027-01-04', 'Important', '', '', ''],
  ['B · Build', 'W1: attributes', '2027-01-05', '2027-01-06', 'Medium', 'nobody@contoso.example', 'Line one\nline two', 'Copy | Transform | Implement | Verify | Record'],
  ['C · Test', 'V01: sign-up', '', '', 'Low', '', '', ''],
  ['Existing bucket', 'Goes into the existing bucket', '2027-01-07', '2027-01-07', 'Medium', '', '', ''],
  ['C · Test', 'V02: MFA', '2027-01-08', '2027-01-08', 'Important', '', '', 'Entra | Okta'],
]));

try {
  check('CSV parser: quotes, commas, embedded newlines', parseCsv(readFileSync(good, 'utf8'))[2].Description === 'Line one\nline two' && parseCsv(readFileSync(good, 'utf8'))[0].Description.includes('"quoted", with commas'));

  let r = await run(['--plan-id', PLAN, '--csv', good, '--dry-run']);
  check('dry run: plans buckets and tasks, writes nothing', r.status === 0 && db.writes === 0 && /plan POST \/planner\/buckets/.test(r.out) && /6 task\(s\) planned/.test(r.out), r.out.slice(-800));

  r = await run(['--plan-id', PLAN, '--csv', good]);
  const order = [...db.buckets].sort((a, b) => a.seq - b.seq).map((b) => b.name);
  check('creates the 3 missing buckets in CSV order (left to right) and reuses the existing one', r.status === 0 && db.buckets.length === 4 && order.slice(0, 3).join('|') === 'A · Readiness|B · Build|C · Test', order.join('|') + r.out.slice(-600));
  const t0 = db.tasks.find((t) => t.title === 'Install package');
  check('task fields: bucket, dates at 15:00 UTC, priority mapping, assignment by email', db.tasks.length === 6 && t0.startDateTime === '2027-01-04T15:00:00Z' && t0.dueDateTime === '2027-01-05T15:00:00Z' && t0.priority === 1 && t0.assignments?.['user-pat'] && db.tasks.find((t) => t.title === 'V01: sign-up').priority === 9 && !('startDateTime' in db.tasks.find((t) => t.title === 'V01: sign-up')));
  const d0 = db.details.get(t0.id);
  check('details: description and checklist written with If-Match, checklist preview', d0.description.includes('quoted') && Object.values(d0.checklist).map((c) => c.title).join('|') === 'Hash matches|Extract|run-tests.cmd passes' && d0.previewType === 'checklist' && db.badIfMatch === 0);
  check('unknown assignee becomes a TODO; task still created unassigned', /nobody@contoso\.example not found/.test(r.out) && !db.tasks.find((t) => t.title === 'W1: attributes').assignments);
  check('token never printed or logged', !r.out.includes(TOKEN));

  const writesBefore = db.writes;
  r = await run(['--plan-id', PLAN, '--csv', good]);
  check('rerun is idempotent: existing titles skipped (paged task list), nothing written', r.status === 0 && db.writes === writesBefore && /0 task\(s\) created, 6 skipped/.test(r.out), r.out.slice(-400));

  const bad = join(tmp, 'bad.csv');
  writeFileSync(bad, csv([
    ['X', 'Bad date', '2027-13-01', '2027-01-01', 'Medium', '', '', ''],
    ['X', 'Backwards', '2027-02-02', '2027-01-01', 'Medium', '', '', ''],
    ['X', 'Bad priority', '', '', 'Critical', '', '', ''],
    ['X', 'Too many items', '', '', 'Low', '', '', Array.from({ length: 21 }, (_, i) => `item ${i}`).join(' | ')],
    ['', 'No bucket', '', '', 'Low', '', '', ''],
  ]));
  const w = db.writes;
  r = await run(['--plan-id', PLAN, '--csv', bad]);
  check('invalid CSV rejected before any write (date, order, priority, 21 checklist items, missing bucket)', r.status !== 0 && db.writes === w && /5 problem\(s\)/.test(r.out), r.out.slice(-600));

  const extra = process.argv[2];
  if (extra) {
    reset();
    r = await run(['--plan-id', PLAN, '--csv', extra]);
    const n = parseCsv(readFileSync(extra, 'utf8')).length;
    check(`imports ${extra}: ${n} tasks, all details written`, r.status === 0 && db.tasks.length === n && db.badIfMatch === 0, r.out.slice(-800));
  }
} catch (e) {
  check('planner tests completed', false, e.stack);
} finally {
  server.close();
  rmSync(tmp, { recursive: true, force: true });
  const failed = results.filter((x) => !x).length;
  console.log(`\n${results.length - failed}/${results.length} checks passed`);
  process.exitCode = failed ? 1 : 0;
}
