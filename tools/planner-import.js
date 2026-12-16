#!/usr/bin/env node
// Imports a task list (CSV) into a Microsoft Planner plan through Microsoft Graph. Planner itself has no import,
// so this creates the buckets, tasks, dates, priorities, notes and checklists. Reruns skip tasks whose title
// already exists in the plan.
// Usage: planner-import.cmd --plan-id <id> --csv <file> [--dry-run]
// Token: PLANNER_TOKEN = a delegated Graph token with Tasks.ReadWrite (and User.ReadBasic.All to resolve
// AssignedTo emails), for the tenant where the plan lives.
// CSV columns: Bucket, Title, Start, Due (YYYY-MM-DD), Priority (Urgent|Important|Medium|Low), AssignedTo
// (emails separated by ;), Description, Checklist (items separated by " | ", max 20).
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { httpClient, log, parseFlags, printSummary, startRunLog } from '../setup/lib/common.js';

const HELP = `Usage: planner-import.cmd --plan-id <planId> --csv <tasks.csv> [--dry-run] [--time-utc 15:00]

  --plan-id <id>     the plan's ID: open the plan in Planner and copy it from the URL (.../plan/<id>...)
  --csv <file>       task list; columns Bucket, Title, Start, Due, Priority, AssignedTo, Description, Checklist
  --time-utc <hh:mm> time of day for start/due dates (default 15:00 UTC = 08:00 Arizona)
  --dry-run          read the plan and print what would be created

Token (PowerShell, delegated, Tasks.ReadWrite):
  $t = Read-Host "Graph token" -AsSecureString; $env:PLANNER_TOKEN = [Net.NetworkCredential]::new("", $t).Password
  (copy it from Graph Explorer > Access token after consenting to Tasks.ReadWrite)`;

export function parseCsv(text) {
  const rows = [];
  let row = [];
  let cell = '';
  let quoted = false;
  text = text.replace(/^﻿/, '');
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') {
        cell += '"';
        i++;
      } else if (c === '"') quoted = false;
      else cell += c;
    } else if (c === '"') quoted = true;
    else if (c === ',') {
      row.push(cell);
      cell = '';
    } else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(cell);
      if (row.some((x) => x !== '')) rows.push(row);
      row = [];
      cell = '';
    } else cell += c;
  }
  if (cell !== '' || row.length) {
    row.push(cell);
    if (row.some((x) => x !== '')) rows.push(row);
  }
  const [header, ...body] = rows;
  return body.map((r) => Object.fromEntries(header.map((h, i) => [h.trim(), (r[i] ?? '').trim()])));
}

const PRIORITY = { urgent: 1, important: 3, medium: 5, low: 9 };

if (process.argv[1]?.replace(/\\/g, '/').endsWith('tools/planner-import.js')) {
  const opts = parseFlags(process.argv.slice(2), { planId: '', csv: '', timeUtc: '15:00', dryRun: false, help: false });
  if (opts.help || !opts.planId || !opts.csv) {
    console.log(HELP);
    process.exit(opts.help ? 0 : 1);
  }
  const token = process.env.PLANNER_TOKEN;
  if (!token) throw new Error('Set PLANNER_TOKEN (see --help)');
  if (!/^\d{2}:\d{2}$/.test(opts.timeUtc)) throw new Error('--time-utc must be hh:mm');
  const dryRun = opts.dryRun;
  startRunLog(`planner-import${dryRun ? '-dryrun' : ''}`);
  const graph = httpClient({ base: process.env.GRAPH_BASE || 'https://graph.microsoft.com/v1.0', authHeaders: async () => ({ authorization: `Bearer ${token}` }), dryRun, label: 'Graph' });

  // ---- Validate the file before touching the plan ----
  const tasks = parseCsv(readFileSync(opts.csv, 'utf8'));
  const problems = [];
  const iso = (d, label, n) => {
    if (!d) return null;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(d) || Number.isNaN(Date.parse(d))) {
      problems.push(`row ${n}: ${label} "${d}" is not YYYY-MM-DD`);
      return null;
    }
    return `${d}T${opts.timeUtc}:00Z`;
  };
  tasks.forEach((t, i) => {
    const n = i + 2;
    if (!t.Bucket || !t.Title) problems.push(`row ${n}: Bucket and Title are required`);
    if (t.Title.length > 255) problems.push(`row ${n}: Title longer than 255 characters`);
    t.start = iso(t.Start, 'Start', n);
    t.due = iso(t.Due, 'Due', n);
    if (t.start && t.due && t.start > t.due) problems.push(`row ${n}: Start after Due`);
    t.priority = t.Priority ? PRIORITY[t.Priority.toLowerCase()] : 5;
    if (!t.priority) problems.push(`row ${n}: Priority must be Urgent, Important, Medium or Low`);
    t.items = t.Checklist ? t.Checklist.split(' | ').map((x) => x.trim()).filter(Boolean) : [];
    if (t.items.length > 20) problems.push(`row ${n}: ${t.items.length} checklist items (Planner allows 20)`);
    if (t.items.some((x) => x.length > 100)) problems.push(`row ${n}: a checklist item is longer than 100 characters`);
    t.assignees = t.AssignedTo ? t.AssignedTo.split(';').map((x) => x.trim()).filter(Boolean) : [];
  });
  if (problems.length) throw new Error(`CSV has ${problems.length} problem(s):\n  ${problems.join('\n  ')}`);
  log.ok(`${tasks.length} task(s) in ${opts.csv}, ${new Set(tasks.map((t) => t.Bucket)).size} bucket(s)`);

  // ---- Plan, buckets, existing tasks ----
  const plan = (await graph('GET', `/planner/plans/${opts.planId}`)).data;
  log.step(`Plan "${plan.title}"`);
  const buckets = new Map((await graph('GET', `/planner/plans/${opts.planId}/buckets`)).data.value.map((b) => [b.name, b.id]));
  const existing = new Set();
  for (let url = `/planner/plans/${opts.planId}/tasks?$select=id,title`; url; ) {
    const { data } = await graph('GET', url);
    data.value.forEach((t) => existing.add(t.title));
    url = data['@odata.nextLink'];
  }
  // Without an orderHint Planner puts a new bucket first, so create missing buckets last-to-first to keep the
  // CSV's order left to right.
  const missing = [...new Set(tasks.map((t) => t.Bucket))].filter((name) => !buckets.has(name));
  for (const name of missing.reverse()) {
    const r = await graph('POST', '/planner/buckets', { name, planId: opts.planId });
    buckets.set(name, r.data?.id || `<bucket ${name}>`);
    log.ok(`Bucket "${name}"`);
  }

  // ---- Assignees: email -> user id ----
  const ids = new Map();
  for (const email of new Set(tasks.flatMap((t) => t.assignees))) {
    const r = await graph('GET', `/users/${encodeURIComponent(email)}?$select=id`, undefined, { allowStatus: [404] });
    if (r.status === 404) log.manual(`Assignee ${email} not found; tasks for them are created unassigned`);
    else ids.set(email, r.data.id);
  }

  // ---- Tasks ----
  let created = 0;
  let skipped = 0;
  for (const t of tasks) {
    if (existing.has(t.Title)) {
      skipped++;
      continue;
    }
    const assignments = Object.fromEntries(t.assignees.filter((e) => ids.has(e)).map((e) => [ids.get(e), { '@odata.type': '#microsoft.graph.plannerAssignment', orderHint: ' !' }]));
    const r = await graph('POST', '/planner/tasks', {
      planId: opts.planId,
      bucketId: buckets.get(t.Bucket),
      title: t.Title,
      ...(t.start ? { startDateTime: t.start } : {}),
      ...(t.due ? { dueDateTime: t.due } : {}),
      priority: t.priority,
      ...(Object.keys(assignments).length ? { assignments } : {}),
    });
    created++;
    if (dryRun || (!t.Description && !t.items.length)) continue;
    // Details (notes + checklist) need the details object's ETag in If-Match.
    const details = await graph('GET', `/planner/tasks/${r.data.id}/details`, undefined, { retry404: 5 });
    const checklist = Object.fromEntries(t.items.map((title) => [randomUUID(), { '@odata.type': 'microsoft.graph.plannerChecklistItem', title, isChecked: false }]));
    await graph('PATCH', `/planner/tasks/${r.data.id}/details`, { ...(t.Description ? { description: t.Description } : {}), ...(t.items.length ? { checklist, previewType: 'checklist' } : {}) }, { headers: { 'if-match': details.data['@odata.etag'], prefer: 'return=minimal' } });
  }
  log.step('Done');
  log.info(`${created} task(s) ${dryRun ? 'planned' : 'created'}, ${skipped} skipped (title already in the plan)`);
  printSummary();
}
