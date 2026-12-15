#!/usr/bin/env node
// Runbook W13: loads users from an Okta-shaped export (synthetic from gen-synthetic-users.cmd, or a real
// GET /api/v1/users export at cutover) into an Entra External ID tenant with Graph POST /$batch.
// Applies the W13 transform table, honors 429/Retry-After per request, and writes a reconciliation log.
// Synthetic mode (default) refuses any record without the generator's marker: no real person in a pilot tenant.
// Usage: load-users.cmd --tenant-id <id> --input 02-mapping\w13-synthetic-users.ndjson [--dry-run]
//        load-users.cmd --tenant-id <id> --teardown --yes
import { randomBytes, randomInt } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { log, parseFlags, printSummary, root, sleep, startRunLog, stateFile, writeSecretFile } from '../setup/lib/common.js';
import { connectGraph } from '../setup/lib/graph-auth.js';

const HELP = `Usage: load-users.cmd --tenant-id <id> --input <users.ndjson> [options]

  --tenant-id <id>       external tenant ID (required)
  --input <file>         Okta-shaped NDJSON: gen-synthetic-users.cmd output, or an Okta users export
  --mode <m>             synthetic (default) | migration (real users; cutover only, needs --yes)
  --attributes <list>    custom profile fields to copy (default: every non-base profile field found)
  --jit-count <n>        synthetic: flag n ACTIVE users toBeMigrated for the just-in-time demo (default 5)
  --include-staged       create STAGED/PROVISIONED users (default: skip, per the W13 policy row)
  --skip-missing         load even if some custom attributes are not defined in the tenant (they stay empty)
  --dry-run              read the tenant, plan every user, write the reconciliation log; create nothing
  --teardown --yes       delete the synthetic users this tool created in the tenant (state file + marker check)
  --subdomain <name>     tenant subdomain if /organization cannot be read
  --allow-workforce      allow a non-CIAM tenant (do not use for the pilot)

Auth: ENTRA_ACCESS_TOKEN, or ENTRA_SETUP_CLIENT_ID + ENTRA_SETUP_KEY_FILE + ENTRA_SETUP_CERT_FILE
(Graph: User.ReadWrite.All, Application.Read.All, Organization.Read.All).

Outputs: evidence\\w13-load-<tenant>-<time>.csv (reconciliation, no secrets);
synthetic mode also certs\\synthetic-credentials-<tenant>.csv (owner-only; never upload; delete at G5).`;

const MARKER = 'CIAM-SYNTHETIC'; // companyName on every synthetic user; teardown deletes only users carrying it
const BASE_FIELDS = new Set(['login', 'email', 'firstName', 'lastName', 'displayName', 'mobilePhone', 'secondEmail', 'middleName', 'honorificPrefix', 'honorificSuffix', 'nickName', 'title', 'primaryPhone', 'streetAddress', 'city', 'state', 'zipCode', 'countryCode', 'postalAddress', 'preferredLanguage', 'locale', 'timezone', 'userType', 'employeeNumber', 'costCenter', 'organization', 'division', 'department', 'managerId', 'manager', 'profileUrl']);

const opts = parseFlags(process.argv.slice(2), { tenantId: '', input: '', mode: 'synthetic', attributes: '', jitCount: '5', includeStaged: false, skipMissing: false, dryRun: false, teardown: false, yes: false, subdomain: '', allowWorkforce: false, help: false });
if (opts.help || !opts.tenantId || (!opts.input && !opts.teardown)) {
  console.log(HELP);
  process.exit(opts.help ? 0 : 1);
}
if (!/^[0-9a-f-]{36}$/i.test(opts.tenantId)) throw new Error('--tenant-id must be the tenant GUID');
if (!['synthetic', 'migration'].includes(opts.mode)) throw new Error('--mode must be synthetic or migration');
const synthetic = opts.mode === 'synthetic';
const dryRun = opts.dryRun;
const tenant8 = opts.tenantId.slice(0, 8);
const state = stateFile(`users-${opts.tenantId}`);
startRunLog(`w13-load-${tenant8}${opts.teardown ? '-teardown' : ''}${dryRun ? '-dryrun' : ''}`);

const { graph } = await connectGraph(opts.tenantId, { dryRun });

// Up to 20 requests per $batch; failed-but-retryable requests (429, 5xx) go round again after Retry-After.
async function runBatch(requests, onResult) {
  let pending = requests;
  for (let round = 0; pending.length && round < 6; round++) {
    const retry = [];
    let waitS = 0;
    for (let i = 0; i < pending.length; i += 20) {
      const chunk = pending.slice(i, i + 20);
      const { data } = await graph('POST', '/$batch', { requests: chunk.map(({ id, method, url, body }) => ({ id, method, url, ...(body ? { body, headers: { 'Content-Type': 'application/json' } } : {}) })) });
      for (const r of data.responses) {
        const req = chunk.find((c) => c.id === String(r.id));
        if ((r.status === 429 || r.status >= 500) && round < 5) {
          retry.push(req);
          waitS = Math.max(waitS, Number(r.headers?.['Retry-After'] || r.headers?.['retry-after']) || 2 ** round);
        } else await onResult(req, r);
      }
    }
    if (retry.length) {
      log.info(`${retry.length} request(s) throttled or failed temporarily; retrying in ${waitS}s`);
      await sleep(waitS * 1000);
    }
    pending = retry;
  }
}
const odataQuote = (s) => s.replace(/'/g, "''");

// ---------- Preflight: right tenant, issuer domain, directory extensions ----------
log.step('Preflight');
let org = null;
try {
  org = (await graph('GET', '/organization?$select=id,displayName,tenantType,verifiedDomains')).data.value[0];
} catch (e) {
  log.warn(`Cannot read /organization (${e.message}); relying on the token's tenant check`);
}
if (org) {
  if (org.id !== opts.tenantId) throw new Error('Organization ID does not match --tenant-id');
  if (org.tenantType && org.tenantType !== 'CIAM' && !opts.allowWorkforce) throw new Error(`Tenant type is ${org.tenantType}, not an external tenant (CIAM). Refusing.`);
  log.ok(`Tenant ${org.displayName} (${org.id}), type ${org.tenantType || 'unknown'}`);
}
const subdomain = opts.subdomain || org?.verifiedDomains?.find((d) => d.isInitial)?.name?.replace(/\.onmicrosoft\.com$/i, '');
if (!subdomain) throw new Error('Tenant subdomain unknown: pass --subdomain <name>');
const issuer = `${subdomain}.onmicrosoft.com`;

// ---------- Teardown (synthetic users only) ----------
if (opts.teardown) {
  const s = state.read();
  if (!s?.created?.length) throw new Error(`No users recorded in ${state.path}; nothing to tear down.`);
  if (!opts.yes && !dryRun) throw new Error(`Teardown deletes ${s.created.length} user(s) recorded in the state file. Re-run with --yes to confirm.`);
  log.step(`Teardown: ${s.created.length} recorded user(s)`);
  const toDelete = [];
  const kept = [];
  await runBatch(s.created.map((u, i) => ({ id: String(i), method: 'GET', url: `/users/${u.id}?$select=id,companyName`, user: u })), async (req, r) => {
    if (r.status === 404) return log.info(`${req.user.email}: already gone`);
    if (r.status !== 200) return kept.push({ ...req.user, why: `lookup HTTP ${r.status}` });
    if (r.body.companyName !== MARKER) return kept.push({ ...req.user, why: `companyName is not ${MARKER}` });
    toDelete.push(req.user);
  });
  for (const k of kept) log.manual(`${k.email} (${k.id}) not deleted: ${k.why}. Check it by hand.`);
  if (dryRun) {
    toDelete.forEach((u) => log.plan(`DELETE /users/${u.id} (${u.email})`));
  } else {
    let deleted = 0;
    await runBatch(toDelete.map((u, i) => ({ id: String(i), method: 'DELETE', url: `/users/${u.id}`, user: u })), async (req, r) => {
      if (r.status === 204 || r.status === 404) {
        deleted++;
        return;
      }
      kept.push({ ...req.user, why: `delete HTTP ${r.status}` });
      log.manual(`${req.user.email}: delete failed (HTTP ${r.status}); rerun the teardown`);
    });
    log.ok(`${deleted} user(s) deleted (soft-deleted for 30 days; purge under Deleted users if required)`);
    // Keep only users whose lookup or delete failed, so a rerun retries them; marker mismatches are dropped (TODO above).
    state.write({ ...s, created: kept.filter((k) => !k.why.startsWith('companyName')), tornDownAt: new Date().toISOString() });
    log.info(`Delete certs\\synthetic-credentials-${tenant8}.csv from the laptop: those passwords no longer work.`);
  }
  printSummary();
  process.exit(0);
}

// ---------- Read and check the input ----------
const records = readFileSync(resolve(opts.input), 'utf8').replace(/^﻿/, '').split(/\r?\n/).filter((l) => l.trim()).map((l, i) => {
  try {
    return JSON.parse(l);
  } catch {
    throw new Error(`${opts.input} line ${i + 1} is not JSON`);
  }
});
if (!records.length) throw new Error(`${opts.input} holds no users`);
if (synthetic) {
  const real = records.filter((r) => !r._synthetic);
  if (real.length) throw new Error(`${real.length} record(s) have no synthetic marker (first: ${real[0].id}). Pilot tenants take synthetic users only; use --mode migration only at cutover.`);
} else {
  if (records.some((r) => r._synthetic)) throw new Error('Synthetic records in a migration run: use --mode synthetic.');
  if (!opts.yes && !dryRun) throw new Error('Migration mode creates real people in the tenant. Run --dry-run first, then re-run with --yes.');
  log.warn('Migration mode: real user data. Run only in the production cutover window, from an approved machine.');
}

// Directory extensions live on the tenant's b2c-extensions-app: extension_<appId without dashes>_<name>.
const wanted = opts.attributes ? opts.attributes.split(',').map((s) => s.trim()).filter(Boolean) : [...new Set(records.flatMap((r) => Object.keys(r.profile || {}).filter((k) => !BASE_FIELDS.has(k))))];
const extNames = new Map();
try {
  const extApp = (await graph('GET', "/applications?$filter=startswith(displayName,'b2c-extensions-app')&$select=id,appId,displayName")).data.value[0];
  if (!extApp) throw new Error('b2c-extensions-app not found');
  const prefix = `extension_${extApp.appId.replace(/-/g, '')}_`;
  const props = (await graph('GET', `/applications/${extApp.id}/extensionProperties?$select=name`)).data.value.map((p) => p.name);
  for (const name of [...wanted, 'legacyOktaId', 'toBeMigrated']) if (props.includes(prefix + name)) extNames.set(name, prefix + name);
  log.ok(`Directory extensions found: ${[...extNames.keys()].join(', ') || 'none'}`);
} catch (e) {
  log.warn(`Cannot read directory extensions (${e.message})`);
}
const missing = wanted.filter((name) => !extNames.has(name));
for (const name of missing) log.manual(`Custom attribute "${name}" is not defined in the tenant: create it (W1) before loading. A rerun does not update users already created.`);
if (missing.length && !dryRun && !opts.skipMissing) throw new Error(`Custom attribute(s) not in the tenant: ${missing.join(', ')}. Create them (W1) first, or pass --skip-missing to load without them.`);
for (const name of ['legacyOktaId', 'toBeMigrated']) if (!extNames.has(name)) log.manual(`Directory extension "${name}" is missing: create it (W1, runbook R29 and W13 step 4) before the just-in-time demo.`);

// ---------- Transform (runbook W13 table) ----------
const pw = (len) => {
  const sets = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!#%*+-=?@^_'];
  const all = sets.join('');
  const chars = sets.map((s) => s[randomInt(s.length)]);
  while (chars.length < len) chars.push(all[randomInt(all.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
};
const unusable = () => randomBytes(32).toString('base64url') + 'aA1!'; // never stored or shown
let jitLeft = synthetic ? Math.max(0, Number(opts.jitCount) || 0) : Infinity;

const plan = records.map((r, i) => {
  const p = r.profile || {};
  const email = String(p.email || p.login || '').toLowerCase();
  const row = { key: String(i), oktaId: r.id, persona: r._synthetic?.persona || '', email, oktaStatus: r.status, provider: r.credentials?.provider?.type || 'OKTA' };
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return { ...row, result: 'skipped', reason: 'no valid email/login' };
  if (r.status === 'DEPROVISIONED') return { ...row, result: 'skipped', reason: 'DEPROVISIONED: not migrated (retention policy decides)' };
  if (['STAGED', 'PROVISIONED'].includes(r.status) && !opts.includeStaged) return { ...row, result: 'skipped', reason: `${r.status}: never activated; skipped by policy (--include-staged to create)` };
  if (['FEDERATION', 'SOCIAL'].includes(row.provider)) return { ...row, result: 'skipped', reason: `${row.provider}: created at first sign-in through the W6 IdP` };
  const enabled = !['SUSPENDED', 'LOCKED_OUT'].includes(r.status);
  const resetNeeded = ['PASSWORD_EXPIRED', 'RECOVERY'].includes(r.status) || ['STAGED', 'PROVISIONED'].includes(r.status);
  const jit = enabled && !resetNeeded && extNames.has('toBeMigrated') && jitLeft > 0;
  if (jit) jitLeft--;
  // Synthetic users get a usable password for testers (written to the owner-only file), except
  // just-in-time users, whose Entra password is unusable until the legacy check migrates it.
  const password = synthetic && !jit ? pw(20) : unusable();
  const body = {
    accountEnabled: enabled,
    displayName: `${p.firstName || ''} ${p.lastName || ''}`.trim() || email,
    ...(p.firstName ? { givenName: p.firstName } : {}),
    ...(p.lastName ? { surname: p.lastName } : {}),
    mail: email,
    ...(p.mobilePhone ? { mobilePhone: p.mobilePhone } : {}),
    identities: [{ signInType: 'emailAddress', issuer, issuerAssignedId: email }],
    passwordProfile: { password, forceChangePasswordNextSignIn: false },
    passwordPolicies: 'DisablePasswordExpiration',
    ...(synthetic ? { companyName: MARKER } : {}),
  };
  for (const name of wanted) if (extNames.has(name) && p[name] !== undefined && p[name] !== null) body[extNames.get(name)] = p[name];
  if (extNames.has('legacyOktaId')) body[extNames.get('legacyOktaId')] = r.id;
  if (jit) body[extNames.get('toBeMigrated')] = true;
  return {
    ...row,
    result: 'planned',
    accountEnabled: enabled,
    toBeMigrated: jit,
    reason: [!enabled && `${r.status} -> accountEnabled false`, resetNeeded && 'password reset required at first sign-in', jit && 'just-in-time migration demo'].filter(Boolean).join('; '),
    body,
    secret: synthetic ? (jit ? { legacyPassword: pw(20) } : { password }) : null,
  };
});

const toCreate = plan.filter((p) => p.result === 'planned');
log.step(`Plan: ${records.length} input, ${toCreate.length} to create, ${plan.length - toCreate.length} skipped by rule`);
if (synthetic && toCreate.some((p) => p.persona === 'MFA-email') && toCreate.every((p) => /@example\.(net|com|org)$/.test(p.email))) {
  log.warn('Sign-in names use a reserved example domain: email one-time codes cannot be received. Regenerate with --mailbox for MFA-email tests.');
}

// ---------- Create ----------
const prior = state.read() || { tenantId: opts.tenantId, created: [] };
if (dryRun) {
  toCreate.forEach((p) => log.plan(`POST /users ${p.email}${p.reason ? ` (${p.reason})` : ''}`));
} else {
  await runBatch(toCreate.map((p) => ({ id: p.key, method: 'POST', url: '/users', body: p.body, row: p })), async (req, r) => {
    const row = req.row;
    if (r.status === 201) {
      row.result = 'created';
      row.entraObjectId = r.body.id;
      prior.created.push({ id: r.body.id, email: row.email, persona: row.persona });
      return;
    }
    const msg = r.body?.error?.message || `HTTP ${r.status}`;
    if (/already exists|ObjectConflict|same value/i.test(msg)) {
      const found = (await graph('GET', `/users?$filter=identities/any(c:c/issuerAssignedId eq '${odataQuote(row.email)}' and c/issuer eq '${odataQuote(issuer)}')&$select=id,companyName`)).data.value[0];
      const ours = synthetic && found?.companyName === MARKER;
      row.result = 'exists';
      row.entraObjectId = found?.id || '';
      row.reason = `already in the tenant; password unchanged${found && synthetic && !ours ? '; NOT a synthetic user, left untouched' : ''}`;
      row.secret = null;
      // A synthetic user from an earlier or interrupted run: record it so the teardown removes it too.
      if (ours && !prior.created.some((c) => c.id === found.id)) prior.created.push({ id: found.id, email: row.email, persona: row.persona });
      return;
    }
    row.result = 'failed';
    row.reason = msg.slice(0, 300);
    row.secret = null;
  });
  state.write({ ...prior, issuer, lastRunAt: new Date().toISOString() });
}

// ---------- Reconciliation log (no secrets) and tester credentials (owner-only) ----------
const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\..*/, '').replace('T', '-');
const csv = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
const evidenceDir = resolve(root, process.env.SETUP_LOG_DIR || 'evidence');
mkdirSync(evidenceDir, { recursive: true });
const recPath = join(evidenceDir, `w13-load-${tenant8}-${stamp}${dryRun ? '-dryrun' : ''}.csv`);
const cols = ['oktaId', 'persona', 'email', 'oktaStatus', 'provider', 'result', 'entraObjectId', 'accountEnabled', 'toBeMigrated', 'reason'];
writeFileSync(recPath, [cols.join(','), ...plan.map((p) => cols.map((c) => csv(p[c])).join(','))].join('\r\n') + '\r\n');

const tally = plan.reduce((a, p) => ({ ...a, [p.result]: (a[p.result] || 0) + 1 }), {});
const sum = (tally.created || 0) + (tally.exists || 0) + (tally.skipped || 0) + (tally.failed || 0) + (tally.planned || 0);
log.step('Reconciliation');
log.info(`input ${records.length} = ${Object.entries(tally).map(([k, v]) => `${k} ${v}`).join(' + ')}${sum === records.length ? '  (balanced)' : '  (DOES NOT BALANCE)'}`);
log.info(`Per-user log: ${recPath}  (file it in the evidence store; no secrets in it)`);
for (const f of plan.filter((p) => p.result === 'failed').slice(0, 10)) log.manual(`${f.email}: ${f.reason}`);

const secrets = plan.filter((p) => p.secret && p.result === 'created');
if (synthetic && secrets.length) {
  const credRel = `certs/synthetic-credentials-${tenant8}.csv`;
  const credPath = resolve(root, credRel);
  const header = 'email,persona,password,legacyPassword,note';
  const lines = secrets.map((p) => [p.email, p.persona, p.secret.password || '', p.secret.legacyPassword || '', p.toBeMigrated ? 'Entra password unusable: sign in with legacyPassword through the just-in-time mock' : ''].map(csv).join(','));
  if (existsSync(credPath)) appendFileSync(credPath, lines.join('\r\n') + '\r\n');
  else writeSecretFile(credRel, [header, ...lines].join('\r\n') + '\r\n', { dryRun: false });
  log.ok(`Test credentials for ${secrets.length} user(s): ${credPath} (owner-only; never upload; delete at G5)`);
}
printSummary();
if (tally.failed) process.exitCode = 2;
