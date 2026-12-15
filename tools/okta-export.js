#!/usr/bin/env node
// Read-only export of the Okta configuration baseline (runbook Step 0). Replaces okta-export.sh (curl + jq).
// One NDJSON file per object type in 01-okta-export\<yyyymmdd>\, following Okta's Link rel="next" pages.
// Secret-looking fields are redacted before anything is written; the export never holds a client secret.
// Usage: okta-export.cmd --org-url https://<org>.okta.com [--out <folder>] [--scopes "<space-separated>"]
import { mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { httpClient, log, parseFlags, printSummary, requireHttps, root, startRunLog } from '../setup/lib/common.js';
import { oktaTransport } from '../setup/lib/okta-auth.js';

const READ_SCOPES = [
  'okta.schemas.read', 'okta.policies.read', 'okta.authenticators.read', 'okta.idps.read', 'okta.apps.read',
  'okta.authorizationServers.read', 'okta.networkZones.read', 'okta.groups.read', 'okta.inlineHooks.read',
  'okta.eventHooks.read', 'okta.brands.read', 'okta.trustedOrigins.read', 'okta.logStreams.read',
];
const HELP = `Usage: okta-export.cmd --org-url https://<org>.okta.com [options]

Read-only. Auth (one of):
  OKTA_API_TOKEN=<SSWS token>   token of a Read-only Administrator
  OKTA_SETUP_CLIENT_ID, OKTA_SETUP_KEY_FILE, OKTA_SETUP_KEY_ID   OAuth service app with read scopes only:
      ${READ_SCOPES.join(' ')}

Options:
  --org-url <url>     Okta org URL (required)
  --out <folder>      default 01-okta-export\\<yyyymmdd>
  --scopes "<list>"   override the OAuth scopes requested`;

// Same list as the runbook's okta-export.sh.
const EXPORTS = [
  ['/meta/schemas/user/default', 'user-schema'],
  ...['OKTA_SIGN_ON', 'ACCESS_POLICY', 'PASSWORD', 'MFA_ENROLL', 'PROFILE_ENROLLMENT', 'IDP_DISCOVERY'].map((t) => [`/policies?type=${t}&expand=rules`, `policies-${t}`]),
  ['/authenticators', 'authenticators'],
  ['/idps', 'idps'],
  ['/apps', 'apps'],
  ['/authorizationServers', 'authorization-servers'],
  ['/zones', 'network-zones'],
  ['/groups/rules', 'group-rules'],
  ['/inlineHooks', 'inline-hooks'],
  ['/eventHooks', 'event-hooks'],
  ['/brands', 'brands'],
  ['/trustedOrigins', 'trusted-origins'],
  ['/logStreams', 'log-streams'],
];

// Keys whose string values are credentials. Objects under these names (e.g. a policy's "token" settings) are kept.
const SECRET_KEYS = new Set(['client_secret', 'clientsecret', 'secret', 'sharedsecret', 'password', 'privatekey', 'private_key', 'apikey', 'api_key', 'hmackey', 'token', 'accesskey', 'secretkey']);
function redact(value, counter, parentKey = '') {
  if (Array.isArray(value)) return value.map((v) => redact(v, counter, parentKey));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      const lower = k.toLowerCase();
      const isSecret = typeof v === 'string' && v !== '' && (SECRET_KEYS.has(lower) || (parentKey === 'authscheme' && lower === 'value') || (parentKey === 'headers' && lower === 'value'));
      if (isSecret) counter.count++;
      out[k] = isSecret ? '[REDACTED]' : redact(v, counter, lower);
    }
    return out;
  }
  return value;
}
const nextLink = (link) => link?.match(/<([^>]+)>;\s*rel="next"/)?.[1];

const opts = parseFlags(process.argv.slice(2), { orgUrl: '', out: '', scopes: '', help: false });
if (opts.help || !opts.orgUrl) {
  console.log(HELP);
  process.exit(opts.help ? 0 : 1);
}
const org = requireHttps('--org-url', opts.orgUrl).origin;
const day = new Date().toISOString().slice(0, 10).replace(/-/g, '');
const outDir = resolve(root, opts.out || join('01-okta-export', day));
startRunLog(`okta-export-${new URL(org).hostname.split('.')[0]}`);
mkdirSync(outDir, { recursive: true });
log.step(`Export ${org} -> ${outDir}`);
const okta = httpClient({ base: org, ...(await oktaTransport(org, opts.scopes ? opts.scopes.split(/\s+/) : READ_SCOPES)), label: 'Okta' });

const counter = { count: 0 };
const summary = [];
for (const [path, name] of EXPORTS) {
  const lines = [];
  let url = `${org}/api/v1${path}`;
  let pages = 0;
  try {
    while (url) {
      // Never follow a pagination link to another host: the token would go with it.
      if (new URL(url).origin !== org) throw new Error(`refusing a next link to ${new URL(url).origin}`);
      const { data, headers } = await okta('GET', url);
      for (const item of Array.isArray(data) ? data : [data]) lines.push(JSON.stringify(redact(item, counter)));
      url = nextLink(headers.get('link'));
      if (++pages > 500) throw new Error('more than 500 pages; stopping');
    }
    writeFileSync(join(outDir, `${name}.ndjson`), lines.length ? lines.join('\n') + '\n' : '');
    log.ok(`${name}: ${lines.length} object(s)${pages > 1 ? ` in ${pages} pages` : ''}`);
    summary.push({ name, count: lines.length });
  } catch (e) {
    log.manual(`${name}: not exported (${e.message}). Check the admin role or OAuth scope, then rerun or export it from the Admin Console.`);
    summary.push({ name, error: e.message });
  }
}
writeFileSync(join(outDir, '_export-summary.json'), JSON.stringify({ org, exportedAt: new Date().toISOString(), redactedFields: counter.count, files: summary }, null, 2) + '\n');
log.info(`${summary.filter((x) => !x.error).length}/${EXPORTS.length} exported; ${counter.count} secret-looking field(s) replaced with [REDACTED].`);
log.info('Second pass (per authorization server and per brand): runbook W8 and W11.');
log.info('File the folder in the access-controlled evidence store. No secrets, but it maps the attack surface: internal only.');
printSummary();
