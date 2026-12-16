// Shared helpers for the tenant setup scripts. No secrets are ever printed: client secrets and keys go
// only to the env file (mode 0600) or the certs/ folder; the state file holds object IDs only.
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { appendFileSync, chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { selfSignedCert } from './x509.js';

export const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const color = process.stdout.isTTY ? (c, s) => `\x1b[${c}m${s}\x1b[0m` : (_, s) => s;
export const isWindows = process.platform === 'win32';
// How to start each tool on this machine: the .cmd launchers on Windows, npm scripts elsewhere.
export const cmd = {
  setupEntra: isWindows ? '.\\setup-entra.cmd' : 'npm run setup:entra --',
  setupOkta: isWindows ? '.\\setup-okta.cmd' : 'npm run setup:okta --',
  start: (copy) => (isWindows ? `.\\start-${copy}.cmd` : `npm run start:${copy}`),
};
export const todos = []; // manual steps collected during the run, repeated in the final summary

// Every line printed is also written (without colour codes) to evidence\setup-*.txt for the audit trail.
let runLog = null;
const out = (line, colorCode) => {
  console.log(colorCode ? color(colorCode, line) : line);
  if (runLog) appendFileSync(runLog, line + '\n');
};
export function startRunLog(name) {
  const dir = resolve(root, process.env.SETUP_LOG_DIR || 'evidence');
  mkdirSync(dir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\..*/, '').replace('T', '-');
  runLog = resolve(dir, `${name}-${stamp}.txt`);
  out(`Log: ${runLog}`);
  return runLog;
}
// These modules back command-line tools only: show errors as one clear line (SETUP_DEBUG=1 adds the
// stack) and record them in the run log.
process.on('uncaughtException', (e) => {
  const line = `ERROR ${e.message}`;
  console.error(color('31', line));
  if (process.env.SETUP_DEBUG) console.error(e.stack);
  if (runLog) appendFileSync(runLog, line + '\n');
  process.exitCode = 1;
});
export const log = {
  step: (s) => out(`\n> ${s}`, '1'),
  ok: (s) => out(`  ok   ${s}`, '32'),
  info: (s) => out(`       ${s}`),
  warn: (s) => out(`  WARN ${s}`, '33'),
  manual: (s) => {
    todos.push(s);
    out(`  TODO ${s}`, '36');
  },
  plan: (s) => out(`  plan ${s}`, '2'),
};

// Owner-only access for files holding secrets: mode 0600 on macOS/Linux, an explicit ACL on Windows.
export function restrictToOwner(path) {
  if (!isWindows) return chmodSync(path, 0o600);
  const who = process.env.USERDOMAIN ? `${process.env.USERDOMAIN}\\${process.env.USERNAME}` : process.env.USERNAME;
  try {
    execFileSync('icacls', [path, '/inheritance:r', '/grant:r', `${who}:F`], { stdio: 'ignore' });
  } catch {
    log.warn(`Could not restrict ${path} to ${who}; keep the folder inside your user profile.`);
  }
}

export const isLocal = (u) => ['localhost', '127.0.0.1', '[::1]'].includes(new URL(u).hostname);
export function requireHttps(name, u) {
  const url = new URL(u);
  if (url.protocol !== 'https:' && !isLocal(u)) throw new Error(`${name} must use https`);
  return url;
}

// JSON HTTP client with retry for throttling (429/503) and, when asked, for directory replication lag (404).
export function httpClient({ base, authHeaders = async () => ({}), fetchImpl = fetch, dryRun = false, label = 'api' }) {
  requireHttps(`${label} base URL`, base);
  async function call(method, path, body, { retry404 = 0, accept = 'application/json', allowStatus = [], headers: extra = {} } = {}) {
    const url = path.startsWith('http') ? path : base.replace(/\/$/, '') + path;
    if (dryRun && method !== 'GET') {
      log.plan(`${method} ${path}${body ? ' ' + summarize(body) : ''}`);
      return { status: 0, data: null, dry: true };
    }
    for (let attempt = 0; ; attempt++) {
      const headers = { accept, ...extra, ...(await authHeaders(method, url)) };
      if (body !== undefined) headers['content-type'] = 'application/json';
      const res = await fetchImpl(url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'error' });
      const text = await res.text();
      let data = null;
      try {
        data = text ? JSON.parse(text) : null;
      } catch {
        data = text;
      }
      if ((res.status === 429 || res.status === 503) && attempt < 5) {
        // Graph sends Retry-After (seconds); Okta sends X-Rate-Limit-Reset (epoch seconds).
        const reset = Number(res.headers.get('x-rate-limit-reset')) * 1000 - Date.now();
        const waitMs = res.headers.get('retry-after') ? Number(res.headers.get('retry-after')) * 1000 : reset > 0 ? Math.min(reset + 1000, 60_000) : 2 ** attempt * 1000;
        await sleep(waitMs);
        continue;
      }
      if (res.status === 404 && attempt < retry404) {
        await sleep(3000);
        continue;
      }
      if (res.ok || allowStatus.includes(res.status)) return { status: res.status, data, headers: res.headers };
      const msg = data?.error?.message || data?.errorSummary || data?.error_description || (typeof data === 'string' ? data.slice(0, 300) : JSON.stringify(data));
      const err = new Error(`${method} ${path} -> HTTP ${res.status}: ${msg}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
  }
  return call;
}
const summarize = (b) => {
  const s = JSON.stringify(b, (k, v) => (/secret|password|key$/i.test(k) && typeof v === 'string' ? '***' : v));
  return s.length > 160 ? s.slice(0, 157) + '...' : s;
};
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Non-critical steps: a failure becomes a warning plus the manual fallback, and the run continues.
export async function optional(name, manual, fn) {
  try {
    return await fn();
  } catch (e) {
    log.warn(`${name} failed: ${e.message}`);
    log.manual(manual);
    return undefined;
  }
}

// ---- Env file: update keys in place, keep comments, back up the old file, mode 0600 ----
export function writeEnv(file, values, { dryRun }) {
  const path = resolve(root, file);
  const lines = existsSync(path) ? readFileSync(path, 'utf8').replace(/^\uFEFF/, '').split(/\r?\n/) : [`# Generated by setup on ${new Date().toISOString()}. Synthetic test users only. Never commit.`];
  const done = new Set();
  const lines2 = lines.map((line) => {
    const m = line.match(/^#?\s*([A-Z][A-Z0-9_]*)=/);
    if (m && m[1] in values) {
      done.add(m[1]);
      return values[m[1]] === null ? `# ${m[1]}=` : `${m[1]}=${values[m[1]]}`;
    }
    return line;
  });
  for (const [k, v] of Object.entries(values)) if (!done.has(k) && v !== null) lines2.push(`${k}=${v}`);
  if (dryRun) {
    log.plan(`write ${file} (${Object.keys(values).join(', ')})`);
    return path;
  }
  if (existsSync(path)) copyFileSync(path, path + '.bak');
  writeFileSync(path, lines2.join('\n').replace(/\n*$/, '\n'), { mode: 0o600 });
  restrictToOwner(path);
  if (existsSync(path + '.bak')) restrictToOwner(path + '.bak');
  return path;
}
export function readEnv(file) {
  const path = resolve(root, file);
  if (!existsSync(path)) return {};
  return Object.fromEntries(
    readFileSync(path, 'utf8')
      .replace(/^\uFEFF/, '')
      .split(/\r?\n/)
      .map((l) => l.match(/^([A-Z][A-Z0-9_]*)=(.*)$/))
      .filter(Boolean)
      .map((m) => [m[1], m[2]]),
  );
}
export const newSessionSecret = () => randomBytes(48).toString('base64');

// ---- State file: object IDs created by setup, used by --teardown. No secrets. ----
export function stateFile(name) {
  const path = resolve(root, 'setup/state', `${name}.json`);
  return {
    path,
    read: () => (existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : null),
    write: (data) => {
      mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
      writeFileSync(path, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 });
      restrictToOwner(path);
    },
  };
}

// ---- Keys and certificates ----
export function writeSecretFile(rel, content, { dryRun }) {
  const path = resolve(root, rel);
  if (dryRun) {
    log.plan(`write ${rel}`);
    return path;
  }
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeFileSync(path, content, { mode: 0o600 });
  restrictToOwner(path);
  return path;
}
export function pemFromBase64Der(b64) {
  return `-----BEGIN CERTIFICATE-----\n${b64.replace(/\s+/g, '').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
}
// RSA key + self-signed certificate (pure Node, see x509.js): private_key_jwt and the automation app.
export function makeKeyAndCert(prefix, cn, { dryRun, days = 90, usage = 'sign' }) {
  const keyPath = resolve(root, `${prefix}.key`);
  const certPath = resolve(root, `${prefix}.crt`);
  if (dryRun) {
    log.plan(`generate ${prefix}.key and ${prefix}.crt`);
    return { keyPath, certPath, certDerB64: 'DRY-RUN', thumbprint: 'DRY-RUN' };
  }
  const c = selfSignedCert(cn, { days, usage });
  writeSecretFile(`${prefix}.key`, c.keyPem, { dryRun });
  mkdirSync(dirname(certPath), { recursive: true });
  writeFileSync(certPath, c.certPem);
  return { keyPath, certPath, certDerB64: c.certDerB64, thumbprint: c.thumbprint, notAfter: c.notAfter };
}
export function makeJwkKeyPair(kid) {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  return {
    privatePem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    publicJwk: { ...publicKey.export({ format: 'jwk' }), kid, use: 'sig', alg: 'RS256' },
  };
}

// ---- SAML metadata (from the IdP itself, so values are copied, not guessed) ----
export function parseIdpMetadata(xml) {
  const pick = (re) => xml.match(re)?.[1];
  const entityId = pick(/<(?:\w+:)?EntityDescriptor[^>]*\bentityID="([^"]+)"/);
  const sso =
    pick(/<(?:\w+:)?SingleSignOnService[^>]*Binding="urn:oasis:names:tc:SAML:2\.0:bindings:HTTP-Redirect"[^>]*Location="([^"]+)"/) ||
    pick(/<(?:\w+:)?SingleSignOnService[^>]*Location="([^"]+)"[^>]*Binding="urn:oasis:names:tc:SAML:2\.0:bindings:HTTP-Redirect"/) ||
    pick(/<(?:\w+:)?SingleSignOnService[^>]*Location="([^"]+)"/);
  const slo = pick(/<(?:\w+:)?SingleLogoutService[^>]*Location="([^"]+)"/);
  const idp = xml.slice(Math.max(0, xml.search(/<(?:\w+:)?IDPSSODescriptor/)));
  const cert = idp.match(/<(?:\w+:)?X509Certificate>([^<]+)</)?.[1]?.replace(/\s+/g, '');
  if (!entityId || !sso || !cert) throw new Error('metadata is missing entityID, SingleSignOnService or signing certificate');
  return { entityId, sso, slo, cert };
}

// Minimal flag parser: --name value, --flag, --no-flag
export function parseFlags(argv, defaults) {
  const out = { ...defaults };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) throw new Error(`Unexpected argument ${a}`);
    const key = a.slice(2).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
    if (key.startsWith('no') && key.length > 2 && typeof defaults[key[2].toLowerCase() + key.slice(3)] === 'boolean') {
      out[key[2].toLowerCase() + key.slice(3)] = false;
    } else if (typeof defaults[key] === 'boolean') {
      out[key] = true;
    } else if (key in defaults) {
      if (i + 1 >= argv.length) throw new Error(`${a} needs a value`);
      out[key] = argv[++i];
    } else {
      throw new Error(`Unknown option ${a}`);
    }
  }
  return out;
}

// If the run stops part-way, keep what was already created: write the partial env file (it may hold a
// client secret that cannot be read back) and the state file, so the run can be finished by hand or torn down.
export function saveOnUnexpectedExit({ isFinished, hasCreated, envOut, getEnv, state, getResult }) {
  process.on('exit', () => {
    if (isFinished() || !hasCreated()) return;
    try {
      writeEnv(envOut, { ...getEnv(), SETUP_INCOMPLETE: 'true' }, { dryRun: false });
      state.write({ ...getResult(), incomplete: true, stoppedAt: new Date().toISOString() });
      console.error(`\nSetup stopped part-way. What was created is saved in ${envOut} (SETUP_INCOMPLETE=true) and ${state.path}.`);
      console.error('Finish the remaining steps by hand (walkthrough: "If a script fails"), or run --teardown --yes and start again.');
    } catch (e) {
      console.error('Could not save partial results: ' + e.message);
    }
  });
}
export function printSummary() {
  if (!todos.length) return log.step('Done: no manual steps left');
  log.step(`Done: ${todos.length} manual step(s) left`);
  todos.forEach((t, i) => out(`  ${i + 1}. ${t}`));
}
