#!/usr/bin/env node
// Creates an RSA key + self-signed certificate in certs\ without OpenSSL.
// Use for the ciam-config-automation app (Entra app-only setup) or any test client certificate.
// Usage: make-cert.cmd <name> [--cn "<common name>"] [--days 90] [--usage sign|encrypt]
import { log, makeKeyAndCert, parseFlags } from './lib/common.js';

const [name, ...rest] = process.argv.slice(2);
if (!name || name.startsWith('--') || !/^[A-Za-z0-9._-]{1,64}$/.test(name)) {
  console.log('Usage: make-cert.cmd <name> [--cn "<common name>"] [--days 90] [--usage sign|encrypt]   (name: letters, digits, . _ -)');
  process.exit(name ? 1 : 0);
}
const opts = parseFlags(rest, { cn: name, days: '90', usage: 'sign' });
if (!['sign', 'encrypt'].includes(opts.usage)) throw new Error('--usage must be sign or encrypt');
const days = Math.min(Math.max(Number(opts.days) || 90, 1), 365);
const c = makeKeyAndCert(`certs/${name}`, opts.cn, { dryRun: false, days, usage: opts.usage });
log.ok(`Private key  ${c.keyPath}  (owner-only; never upload or share)`);
log.ok(`Certificate  ${c.certPath}  (upload this one)`);
log.info(`Thumbprint ${c.thumbprint}; expires ${c.notAfter.slice(0, 10)}`);
