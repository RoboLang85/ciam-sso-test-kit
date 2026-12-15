#!/usr/bin/env node
// Runbook W5: Okta network zones -> Entra IP named location bodies (POST /identity/conditionalAccess/namedLocations).
// RANGE gateways are split into the smallest set of CIDR blocks (IPv4 and IPv6). Replaces range_to_cidr.py.
// Usage: range-to-cidr.cmd 01-okta-export\<date>\network-zones.ndjson [02-mapping\w5-named-locations.ndjson]
import { isIP } from 'node:net';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

const toBig = (ip) => {
  if (isIP(ip) === 4) return { v: ip.split('.').reduce((a, o) => (a << 8n) + BigInt(Number(o)), 0n), bits: 32 };
  if (isIP(ip) !== 6) throw new Error(`not an IP address: ${ip}`);
  let [head, tail = ''] = ip.split('::');
  const h = head ? head.split(':') : [];
  const t = ip.includes('::') ? (tail ? tail.split(':') : []) : [];
  const groups = ip.includes('::') ? [...h, ...Array(8 - h.length - t.length).fill('0'), ...t] : h;
  return { v: groups.reduce((a, g) => (a << 16n) + BigInt(parseInt(g || '0', 16)), 0n), bits: 128 };
};
const fromBig = (v, bits) => {
  if (bits === 32) return [24n, 16n, 8n, 0n].map((s) => String((v >> s) & 255n)).join('.');
  const g = [];
  for (let i = 7; i >= 0; i--) g.push(((v >> BigInt(i * 16)) & 0xffffn).toString(16));
  // RFC 5952: compress the longest run (2+ groups) of zeros, the first one on a tie.
  let best = [-1, 0];
  for (let i = 0; i < 8; ) {
    let j = i;
    while (j < 8 && g[j] === '0') j++;
    if (j - i > best[1] && j - i >= 2) best = [i, j - i];
    i = j > i ? j : i + 1;
  }
  if (best[0] < 0) return g.join(':');
  return `${g.slice(0, best[0]).join(':')}::${g.slice(best[0] + best[1]).join(':')}`;
};
export function rangeToCidrs(lo, hi) {
  const a = toBig(lo);
  const b = toBig(hi);
  if (a.bits !== b.bits) throw new Error(`mixed IPv4/IPv6 range ${lo}-${hi}`);
  if (a.v > b.v) throw new Error(`range start after end: ${lo}-${hi}`);
  const out = [];
  let cur = a.v;
  while (cur <= b.v) {
    let size = 0; // largest block aligned at cur that stays inside the range
    while (size < a.bits && (cur & ((1n << BigInt(size + 1)) - 1n)) === 0n && cur + (1n << BigInt(size + 1)) - 1n <= b.v) size++;
    out.push(`${fromBig(cur, a.bits)}/${a.bits - size}`);
    cur += 1n << BigInt(size);
  }
  return out;
}

const [inFile, outFile] = process.argv.slice(2);
if (process.argv[1]?.endsWith('range-to-cidr.js')) {
  if (!inFile) {
    console.log('Usage: range-to-cidr.cmd <network-zones.ndjson> [<output.ndjson>]   (no output file = print)');
    process.exit(1);
  }
  const lines = [];
  for (const line of readFileSync(inFile, 'utf8').replace(/^﻿/, '').split(/\r?\n/).filter((l) => l.trim())) {
    const z = JSON.parse(line);
    if (!z.gateways?.length) {
      console.error(`SKIP ${z.name}: ${z.type || 'zone'} without IP gateways (DYNAMIC zones map to country locations or the WAF, runbook W5)`);
      continue;
    }
    const cidrs = z.gateways.flatMap((g) => (g.type === 'CIDR' ? [g.value] : rangeToCidrs(...g.value.split('-').map((s) => s.trim()))));
    lines.push(JSON.stringify({
      '@odata.type': '#microsoft.graph.ipNamedLocation',
      displayName: z.name,
      isTrusted: false, // set true by hand only for zones Okta treated as trusted
      ipRanges: cidrs.map((c) => ({ '@odata.type': `#microsoft.graph.${c.includes(':') ? 'iPv6CidrRange' : 'iPv4CidrRange'}`, cidrAddress: c })),
    }));
  }
  const text = lines.length ? lines.join('\n') + '\n' : '';
  if (outFile) {
    mkdirSync(dirname(outFile), { recursive: true });
    writeFileSync(outFile, text);
    console.error(`${lines.length} named location(s) written to ${outFile}`);
  } else process.stdout.write(text);
}
