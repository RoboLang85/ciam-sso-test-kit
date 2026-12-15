#!/usr/bin/env node
// Pre-flight for an env file before Node's --env-file reads it (called by start-copy.cmd).
// Catches the Windows editor traps that make settings silently disappear.
import { readFileSync } from 'node:fs';

const file = process.argv[2];
let buf;
try {
  buf = readFileSync(file);
} catch {
  console.error(`${file}: cannot read the file`);
  process.exit(1);
}
const fail = (msg) => {
  console.error(`${file}: ${msg}`);
  process.exit(1);
};
if ((buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff)) {
  fail('saved as UTF-16 (PowerShell Out-File or "Unicode" in Notepad). Node cannot read it. Open it in Notepad and Save As with Encoding "UTF-8".');
}
const bom = buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf;
const text = buf.toString('utf8').replace(/^﻿/, '');
const firstLine = text.split(/\r?\n/)[0];
if (bom && /^\s*[A-Za-z_][A-Za-z0-9_]*\s*=/.test(firstLine)) {
  fail(`saved as "UTF-8 with BOM": Node would ignore the first setting (${firstLine.split('=')[0]}). Save As with Encoding "UTF-8", or make the first line a # comment.`);
}
const keys = text.split(/\r?\n/).map((l) => l.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=/)?.[1]).filter(Boolean);
const dupes = keys.filter((k, i) => keys.indexOf(k) !== i);
if (dupes.length) console.warn(`${file}: WARNING duplicate keys, the last one wins: ${[...new Set(dupes)].join(', ')}`);
if (!keys.includes('BASE_URL')) fail('BASE_URL is missing. Is this the right file?');
