#!/usr/bin/env node
// Runbook W1: turns the exported Okta user schema into Entra custom user attribute bodies
// (POST /identity/userFlowAttributes). Replaces the runbook's jq one-liner.
// Usage: schema-to-attributes.cmd 01-okta-export\<date>\user-schema.ndjson [02-mapping\w1-attributes.ndjson]
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

const [inFile, outFile] = process.argv.slice(2);
if (!inFile) {
  console.log('Usage: schema-to-attributes.cmd <user-schema.ndjson> [<output.ndjson>]   (no output file = print)');
  process.exit(1);
}
const TYPES = { string: 'string', boolean: 'boolean', integer: 'int64', number: 'string', array: 'stringCollection' };
const schema = JSON.parse(readFileSync(inFile, 'utf8').replace(/^﻿/, '').split(/\r?\n/).find((l) => l.trim()));
const props = schema?.definitions?.custom?.properties || {};
const lines = [];
for (const [name, p] of Object.entries(props)) {
  const dataType = TYPES[p.type];
  if (!dataType) {
    console.error(`SKIP ${name}: Okta type "${p.type}" has no Entra equivalent; decide by hand`);
    continue;
  }
  // Entra keeps no pattern, length, enum or required flag on the attribute: those go to the user flow (W2) or W9.
  const dropped = ['pattern', 'minLength', 'maxLength', 'enum', 'oneOf', 'unique'].filter((k) => k in p);
  if (dropped.length) console.error(`NOTE ${name}: ${dropped.join(', ')} not carried; set them in the user flow (W2) or an extension (W9)`);
  if (p.type === 'number') console.error(`NOTE ${name}: decimal stored as string; the app parses it`);
  lines.push(JSON.stringify({ displayName: name, description: p.title || name, dataType }));
}
const text = lines.length ? lines.join('\n') + '\n' : '';
if (outFile) {
  mkdirSync(dirname(outFile), { recursive: true });
  writeFileSync(outFile, text);
  console.error(`${lines.length} attribute(s) written to ${outFile}`);
} else process.stdout.write(text);
