#!/usr/bin/env node
// Prints a random 48-byte value for SESSION_SECRET (replaces `openssl rand -base64 48`).
import { randomBytes } from 'node:crypto';
console.log(randomBytes(48).toString('base64'));
