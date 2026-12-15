// Microsoft Graph connection shared by entra-setup.js and tools/load-users.js.
// Delegated token (ENTRA_ACCESS_TOKEN) or app-only with a certificate (ENTRA_SETUP_CLIENT_ID/KEY_FILE/CERT_FILE).
// Refuses a token issued for another tenant.
import { createHash, createPrivateKey, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { decodeJwt } from 'jose';
import * as oidcClient from 'openid-client';
import { httpClient, isLocal, log } from './common.js';

async function getGraphToken(tenantId) {
  if (process.env.ENTRA_ACCESS_TOKEN) return process.env.ENTRA_ACCESS_TOKEN;
  const { ENTRA_SETUP_CLIENT_ID: id, ENTRA_SETUP_KEY_FILE: keyFile, ENTRA_SETUP_CERT_FILE: certFile } = process.env;
  if (!id || !keyFile || !certFile) throw new Error('Set ENTRA_ACCESS_TOKEN, or ENTRA_SETUP_CLIENT_ID + ENTRA_SETUP_KEY_FILE + ENTRA_SETUP_CERT_FILE');
  const key = createPrivateKey(readFileSync(keyFile)).toCryptoKey({ name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const x5t = createHash('sha1').update(new X509Certificate(readFileSync(certFile)).raw).digest().toString('base64url');
  const loginBase = process.env.ENTRA_LOGIN_BASE || 'https://login.microsoftonline.com';
  let tokenEndpoint;
  const config = await oidcClient.discovery(new URL(`${loginBase}/${tenantId}/v2.0`), id, {}, oidcClient.PrivateKeyJwt({ key }, {
    [oidcClient.modifyAssertion]: (h, p) => {
      h.x5t = x5t;
      p.aud = tokenEndpoint;
    },
  }), isLocal(loginBase) ? { execute: [oidcClient.allowInsecureRequests] } : undefined);
  tokenEndpoint = config.serverMetadata().token_endpoint;
  const t = await oidcClient.clientCredentialsGrant(config, { scope: 'https://graph.microsoft.com/.default' });
  return t.access_token;
}

export async function connectGraph(tenantId, { dryRun = false } = {}) {
  const token = await getGraphToken(tenantId);
  let claims = {};
  try {
    claims = decodeJwt(token);
  } catch {
    /* opaque token: the /organization check that follows still applies */
  }
  if (claims.tid && claims.tid !== tenantId) throw new Error(`Token is for tenant ${claims.tid}, not ${tenantId}. Refusing to write to the wrong tenant.`);
  const graph = httpClient({ base: process.env.GRAPH_BASE || 'https://graph.microsoft.com/v1.0', authHeaders: async () => ({ authorization: `Bearer ${token}` }), dryRun, label: 'Graph' });
  log.step(`Connected to Microsoft Graph as ${claims.upn || claims.unique_name || claims.app_displayname || claims.appid || 'unknown principal'}`);
  return { graph, claims };
}
