// Okta Management API authentication shared by okta-setup.js and tools/okta-export.js.
// SSWS token (OKTA_API_TOKEN) or OAuth service app: private_key_jwt client assertion + DPoP-bound token.
import { createPrivateKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as oidcClient from 'openid-client';
import { isLocal, log } from './common.js';

export async function oktaTransport(org, scopes, { sswsWarning } = {}) {
  if (process.env.OKTA_API_TOKEN) {
    if (sswsWarning) log.warn(sswsWarning);
    return { authHeaders: async () => ({ authorization: `SSWS ${process.env.OKTA_API_TOKEN}` }) };
  }
  const { OKTA_SETUP_CLIENT_ID: id, OKTA_SETUP_KEY_FILE: keyFile, OKTA_SETUP_KEY_ID: kid } = process.env;
  if (!id || !keyFile) throw new Error('Set OKTA_API_TOKEN, or OKTA_SETUP_CLIENT_ID + OKTA_SETUP_KEY_FILE (+ OKTA_SETUP_KEY_ID)');
  const key = createPrivateKey(readFileSync(keyFile)).toCryptoKey({ name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  let tokenEndpoint;
  const config = await oidcClient.discovery(new URL(org), id, {}, oidcClient.PrivateKeyJwt({ key, kid }, {
    [oidcClient.modifyAssertion]: (h, p) => {
      p.aud = tokenEndpoint;
    },
  }), isLocal(org) ? { execute: [oidcClient.allowInsecureRequests] } : undefined);
  tokenEndpoint = config.serverMetadata().token_endpoint;
  // New Okta service apps require DPoP: the access token is bound to a key that never leaves this process.
  const DPoP = oidcClient.getDPoPHandle(config, await oidcClient.randomDPoPKeyPair('ES256'));
  const tokens = await oidcClient.clientCredentialsGrant(config, { scope: scopes.join(' ') }, { DPoP });
  log.ok(`Scoped OAuth token (DPoP-bound): ${tokens.scope}`);
  // openid-client adds the DPoP proof (with ath) and retries once on a use_dpop_nonce challenge.
  const fetchImpl = (url, { method, headers, body }) => oidcClient.fetchProtectedResource(config, tokens.access_token, new URL(url), method, body, new Headers(headers), { DPoP });
  return { fetchImpl };
}
