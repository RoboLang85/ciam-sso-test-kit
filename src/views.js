// Server-side HTML. Every dynamic value goes through esc() (OWASP A03 Injection / XSS).
// No inline script; the CSP allows only same-origin styles.
import { config } from './config.js';

export const esc = (v) =>
  String(v ?? '').replace(/[&<>"'`]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' })[c]);

const fmtValue = (v) => {
  if (v === null || v === undefined) return '<span class="muted">null</span>';
  if (typeof v === 'object') return `<code>${esc(JSON.stringify(v))}</code>`;
  return esc(v);
};
const fmtTime = (s) => (typeof s === 'number' ? `${s} <span class="muted">(${esc(new Date(s * 1000).toISOString())})</span>` : fmtValue(s));
const TIME_CLAIMS = new Set(['iat', 'exp', 'nbf', 'auth_time']);

export function claimsTable(obj, caption) {
  if (!obj || !Object.keys(obj).length) return `<p class="muted">${esc(caption)}: none</p>`;
  const rows = Object.keys(obj)
    .sort()
    .map((k) => `<tr><th scope="row">${esc(k)}</th><td>${TIME_CLAIMS.has(k) ? fmtTime(obj[k]) : fmtValue(obj[k])}</td></tr>`)
    .join('');
  return `<table><caption>${esc(caption)}</caption><tbody>${rows}</tbody></table>`;
}

function layout(title, body) {
  const { app } = config;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} · ${esc(app.label)}</title><link rel="stylesheet" href="/static/app.css"></head>
<body><header><h1>${esc(app.label)}</h1><p class="muted">Dummy SSO test app · synthetic users only · ${esc(app.baseUrl)}</p></header>
<main>${body}</main>
<footer class="muted">Session cookie: ${esc(app.cookieName)}</footer></body></html>`;
}

export function homePage({ user, csrf, apiResult, flash }) {
  const { oidc, saml, api, app, warnings } = config;
  const parts = [];
  if (flash) parts.push(`<div class="flash ${esc(flash.kind)}">${esc(flash.text)}</div>`);
  for (const w of warnings) parts.push(`<div class="flash warn">${esc(w)}</div>`);

  if (!user) {
    parts.push('<section><h2>Sign in</h2><div class="buttons">');
    if (oidc) parts.push('<a class="btn" href="/oidc/login">Sign in with OIDC</a><a class="btn alt" href="/oidc/login?reauth=1">OIDC: force re-authentication</a>');
    if (oidc && Object.keys(oidc.stepUpAuthParams).length) parts.push('<a class="btn alt" href="/oidc/login?stepup=1">OIDC: sign in with step-up</a>');
    if (saml) parts.push('<a class="btn" href="/saml/login">Sign in with SAML</a>');
    parts.push('</div></section>');
  } else {
    const who = user.protocol === 'oidc' ? user.idClaims.sub : user.nameID;
    parts.push(`<section><h2>Signed in with ${user.protocol.toUpperCase()}</h2>
<p>Subject: <code>${esc(who)}</code> · signed in ${esc(new Date(user.signedInAt).toISOString())}</p>
<div class="buttons">
<form method="post" action="/logout"><input type="hidden" name="csrf" value="${esc(csrf)}"><button class="btn" type="submit">Sign out (app + IdP)</button></form>
<form method="post" action="/logout?local=1"><input type="hidden" name="csrf" value="${esc(csrf)}"><button class="btn alt" type="submit">Sign out of this app only</button></form>
${user.protocol === 'oidc' ? '<a class="btn alt" href="/oidc/login?reauth=1">Step up: re-authenticate</a>' : ''}
${user.protocol === 'oidc' && Object.keys(oidc.stepUpAuthParams).length ? '<a class="btn alt" href="/oidc/login?stepup=1">Step up: stronger factor</a>' : ''}
${user.protocol === 'oidc' && user.refreshTokenIssued ? `<form method="post" action="/oidc/refresh"><input type="hidden" name="csrf" value="${esc(csrf)}"><button class="btn alt" type="submit">Refresh tokens</button></form>` : ''}
</div></section>`);

    if (user.protocol === 'oidc') {
      parts.push(`<section><h2>ID token</h2>${claimsTable(user.idClaims, 'Validated ID token claims (signature, iss, aud, exp, nonce checked)')}
<p><a href="/export/id_token.json">Download ID token claims (JSON)</a></p></section>`);
      parts.push(`<section><h2>UserInfo</h2>${user.userinfoError ? `<p class="flash warn">UserInfo call failed: ${esc(user.userinfoError)}</p>` : claimsTable(user.userinfo, 'UserInfo response')}</section>`);
      const life = (c) => (c && typeof c.exp === 'number' && typeof c.iat === 'number' ? c.exp - c.iat : null);
      const tokenFacts = {
        granted_scope: user.grantedScope,
        expires_in: user.expiresIn,
        access_token_lifetime_s: life(user.accessTokenClaims),
        id_token_lifetime_s: life(user.idClaims),
        refresh_token_issued: user.refreshTokenIssued,
        refreshes: (user.refreshes || []).length,
      };
      if (user.stepUpResult) {
        const r = user.stepUpResult;
        parts.push(`<section><h2>Step-up result</h2>${claimsTable({ result: r.passed ? 'PASS' : 'FAIL', expected: `${r.claim} = ${r.expected}`, found_in: r.source, found: r.found }, 'Requested with OIDC_STEPUP_AUTH_PARAMS, checked against OIDC_STEPUP_EXPECT')}</section>`);
      }
      parts.push(`<section><h2>Access token</h2>${claimsTable(tokenFacts, 'Token response')}
${user.accessTokenClaims ? claimsTable(user.accessTokenClaims, 'Access token claims (decoded, not validated here; use the API check)') : '<p class="muted">Access token is opaque (not a JWT).</p>'}
<p><a href="/export/access_token.json">Download access token claims (JSON)</a></p>
${(user.refreshes || []).length ? refreshTable(user.refreshes) : ''}
${api ? `<form method="post" action="/api/check"><input type="hidden" name="csrf" value="${esc(csrf)}"><button class="btn" type="submit">Call protected API (validate access token)</button></form>` : '<p class="muted">API check off: set API_AUDIENCE and API_REQUIRED_SCOPE to test access-token validation.</p>'}
${apiResult ? apiResultHtml(apiResult) : ''}</section>`);
      if (app.showRawTokens) {
        parts.push(`<section><h2>Raw tokens</h2><p class="flash warn">Visible because SHOW_RAW_TOKENS=true.</p><p>ID token</p><pre>${esc(user.idToken)}</pre><p>Access token</p><pre>${esc(user.accessToken)}</pre></section>`);
      }
    } else {
      parts.push(`<section><h2>SAML assertion</h2>${claimsTable({ issuer: user.issuer, nameID: user.nameID, nameIDFormat: user.nameIDFormat, sessionIndex: user.sessionIndex }, 'Subject (signature, issuer, audience, timestamps, InResponseTo checked)')}
${claimsTable(user.attributes, 'Attributes')}
<p><a href="/export/saml.json">Download SAML subject and attributes (JSON)</a></p></section>`);
    }
  }

  parts.push(`<section><h2>Registration values for this copy</h2><table><tbody>
<tr><th scope="row">App base URL</th><td><code>${esc(app.baseUrl)}</code></td></tr>
${oidc ? `<tr><th scope="row">OIDC redirect URI</th><td><code>${esc(oidc.redirectUri)}</code></td></tr>
<tr><th scope="row">OIDC post-logout redirect URI</th><td><code>${esc(oidc.postLogoutRedirectUri)}</code></td></tr>
<tr><th scope="row">OIDC issuer (pinned)</th><td><code>${esc(oidc.issuer)}</code></td></tr>
<tr><th scope="row">OIDC client authentication</th><td><code>${esc(oidc.clientAuth)}</code></td></tr>
<tr><th scope="row">OIDC scopes requested</th><td><code>${esc(oidc.scopes)}</code></td></tr>` : ''}
${saml ? `<tr><th scope="row">SAML SP entity ID (Identifier / Audience)</th><td><code>${esc(saml.spEntityId)}</code></td></tr>
<tr><th scope="row">SAML ACS (Reply URL / Single sign-on URL)</th><td><code>${esc(saml.acsUrl)}</code></td></tr>
<tr><th scope="row">SAML single logout URL</th><td><code>${esc(saml.sloCallbackUrl)}</code></td></tr>
<tr><th scope="row">SP metadata</th><td><a href="/saml/metadata">/saml/metadata</a></td></tr>` : ''}
</tbody></table></section>`);
  return layout('Home', parts.join('\n'));
}

function refreshTable(list) {
  const rows = list
    .map((r) => `<tr><td>${esc(r.at)}</td><td class="${r.ok ? 'ok' : 'bad'}">${r.ok ? 'OK' : 'FAILED'}</td><td>${r.ok ? `${fmtValue(r.expires_in)} s · lifetime ${fmtValue(r.access_token_lifetime_s)} s · rotated ${fmtValue(r.refresh_token_rotated)} · new ID token ${fmtValue(r.new_id_token)}` : esc(r.error)}</td></tr>`)
    .join('');
  return `<table><caption>Refresh history (latest 10; tokens never shown)</caption><thead><tr><th scope="col">Time</th><th scope="col">Result</th><th scope="col">Details</th></tr></thead><tbody>${rows}</tbody></table>`;
}

function apiResultHtml(r) {
  const checks = r.checks.map(([name, ok]) => `<li class="${ok ? 'ok' : 'bad'}">${ok ? 'PASS' : 'FAIL'} · ${esc(name)}</li>`).join('');
  return `<div class="flash ${r.passed ? 'ok' : 'bad'}"><strong>API check ${r.passed ? 'passed' : 'failed'}</strong>${r.error ? `: ${esc(r.error)}` : ''}</div>
<ul class="checks">${checks}</ul>
${r.claims ? claimsTable(r.claims, 'Validated access token claims') : ''}
${r.unverifiedClaims ? claimsTable(r.unverifiedClaims, 'Access token claims, decoded but NOT verified (for diagnosis)') : ''}`;
}

export function errorPage(message, ref) {
  return layout('Error', `<section><h2>Sign-in error</h2><p class="flash bad">${esc(message)}</p>
<p class="muted">Reference: <code>${esc(ref)}</code> (also in the app log). Check the IdP sign-in log with the same time.</p>
<p><a class="btn" href="/">Back</a></p></section>`);
}
