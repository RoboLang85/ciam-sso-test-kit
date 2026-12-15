// Dummy SSO test app: one process = one tenant copy. Start one copy per IdP with its own env file.
import { randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { appendFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import http from 'node:http';
import https from 'node:https';
import express from 'express';
import session from 'express-session';
import helmet from 'helmet';
import { decodeJwt } from 'jose';
import { config } from './config.js';
import { errorPage, homePage } from './views.js';

const { app: appCfg } = config;
const oidc = config.oidc ? await import('./oidc.js') : null;
const saml = config.saml ? await import('./saml.js') : null;
const api = config.api ? await import('./api.js') : null;

// Structured audit log to stdout, and to APP_LOG_FILE when set (evidence for the parity test).
// Never logs tokens, codes or assertions.
if (appCfg.logFile) mkdirSync(dirname(appCfg.logFile), { recursive: true });
const log = (event, fields = {}) => {
  const line = JSON.stringify({ ts: new Date().toISOString(), app: appCfg.label, event, ...fields });
  console.log(line);
  if (appCfg.logFile) {
    try {
      appendFileSync(appCfg.logFile, line + '\n');
    } catch {
      /* the console copy is still there */
    }
  }
};

let oidcMeta = null;
if (oidc) {
  oidcMeta = await oidc.initOidc();
  if (api) api.initApi(oidcMeta);
  log('oidc.ready', { issuer: oidcMeta.issuer, end_session: Boolean(oidcMeta.end_session_endpoint) });
}
if (saml) log('saml.ready', { spEntityId: config.saml.spEntityId, idpIssuer: config.saml.idpIssuer });

// form-action must list the IdP origins: browsers apply it to the redirect after POST /logout.
const idpOrigins = new Set();
for (const u of [oidcMeta?.end_session_endpoint, config.saml?.idpSsoUrl, config.saml?.idpSloUrl]) {
  if (u) idpOrigins.add(new URL(u).origin);
}

const app = express();
app.disable('x-powered-by');
if (appCfg.trustProxy) app.set('trust proxy', 1); // behind one TLS-terminating proxy (App Service, Front Door)

app.use(
  helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        'default-src': ["'none'"],
        'style-src': ["'self'"],
        'img-src': ["'self'"],
        'form-action': ["'self'", ...idpOrigins],
        'frame-ancestors': ["'none'"],
        'base-uri': ["'none'"],
        ...(appCfg.https ? { 'upgrade-insecure-requests': [] } : {}),
      },
    },
    strictTransportSecurity: appCfg.https ? { maxAge: 31536000 } : false,
    referrerPolicy: { policy: 'no-referrer' }, // keeps codes and tokens out of Referer headers
  }),
);
app.use((req, res, next) => {
  res.set('Cache-Control', 'no-store'); // pages show claims; never cache them
  next();
});
app.use('/static', express.static(fileURLToPath(new URL('../public', import.meta.url)), { index: false, fallthrough: false }));

app.use(
  session({
    name: appCfg.cookieName,
    secret: appCfg.sessionSecret,
    resave: false,
    saveUninitialized: false,
    rolling: false,
    cookie: { httpOnly: true, secure: appCfg.https, sameSite: 'lax', maxAge: appCfg.sessionMaxAgeMs, path: '/' },
  }),
);

const regenerate = (req) => new Promise((ok, fail) => req.session.regenerate((e) => (e ? fail(e) : ok())));
const destroy = (req) => new Promise((ok) => req.session.destroy(() => ok()));
const csrfToken = (req) => (req.session.csrf ||= randomBytes(24).toString('base64url'));
const safeEqual = (a, b) => typeof a === 'string' && typeof b === 'string' && a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const requireCsrf = (req, res, next) => (safeEqual(req.body?.csrf, req.session.csrf) ? next() : res.status(403).send('CSRF check failed'));
const cookieValue = (req, name) => {
  for (const part of (req.headers.cookie || '').split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return decodeURIComponent(v.join('='));
  }
  return undefined;
};
const decodeOrNull = (jwt) => {
  try {
    return decodeJwt(jwt);
  } catch {
    return null;
  }
};
const fail = (res, message, extra = {}) => {
  const ref = randomUUID();
  log('auth.error', { ref, message, ...extra });
  res.status(400).send(errorPage(message, ref));
};
const form = express.urlencoded({ extended: false, limit: '512kb', parameterLimit: 20 });

// ---- Pages ----
app.get('/', (req, res) => {
  const flash = req.session.flash;
  const apiResult = req.session.apiResult;
  delete req.session.flash;
  delete req.session.apiResult;
  res.send(homePage({ user: req.session.user, csrf: csrfToken(req), apiResult, flash }));
});
app.get('/healthz', (req, res) => res.json({ status: 'ok', oidc: Boolean(oidc), saml: Boolean(saml) }));

// ---- OIDC ----
if (oidc) {
  app.get('/oidc/login', async (req, res, next) => {
    try {
      const url = await oidc.startLogin(req.session, { forceReauth: req.query.reauth === '1' });
      log('oidc.login.start', { forceReauth: req.query.reauth === '1' });
      res.redirect(303, url);
    } catch (e) {
      next(e);
    }
  });

  app.get('/oidc/callback', async (req, res) => {
    if (req.query.error) {
      // IdP-reported error (e.g. AADSTS codes, Okta access_denied). Shown escaped; useful for tenant debugging.
      return fail(res, `IdP returned ${req.query.error}: ${req.query.error_description || '(no description)'}`, { protocol: 'oidc' });
    }
    try {
      // Build the URL from BASE_URL, not the Host header, so a forged Host cannot change redirect_uri matching.
      const currentUrl = new URL(req.originalUrl, appCfg.baseUrl);
      const result = await oidc.finishLogin(req.session, currentUrl);
      await regenerate(req); // new session ID after sign-in (session fixation)
      req.session.user = { ...result, accessTokenClaims: decodeOrNull(result.accessToken), signedInAt: Date.now() };
      log('oidc.login.success', { iss: result.idClaims.iss, sub: result.idClaims.sub, aud: result.idClaims.aud, acr: result.idClaims.acr, amr: result.idClaims.amr });
      res.redirect(303, '/');
    } catch (e) {
      fail(res, e.message, { protocol: 'oidc', code: e.code });
    }
  });
}

// ---- SAML ----
if (saml) {
  const bindCookie = `${appCfg.cookieName}_saml`;

  app.get('/saml/metadata', (req, res) => res.type('application/samlmetadata+xml').send(saml.metadataXml()));

  app.get('/saml/login', async (req, res, next) => {
    try {
      const relay = randomBytes(18).toString('base64url');
      // Over https, bind the response to this browser with a SameSite=None cookie (the ACS POST is cross-site).
      if (appCfg.https) res.cookie(bindCookie, relay, { httpOnly: true, secure: true, sameSite: 'none', maxAge: 600_000, path: '/saml' });
      log('saml.login.start', {});
      res.redirect(303, await saml.startLogin(relay));
    } catch (e) {
      next(e);
    }
  });

  app.post('/saml/acs', form, async (req, res) => {
    try {
      if (appCfg.https) {
        const expected = cookieValue(req, bindCookie);
        res.clearCookie(bindCookie, { path: '/saml', secure: true, sameSite: 'none' });
        if (!config.saml.allowIdpInitiated && !safeEqual(req.body.RelayState, expected)) {
          throw new Error('RelayState does not match this browser (response started elsewhere, replayed, or cookie blocked)');
        }
      }
      const result = await saml.finishLogin(req.body);
      await regenerate(req);
      req.session.user = { ...result, signedInAt: Date.now() };
      log('saml.login.success', { issuer: result.issuer, nameID: result.nameID, nameIDFormat: result.nameIDFormat });
      res.redirect(303, '/');
    } catch (e) {
      fail(res, e.message, { protocol: 'saml' });
    }
  });

  const sloDone = async (req, res, validate) => {
    try {
      await validate();
      log('saml.logout.response', { valid: true });
      req.session.flash = { kind: 'ok', text: 'IdP confirmed single logout (signed LogoutResponse validated).' };
    } catch (e) {
      log('saml.logout.response', { valid: false, message: e.message });
      req.session.flash = { kind: 'warn', text: `Signed out locally. IdP logout response not validated: ${e.message}` };
    }
    res.redirect(303, '/');
  };
  app.get('/saml/slo', (req, res) => sloDone(req, res, () => saml.finishLogoutRedirect(req.originalUrl.split('?')[1] || '')));
  app.post('/saml/slo', form, (req, res) => sloDone(req, res, () => saml.finishLogoutPost(req.body)));
}

// ---- Logout (POST + CSRF token so a third-party page cannot sign the tester out) ----
app.post('/logout', form, requireCsrf, async (req, res, next) => {
  try {
    const user = req.session.user;
    let target = null;
    if (user && req.query.local !== '1') {
      if (user.protocol === 'oidc') target = oidc.logoutUrl(user.idToken);
      if (user.protocol === 'saml') target = await saml.logoutUrl(user.logoutProfile, randomBytes(12).toString('base64url'));
    }
    log('logout', { protocol: user?.protocol, idp: Boolean(target) });
    await destroy(req);
    res.clearCookie(appCfg.cookieName, { path: '/' });
    res.redirect(303, target || '/');
  } catch (e) {
    next(e);
  }
});

// ---- Protected API check ----
if (api) {
  app.post('/api/check', form, requireCsrf, async (req, res) => {
    const result = await api.checkAccessToken(req.session.user?.accessToken);
    log('api.check', { passed: result.passed, error: result.error });
    req.session.apiResult = result;
    res.redirect(303, '/');
  });
}

// ---- Evidence export: decoded claims only, for claim_diff.py ----
app.get('/export/:name', (req, res) => {
  const u = req.session.user;
  if (!u) return res.status(401).json({ error: 'not signed in' });
  const data = {
    'id_token.json': u.protocol === 'oidc' ? u.idClaims : null,
    'access_token.json': u.protocol === 'oidc' ? u.accessTokenClaims : null,
    'saml.json': u.protocol === 'saml' ? { issuer: u.issuer, nameID: u.nameID, nameIDFormat: u.nameIDFormat, ...u.attributes } : null,
  }[req.params.name];
  if (!data) return res.status(404).json({ error: 'nothing to export for this sign-in' });
  const label = appCfg.label.replace(/[^A-Za-z0-9_-]+/g, '-');
  res.set('Content-Disposition', `attachment; filename="${label}-${req.params.name}"`).json(data);
});

app.use((req, res) => res.status(404).send('Not found'));
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  const ref = randomUUID();
  log('server.error', { ref, message: err.message });
  res.status(500).send(errorPage('Unexpected error. See the app log.', ref)); // no stack traces to the browser
});

const server = appCfg.tlsCert && appCfg.tlsKey ? https.createServer({ cert: appCfg.tlsCert, key: appCfg.tlsKey }, app) : http.createServer(app);
server.listen(appCfg.port, () => {
  log('server.start', { baseUrl: appCfg.baseUrl, port: appCfg.port, tls: Boolean(appCfg.tlsCert), oidc: Boolean(oidc), saml: Boolean(saml) });
  for (const w of config.warnings) log('config.warning', { message: w });
});

