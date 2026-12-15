// Mock Microsoft Graph (port 4200) and Okta Management API (port 4300) for testing the setup scripts. DEV ONLY.
// Simulates: replication lag (first PATCH on a new SAML service principal returns 404), a tenant policy that
// refuses http identifier URIs, and an Okta org that refuses the custom username template.
import { readFileSync } from 'node:fs';
import http from 'node:http';
import { randomUUID, X509Certificate, createHash } from 'node:crypto';

export const TENANT = '11111111-2222-3333-4444-555555555555';
const certPem = readFileSync(new URL('./.keys/mock-saml-idp.crt', import.meta.url), 'utf8');
const certDer = new X509Certificate(certPem).raw;
const certB64 = certDer.toString('base64');
const thumb = createHash('sha1').update(certDer).digest('hex').toUpperCase();
const metadata = (entityId, sso) =>
  `<?xml version="1.0"?><EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${entityId}"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>${certB64}</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${sso}"/><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="${sso}"/></IDPSSODescriptor></EntityDescriptor>`;

function server(port, authCheck, routes) {
  const log = [];
  let failNext = null;
  http
    .createServer(async (req, res) => {
      let body = '';
      for await (const c of req) body += c;
      const url = new URL(req.url, `http://localhost:${port}`);
      const json = body ? JSON.parse(body) : undefined;
      log.push({ method: req.method, path: url.pathname + url.search, body: json });
      const send = (status, data, type = 'application/json') => {
        res.writeHead(status, { 'content-type': type });
        res.end(data === undefined ? '' : type === 'application/json' ? JSON.stringify(data) : data);
      };
      if (url.pathname === '/_log') return send(200, log);
      if (url.pathname === '/_failnext') {
        failNext = json.match;
        return send(200, { armed: failNext });
      }
      if (failNext && url.pathname.includes(failNext)) {
        failNext = null;
        return send(500, { error: { message: 'mock: injected failure' } });
      }
      if (!url.pathname.includes('metadata') && !authCheck(req.headers.authorization || '')) return send(401, { error: { message: 'no auth' } });
      for (const [method, re, fn] of routes) {
        const m = req.method === method && url.pathname.match(re);
        if (m) return fn({ m, url, body: json, send });
      }
      send(404, { error: { message: `mock: no route ${req.method} ${url.pathname}` } });
    })
    .listen(port);
}

// ---------------- Microsoft Graph ----------------
const g = { apps: new Map(), sps: new Map([['graph-sp', { id: 'graph-sp', appId: '00000003-0000-0000-c000-000000000000' }]]), grants: [], links: [], lagged: new Set() };
const odataEq = (url, field) => url.searchParams.get('$filter')?.match(new RegExp(`${field} eq '(.*)'`))?.[1]?.replace(/''/g, "'");
server(4200, (a) => a.startsWith('Bearer '), [
  ['GET', /^\/v1\.0\/organization$/, ({ send }) => send(200, { value: [{ id: TENANT, displayName: 'Contoso Pilot', tenantType: 'CIAM', verifiedDomains: [{ name: 'contosopilot.onmicrosoft.com', isInitial: true }] }] })],
  ['GET', /^\/v1\.0\/identity\/authenticationEventsFlows$/, ({ send }) => send(200, { value: [{ id: 'flow-1', displayName: 'SignUpSignIn' }] })],
  ['GET', /^\/v1\.0\/applications$/, ({ url, send }) => send(200, { value: [...g.apps.values()].filter((a) => a.displayName === odataEq(url, 'displayName')) })],
  ['GET', /^\/v1\.0\/servicePrincipals$/, ({ url, send }) => send(200, { value: [...g.sps.values()].filter((s) => s.appId === odataEq(url, 'appId')) })],
  ['POST', /^\/v1\.0\/applications$/, ({ body, send }) => {
    const a = { ...body, id: randomUUID(), appId: randomUUID() };
    g.apps.set(a.id, a);
    send(201, a);
  }],
  ['PATCH', /^\/v1\.0\/applications\/([^/]+)$/, ({ m, body, send }) => {
    const a = g.apps.get(m[1]);
    if (!a) return send(404, { error: { message: 'not found' } });
    if (body.identifierUris?.some((u) => u.startsWith('http://'))) return send(400, { error: { message: 'Values of identifierUris property must use a verified domain of the organization or its subdomain' } });
    Object.assign(a, body);
    send(204);
  }],
  ['POST', /^\/v1\.0\/servicePrincipals$/, ({ body, send }) => {
    const s = { ...body, id: randomUUID() };
    g.sps.set(s.id, s);
    send(201, s);
  }],
  ['PATCH', /^\/v1\.0\/servicePrincipals\/([^/]+)$/, ({ m, body, send }) => {
    const s = g.sps.get(m[1]);
    if (!s) return send(404, { error: { message: 'not found' } });
    if (g.lagged.has(s.id)) {
      g.lagged.delete(s.id);
      return send(404, { error: { message: 'Resource does not exist (replication)' } });
    }
    Object.assign(s, body);
    send(204);
  }],
  ['POST', /^\/v1\.0\/applications\/([^/]+)\/addPassword$/, ({ send }) => send(200, { secretText: 'mock-entra-secret-value-0123456789', keyId: randomUUID() })],
  ['POST', /^\/v1\.0\/oauth2PermissionGrants$/, ({ body, send }) => {
    g.grants.push(body);
    send(201, { id: randomUUID(), ...body });
  }],
  ['POST', /^\/v1\.0\/identity\/authenticationEventsFlows\/([^/]+)\/conditions\/applications\/includeApplications$/, ({ m, body, send }) => {
    g.links.push({ flow: m[1], appId: body.appId });
    send(201, body);
  }],
  ['POST', /^\/v1\.0\/applicationTemplates\/([^/]+)\/instantiate$/, ({ body, send }) => {
    const a = { id: randomUUID(), appId: randomUUID(), displayName: body.displayName, identifierUris: [] };
    const s = { id: randomUUID(), appId: a.appId, displayName: body.displayName };
    g.apps.set(a.id, a);
    g.sps.set(s.id, s);
    g.lagged.add(s.id);
    send(201, { application: a, servicePrincipal: s });
  }],
  ['POST', /^\/v1\.0\/servicePrincipals\/([^/]+)\/addTokenSigningCertificate$/, ({ body, send }) => send(200, { displayName: body.displayName, key: certB64, thumbprint: thumb, type: 'AsymmetricX509Cert', usage: 'Verify' })],
  ['DELETE', /^\/v1\.0\/applications\/([^/]+)$/, ({ m, send }) => {
    const a = g.apps.get(m[1]);
    g.apps.delete(m[1]);
    for (const [id, s] of g.sps) if (a && s.appId === a.appId) g.sps.delete(id);
    send(204);
  }],
  ['GET', /^\/v1\.0\/_state$/, ({ send }) => send(200, { apps: [...g.apps.values()], sps: [...g.sps.values()], grants: g.grants, links: g.links })],
  ['GET', /^\/federationmetadata\.xml$/, ({ send }) => send(200, metadata(`https://${TENANT}.ciamlogin.com/${TENANT}/`, `https://contosopilot.ciamlogin.com/${TENANT}/saml2`), 'application/xml')],
]);

// ---------------- Okta ----------------
const o = { apps: new Map(), groups: new Map(), policies: [], scopes: [], claims: [] };
server(4300, (a) => a === 'SSWS mock-okta-token', [
  ['GET', /^\/api\/v1\/apps$/, ({ url, send }) => send(200, [...o.apps.values()].filter((a) => a.label.includes(url.searchParams.get('q') || '')))],
  ['GET', /^\/api\/v1\/groups$/, ({ send }) => send(200, [{ id: '00gTESTERS', profile: { name: 'CIAM Pilot Testers' } }])],
  ['GET', /^\/api\/v1\/authorizationServers$/, ({ send }) => send(200, [{ id: 'ausDEFAULT', name: 'default', issuer: 'https://mock-org.okta.com/oauth2/default', audiences: ['api://default'] }])],
  ['GET', /^\/api\/v1\/policies$/, ({ send }) => send(200, [{ id: 'rstPILOTMFA', name: 'Pilot MFA', type: 'ACCESS_POLICY' }])],
  ['POST', /^\/api\/v1\/apps$/, ({ body, send }) => {
    if (body.credentials?.userNameTemplate?.type === 'CUSTOM') return send(400, { errorSummary: 'Api validation failed: userNameTemplate' });
    const id = '0oa' + randomUUID().slice(0, 12);
    const a = { ...body, id, status: 'ACTIVE' };
    if (body.signOnMode === 'OPENID_CONNECT') a.credentials.oauthClient = { ...body.credentials.oauthClient, client_id: '0oaCLIENT' + id.slice(3, 9), client_secret: 'mock-okta-secret-value-0123456789' };
    o.apps.set(id, a);
    send(200, a);
  }],
  ['PUT', /^\/api\/v1\/apps\/([^/]+)\/groups\/([^/]+)$/, ({ m, send }) => {
    o.groups.set(m[1], m[2]);
    send(200, { id: m[2] });
  }],
  ['PUT', /^\/api\/v1\/apps\/([^/]+)\/policies\/([^/]+)$/, ({ m, send }) => {
    o.apps.get(m[1]).accessPolicy = m[2];
    send(204);
  }],
  ['GET', /^\/api\/v1\/authorizationServers\/[^/]+\/scopes$/, ({ send }) => send(200, o.scopes)],
  ['POST', /^\/api\/v1\/authorizationServers\/[^/]+\/scopes$/, ({ body, send }) => {
    const s = { ...body, id: 'scp' + o.scopes.length };
    o.scopes.push(s);
    send(200, s);
  }],
  ['POST', /^\/api\/v1\/authorizationServers\/[^/]+\/claims$/, ({ body, send }) => {
    const c = { ...body, id: 'ocl' + o.claims.length };
    o.claims.push(c);
    send(200, c);
  }],
  ['GET', /^\/api\/v1\/authorizationServers\/[^/]+\/policies$/, ({ send }) => send(200, o.policies)],
  ['POST', /^\/api\/v1\/authorizationServers\/[^/]+\/policies$/, ({ body, send }) => {
    const p = { ...body, id: 'pol' + o.policies.length, rules: [] };
    o.policies.push(p);
    send(200, p);
  }],
  ['POST', /^\/api\/v1\/authorizationServers\/[^/]+\/policies\/([^/]+)\/rules$/, ({ m, body, send }) => {
    o.policies.find((p) => p.id === m[1]).rules.push(body);
    send(200, { ...body, id: 'rul1' });
  }],
  ['DELETE', /^\/api\/v1\/authorizationServers\/[^/]+\/(scopes|claims|policies)\/([^/]+)$/, ({ m, send }) => {
    o[m[1]] = o[m[1]].filter((x) => x.id !== m[2]);
    send(204);
  }],
  ['POST', /^\/api\/v1\/apps\/([^/]+)\/lifecycle\/deactivate$/, ({ m, send }) => {
    o.apps.get(m[1]).status = 'INACTIVE';
    send(200, {});
  }],
  ['DELETE', /^\/api\/v1\/apps\/([^/]+)$/, ({ m, send }) => {
    if (o.apps.get(m[1])?.status !== 'INACTIVE') return send(400, { errorSummary: 'deactivate first' });
    o.apps.delete(m[1]);
    send(204);
  }],
  ['GET', /^\/app\/([^/]+)\/sso\/saml\/metadata$/, ({ m, send }) => send(200, metadata(`http://www.okta.com/exk${m[1].slice(3)}`, `https://mock-org.okta.com/app/mockorg_ssotest/exk${m[1].slice(3)}/sso/saml`), 'application/xml')],
  ['GET', /^\/api\/v1\/_state$/, ({ send }) => send(200, { apps: [...o.apps.values()], groups: Object.fromEntries(o.groups), policies: o.policies, scopes: o.scopes, claims: o.claims })],
]);
console.log('Mock Graph on http://localhost:4200/v1.0, mock Okta on http://localhost:4300');
