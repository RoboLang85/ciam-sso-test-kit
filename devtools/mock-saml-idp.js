// Local mock SAML IdP for smoke-testing the app without a tenant. DEV ONLY.
// Signs assertions with devtools/.keys/mock-saml-idp.key. Accepts any username; no password.
// GET /sso?SAMLRequest=...&RelayState=...&user=pat.test01  -> auto-submitting POST to the SP's ACS.
// ?tamper=1 corrupts the signed assertion so you can confirm the app rejects it.
import { readFileSync } from 'node:fs';
import http from 'node:http';
import samlifyModule from 'samlify';

const samlify = samlifyModule.default || samlifyModule;

const port = Number(process.env.MOCK_SAML_PORT || 4100);
const sp = process.env.MOCK_APP_BASE || 'http://localhost:3001';
const keyDir = new URL('./.keys/', import.meta.url);
const esc = (v) => String(v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

// Schema validation is skipped in this mock only; the app under test validates with node-saml.
samlify.setSchemaValidator({ validate: () => Promise.resolve('skipped') });

const binding = samlify.Constants.namespace.binding;
const idp = samlify.IdentityProvider({
  entityID: `http://localhost:${port}/metadata`,
  signingCert: readFileSync(new URL('mock-saml-idp.crt', keyDir), 'utf8'),
  privateKey: readFileSync(new URL('mock-saml-idp.key', keyDir), 'utf8'),
  wantAuthnRequestsSigned: false,
  singleSignOnService: [{ Binding: binding.redirect, Location: `http://localhost:${port}/sso` }],
  nameIDFormat: ['urn:oasis:names:tc:SAML:2.0:nameid-format:persistent'],
  loginResponseTemplate: {
    context: samlify.SamlLib.defaultLoginResponseTemplate.context,
    attributes: [
      { name: 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress', valueTag: 'email', nameFormat: 'urn:oasis:names:tc:SAML:2.0:attrname-format:uri', valueXsiType: 'xs:string' },
      { name: 'clientOrgId', valueTag: 'clientOrgId', nameFormat: 'urn:oasis:names:tc:SAML:2.0:attrname-format:basic', valueXsiType: 'xs:string' },
    ],
  },
});
const serviceProvider = samlify.ServiceProvider({
  entityID: `${sp}/saml/metadata`,
  assertionConsumerService: [{ Binding: binding.post, Location: `${sp}/saml/acs` }],
  wantAssertionsSigned: true,
});

http
  .createServer(async (req, res) => {
    const url = new URL(req.url, `http://localhost:${port}`);
    if (url.pathname !== '/sso') return res.writeHead(404).end('not found');
    try {
      const query = Object.fromEntries(url.searchParams);
      const parsed = await idp.parseLoginRequest(serviceProvider, 'redirect', { query, octetString: '' });
      const user = url.searchParams.get('user') || 'pat.test01';
      const persistentId = `mock-${Buffer.from(user).toString('hex')}`;
      const out = await idp.createLoginResponse(
        serviceProvider,
        parsed,
        'post',
        { email: `${user}@example.net` },
        (template) => {
          const now = new Date();
          const later = new Date(now.getTime() + 5 * 60_000);
          const id = '_' + Math.random().toString(16).slice(2) + Date.now().toString(16);
          const values = {
            ID: id, AssertionID: '_a' + id, Destination: `${sp}/saml/acs`, Audience: `${sp}/saml/metadata`,
            EntityID: `${sp}/saml/metadata`, SubjectRecipient: `${sp}/saml/acs`, Issuer: `http://localhost:${port}/metadata`,
            IssueInstant: now.toISOString(), StatusCode: 'urn:oasis:names:tc:SAML:2.0:status:Success',
            ConditionsNotBefore: now.toISOString(), ConditionsNotOnOrAfter: later.toISOString(), SubjectConfirmationDataNotOnOrAfter: later.toISOString(),
            NameIDFormat: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', NameID: persistentId,
            InResponseTo: parsed.extract.request.id, AuthnStatement: '',
            attrEmail: `${user}@example.net`, attrClientOrgId: 'ACME-001',
          };
          return { id, context: samlify.SamlLib.replaceTagsByValue(template, values) };
        },
      );
      let samlResponse = out.context;
      if (url.searchParams.get('tamper') === '1') {
        samlResponse = Buffer.from(Buffer.from(samlResponse, 'base64').toString('utf8').replace('ACME-001', 'EVIL-999')).toString('base64');
      }
      res.writeHead(200, { 'content-type': 'text/html' }).end(
        `<!doctype html><form id="f" method="post" action="${esc(out.entityEndpoint)}"><input type="hidden" name="SAMLResponse" value="${esc(samlResponse)}"><input type="hidden" name="RelayState" value="${esc(query.RelayState || '')}"><noscript><button>Continue</button></noscript></form><script>document.getElementById('f').submit()</script>`,
      );
    } catch (e) {
      res.writeHead(400).end('mock IdP error: ' + e.message);
    }
  })
  .listen(port, () => console.log(`Mock SAML IdP on http://localhost:${port} (SSO URL /sso, issuer http://localhost:${port}/metadata)`));
