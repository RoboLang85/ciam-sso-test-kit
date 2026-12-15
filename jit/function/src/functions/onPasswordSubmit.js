// Azure Functions (Node.js v4 programming model) entry point for the OnPasswordSubmit custom authentication
// extension. All logic is in ../lib/handler.js. Settings: see ../../local.settings.json.example.
import { app } from '@azure/functions';
import { handlePasswordSubmit, loadConfig } from '../lib/handler.js';

let cfg; // loaded once per worker; a bad setting fails every call closed (500) and shows in the logs
app.http('onPasswordSubmit', {
  methods: ['POST'],
  authLevel: 'function', // targetUrl carries ?code=<function key>; the Entra token check below is the main control
  route: 'onPasswordSubmit',
  handler: async (request, context) => {
    const headers = { 'cache-control': 'no-store', 'content-type': 'application/json' };
    try {
      cfg ||= loadConfig();
    } catch (e) {
      context.error(JSON.stringify({ event: 'jit.config', outcome: 'error', detail: e.message }));
      return { status: 500, headers, jsonBody: { error: 'not configured' } };
    }
    let body;
    try {
      body = await request.json();
    } catch {
      return { status: 400, headers, jsonBody: { error: 'bad request' } };
    }
    const r = await handlePasswordSubmit(cfg, { authorization: request.headers.get('authorization'), body });
    context.log(JSON.stringify(r.log)); // redacted: no password, no token
    return { status: r.status, headers, jsonBody: r.body };
  },
});
