# Dummy SSO Test App — Integration Walkthrough

_Last updated Dec 15, 2026_

## Purpose

One small app, run as two copies, proves that each pilot tenant signs a user in over OIDC and SAML and issues the claims the pilot apps (App A, App B) will need. One copy points at the Entra External ID external tenant, the other at the Okta Customer Identity org. Both run on the same laptop at the same time, so results can be compared persona by persona.

The app (`sso-test-app-windows.zip`) is a Node.js relying party with no business logic, plus setup scripts that register it in both tenants. It runs on Windows with nothing to install: Node.js 26.15.0 is bundled and OpenSSL is not needed. It shows exactly what the identity provider sent and exports it as JSON for `claim-diff.cmd`.

| Validates | Bakeoff requirement | Runbook / parity row |
| --- | --- | --- |
| OIDC code flow + PKCE, ID token validation, UserInfo | FED-02, FED-03, FED-13, FED-15 | W7, P11 |
| SAML SP-initiated sign-in, signed assertion, attributes | FED-01, FED-13, FED-14 | W7, P11 |
| Claims: names, formats, custom attributes (`extn.*`) | APP-05, FED-18 | W8, P12–P13 |
| Access token for an API: `aud`, `scp` / `roles`, signature | APP-16, APP-17 | W8, P12 |
| Re-authentication and step-up (`prompt=login`, `acr_values`) | AUTH-10, AUTH-18 | W5, P06 |
| Sign-out (OIDC end session, SAML SLO) | FED-21 | W7 |
| `private_key_jwt` client authentication | APP-18 | W7 |
| MFA prompt and user flow / sign-on policy behavior | AUTH-03, APP-06, APP-07 | W2–W5 |

It does not test SailPoint provisioning, migration, or branding beyond what the sign-in pages show.

## Architecture and security controls

Each copy is one Node.js 26 process running Express 5 (Node 22.12 or later also works) with server-side sessions. Tokens and assertions stay in server memory; the browser only holds a session cookie. Libraries: `openid-client` 6.9.1 (OIDC), `@node-saml/node-saml` 5.2.0 (SAML), `jose` 6.3.1 (API check), `helmet` 9.0.0 (headers). All versions are pinned exactly; `npm audit` reported 0 vulnerabilities on Dec 15, 2026.

```mermaid
flowchart LR
  subgraph Laptop["Test laptop (localhost)"]
    A["App copy A<br/>:3000 .env.entra"]
    B["App copy B<br/>:3001 .env.okta"]
    BR["Browser<br/>(one window per persona)"]
  end
  E["Entra External ID<br/>external tenant"]
  O["Okta Customer Identity<br/>test org"]
  BR -- "redirects: OIDC / SAML" --> E
  BR -- "redirects: OIDC / SAML" --> O
  A -- "outbound HTTPS only:<br/>discovery, token, JWKS" --> E
  B -- "outbound HTTPS only:<br/>discovery, token, JWKS" --> O
  BR <--> A
  BR <--> B
```

Neither tenant ever connects to the laptop: sign-in travels as browser redirects, and each copy makes only outbound HTTPS calls (discovery, token, JWKS) to its own tenant. That is why `localhost` works for both tenants. The setup scripts make one-time outbound calls to Microsoft Graph and the Okta Management API.

### Controls (OWASP Top 10 mapping)

| Threat | Control in the app | OWASP |
| --- | --- | --- |
| Forged or altered token / assertion | ID token signature, `iss` (pinned to `OIDC_ISSUER`), `aud`, `exp`, nonce; SAML assertion signature always required against the pinned IdP certificate, plus issuer, audience, timestamps (60 s skew) | A07, A08 |
| Replay, unsolicited SAML responses | PKCE + single-use state (10-minute expiry); SAML `InResponseTo` single-use, unsolicited responses rejected unless `SAML_ALLOW_IDP_INITIATED=true` | A07 |
| Cross-site request forgery | Sign-out and API check are POST with a CSRF token; over https, the SAML response is bound to the browser by a `SameSite=None` cookie matched to `RelayState` | A01 |
| Session fixation | Session ID regenerated after every sign-in | A07 |
| Cross-site scripting | All output HTML-escaped; CSP `default-src 'none'`, no script; `frame-ancestors 'none'` | A03 |
| Token leakage | `Cache-Control: no-store`, `Referrer-Policy: no-referrer`; tokens never logged; raw tokens hidden unless `SHOW_RAW_TOKENS=true` | A02 |
| Host-header tampering | Callback URL built from `BASE_URL`, never the `Host` header | A05 |
| Clear-text transport | `https` required for every non-localhost URL (app, discovery, SAML SSO); HSTS when on https | A02 |
| Secret exposure | Secrets only in env vars or mounted files; `.env.*`, keys and certs git-ignored and excluded from the image | A05 |
| Supply chain | Exact versions in `package-lock.json`, `npm ci`, non-root container user, no dev tools in the image; bundled Node.js checked against its SHA-256 list, the list's GPG signature and the Authenticode signature | A06 |

### CISO risk and compliance assessment

| Risk | Rating | Treatment |
| --- | --- | --- |
| Real customer data entered into a pilot tenant and shown by the app | \[Certain / Low Risk\] while synthetic users only | Synthetic personas only (R22); app banner states it |
| Client secret on a laptop | \[Likely / Moderate Risk\] | Short expiry (≤ 30 days); prefer `private_key_jwt`; delete the app registrations after G5 |
| App reachable from the internet if deployed | \[Likely / Moderate Risk\] | Run on localhost, or behind App Service access restrictions / IP allow-list; never a public URL |
| http on localhost: no `Secure` cookie, no SAML browser binding | \[Certain / Low Risk\] | Acceptable on the tester's own machine; use a mkcert certificate (`TLS_CERT_FILE`) to enable both |
| In-memory sessions and request-ID cache | \[Certain / Low Risk\] | One instance only; restart clears state |
| Container image not built in this environment | \[Likely / Low Risk\] | First `docker build` on a workstation; pin the base image by digest |
| Bundled node.exe runs from a user-writable folder (C:\\sso) on a managed laptop | \[Likely / Moderate Risk\] | Signed by OpenJS Foundation and verified before packaging. If AppLocker, WDAC or EDR blocks it, install node-v26.15.0-x64.msi through the software catalog; the launchers then use the installed Node |
| Windows launchers (.cmd) proven on GitHub-hosted Windows runners, not yet on the managed test laptop | \[Likely / Low Risk\] | CI runs all 163 checks through run-tests.cmd on Windows and Linux, Node 22 and 26. Run run-tests.cmd first on the laptop; if a launcher misbehaves, call tools\\node\\node.exe with the script directly |

Compliance: the app holds no customer information, so the FTC Safeguards Rule does not reach it while only synthetic users exist. Keep the code in a repository with change review (SOC 2 CC8.1). Store exported claims and logs under `evidence/` in the evidence store as parity evidence (SOC 2 CC7.2).

## Prerequisites and running the app

Build once, prove it against the bundled mock identity providers, then point each copy at its tenant.

### Prerequisites

- A Windows 10 or 11 laptop with PowerShell and a browser; ports 3000 and 3001 free (3000–3002 and 4000–4800 for the self-test). Nothing to install: the package carries Node.js 26.15.0, and OpenSSL is not needed. Azure CLI only for the Entra delegated option.
- Entra: Application Administrator and External ID User Flow Administrator in the external tenant; a sign-up/sign-in user flow (W2).
- Okta: an admin role that can create app integrations and edit the authorization server (Super Admin or App Admin + API Access Management admin).
- Synthetic test users only (runbook W13 personas). Never a real customer account.

### Steps

1. Extract `sso-test-app-windows.zip` to a short path such as `C:\sso` and open PowerShell in `C:\sso\sso-test-app`.
2. Self-test without a tenant: `.\run-tests.cmd`. Expect `SELF-TEST PASSED` (163 checks in 8 suites).
3. Create the env files, unless the setup scripts will write them: `Copy-Item .env.entra.example .env.entra` and `Copy-Item .env.okta.example .env.okta`. Edit with `notepad .env.entra`.
4. In each file set `SESSION_SECRET` to the output of `.\new-secret.cmd` (a different value per copy).
5. Register the app with the setup scripts (next section), or by hand with walkthroughs A1–B2.
6. Start each copy in its own PowerShell window: `.\start-entra.cmd` (http://localhost:3000) and `.\start-okta.cmd` (http://localhost:3001). Stop with Ctrl+C, then Y.
7. Open the copy in a browser. The **Registration values for this copy** box lists every URL to register at the IdP.
8. Before the first browser sign-in, and whenever one fails, run `.\check-idp.cmd .env.entra --probe` (or `.env.okta`). It checks the values for common copy mistakes (workforce or `-admin` host, issuer host, Secret ID pasted instead of the Value), fetches discovery and JWKS, and with `--probe` sends one authorization request and one token request with a fake code. The IdP's answers show whether the client ID, redirect URI and client credential are accepted. No sign-in happens, no token is issued and no secret is printed.

The app refuses to start on a bad setting (missing secret, issuer mismatch, http on a non-localhost URL) and prints why. The launcher also refuses an env file saved as UTF-16 or as UTF-8 with BOM, which would make Node drop settings silently; Notepad's default "UTF-8" is correct.

### Moving the app to a test laptop without Claude access

The app and scripts never contact Claude; only the download needs a machine that can reach this chat.

1. On a machine with Claude access, download `sso-test-app-windows.zip` (app, dependencies and Node.js 26.15.0, about 43 MB) and `sso-test-app-SHA256SUMS.txt`. Take `node-v26.15.0-x64.msi` too if the laptop may block portable programs.
2. Move the files through an approved channel: an access-controlled file share, an internal Git repository, or an approved encrypted USB drive. None of them contains secrets or keys.
3. On the test laptop, in PowerShell in the download folder: `Get-FileHash .\sso-test-app-windows.zip -Algorithm SHA256`. The hash must equal the line in the checksum file; stop if it differs.
4. Clear the download mark and extract: `Unblock-File .\sso-test-app-windows.zip`, then `Expand-Archive .\sso-test-app-windows.zip -DestinationPath C:\sso`.
5. Check the runtime: `Get-AuthenticodeSignature C:\sso\sso-test-app\tools\node\node.exe`. Expect Status `Valid` and signer `CN=OpenJS Foundation`.
6. `cd C:\sso\sso-test-app`, then `.\run-tests.cmd`. Expect `SELF-TEST PASSED` before touching a tenant, then continue at step 3 of Steps.

The test laptop needs outbound HTTPS only to the tenants: graph.microsoft.com, login.microsoftonline.com, `<subdomain>.ciamlogin.com` and `<org>.okta.com`.

If policy blocks `tools\node\node.exe`, check `node-v26.15.0-x64.msi` the same way (`Get-FileHash`, `Get-AuthenticodeSignature`), install it, and delete `tools\node`; the launchers then use the installed Node. Behind a proxy or TLS inspection, run `$env:HTTPS_PROXY = "http://<proxy>:<port>"`, `$env:NO_PROXY = "localhost,127.0.0.1"` and `$env:NODE_OPTIONS = "--use-system-ca --use-env-proxy"` in the window before a launcher. \[Likely / Moderate Risk\]: not yet tried behind a corporate proxy.

### Settings that matter most

| Variable | Purpose | Entra copy | Okta copy |
| --- | --- | --- | --- |
| `BASE_URL` | Public URL of the copy | `http://localhost:3000` | `http://localhost:3001` |
| `OIDC_DISCOVERY_URL` | Where metadata is fetched | `https://<subdomain>.ciamlogin.com/<tenant-id>/v2.0/.well-known/openid-configuration` | `https://<org>.okta.com/oauth2/default/.well-known/openid-configuration` |
| `OIDC_ISSUER` | Pinned; must equal `issuer` in the metadata | `https://<tenant-id>.ciamlogin.com/<tenant-id>/v2.0` | `https://<org>.okta.com/oauth2/default` |
| `OIDC_CLIENT_ID` / `_SECRET` | App credentials | App registration | App integration |
| `OIDC_SCOPES` | Scopes requested | `openid profile email offline_access` | same |
| `API_AUDIENCE` / `API_REQUIRED_SCOPE` | Optional access-token check | API's client ID GUID / `app.read` | `api://default` / `app.read` |
| `SAML_IDP_SSO_URL` | IdP sign-in URL | Login URL (`…/saml2`) | Sign on URL (`…/sso/saml`) |
| `SAML_IDP_ISSUER` | Expected assertion issuer | Microsoft Entra Identifier | `http://www.okta.com/<app-id>` |
| `SAML_IDP_CERT_FILE` | IdP signing certificate | Certificate (Base64) `.cer` | Signing certificate `.cert` |

The full list with defaults is in `.env.example`. The Entra discovery and issuer hosts differ on purpose: metadata comes from the tenant subdomain, tokens are issued under the tenant ID.

### Container (optional)

`docker build -t sso-test-app .` then `docker run --rm -p 3000:3000 --env-file .env.entra sso-test-app`. Mount certificate and key files read-only and point the `*_FILE` variables at the mount. Behind a TLS-terminating proxy set `BASE_URL=https://…` and `TRUST_PROXY=true`.

## Setup scripts: where, when and how

Run both scripts from the tester laptop, once per tenant, in four moves: dry run, real run, finish the TODO list, test. They write only to the app folder and only to the tenant you name. Both passed 33 checks against mock Microsoft Graph and Okta APIs, including a run that stops part-way; they have not yet run against your tenants.

### What each script creates

|  | Entra: `.\setup-entra.cmd` | Okta: `.\setup-okta.cmd` |
| --- | --- | --- |
| OIDC app | Single-tenant app registration; Web redirect URIs for callback and post-logout; implicit grant off; v2 tokens; `email` optional claim | OIDC web app; PKCE required; Authorization Code + Refresh Token; sign-in and sign-out redirect URIs |
| Client credential | Client secret, 30 days (max 90), or certificate with `--client-auth private_key_jwt` | Client secret, or public key with `--client-auth private_key_jwt` |
| API scope | `api://<client-id>/app.read` | `app.read` on the `default` authorization server; a client-scoped access policy only if none covers all clients |
| Consent and assignment | Admin consent: openid, profile, email, offline\_access, User.Read, app.read | Both apps assigned to `--group`; authentication policy `--auth-policy`; optional claim `--claim name=expression` |
| User flow | Both apps added to `--user-flow` | Not applicable |
| SAML app | Non-gallery enterprise app in SAML mode; 1-year signing certificate; Reply URL; Identifier (falls back to `api://<appId>` if the tenant refuses http identifiers) | SAML 2.0 app; response and assertion signed; persistent Name ID (immutable user ID when the org accepts the template); Entra-style attribute names |
| Files on the laptop | `.env.entra`, `certs\entra-<subdomain>-*`, `setup\state\entra-<tenant-id>.json`, run log `evidence\setup-entra-*.txt` | `.env.okta`, `certs\okta-<org>-*`, `setup\state\okta-<org host>.json`, run log `evidence\setup-okta-*.txt` |

SAML issuer, sign-in URL and certificate are read from each IdP's own metadata. Secrets go only to the env file (owner-only access list on Windows) and are never printed; the state file holds object IDs only.

### Where they run

| Item | Requirement |
| --- | --- |
| Machine | The Windows laptop that runs the app copies. Node.js comes with the package; Azure CLI only for the Entra delegated option |
| Folder | The extracted `C:\sso\sso-test-app` folder; run the `.cmd` launchers from PowerShell there |
| Network | Outbound HTTPS to graph.microsoft.com, login.microsoftonline.com, `<subdomain>.ciamlogin.com` and `<org>.okta.com` |
| Writes in the tenant | Only the objects in the table above, named after `--name` (default "SSO Test App") |
| Never | A production tenant or org, a shared server, or a pipeline without a secrets vault |

### When in the plan

| Moment | Target | What changes in the command | Result |
| --- | --- | --- | --- |
| This week, before the Dec 21 freeze | Entra dev tenant, Okta test org | Defaults | `.env.entra` (port 3000), `.env.okta` (port 3001) |
| Pilot build, Jan 4–22 | Entra pilot tenant, Okta pilot org | `--base-url http://localhost:3002 --env-out .env.entra.pilot` (Okta: 3003, `.env.okta.pilot`); app-only or OAuth credentials; `--client-auth private_key_jwt` | Pilot copies, started with `.\start-copy.cmd .env.entra.pilot` and `.\start-copy.cmd .env.okta.pilot` |
| A tenant is rebuilt or an app is deleted by hand | That tenant | `--teardown --yes`, then a normal run | Fresh apps and env file |
| Pilot close (G5, Feb 26) | Every tenant used | `--teardown --yes` | Apps removed; delete `.env.*` and `certs\` |

### One-time credential setup: Entra

**Option 1, delegated (dev tenant, quickest).**

1. Use an account in the external tenant with Application Administrator (or Cloud Application Administrator) and External ID User Flow Administrator.
2. Install the Azure CLI for Windows, then run `az login --tenant <tenant-id> --allow-no-subscriptions`.
3. In the same PowerShell window, get a Graph token (valid about an hour): `$env:ENTRA_ACCESS_TOKEN = az account get-access-token --resource-type ms-graph --tenant <tenant-id> --query accessToken -o tsv`
4. This token may not cover the user-flow link. The script then leaves a TODO for that step. \[Likely / Low Risk\]

**Option 2, app-only `ciam-config-automation` (pilot tenant, repeatable).**

1. In the external tenant: **App registrations > New registration**, name `ciam-config-automation`, single tenant, no redirect URI.
2. On the laptop: `.\make-cert.cmd automation --cn ciam-config-automation --days 90`. It writes `certs\automation.key` (owner-only) and `certs\automation.crt`, and prints the thumbprint. No OpenSSL needed.
3. **Certificates & secrets > Certificates > Upload certificate**: `certs\automation.crt`. The portal thumbprint must match the printed one.
4. **API permissions > Add a permission > Microsoft Graph > Application permissions**: Application.ReadWrite.All, DelegatedPermissionGrant.ReadWrite.All, EventListener.ReadWrite.All, Organization.Read.All. Add Policy.ReadWrite.ApplicationConfiguration only if you use `--saml-claims-policy`. **Grant admin consent** (needs a Privileged Role Administrator or Global Administrator).
5. In PowerShell: `$env:ENTRA_SETUP_CLIENT_ID = "<application id>"`, `$env:ENTRA_SETUP_KEY_FILE = "certs\automation.key"`, `$env:ENTRA_SETUP_CERT_FILE = "certs\automation.crt"`.
6. Once the pilot apps exist, remove Application.ReadWrite.All or delete the certificate. Application.ReadWrite.All can change any app in the tenant.

### One-time credential setup: Okta

**Option 1, OAuth service app (recommended).**

1. **Applications > Applications > Create App Integration > API Services**, name `ciam-setup-automation`.
2. On the laptop: `.\setup-okta.cmd --gen-service-key`. It writes `certs\okta-service.key` (owner-only) and prints a public JWK with its `kid`.
3. In the app: **General > Client Credentials > Edit > Public key / Private key > Add key**, paste the JWK, **Save**. Leave DPoP required.
4. **Okta API Scopes**: grant okta.apps.manage, okta.groups.read, okta.authorizationServers.manage, okta.policies.read.
5. **Admin roles**: assign roles that back those scopes, for example Application Administrator, API Access Management Administrator and Read-Only Administrator. A scope works only if the app's role also allows the action. \[Likely / Low Risk\]
6. In PowerShell: `$env:OKTA_SETUP_CLIENT_ID = "<client id>"`, `$env:OKTA_SETUP_KEY_FILE = "certs\okta-service.key"`, `$env:OKTA_SETUP_KEY_ID = "<kid>"`.

**Option 2, SSWS API token (test org only).** Signed in as a dedicated admin with the same roles: **Security > API > Tokens > Create token**. In PowerShell, `$t = Read-Host "Okta API token" -AsSecureString`, then `$env:OKTA_API_TOKEN = [Net.NetworkCredential]::new("", $t).Password`; the token is not echoed or kept in history. It carries all of that admin's rights; revoke it right after the run.

### Run sequence (each tenant)

1. Open PowerShell in `C:\sso\sso-test-app`. Nothing to install; `evidence\` is created on the first run.
2. Set the credential (above) in that window. `$env:` values last only as long as the window.
3. Dry run:
   - Entra: `.\setup-entra.cmd --tenant-id <tenant-id> --user-flow "<flow name>" --dry-run`
   - Okta: `.\setup-okta.cmd --org-url https://<org>.okta.com --group "<test group>" --auth-policy "<MFA policy>" --claim clientOrgId=user.clientOrgId --dry-run`
4. Check the dry run: the right tenant name and type (Entra: CIAM), the user flow, group and policy found, a list of `plan` lines, no error.
5. Real run: the same command without `--dry-run`. Every run writes its own log, such as `evidence\setup-entra-<tenant>-<date>-<time>.txt` (dry runs end in `-dryrun`). Logs contain no secrets.
6. Read the final line `Done: N manual step(s) left` and do each listed step. Entra normally lists one: the SAML Name ID.
7. Start the copy (`.\start-entra.cmd` or `.\start-okta.cmd`) and check that the Registration values box matches the tenant. Run tests V01 and V08.
8. Clear the credential: close the window, or `Remove-Item Env:ENTRA_ACCESS_TOKEN` / `Remove-Item Env:OKTA_API_TOKEN`; revoke the SSWS token in Okta.
9. File the setup logs (`evidence\setup-*.txt`) and the state file (`setup\state\*.json`, object IDs only) in the evidence store (`evidence/`). Never upload `.env.*` or `certs\`.

Every option is listed by `.\setup-entra.cmd --help` and `.\setup-okta.cmd --help`.

## If a script fails

A stopped run leaves the tenant in one of three states, and each has one way out. Nothing created: fix the cause and rerun. Something created: tear down and rerun, or finish by hand from the failed step. Finished with TODOs: do the TODO list. The fully manual path (walkthroughs A1, A2, B1, B2, about an hour) is always available.

```mermaid
flowchart TD
  S["Setup run stopped"] --> Q1{"Anything created?<br/>(state file / SETUP_INCOMPLETE)"}
  Q1 -- "No" --> R["Fix the cause, rerun"]
  Q1 -- "Yes" --> Q2{"Cause fixed, or<br/>a tenant policy refusal?"}
  Q2 -- "Fixed" --> T["--teardown --yes, then rerun"]
  Q2 -- "Policy refusal" --> H["Finish by hand from the failed step"]
  R --> D["Work the TODO list"]
  T --> D
  H --> D
```

### Read where it stopped

- The last `>` heading in the output is the step that failed; the line with `HTTP <status>:` gives the cause. The same lines are in the run log, evidence\\setup-\*.txt.
- If anything was created, the script saved it before exiting: the env file with `SETUP_INCOMPLETE=true` (including any client secret, which cannot be read back later), and the state file marked `incomplete`. The message `Setup stopped part-way` confirms it.

| Error | Meaning | Action |
| --- | --- | --- |
| HTTP 401 | Token expired (Azure CLI tokens last about an hour) or service-app key wrong | Get a new token or fix the key; rerun |
| HTTP 403 during Preflight | Credential lacks a permission or admin role | Add it (credential setup above); rerun |
| HTTP 403 on a step that then shows `TODO` | That one step is not permitted | Do that step by hand (tables below) |
| `already exists` | Apps from an earlier run | `--teardown --yes`, or use a new `--name` |
| `Token is for tenant` or `not an external tenant (CIAM)` | Wrong tenant | Stop; check `--tenant-id` and the account you signed in with |
| `User flow`, `Group` or `Authentication policy` `not found` | Name typed differently | Copy the exact name from the portal or Admin Console |
| HTTP 400 while creating or updating | A tenant policy refused a setting | Finish by hand from that step |
| HTTP 5xx or a timeout | Service problem | Wait, `--teardown --yes`, rerun |
| Node.js not found / 22.12 or later is required | tools\\node is missing and no suitable Node is installed | Extract the full Windows package again, or install node-v26.15.0-x64.msi; rerun |

### Choose: start again or finish by hand

- **Start again** when the run stopped early or the cause is now fixed: `--teardown --yes`, then the normal command. About two minutes.
- **Finish by hand** when a tenant policy refuses something the script sends. Work down the table for that tenant from the failed step, then delete the `SETUP_INCOMPLETE=true` line from the env file.

### Entra: finish by hand from the failed step

| Step in the output | Already in the tenant | Do by hand (Entra admin center) | Walkthrough |
| --- | --- | --- | --- |
| Preflight | Nothing | Fix the credential and rerun, or do A1 and A2 by hand | A1, A2 |
| Create OIDC app registration | Possibly the app | **App registrations >** the app: **Authentication** (both redirect URIs, implicit off), **Manifest** (`requestedAccessTokenVersion: 2`), **Token configuration** (`email`), **Expose an API** (`app.read`) | A1 steps 2–3, 6, 11–12 |
| Client credential | App without a secret | **Certificates & secrets > New client secret**; copy the Value into `OIDC_CLIENT_SECRET` | A1 step 4 |
| Admin consent (TODO) | App and service principal | **API permissions > Grant admin consent** | A1 step 5 |
| Link to user flow (TODO) | Both apps | **External Identities > User flows >** the flow **> Applications > Add application**, once per app | A1 step 7, A2 step 7 |
| Create SAML enterprise app | Possibly a bare enterprise app | **Properties**: Assignment required = No. **Single sign-on > SAML > Basic SAML Configuration**: Identifier, Reply URL, Sign on URL, Logout URL | A2 steps 1–3 |
| Signing certificate | SAML app without an active certificate | **SAML Certificates > Edit > New Certificate**, make it active; download **Certificate (Base64)** | A2 step 5 |
| SAML Name ID (TODO) | Everything | **Attributes & Claims**: Unique User Identifier = `user.objectid`, Persistent | A2 step 4 |
| Metadata not read (TODO) | Everything | Copy **Login URL** and **Microsoft Entra Identifier** from the **Set up** section into the env file | A2 steps 6, 8 |
| Write configuration | Everything | Fill the env file by hand (table below) | — |

### Okta: finish by hand from the failed step

| Step in the output | Already in the org | Do by hand (Okta Admin Console) | Walkthrough |
| --- | --- | --- | --- |
| Preflight | Nothing | Fix scopes or admin roles and rerun, or do B1 and B2 by hand | B1, B2 |
| Create OIDC web app | Possibly the app | **General**: sign-in and sign-out redirect URIs, grant types, **Require PKCE** | B1 steps 1–3 |
| Client secret missing | App | **General > Client Credentials > Generate new secret**; copy into `OIDC_CLIENT_SECRET` | B1 step 3 |
| Assign group or policy (TODO) | Apps | **Assignments**: the test group. **Sign On > User authentication**: the MFA policy | B1 steps 2, 4; B2 steps 6–7 |
| Scope, claims or access policy (TODO) | Apps | **Security > API > default**: **Scopes** (`app.read`), **Claims**, **Access Policies** (a rule allowing Authorization Code) | B1 steps 5–7 |
| Create SAML 2.0 app | Possibly the app | SAML settings and attribute statements | B2 steps 1–4 |
| Username template refused (warning) | SAML app with the Okta username as Name ID | Optional: **Sign On > Edit**, Application username Custom `user.getInternalProperty("id")` | B2 step 2 |
| Metadata not read | SAML app | **Sign On > SAML 2.0 > More details**: Sign on URL, Issuer, Signing Certificate | B2 step 8 |
| Write configuration | Everything | Fill the env file by hand (table below) | — |

### Building the env file by hand

| Key | Entra copy | Okta copy |
| --- | --- | --- |
| `SESSION_SECRET` | `.\new-secret.cmd` | `.\new-secret.cmd` (a different value) |
| `BASE_URL` | `http://localhost:3000` | `http://localhost:3001` |
| `OIDC_DISCOVERY_URL` | `https://<subdomain>.ciamlogin.com/<tenant-id>/v2.0/.well-known/openid-configuration` | `<Issuer URI>/.well-known/openid-configuration` |
| `OIDC_ISSUER` | The `issuer` value in that document | Authorization server **Issuer URI** |
| `OIDC_CLIENT_ID` | App registration **Overview > Application (client) ID** | **General > Client Credentials > Client ID** |
| `OIDC_CLIENT_SECRET` | Client secret **Value** | Client secret |
| `OIDC_SCOPES` | `openid profile email offline_access api://<client-id>/app.read` | `openid profile email offline_access app.read` |
| `API_AUDIENCE` / `API_REQUIRED_SCOPE` | Client ID GUID / `app.read` | Authorization server **Audience** (`api://default`) / `app.read` |
| `SAML_IDP_SSO_URL` | **Set up > Login URL** | **More details > Sign on URL** |
| `SAML_IDP_ISSUER` | **Set up > Microsoft Entra Identifier** | **More details > Issuer** |
| `SAML_IDP_CERT_FILE` | Path to the downloaded **Certificate (Base64)** | Path to the downloaded **Signing Certificate** |
| `SAML_SP_ENTITY_ID` | The **Identifier (Entity ID)** you entered | The **Audience URI** you entered |
| `SAML_WANT_RESPONSE_SIGNED` | `false` | `true` |

Start the copy after editing with its launcher (start-entra.cmd, start-okta.cmd or start-copy.cmd \<env file>). If a value is missing or unsafe, the app refuses to start and lists what to fix.

### Teardown after a hand-finished run

`--teardown --yes` deletes only what the script recorded in `setup\state`. Delete by hand anything you created by hand: in Entra, the app registrations and enterprise apps named `SSO Test App – …`; in Okta, the apps (deactivate, then delete) and any scope, claim or access policy you added to the `default` server.

## Walkthrough A1 — Entra External ID, OIDC

Register one web app in the external tenant, link it to the sign-up/sign-in user flow, and give the Entra copy (port 3000) its client ID and secret. About 15 minutes.

### Register the app (Entra admin center)

1. Sign in as at least Application Administrator. Use **Settings** (gear) > **Directories + subscriptions** to switch to the external tenant.
2. **Entra ID > App registrations > New registration**.
   - Name: `SSO Test App – Entra copy`
   - Supported account types: **Accounts in this organizational directory only**
   - Redirect URI: platform **Web**, `http://localhost:3000/oidc/callback`
   - Select **Register**. Copy the **Application (client) ID** and **Directory (tenant) ID**.
3. **Authentication**: under the Web platform add a second redirect URI, `http://localhost:3000/`. Entra only honors a `post_logout_redirect_uri` that is registered. Leave both **Implicit grant** boxes cleared. **Save**.
4. **Certificates & secrets > Client secrets > New client secret**, expiry 30 days or less. Copy the **Value** (not the Secret ID) straight into `.env.entra`.
   - Stronger option: **Certificates > Upload certificate** (public `.cer`/`.pem`), then set `OIDC_CLIENT_AUTH=private_key_jwt`, `OIDC_PRIVATE_KEY_FILE` and `OIDC_CERT_FILE`. Make the pair with .\\make-cert.cmd entra-client (upload certs\\entra-client.crt; the .key never leaves the laptop). The app sends the certificate thumbprint (`x5t`) Entra expects.
5. **API permissions**: Microsoft Graph delegated `openid`, `profile`, `email`, `offline_access` (`User.Read` is already there) > **Grant admin consent for \<tenant>**. Customers cannot consent in an external tenant, so without this, sign-in stops at an error.
6. Optional, **Token configuration**: add the `email` optional claim to the ID token. Custom attributes (`extension_<id>_…`) are added in the manifest as runbook W8 shows; they arrive as `extn.<name>`.

### Link the app to the user flow

7. **External Identities > User flows >** the pilot flow **> Applications > Add application**, select `SSO Test App – Entra copy`, **Select**. An app not linked to a flow cannot sign customers in.
8. Make sure the Conditional Access MFA policy from W5 covers this app (or all apps). CA does not run in a free-trial tenant.

### Configure the Entra copy

9. Find the tenant subdomain: tenant **Overview**, primary domain `<subdomain>.onmicrosoft.com`. In `.env.entra` set:

```text
OIDC_DISCOVERY_URL=https://<subdomain>.ciamlogin.com/<tenant-id>/v2.0/.well-known/openid-configuration
OIDC_ISSUER=https://<tenant-id>.ciamlogin.com/<tenant-id>/v2.0
OIDC_CLIENT_ID=<application-client-id>
OIDC_CLIENT_AUTH=client_secret_basic
OIDC_CLIENT_SECRET=<secret value>
OIDC_SCOPES=openid profile email offline_access
```

10. Open the discovery URL in a browser once and confirm its `issuer` matches `OIDC_ISSUER` exactly. The app refuses to start if they differ.

### Optional: access-token check for an API

11. On the same app registration, **Expose an API**: accept the default Application ID URI (`api://<client-id>`), **Add a scope** `app.read` (Admins only). Then **API permissions > Add a permission > My APIs >** this app **>** `app.read` **> Grant admin consent**.
12. **Manifest**: set `"requestedAccessTokenVersion": 2` under `api` so `aud` is the client ID GUID and `iss` is the v2.0 issuer.
13. In `.env.entra`: `OIDC_SCOPES=openid profile email offline_access api://<client-id>/app.read`, `API_AUDIENCE=<client-id>`, `API_REQUIRED_SCOPE=app.read`. UserInfo then fails on purpose: the access token is for your API, not Microsoft Graph.

### Test

14. `.\start-entra.cmd`, open http://localhost:3000, **Sign in with OIDC**. Sign up or sign in as a synthetic persona; complete the MFA prompt.
15. Check the ID token table: `iss` = the pinned issuer, `aud` = client ID, `tid` = tenant ID, `oid` = the user's object ID. Entra's `sub` is unique per app, so use `oid` as the user key when comparing with Okta.
16. **Call protected API** (if configured), **Step up: re-authenticate**, then **Sign out (app + IdP)**. Download the three JSON exports for the parity test.

## Walkthrough A2 — Entra External ID, SAML

SAML apps in an external tenant are non-gallery enterprise applications, linked to the same user flow as the OIDC app. The Entra copy serves both protocols on port 3000. About 15 minutes.

### Create the SAML app

1. **Entra ID > Enterprise applications > New application > Create your own application**. Name `SSO Test App – Entra SAML`, choose **Integrate any other application you don't find in the gallery (Non-gallery)**, **Create**.
2. **Properties**: set **Assignment required?** to **No** so self-service sign-up works. **Save**.
3. **Single sign-on > SAML > Basic SAML Configuration > Edit**:

| Entra field | Value (from the app's Registration values box) |
| --- | --- |
| Identifier (Entity ID) | `http://localhost:3000/saml/metadata` |
| Reply URL (Assertion Consumer Service URL) | `http://localhost:3000/saml/acs` |
| Sign on URL | `http://localhost:3000/saml/login` |
| Logout Url (optional) | `http://localhost:3000/saml/slo` |

4. **Attributes & Claims > Edit**: set **Unique User Identifier (Name ID)** to source `user.objectid`, format **Persistent**. Keep the default email, given name, surname and name claims; add custom-attribute claims the pilot apps need (W8).
5. **SAML Certificates**: download **Certificate (Base64)** and save it as `certs/entra-saml-signing.cer` next to the app. The default signing option (sign the assertion) is what the app requires. In external tenants the **Federation Metadata XML** row has no Download button; copy its link into a browser if you want the file.
6. Section **Set up \<app name>**: copy **Login URL** (form `https://<subdomain>.ciamlogin.com/<tenant-id>/saml2`) and **Microsoft Entra Identifier** (form `https://<tenant-id>.ciamlogin.com/<tenant-id>/`). Copy them from the portal rather than typing them; the trailing slash matters.
7. **External Identities > User flows >** the pilot flow **> Applications > Add application** > select the SAML app.

### Configure and test

8. Add to `.env.entra`:

```text
SAML_IDP_SSO_URL=<Login URL>
SAML_IDP_ISSUER=<Microsoft Entra Identifier>
SAML_IDP_CERT_FILE=./certs/entra-saml-signing.cer
# optional single logout
# SAML_IDP_SLO_URL=<Logout URL from Set up section>
```

9. Restart the Entra copy, select **Sign in with SAML**, sign in as a synthetic persona.
10. Check: Name ID = the user's object ID (persistent format), issuer = the Entra Identifier, attribute names are full claim URIs (for example `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`). Download `saml.json`.
11. Do not rely on the portal's **Test sign-in** button for this: it tests an admin sign-in through `login.microsoftonline.com`, not the customer user flow.

Certificate rollover: put the old and new certificate in `SAML_IDP_CERT` separated by a comma, sign in, then activate the new certificate in Entra (FED-19 evidence).

## Walkthrough B1 — Okta Customer Identity, OIDC

Create one OIDC web app integration in the test Okta org, use the `default` custom authorization server, and give the Okta copy (port 3001) its client ID and secret. About 15 minutes.

### Create the app integration (Okta Admin Console)

1. **Applications > Applications > Create App Integration**. Sign-in method **OIDC - OpenID Connect**, application type **Web Application**, **Next**.
2. **General Settings**:
   - App integration name: `SSO Test App – Okta copy`
   - Grant type: **Authorization Code** and **Refresh Token**
   - Sign-in redirect URIs: `http://localhost:3001/oidc/callback`
   - Sign-out redirect URIs: `http://localhost:3001/`
   - Assignments: **Limit access to selected groups** (the pilot test group), or everyone if you are testing self-service registration
   - **Save**.
3. **General > Client Credentials**: keep **Client secret** and copy the Client ID and secret into `.env.okta`. Turn on **Require PKCE as additional verification**; the app always sends PKCE.
   - Stronger option: **Public key / Private key**, add the public key, note its key ID, then set `OIDC_CLIENT_AUTH=private_key_jwt`, `OIDC_PRIVATE_KEY_FILE` and `OIDC_KEY_ID`.
4. **Sign On > User authentication**: assign the pilot authentication policy that requires MFA (the Okta side of W5).

### Authorization server

5. **Security > API > Authorization Servers > default**. Copy the **Issuer URI** (`https://<org>.okta.com/oauth2/default`). The audience is `api://default` unless changed.
6. For the API check: **Scopes > Add Scope** `app.read`. For custom attributes in tokens: **Claims > Add Claim** (for example `clientOrgId` = `user.clientOrgId`, ID token and access token).
7. **Access Policies**: confirm a policy covers this client with a rule that allows the Authorization Code grant and the requested scopes. The default policy assigned to all clients is enough for the pilot. \[Likely / Low Risk\]

If the org has no `default` server (no API Access Management), use the org authorization server instead: discovery `https://<org>.okta.com/.well-known/openid-configuration`, issuer `https://<org>.okta.com`. Custom scopes and the API check are then unavailable.

### Configure the Okta copy

```text
OIDC_DISCOVERY_URL=https://<org>.okta.com/oauth2/default/.well-known/openid-configuration
OIDC_ISSUER=https://<org>.okta.com/oauth2/default
OIDC_CLIENT_ID=<client-id>
OIDC_CLIENT_AUTH=client_secret_basic
OIDC_CLIENT_SECRET=<client-secret>
OIDC_SCOPES=openid profile email offline_access app.read
API_AUDIENCE=api://default
API_REQUIRED_SCOPE=app.read
```

### Test

8. `.\start-okta.cmd`, open http://localhost:3001, **Sign in with OIDC**, complete MFA.
9. Check: `iss` = the default server issuer, `aud` = client ID, `sub` = the Okta user ID (`00u…`). Access token: `aud` = `api://default`, `scp` is an array containing `app.read`, plus `cid` and `uid`. Run **Call protected API**.
10. Step-up test: set `OIDC_EXTRA_AUTH_PARAMS={"acr_values":"urn:okta:loa:2fa:any"}`, restart, sign in, check `acr` and `amr` in the ID token. \[Likely / Low Risk\]
11. **Sign out (app + IdP)**: Okta ends its session and returns to `http://localhost:3001/`. Download the exports.

## Walkthrough B2 — Okta Customer Identity, SAML

Create one SAML 2.0 app integration in the test Okta org. The Okta copy serves both protocols on port 3001. Configure the attribute names to match Entra's so the claim diff compares like with like. About 15 minutes.

### Create the app integration

1. **Applications > Applications > Create App Integration**, sign-in method **SAML 2.0**, **Next**. App name `SSO Test App – Okta SAML`, **Next**.
2. **SAML Settings**:

| Okta field | Value |
| --- | --- |
| Single sign-on URL (keep "Use this for Recipient URL and Destination URL") | `http://localhost:3001/saml/acs` |
| Audience URI (SP Entity ID) | `http://localhost:3001/saml/metadata` |
| Name ID format | Persistent |
| Application username | Custom: `user.getInternalProperty("id")` (the immutable Okta user ID, matching Entra's object ID) \[Likely / Low Risk\] |
| Response / Assertion Signature (Advanced) | Signed / Signed, RSA-SHA256, SHA256 (defaults) |
| Signed Requests | Off (the app sends unsigned requests unless an SP key is configured) |

3. **Attribute Statements** (name format **URI Reference**), named like Entra's defaults:

| Name | Value |
| --- | --- |
| `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress` | `user.email` |
| `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname` | `user.firstName` |
| `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname` | `user.lastName` |
| `clientOrgId` (name format Basic) | `user.clientOrgId` |

4. Optional single logout: tick **Enable Single Logout**, upload the SP signature certificate (create one with `.\make-cert.cmd sp-signing` and keep the key on the laptop), Single Logout URL `http://localhost:3001/saml/slo`, SP Issuer `http://localhost:3001/saml/metadata`. Okta shows the logout option only after a signature certificate is uploaded.
5. **Next**, answer the feedback page as an internal app, **Finish**.

### Assign and protect

6. **Assignments**: assign the pilot test group.
7. **Sign On > User authentication**: the same MFA authentication policy as the OIDC app.

### Configure and test

8. **Sign On > SAML 2.0 > More details** (or **View SAML setup instructions**): copy **Sign on URL**, **Issuer**, and download the **Signing Certificate**. Save it as `certs/okta-saml-signing.cert`.

```text
SAML_IDP_SSO_URL=<Sign on URL, https://<org>.okta.com/app/<app-name>/<app-id>/sso/saml>
SAML_IDP_ISSUER=<Issuer, http://www.okta.com/<app-id>>
SAML_IDP_CERT_FILE=./certs/okta-saml-signing.cert
# Okta signs the response too; require it
SAML_WANT_RESPONSE_SIGNED=true
# optional single logout
# SAML_IDP_SLO_URL=<Sign out URL>
# SAML_SP_SIGNING_KEY_FILE=./certs/sp-signing.key
# SAML_SP_SIGNING_CERT_FILE=./certs/sp-signing.crt
```

9. Restart the Okta copy, **Sign in with SAML**, complete MFA.
10. Check: issuer `http://www.okta.com/<app-id>`, persistent Name ID = `00u…`, the four attributes present with the same names as the Entra copy. Download `saml.json`.

## Running two copies side by side

The same code runs twice from one folder; only the env file differs. Each copy keeps its own session cookie, so signing in or out of one never touches the other.

|  | Entra copy | Okta copy |
| --- | --- | --- |
| Start command | `.\start-entra.cmd` | `.\start-okta.cmd` |
| Env file | `.env.entra` | `.env.okta` |
| URL | http://localhost:3000 | http://localhost:3001 |
| Session cookie | `ssotest_3000` | `ssotest_3001` |
| OIDC redirect URI | `http://localhost:3000/oidc/callback` | `http://localhost:3001/oidc/callback` |
| Post-logout URI | `http://localhost:3000/` | `http://localhost:3001/` |
| SAML SP entity ID | `http://localhost:3000/saml/metadata` | `http://localhost:3001/saml/metadata` |
| SAML ACS URL | `http://localhost:3000/saml/acs` | `http://localhost:3001/saml/acs` |

- Browsers share cookies across ports on one host, which is why the cookie name carries the port. If you set `SESSION_COOKIE_NAME` yourself, keep the two names different.
- Use one browser window per persona (a private window or a separate browser profile). Entra and Okta sessions live on different domains, but two personas in the same IdP would share its session.
- More copies: a third env file with `BASE_URL=http://localhost:3002`, started with `.\start-copy.cmd .env.app-a`. Useful for mimicking App A and App B as separate apps with different claims.
- Keep `.env.*` files and the `certs\` folder on the laptop only. Both are git-ignored and excluded from the container image.

## Validation test script and evidence capture

Run the thirteen tests below on both copies with the same synthetic personas (runbook parity test, section 1). A test passes when the expected result appears and the evidence is filed.

| # | Test | Expected result | Evidence | Entra | Okta |
| --- | --- | --- | --- | --- | --- |
| V01 | OIDC self-service sign-up, new persona | Account created; ID token validated; `iss` = pinned issuer | `id_token.json` | Not run | Not run |
| V02 | OIDC sign-in, existing persona | MFA prompt shown; IdP sign-in log shows MFA satisfied | IdP log screenshot | Not run | Not run |
| V03 | Claim parity, ID token | Same values for email, names, `clientOrgId` (Entra `extn.clientOrgId`) | `claim-diff.cmd` output | Not run | Not run |
| V04 | API check, access token | PASS; Entra `aud` = API GUID, `scp` string; Okta `aud` = `api://default`, `scp` array | Screenshot + `access_token.json` | Not run | Not run |
| V05 | Force re-authentication | Credentials asked again; `auth_time` moves forward | Two `id_token.json` files | Not run | Not run |
| V06 | Step-up (`OIDC_STEPUP_AUTH_PARAMS`: Okta `acr_values`, Entra authentication context) | Stronger factor asked; **Step-up PASSED** for `OIDC_STEPUP_EXPECT` (Okta `acr`, Entra `acrs`) | Step-up result table + `id_token.json` / `access_token.json` | Not run | Not run |
| V07 | OIDC sign-out | Back on the app signed out; next sign-in asks for credentials | App log `logout` line | Not run | Not run |
| V08 | SAML sign-in | Signed assertion accepted; persistent Name ID = immutable user ID | `saml.json` | Not run | Not run |
| V09 | SAML attribute parity | Same attribute names and values on both copies | `claim-diff.cmd` output | Not run | Not run |
| V10 | Wrong IdP certificate in `SAML_IDP_CERT_FILE` | Sign-in rejected with a signature error | Error page reference + log | Not run | Not run |
| V11 | Disabled or blocked persona | IdP refuses; app shows the IdP error (AADSTS code or Okta message) | Error page + IdP log | Not run | Not run |
| V12 | `private_key_jwt` client authentication | Sign-in succeeds with no client secret configured | App log `oidc.login.success` | Not run | Not run |
| V13 | Refresh and revocation (W8) | **Refresh tokens** succeeds; access token lifetime matches the token lifetime policy (30 min); rotation recorded. After the admin revokes the user's sessions, the next refresh fails with `invalid_grant` | Refresh history table + app log `oidc.refresh` lines | Not run | Not run |

### Capturing evidence

1. Start each copy with its launcher. The audit log goes to `evidence\entra-app.log` and `evidence\okta-app.log` (pilot copies: `evidence\entra.pilot-app.log`); the `evidence\` folder is git-ignored. Log lines are JSON and never contain tokens.
2. After each sign-in, download the JSON exports from the page. File them as `evidence/parity/<date>/<tenant>/<persona>/` in the evidence store.
3. Compare tenants: `.\claim-diff.cmd <okta id_token.json> <entra id_token.json> claim_map.json`, where `claim_map.json` maps Okta names to Entra names, for example `{"email": "email", "given_name": "given_name", "family_name": "family_name", "clientOrgId": "extn.clientOrgId"}`. It prints MATCH, DIFF and unmapped Okta claims and exits with code 2 on any difference. Keep the output: add `| Out-File evidence\claim-diff-V03.txt`.
4. Screenshot the matching IdP sign-in log entry (Entra **Monitoring > Sign-in logs**, Okta **Reports > System Log**) using the time in the app log.
5. Record each result in the table above and the outcome in the workbook's Okta-Entra Parity tab.

## Troubleshooting

Most failures are a value copied into the wrong place. The app's error page shows the IdP's own message and a reference that also appears in the app log; match its time to the IdP sign-in log.

### Both copies

| Symptom | Cause | Fix |
| --- | --- | --- |
| Any sign-in failure | A copied value is wrong | `.\check-idp.cmd <env file> --probe` names the failing value (redirect URI, client ID, secret, issuer) |
| App exits: "Issuer mismatch" | `OIDC_ISSUER` differs from `issuer` in the discovery document | Open the discovery URL, copy `issuer` exactly (Entra: tenant-ID host, not the subdomain) |
| "CSRF check failed" | Page loaded before an app restart | Reload the page |
| "No sign-in in progress" | Sign-in started in another tab, took over 10 minutes, or the app restarted | Start again from the app |
| "jwt expired" / "not yet valid" | Laptop clock off by more than 60 seconds | Sync the clock |
| Launcher: "saved as UTF-16" or "UTF-8 with BOM" | Env file written by PowerShell Out-File or saved as Unicode / UTF-8 with BOM; Node would drop settings | Notepad > Save As > Encoding UTF-8 |
| "EADDRINUSE: address already in use" | Another copy or program holds the port | Get-NetTCPConnection -LocalPort 3000 shows the OwningProcess; stop it, or change the port in BASE\_URL and re-register |
| "fetch failed" or "unable to get local issuer certificate" at start | Corporate proxy or TLS inspection; Node ignores the Windows proxy and certificate store by default | Set HTTPS\_PROXY, NO\_PROXY and NODE\_OPTIONS as in "Moving the app to a test laptop"; restart the launcher |
| node.exe blocked, or "Windows protected your PC" | AppLocker / WDAC policy, or the download mark on extracted files | Unblock-File the zip before extracting; if policy still blocks it, install node-v26.15.0-x64.msi and delete tools\\node |

### Entra External ID

| Symptom | Cause | Fix |
| --- | --- | --- |
| AADSTS50011 | Redirect URI not registered exactly | Add `http://localhost:3000/oidc/callback` to the Web platform |
| AADSTS700016 | App not found: wrong tenant in the discovery URL, or registered in the workforce tenant | Use the external tenant's subdomain and ID |
| AADSTS65001 | Admin consent missing | API permissions > Grant admin consent |
| AADSTS7000215 | Secret ID copied instead of the secret Value, or secret expired | Create a new secret, copy the Value |
| AADSTS700027 | Client assertion rejected | Upload the certificate that matches `OIDC_PRIVATE_KEY_FILE`; set `OIDC_CERT_FILE` |
| No sign-up option / customers cannot sign in | App not linked to the user flow | User flows > the flow > Applications > Add application |
| Logout stays on an Entra page | `http://localhost:3000/` not a registered redirect URI | Add it under Authentication |
| API check: unexpected `aud` or `iss` | v1 access token (`aud` = `api://…`) | Manifest `requestedAccessTokenVersion: 2` |
| UserInfo fails after adding an API scope | Access token is for your API, not Graph | Expected; claims are in the ID token |
| SAML: AADSTS700016 with the SP identifier | Identifier (Entity ID) differs from `http://localhost:3000/saml/metadata` | Fix Basic SAML Configuration |

### Okta Customer Identity

| Symptom | Cause | Fix |
| --- | --- | --- |
| Redirect URI error on the Okta page | Sign-in redirect URI not listed | Add `http://localhost:3001/oidc/callback` |
| "User is not assigned to the client application" | Persona not in the assigned group | Assignments tab |
| "Policy evaluation failed" or `access_denied` | No authorization server access policy rule for this client, grant or scope | default server > Access Policies > add a rule |
| `invalid_scope` | `app.read` not defined on the authorization server | default server > Scopes |
| Logout error about the redirect | Sign-out redirect URI missing | Add `http://localhost:3001/` |

### SAML (either IdP)

| Symptom | Cause | Fix |
| --- | --- | --- |
| Signature error | Wrong or rotated certificate in `SAML_IDP_CERT_FILE` | Download the current signing certificate again |
| Issuer error | `SAML_IDP_ISSUER` differs (Entra needs the trailing slash) | Copy the Identifier / Issuer exactly |
| Audience mismatch | IdP's Identifier / Audience URI differs from the SP entity ID | Use the value from the app's Registration values box |
| `InResponseTo` error | Started from an IdP tile or dashboard, app restarted, or over 10 minutes | Start from **Sign in with SAML**; for FED-12 set `SAML_ALLOW_IDP_INITIATED=true` briefly |
| Response signature error on Entra | `SAML_WANT_RESPONSE_SIGNED=true` but Entra signs only the assertion | Set it to `false`, or choose "Sign SAML response and assertion" in Entra |
| RelayState mismatch (https only) | Browser blocked the `SameSite=None` binding cookie | Same browser window, third-party cookie blocking off for localhost |

## Sources

Microsoft (Entra External ID and Microsoft Graph):

- [Register an app in an external tenant](https://learn.microsoft.com/entra/external-id/customers/how-to-register-ciam-app)
- [Register a SAML app in an external tenant](https://learn.microsoft.com/en-au/Entra/external-id/customers/how-to-register-saml-app)
- [Prepare an external tenant for a Node.js web app (web redirect URI, user flow link)](https://learn.microsoft.com/en-nz/entra/external-id/customers/tutorial-web-app-node-sign-in-prepare-tenant)
- [Prepare an external tenant for an ASP.NET Core web app (admin consent, user flow)](https://learn.microsoft.com/en-us/entra/external-id/customers/tutorial-web-app-dotnet-sign-in-prepare-tenant)
- [Configure SAML single sign-on with Microsoft Graph](https://learn.microsoft.com/graph/application-saml-sso-configure-api)
- [applicationTemplate: instantiate (non-gallery template ID)](https://learn.microsoft.com/it-it/graph/api/applicationtemplate-instantiate)
- [claimsMappingPolicy resource type](https://learn.microsoft.com/en-us/graph/api/resources/claimsmappingpolicy)
- [Tokens and claims overview (ciamlogin.com endpoints)](https://learn.microsoft.com/en-us/entra/identity-platform/security-tokens)
- [Adobe Experience League: Entra External ID SAML example (Login URL and Identifier formats)](https://experienceleague.adobe.com/en/docs/experience-manager-learn/cloud-service/forms/aem-with-entra-id/secure-forms-portal-wth-entra)

Okta:

- [Create OpenID Connect app integrations](https://help.okta.com/oie/en-us/content/Topics/apps/apps_app_integration_wizard_oidc.htm)
- [Application Integration Wizard SAML field reference](https://help.okta.com/en-us/Content/Topics/Apps/aiw-saml-reference.htm)
- [Implement OAuth for Okta with a service app](https://developer.okta.com/docs/guides/implement-oauth-for-okta-serviceapp/main/)
- [Configure OAuth 2.0 Demonstrating Proof-of-Possession](https://developer.okta.com/docs/guides/dpop/-/main/)

Node.js runtime (bundled):

- [Node.js v26.15.0 release files and SHASUMS256.txt](https://nodejs.org/dist/v26.15.0/)
- [Node.js release signing keys (nodejs/node README)](https://github.com/nodejs/node#release-keys)

Related: [Configuration mirroring runbook](runbook.md) (W7, W8, parity test).
