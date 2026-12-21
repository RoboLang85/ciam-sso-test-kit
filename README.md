# CIAM SSO Test Kit: Okta Customer Identity to Entra External ID

[![CI](https://github.com/RoboLang85/ciam-sso-test-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/RoboLang85/ciam-sso-test-kit/actions/workflows/ci.yml)

Tooling and runbooks for proving that a Microsoft Entra External ID tenant can replace an Okta Customer Identity org, side by side, with synthetic users only:

- **SSO test app** (this folder): a dummy OIDC + SAML relying party, run as one copy per tenant, that shows and exports exactly what each IdP sends.
- **Setup scripts**: register the test app in Entra (Microsoft Graph) and Okta (Management API, OAuth + DPoP), with dry run, teardown and run logs.
- **Runbook helpers**: read-only Okta export with secret redaction, schema and network-zone converters, claim diff, synthetic user generator and Graph `$batch` loader.
- **Just-in-time password migration** (`jit/`): Azure Function for the OnPasswordSubmit custom authentication extension, plus a mock legacy IdP.

| Document | Use |
| --- | --- |
| [docs/walkthrough.md](docs/walkthrough.md) | Run the test app, register it in each tenant (scripted or by hand), validation test script, troubleshooting |
| [docs/runbook.md](docs/runbook.md) | Mirror Okta configuration into Entra External ID: 13 walkthroughs (W1-W13), format cheat sheet, parity test |
| [jit/README.md](jit/README.md) | Deploy and test just-in-time password migration |

All tests run offline against local mocks: `.\run-tests.cmd` (Windows) or `npm ci` then `npm run test:e2e`, `npm run test:setup`, `npm run test:tools`, `npm run test:users`, `npm run test:jit`, `npm run test:jit-setup`, `npm run test:planner`. CI runs them all on Windows (through the `.cmd` launchers) and Linux, Node 22 and 26. Nothing here has been run against a production tenant; confidence tags in the docs (`[Certain / Low Risk]` ... `[Speculative / High Risk]`) mark what is unverified.

## Build the Windows package from this repo

The repo does not carry Node.js or `node_modules`. To build the self-contained Windows folder (PowerShell, on a machine with internet access):

```powershell
git clone <this repo> C:\sso\sso-test-app; cd C:\sso\sso-test-app
# Node.js 26.15.0 portable: check the hash against https://nodejs.org/dist/v26.15.0/SHASUMS256.txt
Invoke-WebRequest https://nodejs.org/dist/v26.15.0/node-v26.15.0-win-x64.zip -OutFile node.zip
(Get-FileHash node.zip -Algorithm SHA256).Hash   # must match the node-v26.15.0-win-x64.zip line
Expand-Archive node.zip -DestinationPath $env:TEMP\node26; New-Item -ItemType Directory tools\node -Force | Out-Null
Copy-Item $env:TEMP\node26\node-v26.15.0-win-x64\node.exe, $env:TEMP\node26\node-v26.15.0-win-x64\LICENSE tools\node\
Get-AuthenticodeSignature tools\node\node.exe   # Status Valid, signer CN=OpenJS Foundation
& $env:TEMP\node26\node-v26.15.0-win-x64\npm.cmd ci                        # app + test dependencies
Push-Location jit\function; & $env:TEMP\node26\node-v26.15.0-win-x64\npm.cmd ci --omit=dev; Pop-Location
.\run-tests.cmd                                                              # SELF-TEST PASSED
```

Then zip the folder (with `node_modules` and `tools\node`) for laptops without internet access, and publish its SHA-256 next to it.

---

## SSO test app (dummy relying party)

A small Node.js app that signs in with **OIDC** (authorization code + PKCE) and **SAML 2.0** (SP-initiated), then shows exactly what the identity provider sent: validated ID token claims, UserInfo, access token claims, SAML subject and attributes. Use one copy per tenant (Entra External ID, Okta Customer Identity) to validate the pilot tenants side by side.

**Synthetic test users only.** The app shows identity data on screen and is not a production app.

## What it checks

| Area | How |
|---|---|
| OIDC sign-in | Code flow + PKCE S256, state, nonce; ID token signature, `iss` (pinned), `aud`, `exp` |
| Re-authentication / step-up | `prompt=login` + `max_age=0`; step-up button sends `OIDC_STEPUP_AUTH_PARAMS` (Okta `acr_values`, Entra authentication context `claims`) and checks the result against `OIDC_STEPUP_EXPECT` (PASS/FAIL) |
| Refresh and token lifetime | **Refresh tokens** runs one `refresh_token` grant: new lifetime, rotation, failure after revocation; access and ID token lifetimes shown (refresh token never shown or logged) |
| Client types | Confidential (`client_secret_basic`, `client_secret_post`, `private_key_jwt`) and public (`none`: PKCE only, as a mobile or desktop app) |
| OIDC sign-out | RP-initiated logout (`end_session_endpoint`, `id_token_hint`, `post_logout_redirect_uri`) |
| Access token | Optional resource-server check: JWKS signature, `iss`, `aud`, expiry, required scope/role (`scp`, `scope` or `roles`) |
| SAML sign-in | Assertion signature (required), issuer, audience, timestamps, `InResponseTo` (replay and unsolicited responses rejected) |
| SAML sign-out | Optional SP-initiated SLO |
| Evidence | `/export/id_token.json`, `/export/access_token.json`, `/export/saml.json` for `claim-diff.cmd` (Node port of the runbook's `claim_diff.py`); JSON audit log on stdout and in `evidence\` (no tokens) |

## Run on Windows (primary)

The Windows package carries Node.js 26.15.0 in `tools\node`; nothing else to install. OpenSSL is **not** needed: certificates and secrets are made in Node.

```powershell
# PowerShell, in the app folder (e.g. C:\sso\sso-test-app)
.\run-tests.cmd                              # offline self-test, no tenant touched
Copy-Item .env.entra.example .env.entra      # or let setup-entra.cmd write it
Copy-Item .env.okta.example  .env.okta
.\new-secret.cmd                             # value for SESSION_SECRET
.\start-entra.cmd                            # http://localhost:3000; audit log -> evidence\entra-app.log
.\start-okta.cmd                             # http://localhost:3001 (second window); evidence\okta-app.log
.\start-copy.cmd .env.entra.pilot            # any other copy; evidence\entra.pilot-app.log
```

The home page lists the redirect URI, post-logout URI, SAML ACS URL and SP entity ID to register for that copy.

| Launcher | Does |
|---|---|
| `start-entra.cmd`, `start-okta.cmd`, `start-copy.cmd <env file>` | Start one app copy; audit log also written to `evidence\` |
| `setup-entra.cmd`, `setup-okta.cmd` | Register the app in the tenant; run log written to `evidence\setup-*.txt` |
| `run-tests.cmd` | Offline self-test (mock IdPs, mock admin APIs) |
| `make-cert.cmd <name>` | RSA key + self-signed certificate in `certs\` |
| `new-secret.cmd` | Random `SESSION_SECRET` |
| `claim-diff.cmd <okta.json> <entra.json> <map.json>` | Okta vs Entra claim comparison |
| `check-idp.cmd <env file> [--probe]` | Pre-flight for one copy: copy mistakes, discovery, JWKS; `--probe` tests client ID, redirect URI and credential with no sign-in |
| `okta-export.cmd --org-url <url>` | Read-only Okta baseline export (runbook Step 0); secret fields redacted |
| `schema-to-attributes.cmd <user-schema.ndjson> [out]` | Runbook W1: Okta schema -> Entra custom attribute bodies |
| `range-to-cidr.cmd <network-zones.ndjson> [out]` | Runbook W5: Okta zones -> Entra IP named locations |
| `gen-synthetic-users.cmd [--count 120] [--mailbox qa@corp.example]` | Runbook W13: synthetic users in Okta export shape (no secrets) |
| `load-users.cmd --tenant-id <id> --input <file> [--dry-run]` | Runbook W13: Graph `$batch` load, reconciliation log, `--teardown --yes` |
| `setup-jit.cmd --tenant-id <id> --function-host <host> --app-ids <ids>` | Runbook W13 step 4: register the just-in-time extension app, certificate, Graph grant, custom extension and listener (`--dry-run`, `--teardown --yes`) |
| `planner-import.cmd --plan-id <id> --csv <file>` | Load an implementation/test plan into Microsoft Planner (buckets, dates, priorities, notes, checklists) |
| `jit-build-zip.cmd`, `jit-mock-users.cmd`, `jit-mock-legacy.cmd` | Runbook W13 step 4: just-in-time password migration Function and mock legacy IdP (see `jit\README.md`) |

The launchers use `tools\node\node.exe` when present, otherwise an installed Node.js 22.12+ (`node-v26.15.0-x64.msi`).

macOS/Linux: `npm ci`, then `npm run start:entra`, `npm run setup:entra -- <options>`, `npm run test:e2e`, `npm run make-cert -- <name>`, `npm run new-secret`.

## Register the app in the tenants (setup scripts)

The scripts create everything the walkthrough describes and write `.env.entra` / `.env.okta` (owner-only: ACL on Windows, mode 0600 elsewhere). Run with `--dry-run` first; undo with `--teardown --yes`.

```powershell
# Entra External ID: delegated token of an Application Administrator in the external tenant...
az login --tenant <tenant-id> --allow-no-subscriptions
$env:ENTRA_ACCESS_TOKEN = az account get-access-token --resource-type ms-graph --tenant <tenant-id> --query accessToken -o tsv
.\setup-entra.cmd --tenant-id <tenant-id> --user-flow "<user flow name>" --dry-run
# ...or app-only with the ciam-config-automation certificate: ENTRA_SETUP_CLIENT_ID, ENTRA_SETUP_KEY_FILE, ENTRA_SETUP_CERT_FILE

# Okta: OAuth service app (private_key_jwt + DPoP) or a short-lived SSWS token
$t = Read-Host "Okta API token" -AsSecureString   # typed input is not echoed or kept in history
$env:OKTA_API_TOKEN = [Net.NetworkCredential]::new("", $t).Password
.\setup-okta.cmd --org-url https://<org>.okta.com --group "<test group>" --auth-policy "<MFA policy>" --dry-run

Remove-Item Env:ENTRA_ACCESS_TOKEN, Env:OKTA_API_TOKEN   # when done
```

`.\setup-entra.cmd --help` and `.\setup-okta.cmd --help` list every option.

## Smoke test without a tenant

```powershell
.\run-tests.cmd   # 23 end-to-end + 33 setup-script + 16 runbook-tool + 21 user-load + 24 just-in-time + 16 just-in-time setup + 9 Planner import checks; test keys are created automatically
```

## Container

```sh
docker build -t sso-test-app .
docker run --rm -p 3000:3000 --env-file .env.entra sso-test-app
```

Mount certificate files (SAML IdP certificate, private_key_jwt key) read-only and point the `*_FILE` variables at the mount. Behind App Service or another TLS-terminating proxy, set `BASE_URL=https://...` and `TRUST_PROXY=true`.

## Security notes

- Secrets come only from environment variables or mounted files; `.env.*` and keys are git-ignored and excluded from the image.
- `http://` is accepted only for `localhost`; any other host must use `https`.
- Sessions are server-side (in memory), cookies `HttpOnly`, `SameSite=Lax`, `Secure` on https; the session ID is regenerated at sign-in.
- Strict CSP (`default-src 'none'`), `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- Sign-out and the API check are POST with a CSRF token.
- In-memory session store and request-ID cache: single instance only, state is lost on restart.
- Dependencies are pinned to exact versions in `package-lock.json`; run `npm audit` before each use.
- Never put `.env.*`, `certs\\` or `setup\\state\\` on a file share, email or a USB stick: they hold client secrets and private keys.

## Import a plan into Microsoft Planner

Planner has no import feature, so `planner-import.cmd` creates the plan contents through Microsoft Graph. CSV columns: `Bucket, Title, Start, Due, Priority, AssignedTo, Description, Checklist`. Dates are `YYYY-MM-DD`, priority is `Urgent|Important|Medium|Low`, assignees are emails separated by `;`, and checklist items are separated by ` | ` (20 at most, 100 characters each).

```powershell
# 1. Create an empty plan in Planner; copy its ID from the URL.
# 2. Token: Graph Explorer (signed in as you) > consent Tasks.ReadWrite (+ User.ReadBasic.All for assignees) > Access token
$t = Read-Host "Graph token" -AsSecureString; $env:PLANNER_TOKEN = [Net.NetworkCredential]::new("", $t).Password
.\planner-import.cmd --plan-id <planId> --csv <tasks.csv> --dry-run
.\planner-import.cmd --plan-id <planId> --csv <tasks.csv>
Remove-Item Env:PLANNER_TOKEN
```

The whole file is validated before anything is written. Reruns skip titles already in the plan. Missing buckets are created in CSV order.

## License

MIT. See [LICENSE](LICENSE). Provided as-is: test tooling for non-production tenants with synthetic users only.
