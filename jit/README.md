# Just-in-time password migration (runbook W13, step 4)

An Azure Function that answers the Entra External ID **OnPasswordSubmit** custom authentication extension, plus a mock legacy IdP for the pilot. When a user flagged `toBeMigrated` signs in, Entra encrypts the typed password to this function. The function checks it against the legacy system and returns one action:

| Legacy result | Action returned | Effect in Entra |
| --- | --- | --- |
| Password correct (Okta `SUCCESS`, `MFA_REQUIRED`, `MFA_ENROLL`, `MFA_CHALLENGE`, `PASSWORD_WARN`) | `MigratePassword` | Password stored, flag cleared, next sign-in skips the function |
| Correct but expired, or below the policy floor (8+ characters, 3 of 4 character classes) | `UpdatePassword` | User resets the password |
| Wrong password, unknown user | `Retry` | "Incorrect password" |
| Locked, legacy down or slow, any unexpected answer | `Block` with a "try again later" message | Sign-in stops; nothing migrates (fail closed) |

Tested offline with `devtools\jit-test.js` (24 checks: token, JWE, every outcome, timeouts, no password in logs). **Not yet run against a live tenant.**

## Security controls

- **Caller authentication.** The Entra bearer token is verified against the tenant's signing keys. It must have issuer `https://<subdomain>.ciamlogin.com/<tenant-id>/v2.0`, audience = the extension app ID, `azp`/`appid` = `99045fe1-7639-4a75-9d4a-577b6ca3810f` (Entra's authentication events service), and the right tenant. A function key in `targetUrl` adds a second layer.
- **Password handling.** The password arrives as a JWE encrypted to the extension app's certificate. Only `RSA-OAEP-256` and `RSA-OAEP` are accepted (`JWE_ALLOWED_ALGS`). The password is never logged, stored or returned. Logs hold the correlation ID, user object ID, outcome, JWE algorithm and latency.
- **Confused deputy.** The typed username must match the mail or UPN of the user Entra is signing in (`STRICT_USERNAME_MATCH=true`).
- **Fail closed.** Only an explicit legacy success returns `MigratePassword`. The legacy call times out at 1.5 s (Entra waits about 2 s).
- **Secrets.** The decryption key and the mock user hashes are Key Vault references; nothing secret sits in plain app settings.

Open questions [Speculative / Moderate Risk]:
- Microsoft does not document the JWE `alg`. The first live call logs it (`jwe` field). If it is `RSA1_5`, this code cannot decrypt it: jose 6 and Node 22+ refuse RSA1_5. The sign-in then fails closed with a `decrypt:` log line.
- The Graph objects below are **beta** endpoints.
- At cutover, checking real passwords against Okta needs the classic `/api/v1/authn` API and a policy that allows it. Prove this on the test org first (runbook W13 step 5).

## Pilot demo, step by step (PowerShell in `C:\sso\sso-test-app`)

Prerequisites: Azure CLI, a resource group, a Key Vault, and a Function App (Linux, Node 22, consumption or Flex) with a system-assigned managed identity that has **Key Vault Secrets User** on the vault.

1. **Users.** `.\gen-synthetic-users.cmd`, then `.\load-users.cmd --tenant-id <id> --input 02-mapping\w13-synthetic-users.ndjson --jit-count 5`. This flags 5 users `toBeMigrated` and writes their legacy passwords to `certs\synthetic-credentials-<tenant>.csv`.
2. **Mock legacy users (hashes only).** Run `.\jit-mock-users.cmd certs\synthetic-credentials-<tenant>.csv --expired <one email>`, then `az keyvault secret set --vault-name <vault> --name jit-mock-legacy-users --file certs\jit-mock-legacy-users.json`.
3. **Encryption certificate.** Run `.\make-cert.cmd jit-encryption --cn JitMigration --usage encrypt --days 365`, then `az keyvault secret set --vault-name <vault> --name jit-decrypt-key --file certs\jit-encryption.key`.
4. **App settings.** Set them from `jit\function\local.settings.json.example`: `TENANT_ID`, `TENANT_SUBDOMAIN`, `EXTENSION_APP_ID` (step 7), `LEGACY_MODE=mock-hashes`, and `DECRYPT_KEY_PEM` / `MOCK_LEGACY_USERS` as `@Microsoft.KeyVault(SecretUri=...)` references.
5. **Deploy.**
    - Run `.\jit-build-zip.cmd`, then `az functionapp deployment source config-zip -g <rg> -n <app> --src jit\dist\jit-function.zip`.
    - Get the key: `az functionapp function keys list -g <rg> -n <app> --function-name onPasswordSubmit`.
    - The target URL is `https://<app>.azurewebsites.net/api/onPasswordSubmit?code=<key>`.
6. **Local smoke test (optional).** `.\jit-mock-legacy.cmd certs\synthetic-credentials-<tenant>.csv` runs the Okta `/api/v1/authn` emulation on 127.0.0.1:4600 for `LEGACY_MODE=okta-authn` tests on the laptop.
7. **Graph objects** (runbook W13 step 4; beta):
    - **App registration for the extension.** Identifier URI `api://<app>.azurewebsites.net/<appId>`. Grant the Graph application permission `CustomAuthenticationExtension.Receive.Payload` with admin consent.
    - **Encryption key on that app.** `PATCH /v1.0/applications/{id}` with `keyCredentials` (`usage: "Encrypt"`, `type: "AsymmetricX509Cert"`). Set `key` to the base64 of the DER certificate, `[Convert]::ToBase64String(([Security.Cryptography.X509Certificates.X509Certificate2]::new("$PWD\certs\jit-encryption.crt")).RawData)`, and set `tokenEncryptionKeyId` to the same `keyId`.
    - **The extension.** `POST /beta/identity/customAuthenticationExtensions` with `#microsoft.graph.onPasswordSubmitCustomExtension`. Use `targetUrl` from step 5, `azureAdTokenAuthentication.resourceId` = the identifier URI, and `timeoutInMilliseconds: 2000`, `maximumRetries: 1`.
    - **The listener.** `POST /beta/identity/authenticationEventListeners` with `#microsoft.graph.onPasswordSubmitListener`, scoped to the pilot app IDs, with handler `onPasswordMigrationCustomExtensionHandler` and `migrationPropertyId` = the `toBeMigrated` extension.
8. **Delete local copies.** Remove `certs\jit-encryption.key` and `certs\jit-mock-legacy-users.json` once they are in Key Vault.
9. **Test.** Sign in as a flagged user with the `legacyPassword` from the credentials file. Confirm the result is `migrated` in the function logs, `toBeMigrated` is now false on the user, and the second sign-in makes no call. A wrong password should give `Retry`, the expired user `UpdatePassword`, and stopping the app or Key Vault access should give `Block`.

## Teardown (G5)

Delete the listener, the extension, the extension app registration, the Function App, the two Key Vault secrets, `certs\jit-*` and the credentials file. Unmigrated users then follow the forced-reset path (runbook W13 step 7).

## Sources

- [Just-in-time password migration](https://learn.microsoft.com/en-us/entra/external-id/customers/how-to-migrate-passwords-just-in-time): request and response schema, actions, Graph bodies
- [Custom authentication extensions overview](https://learn.microsoft.com/en-us/entra/identity-platform/custom-extension-overview): token validation (`azp`, `aud`, `iss`)
