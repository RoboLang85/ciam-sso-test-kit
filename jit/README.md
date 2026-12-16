# Just-in-time password migration (runbook W13, step 4)

An Azure Function that answers the Entra External ID **OnPasswordSubmit** custom authentication extension, plus a mock legacy IdP for the pilot. When a user flagged `toBeMigrated` signs in, Entra encrypts the typed password to this function. The function checks it against the legacy system and returns one action:

| Legacy result | Action returned | Effect in Entra |
| --- | --- | --- |
| Password correct (Okta `SUCCESS`, `MFA_REQUIRED`, `MFA_ENROLL`, `MFA_CHALLENGE`, `PASSWORD_WARN`) | `MigratePassword` | Password stored, flag cleared, next sign-in skips the function |
| Correct but expired, or below the policy floor (8+ characters, 3 of 4 character classes) | `UpdatePassword` | User resets the password |
| Wrong password, unknown user | `Retry` | "Incorrect password" |
| Locked, legacy down or slow, any unexpected answer | `Block` with a "try again later" message | Sign-in stops; nothing migrates (fail closed) |

Tested offline with `devtools\jit-test.js` (24 checks: token, JWE, every outcome, timeouts, no password in logs) and `devtools\jit-setup-test.js` (16 checks: Graph bodies, idempotency, teardown); CI runs both on Windows and Linux. **Not yet run against a live tenant.**

## Security controls

- **Caller authentication.** The Entra bearer token is verified against the tenant's signing keys. It must have issuer `https://<subdomain>.ciamlogin.com/<tenant-id>/v2.0`, audience = the extension app ID, `azp`/`appid` = `99045fe1-7639-4a75-9d4a-577b6ca3810f` (Entra's authentication events service), and the right tenant. A function key in `targetUrl` adds a second layer.
- **Password handling.** The password arrives as a JWE encrypted to the extension app's certificate. Only `RSA-OAEP-256` and `RSA-OAEP` are accepted (`JWE_ALLOWED_ALGS`). The password is never logged, stored or returned. Logs hold the correlation ID, user object ID, outcome, JWE algorithm and latency.
- **Confused deputy.** The typed username must match the mail or UPN of the user Entra is signing in (`STRICT_USERNAME_MATCH=true`).
- **Fail closed.** Only an explicit legacy success returns `MigratePassword`. The legacy call times out at 1.5 s (Entra waits about 2 s).
- **Secrets.** The decryption key and the mock user hashes are Key Vault references; nothing secret sits in plain app settings.

Open questions [Speculative / Moderate Risk]:
- Microsoft does not document the JWE `alg`. The first live call logs it (`jwe` field). If it is `RSA1_5`, this code cannot decrypt it: jose 6 and Node 22+ refuse RSA1_5. The sign-in then fails closed with a `decrypt:` log line.
- The extension and listener are **beta** Graph endpoints.
- At cutover, checking real passwords against Okta needs the classic `/api/v1/authn` API and a policy that allows it. Prove this on the test org first (runbook W13 step 5).

## Pilot demo, step by step (PowerShell in `C:\sso\sso-test-app`)

Prerequisites: Azure CLI (with Bicep: `az bicep install`), an Azure subscription and a resource group. The Azure subscription's tenant can be your workforce tenant; the function only answers calls from the external tenant named in its settings.

0. **Azure resources (Bicep).** Fill in a copy of `jit\infra\main.bicepparam`, setting `vaultOperatorPrincipalId` to the output of `az ad signed-in-user show --query id -o tsv`. Then run `az deployment group create -g <rg> -f jit\infra\main.bicep -p <your copy>.bicepparam`. Note the outputs `functionAppName`, `functionHost` and `keyVaultName`. The template creates:

    | Resource | Configuration |
    | --- | --- |
    | Function App | Flex Consumption, Node 22, HTTPS only, TLS 1.2, FTP and basic-auth publishing off |
    | Managed identity | System-assigned, used for storage, Key Vault references and deployment |
    | Storage account | No shared keys, no public blobs |
    | Key Vault | RBAC, soft delete, purge protection by default |
    | Observability | Application Insights on a Log Analytics workspace (90-day retention) |
    | Role assignments | Storage data roles and Key Vault Secrets User for the function; Key Vault Secrets Officer for you |

    No secret is in the template. The template compiles and lints clean (Bicep 0.50) but has not been deployed yet \[Likely / Moderate Risk\].
1. **Users.** `.\gen-synthetic-users.cmd`, then `.\load-users.cmd --tenant-id <id> --input 02-mapping\w13-synthetic-users.ndjson --jit-count 5`. This flags 5 users `toBeMigrated` and writes their legacy passwords to `certs\synthetic-credentials-<tenant>.csv`.
2. **Mock legacy users (hashes only).** Run `.\jit-mock-users.cmd certs\synthetic-credentials-<tenant>.csv --expired <one email>`, then `az keyvault secret set --vault-name <keyVaultName> --name jit-mock-legacy-users --file certs\jit-mock-legacy-users.json`.
3. **Encryption certificate.** Run `.\make-cert.cmd jit-encryption --cn JitMigration --usage encrypt --days 365`, then `az keyvault secret set --vault-name <keyVaultName> --name jit-decrypt-key --file certs\jit-encryption.key`.
4. **App settings.** Bicep has already set them, with `DECRYPT_KEY_PEM` and `MOCK_LEGACY_USERS` as Key Vault references. Only `EXTENSION_APP_ID` is filled in later (step 7). For a local run, copy `jit\function\local.settings.json.example`.
5. **Deploy the code.**
    - Run `.\jit-build-zip.cmd`, then `az functionapp deployment source config-zip -g <rg> -n <functionAppName> --src jit\dist\jit-function.zip`.
    - Get the key: `az functionapp function keys list -g <rg> -n <functionAppName> --function-name onPasswordSubmit`.
    - The target URL is `https://<functionHost>/api/onPasswordSubmit?code=<key>`. `setup-jit.cmd` builds it for you.
6. **Local smoke test (optional).** `.\jit-mock-legacy.cmd certs\synthetic-credentials-<tenant>.csv` runs the Okta `/api/v1/authn` emulation on 127.0.0.1:4600 for `LEGACY_MODE=okta-authn` tests on the laptop.
7. **Graph objects.** Run `.\setup-jit.cmd`. It creates the extension app registration (identifier URI `api://<function host>/<appId>`) and attaches the encryption certificate (`usage: Encrypt`, with `keyId` = `tokenEncryptionKeyId`). It grants Graph `CustomAuthenticationExtension.Receive.Payload` with admin consent, then creates the OnPasswordSubmit custom extension (2000 ms timeout, 1 retry) and a listener scoped to the pilot apps. The extension and listener are **beta** endpoints.

    ```powershell
    $k = Read-Host "Function key" -AsSecureString
    $env:JIT_FUNCTION_KEY = [Net.NetworkCredential]::new("", $k).Password
    .\setup-jit.cmd --tenant-id <id> --function-host <app>.azurewebsites.net --app-ids <pilot appId,...> --dry-run
    .\setup-jit.cmd --tenant-id <id> --function-host <app>.azurewebsites.net --app-ids <pilot appId,...>
    Remove-Item Env:JIT_FUNCTION_KEY
    ```

    - It needs Graph `Application.ReadWrite.All`, `AppRoleAssignment.ReadWrite.All`, `CustomAuthenticationExtension.ReadWrite.All` and `EventListener.ReadWrite.All`. A delegated token instead needs the Application Administrator and Authentication Extensibility Administrator roles.
    - It prints the `EXTENSION_APP_ID`. Set it with `az functionapp config appsettings set -g <rg> -n <functionAppName> --settings EXTENSION_APP_ID=<appId>`, or redeploy the Bicep with `extensionAppId` filled in. Reruns update in place. `--teardown --yes` removes all three objects.
    - Microsoft documents `migrationPropertyId` only as "the extension attribute ID". The script sends the extension property's object ID. If the listener is rejected or never fires, rerun with `--migration-property name` \[Speculative / Moderate Risk\].
    - The function key goes only into the extension's `targetUrl`. It is never printed or logged.
8. **Delete local copies.** Remove `certs\jit-encryption.key` and `certs\jit-mock-legacy-users.json` once they are in Key Vault.
9. **Test.** Sign in as a flagged user with the `legacyPassword` from the credentials file. Confirm the result is `migrated` in the function logs, `toBeMigrated` is now false on the user, and the second sign-in makes no call. A wrong password should give `Retry`, the expired user `UpdatePassword`, and stopping the app or Key Vault access should give `Block`.

## Teardown (G5)

Run `.\setup-jit.cmd --tenant-id <id> --teardown --yes`, then `az group delete -n <rg>` (Key Vault stays soft-deleted for 90 days). Delete `certs\jit-*` and the credentials file. Unmigrated users then follow the forced-reset path (runbook W13 step 7).

## Sources

- [Just-in-time password migration](https://learn.microsoft.com/en-us/entra/external-id/customers/how-to-migrate-passwords-just-in-time): request and response schema, actions, Graph bodies
- [Custom authentication extensions overview](https://learn.microsoft.com/en-us/entra/identity-platform/custom-extension-overview): token validation (`azp`, `aud`, `iss`)
