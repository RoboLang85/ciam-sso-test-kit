# Okta to Entra External ID — Configuration Mirroring Runbook

_Last updated Dec 15, 2026_

## How to use this runbook

This runbook rebuilds the Okta Customer Identity configuration in a Microsoft Entra External ID external tenant for the App A / App B pilot demo environments. Thirteen walkthroughs (W1–W13) each follow the same five steps: **copy** from Okta, **transform** the format, **implement** in Entra, **verify**, and **record** the result in the parity tracker. Expect about half the settings to carry over directly; the rest need a different Entra feature, custom code, or an approved exception. \[Likely / Moderate Risk\]

### Environments

| Environment | Purpose | Data |
| --- | --- | --- |
| `<org>-ciam-dev` (external tenant) | Build and break things; rehearse each walkthrough | Synthetic users only |
| `<org>-ciam-pilot` (external tenant) | App A / App B pilot demo; rebuilt from code, never hand-edited | Synthetic users until G4 |
| Workforce tenant (existing) | Owns the Azure subscription the external tenants bill to, the Log Analytics/Sentinel workspace, and Azure Front Door | None |

Create the external tenants from the workforce tenant (Entra ID > Overview > Manage tenants > Create > External), pick the data region once, and link each to the subscription. Region can't be changed later (GT-16).

### Access you need

- **Okta (read-only):** a Read-only Administrator account, or an API service app with only `okta.*.read` scopes. Store the token in your vault, never in scripts. All Okta API calls below use `Authorization: SSWS ${OKTA_API_TOKEN}` against `https://<okta-domain>/api/v1/...`.
- **Entra (build):** a dedicated app registration in each external tenant, named `ciam-config-automation`, with a certificate credential (no secret). Grant only what the walkthrough at hand needs: `IdentityUserFlow.ReadWrite.All`, `EventListener.ReadWrite.All`, `IdentityProvider.ReadWrite.All`, `Policy.ReadWrite.AuthenticationMethod`, `Policy.ReadWrite.ConditionalAccess`, `Application.ReadWrite.All`, `OrganizationalBranding.ReadWrite.All`, `CustomAuthenticationExtension.ReadWrite.All`, `User.ReadWrite.All` (test users only). Remove permissions after the build.
- **Human admins:** at least External ID User Flow Administrator, External Identity Provider Administrator, Authentication Policy Administrator, Conditional Access Administrator and Application Administrator. Assign them as eligible (PIM) where available, plus 2 break-glass accounts excluded from every Conditional Access policy (CG-01).

### Tools

- **Okta export:** `okta-export.cmd` in the SSO test app package (Windows; Node.js bundled, nothing to install), or the Okta Terraform provider if you want the export as HCL. The runbook's other helpers ship in the same package: `schema-to-attributes.cmd` (W1), `range-to-cidr.cmd` (W5), `gen-synthetic-users.cmd` and `load-users.cmd` (W13), `claim-diff.cmd` (parity test), and `check-idp.cmd`, which checks each test-app copy's settings against its tenant before a sign-in (`--probe` tests the client ID, redirect URI and credential).
- **Entra build:** Microsoft Graph PowerShell SDK (`Microsoft.Graph`, `Microsoft.Graph.Beta` for preview objects) or REST via `Invoke-MgGraphRequest`; Terraform `azuread` for app registrations and groups. User flows, custom authentication extensions and identity providers are most reliable through Graph calls. \[Likely / Moderate Risk\]
- **Evidence:** An access-controlled evidence store with folders `01-okta-export/<yyyymmdd>`, `02-mapping`, `03-entra-config` (scripts and JSON bodies), `04-evidence` (screenshots, decoded tokens, test results).

### Step 0: export the whole Okta baseline once

Okta pages results with a `Link: <...>; rel="next"` header. Follow it until there is no `next`. Save each response as JSON in `01-okta-export/<yyyymmdd>/`.

```powershell
# Read-only export. PowerShell in the SSO test app folder (C:\sso\sso-test-app); nothing to install.
# Credential: a Read-only Administrator SSWS token...
$t = Read-Host "Okta read-only API token" -AsSecureString
$env:OKTA_API_TOKEN = [Net.NetworkCredential]::new("", $t).Password
# ...or the OAuth service app with okta.*.read scopes: $env:OKTA_SETUP_CLIENT_ID, OKTA_SETUP_KEY_FILE, OKTA_SETUP_KEY_ID

.\okta-export.cmd --org-url https://<okta-domain>
Remove-Item Env:OKTA_API_TOKEN

# Output in 01-okta-export\<yyyymmdd>\ : user-schema, policies-<type> (OKTA_SIGN_ON, ACCESS_POLICY, PASSWORD,
# MFA_ENROLL, PROFILE_ENROLLMENT, IDP_DISCOVERY, rules expanded), authenticators, idps, apps,
# authorization-servers, network-zones, group-rules, inline-hooks, event-hooks, brands, trusted-origins,
# log-streams (.ndjson each), plus _export-summary.json. Run log: evidence\okta-export-<org>-<time>.txt
```

The tool follows every `rel="next"` page, waits out `429` rate limits, and refuses a next link to any other host, since the token would travel with it. Secret-looking fields (IdP client secrets, hook auth values and headers) are written as `[REDACTED]`. A type it cannot read (missing role or scope) becomes a TODO line and the rest still exports. Tested against a mock Okta (9 checks); not yet run against real Okta orgs. \[Likely / Low Risk\]

The expand=rules option returns at most 20 rules per policy; for larger policies call /policies/{id}/rules. Per-authorization-server objects (scopes, claims, access policies) and per-brand email templates need a second pass with the IDs from the first. Those calls are listed in W8 and W11.

### Build order

Objects depend on each other, so build them in this order:

1. W1 custom user attributes
2. W6 external identity providers
3. W3 authentication methods
4. W2 user flows (they reference attributes and IdPs)
5. W7 app registrations, linked to user flows
6. W8 claims and token settings
7. W5 named locations and Conditional Access, report-only first
8. W4 password and lockout settings
9. W11 branding and custom domain
10. W9 custom authentication extensions
11. W10 groups and admin roles
12. W12 logging
13. W13 test users and migration rehearsal

**Never copy secrets.** Client secrets, API tokens, signing keys and IdP certificates are regenerated or re-exchanged in Entra, never moved.

## W1 — User profile schema → custom user attributes

Okta's base attributes map to Entra built-in attributes; Okta custom attributes become Entra custom user attributes (directory extensions). Types narrow, and validation rules move to code. \[Likely / Moderate Risk\]

### 1. Copy from Okta

- **Console:** Directory > Profile Editor > User (default) > Profile. Note each attribute's variable name, data type, required flag, enum values, length, pattern and user permission.
- **API:** `GET /api/v1/meta/schemas/user/default`. Base attributes are under `definitions.base.properties`; custom ones under `definitions.custom.properties`.

### 2. Transform

| Okta property field | Entra equivalent | Change |
| --- | --- | --- |
| variable name (`clientOrgId`) | custom attribute name, stored as `extension_<extAppId>_clientOrgId` | Keep Okta's camelCase name so the mapping stays obvious. `<extAppId>` is the extensions app's client ID without hyphens |
| `type: string` | `string` | Same |
| `type: boolean` | `boolean` | Same |
| `type: integer` | `int64` (Int in the portal) | Same values |
| `type: number` (decimal) | `string` | No decimal type; store as text and parse in the app |
| `type: array` of strings | `stringCollection` (Graph only, not in the portal) | Can't be collected on the sign-up page |
| `enum` / `oneOf` (`const` + `title`) | Page-layout input type: radio buttons or check boxes, with option text and value | Values live in the user flow layout, not the attribute |
| `required: true` | "Required" toggle per user flow (page layout) | Set per flow, not per attribute |
| `minLength`, `maxLength`, `pattern`, `unique` | pattern and lengths: validationRegEx on the attribute's input in the user flow (W2, Graph). unique: OnAttributeCollectionSubmit extension (W9) | Fold length limits into the regex; uniqueness becomes code |
| `permissions` (SELF read-only / hide) | None for end users; control exposure per app through token claims (W8) | No self-service profile editor in external tenants |
| Profile mastering (`master`) | SailPoint ISC authoritative-source rules (GOV-20) | Moves out of the CIAM platform |

Base attribute mapping:

| Okta base | Entra built-in |
| --- | --- |
| `login` | Sign-in identity (`identities[].signInType = emailAddress`) |
| `email` | Email address |
| `firstName` / `lastName` | `givenName` / `surname` |
| `displayName` | `displayName` |
| `streetAddress`, `city`, `state`, `zipCode`, `countryCode` | `streetAddress`, `city`, `state`, `postalCode`, `country` |
| `title` | `jobTitle` |
| `mobilePhone` | Not a built-in sign-up attribute: custom attribute, or set the user's `mobilePhone` through Graph |

Generate the Entra request bodies from the export:

```powershell
.\schema-to-attributes.cmd 01-okta-export\<date>\user-schema.ndjson 02-mapping\w1-attributes.ndjson
# One body per custom attribute: { displayName, description, dataType }.
# integer -> int64, number -> string, array -> stringCollection. A NOTE line names every pattern,
# length, enum or decimal that has to move to the user flow (W2) or an extension (W9).
```

Example. Okta:

```json
"clientOrgId":   { "title": "Client Org ID", "type": "string", "maxLength": 36, "pattern": "^[A-Z0-9-]+$" },
"accountTier":   { "title": "Account tier", "type": "string",
                   "oneOf": [ {"const":"std","title":"Standard"}, {"const":"prem","title":"Premium"} ] },
"marketingOptIn": { "title": "Marketing opt-in", "type": "boolean" }
```

Entra (one call per attribute; `dataType` can't be changed after creation, so check it first):

```http
POST https://graph.microsoft.com/v1.0/identity/userFlowAttributes
Content-Type: application/json

{ "displayName": "clientOrgId", "description": "Client Org ID", "dataType": "string" }
```

The pattern and 36-character limit become `"validationRegEx": "^[A-Z0-9-]{1,36}$"` on the input in W2. `accountTier`'s two options go into the W2 page layout as a radio-button input.

### 3. Implement in Entra

- **Portal:** Entra ID > External Identities > Overview > Custom user attributes > Add.
- **Graph:** `POST /identity/userFlowAttributes`, one per line of `w1-attributes.ndjson`.
- **Find `<extAppId>`:** Entra ID > App registrations > All applications > the tenant's extensions app (in external tenants it is usually named `b2c-extensions-app`) > Application (client) ID; remove the hyphens. \[Likely / Low Risk — confirm the name in your tenant\]

### 4. Verify

1. `GET /identity/userFlowAttributes` returns every custom attribute with the right `dataType`.
2. After W2, sign up a test user, then `GET /users/{id}?$select=displayName,extension_<extAppId>_clientOrgId` and confirm the value was stored.

### 5. Record

Parity rows P01. Log as exceptions: decimal fields stored as text, array fields not collectable at sign-up, and per-attribute self-service permissions.

## W2 — Self-registration → sign-up/sign-in user flow

Each Okta user profile (profile enrollment) policy becomes one Entra user flow. Fields, required flags, validation and the allow/deny-registration switch map cleanly. Group assignment at registration and progressive profiling don't. \[Likely / Moderate Risk\]

### 1. Copy from Okta

- **Console:** Security > User Profile Policies (called Profile Enrollment in older orgs). For each policy, note: self-registration allowed, the form fields (label, required, order), email verification, the group assigned on registration, any pre-registration inline hook, and which apps use the policy.
- **Also note the first factor** from Security > Authentication Policies and Security > Authenticators: password, or email magic link/OTP. Entra sets this in the user flow.
- **API:** `policies-PROFILE_ENROLLMENT.ndjson` from Step 0. The fields are in `_embedded.rules[].actions.profileEnrollment`.

### 2. Transform

| Okta (`actions.profileEnrollment`) | Entra user flow (`externalUsersSelfServiceSignUpEventsFlow`) | Change |
| --- | --- | --- |
| `access: ALLOW` + `unknownUserAction: REGISTER` | `onInteractiveAuthFlowStart.isSignUpAllowed: true` | Same |
| `access: DENY` / `unknownUserAction: DENY` | `isSignUpAllowed: false` (sign-in only; users created by invitation or SailPoint) | Same |
| `profileAttributes[] {name, label, required}` | `onAttributeCollection.attributes[]` (IDs) plus `attributeCollectionPage.views[0].inputs[] {attribute, label, inputType, required, validationRegEx, options}` | Order the inputs to match Okta's field order |
| Enum field | `inputType: radioSingleSelect` or `checkboxMultiSelect`, with `options[] {label, value}` | Okta `oneOf.title` → `label`, `const` → `value` |
| Boolean field | `inputType: checkboxSingleSelect` or `boolean` | — |
| `activationRequirements.emailVerification: true` | Always on for email sign-up | No setting |
| First factor = password | `onAuthenticationMethodLoadStart.identityProviders`: `EmailPassword-OAUTH` | Required if email OTP is to be the second factor |
| First factor = email magic link/OTP | `EmailOtpSignup-OAUTH` | Email OTP can then no longer be the MFA factor; only SMS can |
| Social/enterprise IdPs on the sign-in page | Add each IdP's ID to the same `identityProviders` list (after W6) | IdPs must exist first |
| `targetGroupIds` (group on registration) | No equivalent; use a SailPoint ISC birthright rule on account creation | Gap |
| `preRegistrationInlineHooks` | OnAttributeCollectionStart/Submit custom extension (W9) | Rewrite as a REST API |
| Progressive profiling | No equivalent; collect later in the app | Gap |
| Policy assigned to apps | Link apps to the flow; one app can be linked to only one flow | Same idea, stricter |

**For the Safeguards Rule:** use `EmailPassword-OAUTH` as the first factor and require MFA in W5. Email OTP or SMS then becomes the second factor. If the first factor is email OTP, the only second factor left is SMS, which is a paid add-on. \[Certain / High Risk\]

### Example

Okta rule (trimmed):

```json
"actions": { "profileEnrollment": {
  "access": "ALLOW", "unknownUserAction": "REGISTER",
  "activationRequirements": { "emailVerification": true },
  "targetGroupIds": ["00g1abc"],
  "profileAttributes": [
    { "name": "email",       "label": "Email",         "required": true },
    { "name": "firstName",   "label": "First name",    "required": true },
    { "name": "clientOrgId", "label": "Client Org ID", "required": true },
    { "name": "accountTier", "label": "Account tier",  "required": false } ] } }
```

Entra (create the flow, then link each app):

```http
POST https://graph.microsoft.com/v1.0/identity/authenticationEventsFlows
Content-Type: application/json

{
  "@odata.type": "#microsoft.graph.externalUsersSelfServiceSignUpEventsFlow",
  "displayName": "App A sign-up and sign-in",
  "onInteractiveAuthFlowStart": {
    "@odata.type": "#microsoft.graph.onInteractiveAuthFlowStartExternalUsersSelfServiceSignUp",
    "isSignUpAllowed": true },
  "onAuthenticationMethodLoadStart": {
    "@odata.type": "#microsoft.graph.onAuthenticationMethodLoadStartExternalUsersSelfServiceSignUp",
    "identityProviders": [ { "id": "EmailPassword-OAUTH" } ] },
  "onAttributeCollection": {
    "@odata.type": "#microsoft.graph.onAttributeCollectionExternalUsersSelfServiceSignUp",
    "attributes": [ { "id": "email" }, { "id": "givenName" },
                    { "id": "extension_<extAppId>_clientOrgId" },
                    { "id": "extension_<extAppId>_accountTier" } ],
    "attributeCollectionPage": { "views": [ { "inputs": [
      { "attribute": "email", "label": "Email", "inputType": "text", "hidden": true, "editable": false, "writeToDirectory": true, "required": true },
      { "attribute": "givenName", "label": "First name", "inputType": "text", "required": true, "writeToDirectory": true },
      { "attribute": "extension_<extAppId>_clientOrgId", "label": "Client Org ID", "inputType": "text",
        "required": true, "writeToDirectory": true, "validationRegEx": "^[A-Z0-9-]{1,36}$" },
      { "attribute": "extension_<extAppId>_accountTier", "label": "Account tier", "inputType": "radioSingleSelect",
        "required": false, "writeToDirectory": true,
        "options": [ { "label": "Standard", "value": "std" }, { "label": "Premium", "value": "prem" } ] }
    ] } ] } }
}
```

```http
POST https://graph.microsoft.com/v1.0/identity/authenticationEventsFlows/{flowId}/conditions/applications/includeApplications
Content-Type: application/json

{ "@odata.type": "#microsoft.graph.authenticationConditionApplication", "appId": "<App A app (client) ID>" }
```

The `targetGroupIds` line has no Entra equivalent. Record it in the parity tab and add a SailPoint birthright rule instead.

### 3. Implement in Entra

- **Portal:** Entra ID > External Identities > User flows > New user flow. Pick the identity providers, then the user attributes. Afterwards, open the flow > Page layouts to set labels, order, input types and options. Under Applications > Add application, link the app. Regex and hidden/default values are set through Graph only.
- **Graph:** `POST /identity/authenticationEventsFlows`, then `POST .../conditions/applications/includeApplications`. The app needs a service principal first (W7).
- **Freeze switch:** `PATCH /identity/authenticationEventsFlows/{id}` with `isSignUpAllowed: false` turns sign-up off for the Dec 21 – Jan 1 freeze without deleting the flow.

### 4. Verify

1. Sign up a new test user in a private browser window. Confirm the fields, order, required markers, regex errors and option labels match the Okta form.
2. Confirm the email verification code arrives and the user is created with the extension attributes (W1 step 4).
3. Set `isSignUpAllowed: false`. Confirm the sign-up link disappears and existing users can still sign in.

### 5. Record

Parity row P02. Log as exceptions: group on registration (moved to SailPoint), progressive profiling, and any field that needed a different input type.

## W3 — Authenticators → authentication methods

Entra external tenants offer far fewer methods than Okta. Customers can use password, email OTP, SMS (paid add-on) and passkeys. Okta Verify, authenticator-app TOTP, voice and security questions have no equivalent, so those users re-enroll. \[Likely / High Risk\]

### 1. Copy from Okta

- **Console:** Security > Authenticators (Setup tab: which are active and their settings; Enrollment tab: the enrollment policies, with each authenticator Required, Optional or Disabled, per group).
- **API:** `authenticators.ndjson` (`key`, `status`, `settings`) and `policies-MFA_ENROLL.ndjson` (`settings.authenticators[] {key, enroll.self: REQUIRED | OPTIONAL | NOT_ALLOWED}`).
- **Count active enrollments** per authenticator (Reports > Authenticator enrollment, or the user factors API). This sizes the re-enrollment communications.

### 2. Transform

| Okta authenticator (`key`) | Entra external tenant | Notes |
| --- | --- | --- |
| `okta_password` | Email with password (user flow, W2) | Policy settings are in W4 |
| `okta_email` (OTP or magic link) | Email OTP: as the first factor (`EmailOtpSignup-OAUTH`) or as the second factor, not both | Magic links aren't supported; codes only |
| `phone_number` (SMS) | SMS: second factor only; paid add-on with built-in fraud checks | Needs the subscription link |
| `phone_number` (voice) | None | Gap |
| `webauthn` (FIDO2, passkeys) | Passkeys (FIDO2) sign-in | Requires a custom URL domain (W11). Not available to email-OTP or federated users. No out-of-box registration page; the app builds it with the FIDO2 APIs |
| `okta_verify` (push, TOTP, FastPass) | None for customers | Gap: re-enroll in email OTP, SMS or passkey |
| `google_otp` (TOTP apps) | None for customers | Gap |
| `security_question` | None | Gap; acceptable to drop (weak factor) |
| `custom_otp`, `yubikey_token`, `duo`, smart card | None | Gap |

Enrollment policy mapping:

| Okta `MFA_ENROLL` setting | Entra |
| --- | --- |
| `enroll.self: REQUIRED` | Method enabled + a Conditional Access policy requiring MFA (W5). Users register at their first MFA prompt |
| `enroll.self: OPTIONAL` | Method enabled; no separate "optional" state |
| `enroll.self: NOT_ALLOWED` | Method disabled |
| Per-group enrollment policies | Method `includeTargets` (all users or a group) plus CA policy scoping |

### 3. Implement in Entra

- **Portal:** Entra ID > Authentication methods > Policies. Enable Email OTP; enable SMS (after linking the add-on); enable Passkey (FIDO2) only once the custom URL domain exists. Set Target to All users.
- **Graph:**

```http
PATCH https://graph.microsoft.com/v1.0/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/Email
Content-Type: application/json

{ "@odata.type": "#microsoft.graph.emailAuthenticationMethodConfiguration",
  "state": "enabled",
  "includeTargets": [ { "targetType": "group", "id": "all_users" } ] }
```

Use the same call shape for `/Sms` (`smsAuthenticationMethodConfiguration`) and `/Fido2` (`fido2AuthenticationMethodConfiguration`).

### 4. Verify

1. A password user with no MFA registered signs in. The MFA prompt (from W5) offers email OTP and SMS only.
2. An email-OTP-first user is offered SMS only, never email OTP again.
3. After W11, a passkey user registers through the app's passkey page and signs in with no password.

### 5. Record

Parity rows P03 and P04. Log every gap authenticator with its enrollment count, and draft the re-enrollment message for Phase 10.

## W4 — Password policy and lockout → Entra password rules and smart lockout

Most of Okta's password policy can't be mirrored. Entra applies one fixed policy to every local account: 8–256 characters, 3 of 4 character types, and a global banned-password check. Only the lockout threshold and duration can be tuned. Write the differences up as one documented exception. \[Likely / Moderate Risk\]

### 1. Copy from Okta

- **Console:** Security > Authenticators > Password > Actions > Edit. One policy per group, each with complexity, age, lockout and recovery sections.
- **API:** `policies-PASSWORD.ndjson` → `settings.password.complexity`, `.age`, `.lockout`, and `settings.recovery`.

### 2. Transform

| Okta `settings.password` field | Entra external tenant | Result |
| --- | --- | --- |
| `complexity.minLength` | Fixed minimum of 8 | Gap if Okta requires more |
| `minLowerCase`, `minUpperCase`, `minNumber`, `minSymbol` | Fixed rule: 3 of 4 categories | Gap if Okta requires all 4 |
| `dictionary.common.exclude` | Global banned-password list, always on | Equivalent |
| `excludeUsername`, `excludeAttributes` | Not configurable | Gap |
| `age.historyCount` | No password history | Gap |
| `age.minAgeMinutes` | No minimum age | Gap |
| `age.maxAgeDays`, `expireWarnDays` | Expiry is set at the domain level, not per group. NIST SP 800-63B advises against forced expiry | Recommend no expiry; record it as a decision |
| `lockout.maxAttempts` | Smart lockout threshold | Equivalent: smart lockout counts only distinct wrong passwords |
| `lockout.autoUnlockMinutes` | Smart lockout duration (seconds) | Convert minutes to seconds |
| `lockout.showLockoutFailures`, notifications | None | Gap |
| `recovery.factors`: email | Self-service password reset by email code (built into the user flow) | Equivalent |
| `recovery.factors`: SMS, voice, security question | None for customers | Gap; dropping security questions is an improvement |
| Separate policies per group | One policy for the whole tenant | Gap |

### 3. Implement in Entra

- **Portal:** Entra ID > Authentication methods > Password protection. Set Lockout threshold and Lockout duration in seconds. Turn on the custom banned password list if your tenant offers it, and add organization-specific terms (product names, company name, city names).
- **Graph:** these values sit in the "Password Rule Settings" directory setting (`LockoutThreshold`, `LockoutDurationInSeconds`, `EnableBannedPasswordCheck`, `BannedPasswordList`) under `/settings`. \[Likely / Moderate Risk — confirm the template is exposed in your external tenant\]
- **Recovery:** with email + password as the first factor (W2), the user flow shows a "Forgot password?" link that resets by email code. There is nothing to configure.

Example conversion. Okta:

```json
"lockout": { "maxAttempts": 5, "autoUnlockMinutes": 15 }
```

Entra Password protection: Lockout threshold = 5; Lockout duration in seconds = 900.

### 4. Verify

1. A test password that meets Okta's rules but has only 2 character types is rejected at sign-up.
2. Wrong passwords entered 5 times (each different) lock the test account for about 15 minutes. Repeating the same wrong password doesn't count.
3. "Forgot password?" sends an email code, and the new password works.

### 5. Record

Parity row P05. One exception record covers length, character mix, history, minimum age, attribute exclusion and per-group policies. Get the IAM lead's sign-off, and cite the Safeguards Rule's MFA requirement as the compensating control.

## W5 — Sign-on, session and app policies, network zones → Conditional Access and named locations

The biggest format change in the whole mirror is policy evaluation. In Okta, rules are ordered and the first match wins. In Entra, every Conditional Access policy that applies is enforced at once, and the most restrictive result wins. So Okta's rule list must be rewritten as separate, non-overlapping CA policies with explicit exclusions. Don't copy it rule by rule. \[Certain / High Risk\]

**Prerequisite:** Conditional Access, MFA and ID Protection don't work in free-trial external tenants. Both pilot tenants must be linked to a paid subscription first. \[Certain / Moderate Risk\]

### 1. Copy from Okta

- **Global session policy:** Security > Global Session Policy (`policies-OKTA_SIGN_ON.ndjson`). Note `maxSessionLifetimeMinutes`, `maxSessionIdleMinutes`, `usePersistentCookie`, and the MFA prompt mode per rule.
- **App sign-in (authentication) policies:** Security > Authentication Policies (`policies-ACCESS_POLICY.ndjson`). For each rule, note: priority, user/group conditions, network zone, device or platform, risk, the Okta Expression Language condition (`elCondition`), and the result: access, `factorMode` (1FA/2FA), `reauthenticateIn`, and assurance constraints.
- **Network zones:** Security > Networks (`network-zones.ndjson`). Note `type` (IP or DYNAMIC), `gateways`/`proxies` (CIDR or RANGE), `locations` (country and region), `asns`, `proxyType`, and `usage` (POLICY or BLOCKLIST).

### 2. Transform: policies

| Okta | Entra Conditional Access | Change |
| --- | --- | --- |
| Ordered rules, first match wins | All matching policies apply; block wins | Rewrite as non-overlapping policies with exclusions |
| `factorMode: 2FA` | Grant control: Require multifactor authentication | Same |
| `reauthenticateIn: "PT12H"` (ISO 8601) | Session: sign-in frequency `value: 12, type: hours` | Convert duration format |
| `maxSessionLifetimeMinutes` | Sign-in frequency on an all-apps policy | Minutes → hours or days (Entra's minimum is 1 hour) |
| `maxSessionIdleMinutes` | None at the identity layer | Gap: the app enforces idle timeout (questionnaire item 18) |
| `usePersistentCookie` | Session: persistent browser session, always or never | Same |
| Remember device / factor prompt mode | None; sign-in frequency only | Gap |
| Network zone condition | Conditions > Locations (include/exclude named locations) | Zones become named locations first |
| Device platform condition | Conditions > Device platforms | Confirm in the dev tenant |
| Risk score condition (Okta behaviors) | ID Protection runs in external tenants with a subset of detections (e.g., anonymous IP, atypical travel). Risk-based CA for customers is not confirmed | Test in dev; otherwise WAF rules (AUTH-08) |
| `elCondition` (Expression Language) | None | Rewrite as group, app or location scoping, or drop |
| Rule for one app | Target resources = that app's appId | Same |
| `access: DENY` | Grant control: Block access | Same |

**Baseline for the Safeguards Rule:** one policy, all users (minus the 2 break-glass accounts), all apps, require MFA. Okta's "MFA only outside trusted zones" rules don't apply, because MFA can't be optional for anyone reaching customer financial data.

### 3. Transform: network zones

| Okta zone field | Entra named location | Change |
| --- | --- | --- |
| `gateways[] {type: CIDR, value}` | `ipNamedLocation.ipRanges[] {cidrAddress}` | Same notation |
| `gateways[] {type: RANGE, value: "a.b.c.d-a.b.c.z"}` | CIDR blocks only | Convert ranges to CIDR (script below) |
| Trusted zone (used to relax rules) | `isTrusted: true` | Same |
| DYNAMIC `locations[] {country: "US"}` | `countryNamedLocation.countriesAndRegions ["US"]` | ISO 3166 alpha-2, same codes |
| `locations[] {region: "US-CA"}` | None (country level only) | Gap |
| `asns`, `proxyType` (TOR, anonymizer) | None in CA; use Azure Front Door WAF rules on the custom domain (W11) | Moves to the WAF |
| `usage: BLOCKLIST` | A CA policy that blocks the named location | Same outcome |

```powershell
.\range-to-cidr.cmd 01-okta-export\<date>\network-zones.ndjson 02-mapping\w5-named-locations.ndjson
# One ipNamedLocation body per IP zone. CIDR gateways are kept; RANGE gateways are split into the
# smallest set of CIDR blocks, IPv4 and IPv6 (checked against Python's ipaddress on 610 ranges).
# DYNAMIC zones are skipped with a note: they map to country locations or the WAF (table above).
```

Set `isTrusted` by hand afterwards, only for zones Okta treated as trusted.

### 4. Example

Okta app sign-in rule:

```json
{ "name": "Outside trusted network – 2FA", "priority": 1,
  "conditions": { "network": { "connection": "ZONE", "exclude": ["nzo_trusted"] } },
  "actions": { "appSignOn": { "access": "ALLOW",
    "verificationMethod": { "type": "ASSURANCE", "factorMode": "2FA", "reauthenticateIn": "PT12H" } } } }
```

Entra (report-only first; MFA for everyone per the Safeguards baseline, keeping Okta's 12-hour re-auth):

```http
POST https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies
Content-Type: application/json

{ "displayName": "CA01 – All apps – Require MFA – 12h sign-in frequency",
  "state": "enabledForReportingButNotEnforced",
  "conditions": {
    "users": { "includeUsers": ["All"], "excludeUsers": ["<breakglass-1-id>", "<breakglass-2-id>"] },
    "applications": { "includeApplications": ["All"] },
    "clientAppTypes": ["all"] },
  "grantControls": { "operator": "OR", "builtInControls": ["mfa"] },
  "sessionControls": { "signInFrequency": { "isEnabled": true, "type": "hours", "value": 12,
                       "frequencyInterval": "timeBased", "authenticationType": "primaryAndSecondaryAuthentication" } } }
```

Add a separate block policy for each BLOCKLIST zone (`"builtInControls": ["block"]`, `locations.includeLocations: ["<named location id>"]`).

### 5. Implement in Entra

1. **Named locations first:** Entra ID > Conditional Access > Named locations, or `POST /identity/conditionalAccess/namedLocations` with the script output.
2. **Policies:** Entra ID > Conditional Access > Policies > New policy, or `POST /identity/conditionalAccess/policies`. Name them `CA<nn> – <scope> – <control>`. Create every policy as Report-only.
3. Run the W15 parity script, read the sign-in logs' Conditional Access tab (report-only results), then switch each policy to On.

### 6. Verify

1. Each test persona (local user, federated user, break-glass account) gets the expected result. Use the sign-in log's Conditional Access tab, or the What If tool if your tenant has it.
2. Re-authentication is forced after the sign-in frequency.
3. A sign-in from a blocklisted country (VPN) is blocked.

### 7. Record

Parity rows P06–P08. Log as exceptions: idle timeout (moved to the app), remember-device, region-level geo, ASN and anonymizer rules (moved to the WAF), and every Expression Language condition dropped or rewritten.

## W6 — Identity providers and routing rules → external identity providers

SAML and OIDC identity providers carry over. Okta's routing rules shrink to one mechanism: email-domain routing, for SAML/WS-Fed providers only. App-, network- and regex-based routing don't map. For the pilot, the test Okta org stands in as the partner IdP (decided Dec 4). \[Likely / Moderate Risk\]

### 1. Copy from Okta

- **Console:** Security > Identity Providers (each IdP's protocol, endpoints, certificate, JIT settings, account-link rule, profile mapping). Routing rules are on the Routing Rules tab.
- **API:** `idps.ndjson` (`type`, `protocol.endpoints`, `protocol.credentials.trust`, `policy.provisioning`, `policy.subject.matchType`, `policy.accountLink`) and `policies-IDP_DISCOVERY.ndjson` (`conditions.userIdentifier.patterns`, `conditions.app`, `actions.idp.providers`).
- **Signing certificate:** `GET /api/v1/idps/credentials/keys/{kid}` returns a JWK. Its `x5c[0]` value is the base64 DER certificate, which is exactly the format Entra wants.

### 2. Transform

| Okta | Entra external tenant | Change |
| --- | --- | --- |
| IdP `type: SAML2` | SAML/WS-Fed identity provider (`samlOrWsFedExternalDomainFederation`) | The partner IdP's SP settings change (below) |
| IdP `type: OIDC` (including Okta-to-Okta) | OpenID Connect identity provider: well-known endpoint, issuer, client ID, client auth, secret, scope, claims mapping | Register Entra's redirect URIs at the IdP |
| `GOOGLE`, `FACEBOOK`, `APPLE` | Built-in social providers | New client credentials from each provider |
| Another Microsoft Entra tenant | Microsoft Entra ID federation (preview), not SAML or generic OIDC | SAML to another Entra tenant isn't supported |
| Routing rule: `userIdentifier` SUFFIX `partner.com` | `domains[]` on the SAML/WS-Fed IdP. An unknown user typing that domain is sent to the IdP | SAML/WS-Fed only |
| Routing rule pattern: REGEX or EQUALS | None | List explicit domains |
| Routing by app | Separate user flows with different IdP lists (W2) | One flow per app group |
| Routing by network or platform | None | Gap |
| `policy.provisioning.action: AUTO` (JIT) | Federated users self-sign-up through the user flow (`isSignUpAllowed: true`) | Same outcome |
| `policy.accountLink.action: AUTO` (link on email) | Don't auto-link. Match on issuer + subject; review collisions (GT-04) | Deliberate change |
| Profile mapping (Expression Language `idpuser.*`) | OIDC claims mapping (standard claims only); SAML attributes; custom data through W9 extensions | Narrower |
| `policy.maxClockSkew` | Not configurable | Gap, usually harmless |
| Signed AuthnRequest to the IdP | Not supported | The partner IdP must not require signed requests |

### 3. SAML: values to give the partner IdP (here, the test Okta org's SAML app)

| Partner IdP field | Value for an Entra external tenant |
| --- | --- |
| ACS / single sign-on URL | `https://<tenant-ID>.ciamlogin.com/login.srf` |
| Audience / SP entity ID | `https://login.microsoftonline.com/<tenant-ID>/` |
| NameID format | Persistent |
| Required attribute | `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress` = user's email |
| Request signing | Off (Entra doesn't sign requests) |

In Okta (the test partner org): Applications > Create App Integration > SAML 2.0. Enter the values above, then copy the IdP metadata URL, issuer and signing certificate into Entra.

### 4. Example

Okta IdP export (trimmed):

```json
{ "type": "SAML2", "name": "Partner (test Okta)",
  "protocol": { "endpoints": { "sso": { "url": "https://partner-test.okta.com/app/partner_entra/exk1abc/sso/saml" } },
                "credentials": { "trust": { "issuer": "http://www.okta.com/exk1abc", "kid": "Kp9x..." } } },
  "policy": { "provisioning": { "action": "AUTO" }, "accountLink": { "action": "AUTO" },
              "subject": { "matchType": "EMAIL" } } }
```

Entra:

```http
POST https://graph.microsoft.com/v1.0/directory/federationConfigurations/graph.samlOrWsFedExternalDomainFederation
Content-Type: application/json

{ "@odata.type": "microsoft.graph.samlOrWsFedExternalDomainFederation",
  "displayName": "Partner (test Okta)",
  "issuerUri": "http://www.okta.com/exk1abc",
  "metadataExchangeUri": "https://partner-test.okta.com/app/exk1abc/sso/saml/metadata",
  "passiveSignInUri": "https://partner-test.okta.com/app/partner_entra/exk1abc/sso/saml",
  "preferredAuthenticationProtocol": "saml",
  "signingCertificate": "MIIDqDCCApCgAwIBAgIG...",
  "domains": [ { "@odata.type": "microsoft.graph.externalDomainName", "id": "partner-test.example" } ] }
```

Certificate format change: Okta's `x5c[0]` goes in as is. A PEM file loses its `-----BEGIN/END CERTIFICATE-----` lines and line breaks. `accountLink: AUTO` isn't reproduced on purpose; log it as a security improvement.

### 5. Implement in Entra

- **Portal:** Entra ID > External Identities > All identity providers. Use the Built-in tab for Google, Facebook and Apple. Use the Custom tab > Add new > SAML/WS-Fed or OpenID Connect.
- **OIDC redirect URIs to register at the IdP:** `https://<tenant-subdomain>.ciamlogin.com/<tenant-ID>/federation/oauth2` and `https://<tenant-subdomain>.ciamlogin.com/<tenant-subdomain>.onmicrosoft.com/federation/oauth2`.
- **Then:** add each IdP to the right user flow (W2): User flows > the flow > Identity providers. An IdP that isn't in the flow never appears on the sign-in page.

### 6. Verify

1. Typing `someone@partner-test.example` on the sign-in page redirects to the test Okta org.
2. First sign-in creates one user with an `identities[]` entry whose issuer is the partner. Decode the SAML response and check that NameID is persistent and email is present.
3. A local account with the same email is not merged silently. Record what Entra does.
4. A wrong or expired partner certificate gives a diagnosable error in the sign-in log.

### 7. Record

Parity rows P09–P10. Log as exceptions: regex, network and platform routing; auto-linking (removed by design); and signed AuthnRequest.

## W7 — OIDC and SAML apps → app registrations and enterprise apps

Every app setting can be re-entered in Entra, but none carries over silently. The issuer, endpoints, client ID, secrets and signing certificate all change, so each app needs a configuration change and a retest. \[Certain / Moderate Risk\]

### 1. Copy from Okta

- **Console:** Applications > Applications > each app > General (OIDC: client credentials, grant types, sign-in and sign-out redirect URIs, PKCE) or Sign On (SAML: ACS URL, audience, NameID, attribute statements, signing).
- **API:** `apps.ndjson`. For OIDC apps use `settings.oauthClient` and `credentials.oauthClient`; for SAML apps use `settings.signOn`.
- **Also export** each app's assigned groups (`GET /api/v1/apps/{id}/groups`) for W10, and its policy assignments for W2 and W5.

### 2. Transform: OIDC apps

| Okta (`settings.oauthClient` / `credentials.oauthClient`) | Entra app registration (manifest property) | Change |
| --- | --- | --- |
| `application_type: web` | Platform Web (`web.redirectUris`) | Same |
| `application_type: browser` (SPA) | Platform Single-page app (`spa.redirectUris`); auth code + PKCE | Same |
| `application_type: native` | Mobile/desktop (`publicClient.redirectUris`), or native authentication APIs | Same |
| `application_type: service` (client credentials) | App registration with app roles granted to it; no redirect URIs | See W8 |
| `redirect_uris` | Redirect URIs for the platform | Copy exactly; no wildcards |
| `post_logout_redirect_uris` | Must also be registered redirect URIs; the app sends `post_logout_redirect_uri` | Register them too |
| Front-/back-channel logout URI | `web.logoutUrl` (front-channel) | Back-channel logout isn't offered |
| `grant_types` incl. `implicit` | Implicit grant toggles off by default | Leave off unless the app truly needs it |
| `token_endpoint_auth_method: client_secret_basic/post` | Client secret | New secret; prefer a certificate |
| `token_endpoint_auth_method: private_key_jwt` | Certificate credential (`keyCredentials`) | Upload the app's public certificate |
| `token_endpoint_auth_method: none` | Public client | Same |
| `client_id` | Application (client) ID (GUID) | **New value**; the app config changes |
| Okta issuer `https://<okta>/oauth2/<asId>` | `https://<tenant-ID>.ciamlogin.com/<tenant-ID>/v2.0` | **New value**; validate against the metadata document, not a hard-coded string |
| Okta metadata `/.well-known/openid-configuration` | `https://<tenant-subdomain>.ciamlogin.com/<tenant-ID>/v2.0/.well-known/openid-configuration` | **New value**. The custom domain changes the endpoints but not the `iss` value |

### 3. Transform: SAML apps

| Okta (`settings.signOn`) | Entra enterprise app > Single sign-on > SAML | Change |
| --- | --- | --- |
| `audience` | Identifier (Entity ID) | Same value |
| `ssoAcsUrl` | Reply URL (ACS) | Same value |
| `defaultRelayState` | Relay state | Same |
| `subjectNameIdTemplate: ${user.userName}` | Unique User Identifier (Name ID): `user.objectid`, persistent | Use the immutable ID, not email (questionnaire item 12) |
| `attributeStatements[] {name, values: ["user.email"]}` | Attributes & Claims: name → source attribute | Okta expressions become Entra source attributes or transformations (W8) |
| `responseSigned` / `assertionSigned` | Signing option: sign response, assertion, or both | Same |
| `signatureAlgorithm: RSA_SHA256` | SHA-256 | Same |
| Okta signing certificate | New Entra signing certificate; the app imports the new metadata | **New value** |
| `slo` settings | Logout URL | Verify SLO in the pilot (FED-21) |
| Okta SSO URL and metadata URL | Login URL `https://<tenant-subdomain>.ciamlogin.com/<tenant-ID>/saml2` and the App Federation Metadata URL shown on the SSO page | **New values** |

### 4. Example

Okta OIDC web app (trimmed):

```json
"settings": { "oauthClient": {
  "application_type": "web",
  "redirect_uris": ["https://app-a-test.example.com/signin-oidc"],
  "post_logout_redirect_uris": ["https://app-a-test.example.com/signout-callback"],
  "grant_types": ["authorization_code", "refresh_token"] } },
"credentials": { "oauthClient": { "token_endpoint_auth_method": "private_key_jwt" } }
```

Entra (create the app, then its service principal, then link it to the W2 user flow):

```http
POST https://graph.microsoft.com/v1.0/applications
Content-Type: application/json

{ "displayName": "App A – pilot",
  "signInAudience": "AzureADMyOrg",
  "web": { "redirectUris": ["https://app-a-test.example.com/signin-oidc",
                            "https://app-a-test.example.com/signout-callback"],
           "implicitGrantSettings": { "enableIdTokenIssuance": false, "enableAccessTokenIssuance": false } },
  "api": { "requestedAccessTokenVersion": 2 },
  "requiredResourceAccess": [ { "resourceAppId": "00000003-0000-0000-c000-000000000000",
      "resourceAccess": [ { "id": "37f7f235-527c-4136-accd-4a02d197296e", "type": "Scope" },
                          { "id": "7427e0e9-2fba-42fe-b0c0-848c9e6a8182", "type": "Scope" } ] } ] }
```

```http
POST https://graph.microsoft.com/v1.0/servicePrincipals
{ "appId": "<new appId>" }
```

The two scope IDs are Microsoft Graph's `openid` and `offline_access`. Grant admin consent once (portal: API permissions > Grant admin consent), so customers never see a consent prompt. Upload the app's certificate under Certificates & secrets to replace `private_key_jwt`.

### 5. Implement in Entra

- **OIDC portal path:** Entra ID > App registrations > New registration (accounts in this organizational directory only) > Authentication (platforms and URIs) > Certificates & secrets > API permissions.
- **SAML portal path:** Entra ID > Enterprise apps > New application > Create your own application (non-gallery; the gallery isn't available in external tenants) > Single sign-on > SAML.
- **Both:** External Identities > User flows > the W2 flow > Applications > Add application.
- **Hand the app team:** client ID, authority/metadata URL, issuer, certificate or secret (through the vault), and the claim list from W8 (questionnaire "We return").

### 6. Verify

1. Each app signs in through the user flow. Decode the ID token and check `iss`, `aud` (= client ID), `tid`, `oid` and the expected claims.
2. Sign-out returns to the post-logout URL, and the session cookie is gone.
3. SAML: decode the response and check the issuer, NameID (persistent, = `oid`), attributes and signature against the app's imported metadata.
4. Each app is linked to exactly one user flow.

### 7. Record

Parity rows P11 and P20 (Okta trusted origins become per-app redirect and SPA settings). Log as exceptions: back-channel logout, and every app-side change (issuer, client ID, certificate, claim names) in the app onboarding checklist.

## W8 — Authorization servers, scopes, claims and token lifetimes → Expose an API, app roles, optional claims

Okta custom authorization servers have no single Entra object. Scopes go to an API app registration, claims go to each app's token configuration or a custom claims provider, and refresh-token lifetimes move to Conditional Access. Claim names, scope strings and `aud` values all change format, so apps and APIs must change their validation code. \[Certain / High Risk\]

### 1. Copy from Okta

- **Console:** Security > API > Authorization Servers > each server: Settings (issuer, audience), Scopes, Claims, Access Policies (rules: clients, grant types, scopes, token lifetimes).
- **API (second pass, per server ID):** `/api/v1/authorizationServers/{asId}/scopes`, `/claims`, `/policies`, `/policies/{policyId}/rules`.

### 2. Transform

| Okta | Entra | Format change |
| --- | --- | --- |
| Authorization server `audiences: ["api://app-a"]` | API app registration: Application ID URI `api://<app-a-api-appId>` (or a verified custom URI) | With v2 access tokens (`requestedAccessTokenVersion: 2`), `aud` = the API's client ID GUID, not the URI. APIs must accept the GUID |
| Issuer `https://<okta>/oauth2/<asId>` | `https://<tenant-ID>.ciamlogin.com/<tenant-ID>/v2.0` (one issuer per tenant) | One issuer for every API |
| Scope `app-a.read` | Expose an API > scope `app-a.read` | Apps request `api://<app-a-api-appId>/app-a.read` (full URI), not the bare name |
| `consent: REQUIRED` / `IMPLICIT` | Admin consent granted once per client app | Customers never see consent |
| Access policy: client X may get scope Y | Client app's API permissions + admin consent | Same intent |
| Client-credentials clients and scopes | App roles on the API (`allowedMemberTypes: Application`) assigned to the client app; token carries `roles` | Scopes become roles for machine-to-machine |
| Claim `valueType: EXPRESSION`, `value: "user.clientOrgId"` | Optional claim from directory extension `extension_<extAppId>_clientOrgId` (`source: user`) | JWT claim name becomes `extn.clientOrgId`; SAML becomes `http://schemas.microsoft.com/identity/claims/extn.clientOrgId` |
| Claim must keep the exact Okta name (`clientOrgId`) | Enterprise app > Single sign-on > Attributes & Claims (claim name → source attribute), with mapped claims allowed on the app | Allowed, but takes extra setup; prefer changing the app to read `extn.*` |
| `valueType: GROUPS`, filter regex | Groups claim (security groups or groups assigned to the app); app roles preferred | Regex filters don't carry over; values are group object IDs, not names |
| Expression with logic (`user.tier == "prem" ? "gold" : "std"`) | Custom claims provider: OnTokenIssuanceStart extension (W9) | Logic becomes code |
| Simple transforms (`String.toLowerCase(...)`, substrings) | Attributes & Claims transformations (to lowercase, to uppercase, join, extract, regex replace) | Rebuild per app |
| `claimType: RESOURCE` (access token) vs `IDENTITY` (ID token) | `optionalClaims.accessToken[]` vs `optionalClaims.idToken[]` (and `saml2Token[]`) | Same split |
| `accessTokenLifetimeMinutes` | Token lifetime policy (access, ID and SAML tokens: 10 minutes to 1 day; default about 1 hour) | ISO duration string, e.g. `"01:00:00"` |
| `refreshTokenLifetimeMinutes`, `refreshTokenWindowMinutes` | Not configurable; use Conditional Access sign-in frequency (W5) | Retired in Entra |

### 3. Example

Okta claim and scope (trimmed):

```json
{ "name": "clientOrgId", "claimType": "RESOURCE", "valueType": "EXPRESSION",
  "value": "user.clientOrgId", "conditions": { "scopes": ["app-a.read"] } }
{ "name": "app-a.read", "consent": "IMPLICIT" }
```

Entra, on the App A **API** app registration (`PATCH /applications/{id}`):

```json
{ "identifierUris": ["api://<app-a-api-appId>"],
  "api": { "requestedAccessTokenVersion": 2,
           "oauth2PermissionScopes": [ { "id": "<new GUID>", "value": "app-a.read", "type": "User",
               "adminConsentDisplayName": "Read App A data", "adminConsentDescription": "Read App A data",
               "isEnabled": true } ] },
  "optionalClaims": { "accessToken": [
      { "name": "extension_<extAppId>_clientOrgId", "source": "user", "essential": false } ] } }
```

The access token then carries `"extn.clientOrgId": "ACME-001"` and `"scp": "app-a.read"`, with `aud` = `<app-a-api-appId>`. The API's validation code changes three things: issuer, audience, and the claim name.

Access-token lifetime (only if Okta's differed from 1 hour):

```http
POST https://graph.microsoft.com/v1.0/policies/tokenLifetimePolicies
{ "definition": ["{\"TokenLifetimePolicy\":{\"Version\":1,\"AccessTokenLifetime\":\"00:30:00\"}}"],
  "displayName": "App A API – 30 min access tokens", "isOrganizationDefault": false }
```

Then assign it: `POST /applications/{id}/tokenLifetimePolicies/$ref`.

### 4. Implement in Entra

- **Portal:** App registrations > the API app > Expose an API (URI and scopes) > App roles (client-credentials roles) > Token configuration > Add optional claim (pick extension attributes under the user source). On each client app: API permissions > Add > My APIs > grant admin consent.
- **SAML apps:** Enterprise apps > the app > Single sign-on > Attributes & Claims (names, sources, transformations).
- **Logic-based claims:** W9 custom claims provider, then Attributes & Claims to map the provided claims.

### 5. Verify

1. Decode the access token. Check `iss`, `aud` (API GUID), `scp` or `roles`, `extn.*` claims, and `exp - iat` matches the intended lifetime.
2. Run the Okta-vs-Entra claim diff for each test persona (Parity test, step 3).
3. A client that doesn't hold a scope or role gets no token for it.

### 6. Record

Parity rows P12–P13. Log as exceptions: per-rule refresh-token lifetimes, regex group filters, and every renamed claim (record each in the app onboarding checklist).

## W9 — Inline and event hooks → custom authentication extensions and log-driven automation

Each Okta inline hook becomes an Entra custom authentication extension calling a REST API you host (Azure Functions is the usual choice). The business logic can be reused, but the request and response JSON, the authentication, and the timeouts are all different, so every hook is a rewrite. Event hooks have no direct equivalent: build them from logs or Graph change notifications. \[Likely / Moderate Risk\]

### 1. Copy from Okta

- **Console:** Workflow > Inline Hooks and Workflow > Event Hooks. For each, note the type, endpoint, auth (header key or OAuth), subscribed event types, and which policy or authorization server uses it.
- **API:** `inline-hooks.ndjson` (`channel.config.uri`, `channel.config.authScheme`, `type`) and `event-hooks.ndjson` (`events.items[]`).
- **Code:** get the hook service's source code and test cases from its owner. The logic moves; the wrapper is rewritten.

### 2. Transform: event mapping

| Okta inline hook `type` | Entra custom authentication extension event | What it can do |
| --- | --- | --- |
| `com.okta.user.pre-registration` | OnAttributeCollectionStart (before the form) and OnAttributeCollectionSubmit (after) | Prefill, validate, change values, block sign-up |
| `com.okta.oauth2.tokens.transform` | OnTokenIssuanceStart (custom claims provider) | Add claims; can't remove or rewrite standard ones |
| `com.okta.saml.tokens.transform` | OnTokenIssuanceStart + Attributes & Claims mapping | Add attributes |
| `com.okta.user.credential.password.import` | OnPasswordSubmit (just-in-time password migration) | Check the password against the legacy IdP once, then store it in Entra (W13) |
| Custom email delivery (Okta email customization or a hook) | EmailOtpSend (custom email provider for one-time codes) | Send OTP email through your own provider and template (W11) |
| `com.okta.import.transform`, telephony hooks | None | Gap (SMS provider can't be replaced) |

| Okta event hook (`events.items[]`) | Entra replacement |
| --- | --- |
| `user.lifecycle.create`, `.activate`, `.deactivate`, `.delete.initiated` | Audit logs (category `UserManagement`) through diagnostic settings to Event Hub or Log Analytics, then an Azure Function or Logic App; or Graph change notifications on `/users` |
| `user.session.start`, `user.authentication.*` | Sign-in logs through diagnostic settings, then Sentinel analytics (W12) |
| `user.account.lock` | Sign-in logs, error code for a locked account |
| `group.user_membership.add` / `remove` | Audit logs (`GroupManagement`); in practice SailPoint ISC drives these |

### 3. Transform: the wrapper

| Concern | Okta inline hook | Entra custom authentication extension |
| --- | --- | --- |
| Caller auth | Static header key or OAuth client credentials | Entra sends a bearer token it issues; the API validates issuer, audience (the extension's app registration) and the calling app |
| Request body | `data.userProfile`, `data.context` | `data.authenticationContext`, `data.userSignUpInfo.attributes` (typed values, e.g. `stringDirectoryAttributeValue`) |
| Response body | `commands[]` (e.g. `com.okta.action.update`) and `error` | `data.actions[]` with `@odata.type` per event (e.g. `continueWithDefaultBehavior`, `showBlockPage`, `modifyAttributeValues`, `provideClaimsForToken`) |
| Timeout | Okta's limit (a few seconds) | Short timeout and at most one retry. Design for well under 2 seconds and fail safe |
| Hosting | Anywhere reachable | Any HTTPS endpoint; Azure Functions with Entra auth is the reference pattern |

Registration hook, before and after. Okta response that blocks a sign-up:

```json
{ "commands": [ { "type": "com.okta.action.update", "value": { "registration": "DENY" } } ],
  "error": { "errorSummary": "Client Org ID not recognised" } }
```

Entra OnAttributeCollectionSubmit response doing the same:

```json
{ "data": { "@odata.type": "microsoft.graph.onAttributeCollectionSubmitResponseData",
    "actions": [ { "@odata.type": "microsoft.graph.attributeCollectionSubmit.showBlockPage",
                   "message": "Client Org ID not recognised. Contact your support team." } ] } }
```

Token hook, before and after. Okta (adds a claim):

```json
{ "commands": [ { "type": "com.okta.access.patch",
    "value": [ { "op": "add", "path": "/claims/tier", "value": "gold" } ] } ] }
```

Entra OnTokenIssuanceStart:

```json
{ "data": { "@odata.type": "microsoft.graph.onTokenIssuanceStartResponseData",
    "actions": [ { "@odata.type": "microsoft.graph.tokenIssuanceStart.provideClaimsForToken",
                   "claims": { "tier": "gold" } } ] } }
```

The app must also map `tier` in its Attributes & Claims (source = the custom claims provider), or the claim isn't emitted.

### 4. Implement in Entra

1. Deploy the REST API (Azure Function, HTTPS only, Entra authentication on). Keep secrets in Key Vault.
2. **Portal:** Entra ID > External Identities > Custom authentication extensions > Create a custom extension. Pick the event type, endpoint, and "create new app registration". Grant admin consent to the extension's app.
3. **Attach it:**
   - Attribute collection extensions: on the user flow (User flows > the flow > Custom authentication extensions).
   - Token issuance: on each app (Enterprise apps > the app > Single sign-on > Attributes & Claims > Advanced > custom claims provider).
   - EmailOtpSend and OnPasswordSubmit: per their setup pages.
4. **Graph alternative:** `POST /identity/customAuthenticationExtensions` with `@odata.type` = `#microsoft.graph.onAttributeCollectionSubmitCustomExtension` (or the token issuance and other types), `endpointConfiguration.targetUrl` and `authenticationConfiguration.resourceId`.

### 5. Verify

1. Each hook test case from Okta gives the same outcome through Entra (allow, block, modified value, added claim).
2. With the API stopped, sign-up and sign-in fail safe in the way you designed. Record whether Entra blocks or continues.
3. The API rejects calls with no token or a token for another audience.

### 6. Record

Parity rows P14–P15 and P23 (Okta Workflows become Logic Apps or Azure Functions). Log as exceptions: import-transform and telephony hooks. Note the new code each team now owns (Azure Function, monitoring, on-call).

## W10 — Groups, group rules, app assignments and admin roles → security groups, app roles, Entra roles

Groups work in an external tenant, but several group features are Graph-only and rule-based (dynamic) membership isn't documented for external tenants. Model customer authorization as **app roles**. Leave group-rule logic to SailPoint ISC or a W9 extension. \[Likely / Moderate Risk\]

### 1. Copy from Okta

- **Console:** Directory > Groups (name, type, members); Directory > Groups > Rules (expression, target groups, status); each app's Assignments tab; Security > Administrators (admin role assignments).
- **API:** `groups.ndjson` (`profile.name`, `type`: OKTA\_GROUP / APP\_GROUP / BUILT\_IN), `group-rules.ndjson` (`conditions.expression.value`, `actions.assignUserToGroups.groupIds`), `GET /api/v1/apps/{id}/groups`, and `GET /api/v1/iam/assignees/users` plus `/api/v1/users/{id}/roles` for admins.
- **Skip:** the `Everyone` built-in group and app-sourced groups (APP\_GROUP); they don't migrate.

### 2. What external tenants support today

| Feature | Available? |
| --- | --- |
| Security groups: create, update, delete, change members | Yes (portal and Graph) |
| Create app roles | Yes, by editing the app manifest |
| Assign app roles to users | Yes |
| Assign app roles to groups | Graph only |
| Groups claim on an app | Graph only |
| Reset a customer's password through Graph | Only if the calling service principal holds Global Administrator. Don't automate this; use self-service reset |
| Dynamic (rule-based) groups | Not listed for external tenants. Test before relying on them \[Speculative / High Risk\] |
| PIM for admin roles | Not available (no ID Governance). Use standing least-privilege roles + break-glass + review |

### 3. Transform

| Okta | Entra external tenant | Format change |
| --- | --- | --- |
| `OKTA_GROUP` used for app access | App role on the app (`appRoles[]`), assigned to users; `roles` claim in the token | Group name becomes a role `value`. Apps read `roles`, not `groups` |
| `OKTA_GROUP` for admin or ops staff | Security group | Same |
| App assignment (`/apps/{id}/groups`) + "assignment required" | Enterprise app > Properties > Assignment required = Yes; assign users or (Graph) groups to app roles | Same intent |
| Group rule `user.accountTier == "premium"` | Option A: SailPoint ISC role or access profile assigns the app role. Option B: OnTokenIssuanceStart adds the claim (W9). Option C: dynamic group `(user.extension_<extAppId>_accountTier -eq "premium")`, only if a test proves it works | Okta Expression Language becomes an Entra membership rule or code |
| Groups claim (`groups` with a regex filter) | Groups claim (Graph only), group object IDs; filter by app-assigned groups | No regex; IDs, not names |
| Okta Super Admin | Global Administrator (2 named + 2 break-glass, nobody else) | Fewer standing holders |
| Okta Org Admin / App Admin | Application Administrator, Cloud Application Administrator | Split by task |
| Okta Help Desk Admin | Helpdesk Administrator or User Administrator | Check reset scope |
| Okta Read-only Admin | Global Reader | Same |
| Okta Report Admin | Reports Reader + Security Reader | Same |
| Okta custom admin roles (resource sets) | Entra custom roles (app-management permissions only) or administrative units, if available in external tenants | Narrower; test |

### 4. Example

Okta group rule:

```json
{ "type": "group_rule", "name": "Premium clients",
  "conditions": { "expression": { "value": "user.accountTier==\"premium\"",
                                  "type": "urn:okta:expression:1.0" } },
  "actions": { "assignUserToGroups": { "groupIds": ["00g1prem"] } } }
```

Entra, preferred route: an app role on the App A app, assigned by SailPoint ISC (or a script for the pilot):

```json
"appRoles": [ { "id": "<new GUID>", "value": "Client.Premium", "displayName": "Premium client",
                "description": "Premium-tier client users", "allowedMemberTypes": ["User"],
                "isEnabled": true } ]
```

```http
POST https://graph.microsoft.com/v1.0/servicePrincipals/{app-a-sp-id}/appRoleAssignedTo
{ "principalId": "<user objectId>", "resourceId": "{app-a-sp-id}", "appRoleId": "<Client.Premium role id>" }
```

Format change: the Okta expression's double `==` becomes Entra's `-eq` in a dynamic rule, and a custom attribute is referenced by its full extension name, `user.extension_<extAppId>_accountTier`. The token carries `"roles": ["Client.Premium"]` instead of `"groups": ["Premium clients"]`.

### 5. Implement in Entra

- **App roles:** App registrations > the app > App roles > Create app role. Then Enterprise apps > the app > Users and groups > Add user/group.
- **Security groups:** Groups > New group (Security).
- **Group-to-role assignment and groups claim:** Graph only (`appRoleAssignedTo`, and `groupMembershipClaims` on the application).
- **Admin roles:** Roles and administrators > the role > Add assignments. Assign to named admin accounts in the external tenant. Exclude break-glass accounts from Conditional Access (W5).

### 6. Verify

1. Each pilot persona gets the same app access and the same role values as in Okta (claim diff, Parity test step 3).
2. A user with no assignment is refused by an app that requires assignment.
3. The admin role list matches the approved RACI: no extra Global Administrators.

### 7. Record

Parity rows P16–P17. Log as exceptions: group rules (moved to ISC or code), regex group filters, PIM, and dynamic groups (until tested).

## W11 — Brands, custom domain, sign-in page and email → company branding, custom URL domain, language overrides, custom email provider

Looks can be matched closely: logo, colors, background, CSS, text and a custom domain. Behavior in Okta's custom-code sign-in page can't be matched, because Entra branding takes CSS but no JavaScript or HTML. Email templates don't carry over; matching them means building an EmailOtpSend extension (W9). \[Likely / Low Risk\]

### 1. Copy from Okta

- **Console:** Customizations > Brands > each brand: Theme (logo, favicon, background, primary and secondary colors), Pages (sign-in page code editor, error page), Emails (templates per locale), Domains (custom domain, DNS, certificate, email sender domain). Also Settings > Account (end-user support contact).
- **API:** `brands.ndjson`, plus a second pass per brand: `/api/v1/brands/{id}/themes`, `/pages/sign-in/customized`, `/templates/email`, `/domains`.
- **Download assets:** logo and background images at full resolution, CSS and any widget config (`signInWidgetVersion`, `i18n` strings).

### 2. Transform

| Okta | Entra external tenant (Company branding, user flow Languages, custom URL domain) | Format change |
| --- | --- | --- |
| Theme logo | Banner logo (and square logo) | Re-export to Entra's pixel sizes and file-size limits |
| Favicon | Favicon | Same |
| Background image | Background image | Re-export to Entra's size limit |
| `primaryColorHex`, `secondaryColorHex` | Page background color, plus CSS for buttons and links | Hex becomes CSS rules |
| Sign-in page CSS | Custom CSS file uploaded in Layout | Rewrite selectors for Entra's documented CSS classes; Okta widget selectors don't exist |
| Sign-in page JavaScript / HTML / widget hooks | Not supported | Move the logic to W9 extensions, or drop it |
| Widget `i18n` overrides (labels, help text) | User flow > Languages: download the default JSON per language, edit, upload | Okta keys become Entra string IDs; map by meaning |
| Footer links (privacy, terms, help) | Company branding > Footer: privacy and terms links | Same |
| Custom domain `login.example.com` (Okta-managed certificate) | Custom URL domain on Azure Front Door: verify domain, CNAME to Front Door, origin `<tenant-name>.ciamlogin.com` | New Azure cost; Front Door can live in the workforce subscription |
| Okta `iss` on the custom domain | `iss` stays on `<tenant-ID>.ciamlogin.com` | Apps validate the default issuer even when users see the custom domain |
| Email templates (verification, reset, MFA codes) | Default Microsoft OTP email, branded with the tenant's logo and name | Wording can't be changed |
| Custom email sender domain (SPF/DKIM) | EmailOtpSend extension calling your mail provider (Azure Communication Services, SendGrid) | Templates become code; you own SPF, DKIM and DMARC |
| Welcome or activation email | None built in | Send from the app or a W9 extension |
| Error page code | None | Gap |

### 3. Example: CSS

Okta (sign-in widget CSS):

```css
#okta-sign-in .button-primary { background: #0B3D91; border-color: #0B3D91; }
#okta-sign-in .okta-sign-in-header { padding: 24px; }
```

Entra (custom CSS uploaded in Company branding > Layout; start from Microsoft's downloadable template and keep only the selectors you need):

```css
.ext-button.ext-primary { background-color: #0B3D91; border-color: #0B3D91; }
.ext-header { padding: 24px; }
```

Check every selector against Microsoft's CSS template before use. Class names not in the template aren't supported and can break on service updates. \[Likely / Moderate Risk\]

### 4. Implement in Entra

1. **Branding:** Company branding > Default sign-in experience > Edit: Basics (favicon, background), Layout (template, custom CSS), Header, Footer, Sign-in form (banner logo, sign-in page text). Per-locale overrides: Customize by browser language.
2. **Text:** User flows > the flow > Languages > pick the language > download overrides JSON > edit > upload.
3. **Custom URL domain (pilot only if DNS is available in time):**
   1. Add and verify the domain in the external tenant (Domain names > Custom domain names); allow up to 72 hours.
   2. Domain names > Custom URL domains > Add.
   3. Azure Front Door: origin host `<tenant-name>.ciamlogin.com`, host header the same, attach the custom domain, then add the CNAME.
   4. Update app authority URLs to the custom domain.
   5. Test Google, Facebook and Apple through it.
   6. Only then request blocking of the default domain.
4. **Email:** for the demo, keep Microsoft's branded OTP email. For production parity, build EmailOtpSend (W9) and send from an SPF/DKIM/DMARC-aligned domain.

### 5. Verify

1. Side-by-side screenshots of the Okta and Entra sign-in, sign-up, MFA and reset pages at desktop and mobile widths, in each supported language.
2. The custom domain serves sign-in, and tokens still carry the default issuer.
3. OTP email arrives, is branded, and passes SPF, DKIM and DMARC (if EmailOtpSend is used).
4. Front Door passes the client IP: sign-in logs show the user's IP, not Front Door's.

### 6. Record

Parity rows P18–P19. Log as exceptions: sign-in page JavaScript, error page, email template wording (without EmailOtpSend), and welcome email.

## W12 — System Log, log streams and alerts → diagnostic settings, Log Analytics / Sentinel, KQL

Entra keeps sign-in and audit logs for a short time only. Send them to a Log Analytics workspace (or Sentinel) from day one, or you can't produce Safeguards Rule evidence of activity logging. Each Okta System Log query and alert gets rewritten in KQL. \[Certain / High Risk if skipped\]

### 1. Copy from Okta

- **Console:** Reports > System Log (saved searches), Reports > Log Streaming (targets), Workflow > Event Hooks (W9), and any SIEM rules built on Okta logs (get them from the SOC).
- **API:** `log-streams.ndjson`; export a sample of 7 days of `/api/v1/logs` from the test org for field comparison (synthetic users only).
- **From the SOC:** the list of Okta-based detections, their thresholds and who gets paged.

### 2. Transform: where logs go

| Okta | Entra | Change |
| --- | --- | --- |
| System Log (built in, about 90 days) | Sign-in and audit logs in the portal (short retention) | Short retention: export |
| Log stream to Splunk / AWS EventBridge | Diagnostic settings > Log Analytics workspace (Sentinel), Event Hub (Splunk, other SIEM) or Storage account (archive) | Workspace lives in a subscription linked to the workforce side; the external tenant has none of its own |
| Event hooks for SOC workflows | Sentinel analytics rules + playbooks, or Event Hub consumer | See W9 |
| Retention setting | Workspace retention (set to the retention policy; 1 year+ for evidence) | You set it |

Log categories to enable in diagnostic settings: `SignInLogs`, `AuditLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs`, `RiskyUsers` and `UserRiskEvents` (if ID Protection data appears in the external tenant).

### 3. Transform: fields

| Okta System Log field | Entra `SigninLogs` / `AuditLogs` column |
| --- | --- |
| `eventType` (`user.session.start`) | Table + `OperationName` (sign-ins are rows in `SigninLogs`) |
| `outcome.result` (SUCCESS / FAILURE) | `ResultType` (`"0"` = success; other values are error codes) |
| `outcome.reason` | `ResultDescription` |
| `actor.alternateId` | `UserPrincipalName` (customers' UPN is a GUID-based value; use `UserId` or the email in `AlternateSignInName` where present) |
| `actor.id` | `UserId` (object ID) |
| `client.ipAddress` | `IPAddress` |
| `client.geographicalContext.country` | `LocationDetails.countryOrRegion` |
| `client.userAgent.rawUserAgent` | `UserAgent` |
| `target[].displayName` (app) | `AppDisplayName`, `AppId` |
| `authenticationContext.externalSessionId` | `CorrelationId` |
| `debugContext.debugData.risk` | `RiskLevelDuringSignIn`, `RiskEventTypes_V2` |
| `securityContext.isProxy` | `RiskEventTypes_V2` contains `anonymizedIPAddress` (if ID Protection data is present) |
| Admin change events (`policy.lifecycle.update`) | `AuditLogs` with `Category` and `OperationName` |

### 4. Example

Okta System Log search:

```text
eventType eq "user.session.start" and outcome.result eq "FAILURE"
```

Entra KQL (Log Analytics):

```kusto
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType != "0"
| summarize Failures = count(), Users = dcount(UserId) by IPAddress, bin(TimeGenerated, 5m)
| where Failures > 20
```

That query is the starting detection for credential stuffing against the pilot apps. Set the threshold from pilot baselines, not this example value.

Admin changes:

```kusto
AuditLogs
| where TimeGenerated > ago(24h)
| where Category in ("Policy", "ApplicationManagement", "RoleManagement")
| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result
```

### 5. Implement in Entra

1. Create or pick the Log Analytics workspace (Sentinel-enabled if the SOC uses Sentinel) in the agreed subscription. Set retention.
2. In the external tenant: Entra ID > Monitoring & health > Diagnostic settings > Add diagnostic setting. Tick the categories above and send to the workspace (and an Event Hub if the SOC uses another SIEM).
3. Port each SOC detection to a Sentinel analytics rule, starting with: brute force / credential stuffing, MFA method changes, admin role changes, CA policy changes, user flow changes, custom extension changes, mass user deletion.
4. Give the SOC read access to the workspace, not to the tenant.

### 6. Verify

1. A test sign-in failure appears in the workspace (expect a few minutes' delay; record the actual delay).
2. A CA policy edit shows up in `AuditLogs` with the admin's identity.
3. Each ported detection fires on a simulated event.
4. Retention matches policy.

### 7. Record

Parity row P22. Evidence for Safeguards Rule activity logging goes in the evidence store (`evidence/`).

## W13 — Users, identifiers and credentials → Graph user creation and just-in-time password migration

Pilot tenants get **synthetic users only**. The steps below are written for the production migration, but run them now against synthetic data so the scripts, mappings and the just-in-time password path are proven before real data moves. Password hashes can't be exported from Okta, and MFA enrollments don't move, so users either migrate their password at first sign-in or reset it, and every user enrolls MFA again. \[Certain / High Risk\]

### 1. Copy from Okta (production cutover only; pilot uses generated data)

- **API:** `GET /api/v1/users?limit=200` (paged; or `search=status eq "ACTIVE"`), and per user `/factors` only to count enrollments for comms planning.
- **Fields:** `id`, `status`, `created`, `lastLogin`, `profile.*` (base and custom from W1), `credentials.provider.type` (OKTA, FEDERATION, SOCIAL).
- **Never export:** passwords (not possible), recovery answers, factor secrets.

### 2. Transform

| Okta user | Entra external tenant user (Graph) | Format change |
| --- | --- | --- |
| `id` (`00u...`) | `extension_<extAppId>_legacyOktaId` | Keep it: apps that stored Okta IDs map through it (R29) |
| (new) | `id` (object ID GUID); becomes `sub`/`oid` in tokens | Apps re-key to `oid`, or look up via `legacyOktaId` |
| `profile.login` / `profile.email` | `identities[]`: `{ signInType: "emailAddress", issuer: "<tenant>.onmicrosoft.com", issuerAssignedId: "<email>" }` + `mail` | Sign-in name lives in `identities`, not UPN |
| `profile.firstName` / `lastName` | `givenName` / `surname`, `displayName` required | Build `displayName` |
| `profile.mobilePhone` | `mobilePhone` (not an MFA method until the user registers it) | Not an enrolled factor |
| Custom attributes (W1) | `extension_<extAppId>_<name>` | Same values, cast to the W1 type |
| `status: ACTIVE` | `accountEnabled: true` |  |
| `STAGED`, `PROVISIONED` (never activated) | Don't migrate, or create with `accountEnabled: true` and force reset | Decide per policy |
| `SUSPENDED`, `LOCKED_OUT` | `accountEnabled: false` |  |
| `DEPROVISIONED` | Don't migrate | Retention policy decides |
| `PASSWORD_EXPIRED`, `RECOVERY` | Migrate, then force reset |  |
| `credentials.provider.type: FEDERATION` / `SOCIAL` | Don't pre-create; the user signs in through the W6 IdP and is created then | Or pre-create with the federated `identities[]` entry |
| Password | `passwordProfile` with a random unusable password, plus `extension_<extAppId>_toBeMigrated: true` for just-in-time migration | Hash never leaves Okta |
| Enrolled factors | None | All users re-enroll MFA at first sign-in |

### 3. Example

Okta user (synthetic):

```json
{ "id": "00u1abcd", "status": "ACTIVE",
  "profile": { "login": "pat.test01@example.net", "email": "pat.test01@example.net",
               "firstName": "Pat", "lastName": "Test01", "clientOrgId": "ACME-001" } }
```

Entra:

```http
POST https://graph.microsoft.com/v1.0/users
Content-Type: application/json

{ "displayName": "Pat Test01", "givenName": "Pat", "surname": "Test01",
  "mail": "pat.test01@example.net",
  "identities": [ { "signInType": "emailAddress",
                    "issuer": "<tenant-subdomain>.onmicrosoft.com",
                    "issuerAssignedId": "pat.test01@example.net" } ],
  "passwordProfile": { "password": "<random 32+ chars, generated per user, discarded>",
                       "forceChangePasswordNextSignIn": false },
  "passwordPolicies": "DisablePasswordExpiration",
  "accountEnabled": true,
  "extension_<extAppId>_clientOrgId": "ACME-001",
  "extension_<extAppId>_legacyOktaId": "00u1abcd",
  "extension_<extAppId>_toBeMigrated": true }
```

Batch with `POST /$batch` (up to 20 requests per batch). Honor `429` and `Retry-After`. Write a per-user result log (Okta ID, Entra object ID, status, error) to the evidence store for reconciliation.

### 4. Just-in-time password migration (OnPasswordSubmit)

1. **Flag:** each pre-created user has `toBeMigrated: true` (the directory extension the listener points at).
2. **Endpoint:** an Azure Function registered as an `onPasswordSubmitCustomExtension`. The app registration holds the Graph application permission `CustomAuthenticationExtension.Receive.Payload`, and an RSA 2048/4096 encryption certificate (`usage: "Encrypt"`) so Entra can send the password encrypted (JWE).
3. **Logic:** decrypt the payload (`username`, `user-password`, `nonce`) and check the password against Okta. Then return one action, echoing `nonce`:
   - `MigratePassword`: the password is valid; Entra stores it and clears the flag.
   - `UpdatePassword`: the password is valid but weak or expired; the user resets it.
   - `Retry`: the password is wrong.
   - `Block`: block the sign-in.
4. **Limits:** the sample config uses a 2-second timeout and 1 retry. The documented setup uses **beta** Graph endpoints; confirm the support status before production. \[Likely / Moderate Risk\]
5. **Checking the password against Okta** needs an Okta API that accepts a username and password (for example the classic Authentication API, or a password grant on a dedicated app with MFA off for that check). Prove this on the test Okta org first. \[Speculative / High Risk\]
6. **Pilot:** demonstrate the flow with a mock legacy endpoint and synthetic users. No real passwords ever touch the pilot.
7. **Time-box the coexistence period.** After it ends, unmigrated users go through forced reset.

**Built for the pilot:** the `jit\` folder of the test app package holds the Azure Function (`onPasswordSubmit`, Node.js) and the deployment steps (`jit\README.md`). It verifies the Entra token (issuer, audience, `azp` = `99045fe1-7639-4a75-9d4a-577b6ca3810f`, tenant), decrypts the JWE (RSA-OAEP-256 or RSA-OAEP only), checks the typed username against the user being signed in, and calls the legacy system with a 1.5 s timeout. Only an explicit legacy success returns `MigratePassword`; locked accounts, outages and unexpected answers return `Block` (fail closed). For the demo, `LEGACY_MODE=mock-hashes` checks the synthetic legacy passwords from `load-users.cmd --jit-count` against scrypt hashes held in Key Vault (`jit-mock-users.cmd`); `okta-authn` calls Okta's `/api/v1/authn` at cutover. `setup-jit.cmd` creates the Graph objects in step 4 (extension app, encryption certificate, Receive.Payload grant, custom extension, listener) with dry run and teardown, and `jit\infra\main.bicep` deploys the Azure side (Flex Consumption Function App, managed identity, Key Vault, Application Insights). Tested offline (24 + 16 checks, Windows and Linux CI); the JWE algorithm Entra uses is undocumented and is logged on the first live call. \[Speculative / Moderate Risk\]

### 5. Implement in Entra

- **Pilot data:** `.\gen-synthetic-users.cmd --count 120` writes synthetic users in Okta export shape to `02-mapping\w13-synthetic-users.ndjson`, with no secrets. Personas: standard, premium, MFA-SMS, MFA-email, locked (`LOCKED_OUT`), federated (`FEDERATION`), plus two `STAGED` and one `DEPROVISIONED` user to exercise the skip rules. Then `.\load-users.cmd --tenant-id <id> --input 02-mapping\w13-synthetic-users.ndjson --dry-run`, and the same command without `--dry-run`. The loader applies the step 2 table, so the code proven here runs the cutover (`--mode migration`).
- **Automation identity:** the `ciam-config-automation` app with `User.ReadWrite.All` and `Application.Read.All` (to read directory extension names), certificate credential. Don't give it Global Administrator to reset passwords; use self-service reset instead (W10).
- **Portal check:** Users > All users > a user > Properties (identities, extensions shown under the custom attributes).

**Loader safeguards and outputs** (tested against a mock Graph, 21 checks; not yet run against the pilot tenant \[Likely / Moderate Risk\]):

| Area | Behavior |
| --- | --- |
| Refuses | A token for another tenant; a non-CIAM tenant; in synthetic mode, any record without the generator's marker; in migration mode, a write without `--yes`. Stops before creating anything if an input custom attribute is not defined in the tenant (`--skip-missing` overrides; a rerun does not update users already created) |
| Transform | Step 2 table: `LOCKED_OUT`/`SUSPENDED` disabled; `STAGED`, `PROVISIONED`, `DEPROVISIONED` and `FEDERATION` skipped with a reason; `legacyOktaId` set; 5 users flagged `toBeMigrated` for the just-in-time demo (`--jit-count`) |
| Load | `$batch` of 20; each throttled or 5xx request retried after its `Retry-After`; users already present reported as `exists` and never changed; same seed = same users, so reruns are idempotent |
| Evidence | `evidence\w13-load-<tenant>-<time>.csv`: one row per input user (Okta ID, persona, email, result, Entra object ID, reason), no secrets, and the balance line `input = created + exists + skipped + failed` |
| Tester passwords | `certs\synthetic-credentials-<tenant>.csv`, owner-only. Never upload it; delete it at G5. Just-in-time users get only a legacy password for the mock endpoint; their Entra password is unusable |
| Teardown | `.\load-users.cmd --tenant-id <id> --teardown --yes` deletes only users it recorded that still carry `companyName = CIAM-SYNTHETIC` |
| MFA personas | `example.net` never receives mail. For MFA-email tests, generate with `--mailbox qa.ciam@<corp domain>` (plus addresses on one test mailbox); confirm with one user that sign-in accepts `+` first \[Likely / Low Risk\]. MFA-SMS users carry fictional 555-01xx numbers as profile data only; testers enroll a real phone at first sign-in (W3) |

### 6. Verify

1. Count reconciliation: Okta export (or generator) count = created + exists + skipped + failed. load-users.cmd prints this balance line, and its CSV gives the reason for every user not created.
2. Sample 10 users: every field matches after the type cast. `legacyOktaId` is present.
3. A flagged user signs in with the legacy password: migration succeeds, the flag clears, and the next sign-in doesn't call the API.
4. A wrong password returns `Retry`, and an API outage fails safe.
5. Every migrated user is prompted to enroll MFA on first sign-in.

### 7. Record

Parity row P24. Log as exceptions: factor enrollments (re-enroll), password hashes (just-in-time or reset), and `STAGED` users (policy decision).

## Format translation cheat sheet

One page for the build sessions: how each value is written in Okta, how it's written in Entra, and the walkthrough it belongs to.

| Value | Okta format | Entra format | W |
| --- | --- | --- | --- |
| Custom attribute name | `clientOrgId` | `extension_<extAppId-no-dashes>_clientOrgId` | W1 |
| Attribute type | `string`, `integer`, `number`, `boolean`, `array` | `string`, `int64`, `boolean`, `dateTime` (no number, no array; immutable once created) | W1 |
| Attribute validation | `pattern`, `minLength`, `maxLength`, `enum` | `validationRegEx` (lengths folded into the regex), `options[]` for radio/checkbox | W1 |
| Expression syntax | `user.tier == "gold"`, `String.toLowerCase(user.email)` | Dynamic rule `(user.extension_<id>_tier -eq "gold")`; claim transformations; or extension code | W8, W10 |
| Duration | Minutes (`accessTokenLifetimeMinutes: 60`) or seconds | `hh:mm:ss` in token lifetime policy (`"01:00:00"`); `value` + `type: hours/days` in CA sign-in frequency | W5, W8 |
| Lockout duration | `minutes: 15` | `LockoutDurationInSeconds: 900` | W4 |
| IP range | `{ "type": "RANGE", "value": "10.0.0.0-10.0.0.255" }` | `{ "@odata.type": "#microsoft.graph.iPv4CidrRange", "cidrAddress": "10.0.0.0/24" }` (convert with `range-to-cidr.cmd`) | W5 |
| Country list | `locations: [{ "country": "US" }]` | `countriesAndRegions: ["US"]` | W5 |
| Policy evaluation | Ordered rules, first match wins | Every matching CA policy applies; block wins; grants combine | W5 |
| Report-only | No equivalent (use a test group) | `"state": "enabledForReportingButNotEnforced"` | W5 |
| Certificate | JWK `x5c[0]` (base64 DER) or PEM | Base64 DER, no PEM header, no line breaks | W6, W7 |
| Issuer | `https://<okta-domain>/oauth2/<asId>` | `https://<tenant-ID>.ciamlogin.com/<tenant-ID>/v2.0` (unchanged by the custom domain) | W7 |
| Client ID | `0oa...` (20 chars) | GUID | W7 |
| Scope request | `app-a.read` | `api://<api-appId>/app-a.read` | W8 |
| Access token `aud` | Okta audience string (`api://app-a`) | API's client ID GUID (v2 tokens) | W8 |
| Directory-extension claim name | Whatever you named it (`clientOrgId`) | JWT `extn.clientOrgId`; SAML `http://schemas.microsoft.com/identity/claims/extn.clientOrgId` | W8 |
| Group/role claim | `groups: ["Premium clients"]` (names) | `roles: ["Client.Premium"]` (app roles) or `groups: ["<objectId>"]` | W8, W10 |
| Hook response | `commands[]` with `type: com.okta.*` | `data.actions[]` with `@odata.type: microsoft.graph.*` | W9 |
| Hook auth | Static header key / OAuth | Entra-issued bearer token, validated by the API | W9 |
| User ID | `00u...` | Object ID GUID; keep Okta ID in `extension_<id>_legacyOktaId` | W13 |
| Sign-in name | `profile.login` | `identities[].issuerAssignedId` with `signInType: emailAddress` | W13 |
| User status | `ACTIVE`, `SUSPENDED`, `DEPROVISIONED`... | `accountEnabled: true/false` (deprovisioned users not migrated) | W13 |
| Log query | `eventType eq "user.session.start" and outcome.result eq "FAILURE"` | KQL `SigninLogs \| where ResultType != "0"` | W12 |
| Sign-in page code | HTML/CSS/JS in the code editor | CSS only (Microsoft template selectors) | W11 |
| Localized strings | Widget `i18n` keys | User flow language override JSON (string IDs) | W11 |
| API pagination | `Link: <...>; rel="next"` header | `@odata.nextLink` in the body | All |
| API auth | `Authorization: SSWS <token>` | `Authorization: Bearer <token>` (app with certificate) | All |

## Parity test and sign-off

Run this once per tenant (dev, then pilot) after W1–W13. It proves the mirror behaves like Okta for each persona and lists every place it deliberately doesn't. Results feed the **Okta-Entra Parity** tab (P01–P24) in the evaluation workbook and the pilot go/no-go at G5.

### 1. Test personas (synthetic, same in both Okta test org and Entra)

| Persona | Exercises |
| --- | --- |
| P-STD: standard client, email + password, email OTP MFA | W1–W4, W7 |
| P-PREM: premium tier (`accountTier = premium`) | W8 claims, W10 app role |
| P-SMS: SMS as second factor | W3, SMS add-on cost |
| P-FED: user from the partner (test Okta) IdP | W6 routing and JIT creation |
| P-NEW: self-sign-up with custom attributes | W2, W9 registration extension |
| P-LOCK: hits lockout threshold | W4 |
| P-GEO: sign-in from a blocked country or untrusted IP (VPN) | W5 |
| P-MIG: flagged for just-in-time password migration | W13 |
| P-ADMIN: delegated admin role | W10 admin roles, W12 audit trail |

### 2. Test cases per persona

1. Sign up (where allowed) and sign in to App A and App B.
2. MFA prompt appears when expected, and not otherwise.
3. Password reset end to end.
4. Lockout and unlock.
5. Sign-out and session timeout (sign-in frequency).
6. Blocked location or risk condition blocks.
7. Token / assertion claim diff (step 3).
8. Log entry appears in the workspace with the right fields (W12).

### 3. Claim diff

Sign in as each persona to the same app through Okta and through Entra, capture the ID and access tokens (or SAML assertions), and compare them through the mapping table. Save the output in the evidence store (`evidence/parity/`).

```powershell
# Inputs: decoded-claims exports from the SSO test app (never live tokens in chat or tickets).
.\claim-diff.cmd evidence\okta-id_token.json evidence\entra-id_token.json claim_map.json |
  Out-File evidence\claim-diff-<persona>.txt
# claim_map.json example: {"email":"email", "clientOrgId":"extn.clientOrgId", "groups":"roles"}
# Prints MATCH or DIFF per mapped claim and UNMAPPED for Okta claims with no mapping; exit code 2 on any DIFF.
# Ignored as expected to differ: iss, aud, iat, exp, nbf, jti, uid, cid, ver, sub, auth_time, nonce, at_hash, amr.
```

Every `DIFF` is either fixed, or logged as an exception with the app owner's agreement (some are expected: role values, group IDs).

### 4. Exception log

Each exception gets a row in the parity tab: ID, walkthrough, Okta behavior, Entra behavior, class (**Gap** / **Different by design** / **Improvement**), compensating control, app impact, owner, accepted by, date. Known entries going in: regex and network IdP routing, auto account linking (improvement), TOTP/Authenticator for customers, sign-in page JavaScript, email template wording, refresh-token lifetime per rule, group rules, PIM, factor enrollments, password hashes.

### 5. Demo pilot readiness (use before the App A / App B demo)

- [ ] Tenant is **not** a free trial (CA, MFA and ID Protection need a linked subscription)
- [ ] Break-glass accounts exist and are excluded from every CA policy
- [ ] All CA policies tested in report-only, then switched on
- [ ] Diagnostic settings send logs to the workspace; one test event confirmed
- [ ] Synthetic personas loaded; no real customer data present
- [ ] App A and App B each linked to exactly one user flow; redirect URIs and claims confirmed by app teams
- [ ] Partner (test Okta) federation works by email domain
- [ ] Branding applied; custom domain only if DNS is done
- [ ] Exception log reviewed; nothing unexpected in claim diffs
- [ ] No secrets in shared folders, tickets or scripts; automation app uses a certificate

### 6. Sign-off

| Role | Signs off on |
| --- | --- |
| Implementer | Build complete, tests run, evidence stored |
| IAM manager | Parity results and accepted exceptions |
| App A and App B app owners | Their app's sign-in, claims and logout |
| Security / CISO delegate | CA, MFA, logging and Safeguards Rule evidence |
| Darren (licensing) | SMS, Front Door and Entra MAU cost assumptions |

## Open verification items and sources

### Verify in the dev tenant before relying on it

| # | Item | Tag | Walkthrough |
| --- | --- | --- | --- |
| V1 | Dynamic (rule-based) groups work in the external tenant | \[Speculative / High Risk\] | W10 |
| V2 | Risk-based Conditional Access works for customers (docs conflict) | \[Speculative / High Risk\] | W5 |
| V3 | Okta API that can check a username and password for just-in-time migration | \[Speculative / High Risk\] | W13 |
| V4 | Just-in-time migration support status (documented on beta Graph) | \[Likely / Moderate Risk\] | W13 |
| V5 | Custom CSS selectors stay stable across service updates | \[Likely / Moderate Risk\] | W11 |
| V6 | Custom-extension timeout and fail-safe behavior under load | \[Likely / Moderate Risk\] | W9 |
| V7 | Administrative units and custom roles in the external tenant | \[Speculative / Moderate Risk\] | W10 |
| V8 | Log delivery delay to the workspace (record the measured value) | \[Likely / Low Risk\] | W12 |

Corrections to carry back into the evaluation workbook and execution plan: AUTH-06 Entra = no TOTP/Authenticator for customers; ID Protection = partial (subset of detections); just-in-time password migration and custom email OTP provider exist (status to confirm per V4); passkeys need a custom URL domain and aren't offered to email-OTP or federated users; SMS self-service reset is in preview.

### Sources

Microsoft Learn and Microsoft blogs:

- [Supported features in workforce and external tenants](https://learn.microsoft.com/en-us/entra/external-id/customers/concept-supported-features-customers)
- [Groups and application roles support (external tenants)](https://learn.microsoft.com/en-us/entra/external-id/customers/reference-group-app-roles-support)
- [MFA for customers in external tenants](https://learn.microsoft.com/en-us/entra/external-id/customers/concept-multifactor-authentication-customers)
- [Define custom attributes for user flows](https://learn.microsoft.com/en-us/entra/external-id/customers/how-to-define-custom-attributes)
- [Create authenticationEventsFlow (Graph)](https://learn.microsoft.com/en-us/graph/api/identitycontainer-post-authenticationeventsflows)
- [Add an application to a user flow (Graph)](https://learn.microsoft.com/en-us/graph/api/authenticationconditionsapplications-post-includeapplications)
- [SAML/WS-Fed identity provider federation](https://learn.microsoft.com/en-us/entra/external-id/direct-federation)
- [OIDC identity providers for external tenants](https://learn.microsoft.com/en-us/entra/external-id/customers/how-to-custom-oidc-federation-customers)
- [Named locations (Graph)](https://learn.microsoft.com/en-us/graph/api/resources/namedlocation)
- [Conditional Access session controls](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-session)
- [ID Protection for customers](https://learn.microsoft.com/en-us/entra/external-id/customers/how-to-identity-protection-customers)
- [Self-service password reset policies](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sspr-policy)
- [Custom authentication extensions overview](https://learn.microsoft.com/en-us/entra/identity-platform/custom-extension-overview)
- [Custom email OTP provider (EmailOtpSend)](https://learn.microsoft.com/en-us/entra/identity-platform/custom-extension-email-otp-get-started)
- [Just-in-time password migration](https://learn.microsoft.com/en-us/entra/external-id/customers/how-to-migrate-passwords-just-in-time)
- [Optional claims (directory extensions, extn. format)](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims)
- [Configurable token lifetimes](https://learn.microsoft.com/en-us/entra/identity-platform/configurable-token-lifetimes)
- [Tokens and claims overview (ciamlogin.com endpoints)](https://learn.microsoft.com/en-us/entra/identity-platform/security-tokens)
- [Custom URL domains in external tenants](https://learn.microsoft.com/en-us/entra/external-id/customers/concept-custom-url-domain)
- [Enable custom URL domains (Azure Front Door)](https://learn.microsoft.com/en-us/entra/external-id/customers/how-to-custom-url-domain)
- [Custom URL domains GA announcement (issuer stays on default domain)](https://devblogs.microsoft.com/identity/custom-url-domains-ga/)

Okta developer docs:

- [Policy API](https://developer.okta.com/docs/api/openapi/okta-management/management/tag/Policy/)
- [Schema API](https://developer.okta.com/docs/api/openapi/okta-management/management/tag/Schema/)
- [System Log API](https://developer.okta.com/docs/api/openapi/okta-management/management/tag/SystemLog/)
- [Inline hooks](https://developer.okta.com/docs/concepts/inline-hooks/)

Regulatory:

- [FTC Safeguards Rule, 16 CFR 314.4](https://www.ecfr.gov/current/title-16/chapter-I/subchapter-C/part-314/section-314.4)
