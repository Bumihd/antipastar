# ADR-0002: Authentication in the hosted service

- Status: proposed
- Date: 2026-12-19
- Target release: 0.4.0
- Related: ADR-0001 (multi-tenancy)

## Context

The hosted service has one public login page for all organisations. Tenant data is only reachable after authentication and is isolated by row-level security (ADR-0001). The risk on the login page itself is password guessing, credential stuffing and finding out which accounts exist.

Many target organisations are small and have no identity provider, so password login cannot simply be removed.

## Guiding principle: any admin can set it up

Every feature in this ADR must be usable by an IT admin of a small company without reading documentation first. Concretely:

- **Safe defaults, no required choices.** A new organisation is secure without changing any setting. Advanced options are hidden under "Advanced".
- **Guided setup.** Each feature is set up by a wizard with numbered steps, in the dashboard language, that checks each step before going on ("DNS record found", "Login test passed").
- **Copy instead of typing.** Every value an admin has to enter elsewhere (DNS record, redirect URL, SCIM URL and token, browser policy) has a copy button or a download.
- **Errors say what to do.** No raw error codes. Every error message names the cause and the next step.
- **Setup checklist.** The dashboard start page shows what is still missing (domain not verified, no second admin, SSO not tested, no devices yet) with a link to fix each item. It disappears when everything is done.
- **Usability test before release.** Someone who has not worked on Antipastar sets up an organisation with SSO, group mapping and one device by following only the dashboard. Every point where they get stuck is fixed before the release.

## Decisions

### 1. Identifier-first login

1. The user enters an e-mail address.
2. If the domain belongs to an organisation with SSO configured and verified, the user is sent to that organisation's identity provider.
3. Otherwise the password step is shown. It is shown for every address, including addresses without an account.
4. A failed login gives the same message and takes the same time whether the address exists, the password is wrong or the account is locked.

Step 2 reveals that a domain uses Antipastar with SSO. This is accepted; it does not reveal individual accounts.

### 2. Domain verification

An organisation can claim any number of domains (for example `example-group.com` and `example-subsidiary.com` for one group of companies). Each domain is claimed only after proving ownership with a DNS TXT record. Without verification, the domain does not redirect and does not provision accounts. A domain belongs to one organisation only; subdomains must be claimed separately.

A service provider's own domain belongs to the provider organisation. It never grants access to customer organisations; that only happens through delegations (ADR-0001).

### 3. Any OpenID Connect provider

SSO works with every standards-compliant OpenID Connect provider, not with a fixed list.

- Configuration by issuer URL; endpoints and keys come from `/.well-known/openid-configuration`. Client ID and secret per organisation, secret encrypted with the organisation key.
- Authorization code flow with PKCE, `state` and `nonce` checked, ID token signature, issuer, audience and expiry validated.
- Presets fill in the issuer and hints for common providers: Microsoft Entra ID, Google Workspace, Okta, Keycloak, Authentik, Zitadel, JumpCloud. A preset only pre-fills fields; the same generic code path is used.
- Claims: `email` is required. An e-mail from the provider is accepted only if `email_verified` is true (where the provider sends it) and the domain is one of the organisation's verified domains. Otherwise the login is refused. This prevents taking over accounts with an address the provider did not verify.
- The stable user key is `issuer` + `sub`, not the e-mail address, so a renamed address keeps the same account.
- Optional group claim mapping to Antipastar groups and roles, configured per organisation.
- A test button runs the full flow against the provider and shows the received claims to the organisation admin before SSO is switched on.
- SAML 2.0 (for example ADFS) is not part of 0.4. It is added later if customers need it.
- Existing Entra ID and LDAP support stays. The Entra ID integration becomes a preset of the generic OIDC code.

**Customer-owned app registration (default, hosted and self-hosted).** The operator of the hosted service has no Microsoft or Google tenant of its own. Each organisation registers Antipastar in its own identity provider as a single-tenant application:

- The wizard shows every value with a copy button: application name, redirect URL, required permissions (`openid`, `profile`, `email`, group claim).
- For Entra ID it offers a ready-made command for Azure Cloud Shell that creates the registration in one step and prints client ID, tenant ID and secret. A Google Workspace guide does the same for an OAuth client.
- The admin pastes client ID and secret, clicks "Test login" and sees the received claims before SSO is switched on.
- The application belongs to the customer, who controls secret, permissions, user assignment and conditional access. Because it is single-tenant, sign-ins from other tenants are impossible by construction; Antipastar still checks issuer and `tid` against the configured tenant.
- Client secrets expire (Entra ID: at most 24 months). Antipastar stores the expiry date, warns organisation admins 30, 14 and 3 days before by e-mail and in the dashboard checklist, and accepts a second secret during the change so the switch causes no downtime. Certificate credentials are supported as an alternative.

Hosted and self-hosted use exactly the same flow.

**Later option: one-click connect.** If the hosted service ever has its own Microsoft and Google tenants, a "Connect Microsoft" button with a multi-tenant application can be added. It is not part of 0.4. If added, each organisation must be bound to its tenant ID (`tid`) and every login checked against it, since a multi-tenant application accepts sign-ins from any tenant.

### 4. Automatic provisioning

The goal is that an organisation configures SSO once and then never creates, changes or removes accounts by hand.

**Just-in-time accounts.** The first SSO login of a person with an address in a verified domain creates the account in that organisation. The organisation chooses what a new account gets: no access (an admin assigns roles later), or the roles from the group mapping below. Default: no access.

**Role mapping from identity provider groups.** The organisation maps groups from the identity provider (Entra ID groups, Okta groups, Keycloak roles …) to Antipastar roles with a scope:

| Identity provider group | Antipastar role | Scope |
|---|---|---|
| `PG-Admins` | admin | organisation |
| `PG-ITSec` | itsec | organisation |
| `PG-ITSec-Hamburg` | itsec | group "Hamburg" |
| `PG-Management` | management | organisation |

- Mapped assignments are managed by the identity provider: they are re-evaluated on every login and on every provisioning update, and removed when the person leaves the group. They are marked "managed by SSO" and cannot be changed in the dashboard.
- Assignments made by hand stay as they are and are shown separately.
- A mapping can never grant a platform role or access to another organisation.
- Every change caused by a mapping is written to the audit log.
- Entra ID: the mapping uses the groups assigned to the application, so the group claim stays small. If a token reports too many groups, the groups are read through Microsoft Graph with the organisation's app permission.

**Removal (SCIM 2.0).** Antipastar offers a SCIM 2.0 endpoint per organisation (token-authenticated, organisation-bound). Entra ID, Okta, JumpCloud and others use it to create, update and deactivate accounts and group memberships. When a person is disabled or removed in the identity provider, their Antipastar account is deactivated at once and all sessions and personal tokens are revoked.

Without SCIM, SSO sessions have a maximum lifetime (default 8 hours) after which the identity provider is asked again, so a removed person loses access at the latest then.

**Devices.** Device groups come from the browser policy, assigned per Entra ID / AD group in Intune, Google Admin or GPO (ADR-0001, section 1). The dashboard generates these policies per group, ready to import. No identity is needed on the server for this.

### 5. Second factor is mandatory in the hosted service

- Every account without SSO has a passkey or TOTP. Accounts are created with the second factor in the same flow; there is no account without one.
- A passkey can replace password plus TOTP.
- Recovery codes are issued when the second factor is set up. Recovery by support is not possible (the operator has no access to tenant data, ADR-0001).
- For SSO logins the identity provider is responsible for MFA. The organisation admin is shown a warning if the provider does not report MFA (`amr` claim), where available.

Self-hosted: the existing settings stay. TOTP enforcement remains a per-role setting chosen by the admin.

### 6. SSO only

An organisation can enforce "SSO only". Password, TOTP and passkey login are then disabled for all its accounts, except designated break-glass accounts (at most two, with passkey required, every use audited and the organisation admins notified).

### 7. Protection of the password step

- Rate limits per source IP and per account, with increasing delays after failed attempts. A locked account does not reveal that it is locked.
- Challenge (captcha) only after repeated failures from the same source.
- New and changed passwords are checked against known breached passwords using k-anonymity (only a hash prefix leaves the server).
- Failed logins are written to `security_log`. Organisation admins get a notification for unusual patterns on their accounts (many failures, new country).

### 8. Optional network restriction

An organisation can restrict dashboard login to IP ranges. Extension ingest is not affected.

### 9. Platform administration

Platform roles (ADR-0001) do not log in on the public host. The platform admin interface runs on a separate host reachable only through VPN or zero-trust access, with passkey required.

### 10. Sessions

- Session tokens are bound to one organisation (ADR-0001).
- Short lifetime with refresh; a password change, second factor change or SSO-only switch revokes all sessions of the account.
- Organisation admins can see and end active sessions of their organisation.

## Phases

| Release | Scope |
|---|---|
| 0.4 | Identifier-first login, multiple verified domains, generic OIDC with presets, just-in-time accounts, role mapping from groups, session maximum lifetime, policy generator per group |
| 0.5 | SCIM 2.0 provisioning and deprovisioning |

Both work self-hosted as well.

## Consequences

- Signup, invitations and password reset need transactional e-mail.
- The login responses must be tested for equal content and timing across "no account", "wrong password" and "locked".
- WebAuthn support is needed in backend and dashboard.

## Open questions

1. Captcha provider: self-hosted proof-of-work or a third-party service (privacy impact)?
