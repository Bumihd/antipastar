# ADR-0001: Multi-tenancy, scoped roles and reporting levels

- Status: accepted
- Date: 2026-12-13
- Target release: 0.3.0

## Context

Antipastar is single-tenant today:

- All tables are global. `devices.device_hash`, domain rules and custom rules are unique across the whole installation.
- Each user has exactly one role (`itsec`, `infosec`, `admin`, `management`, `dataprivacy`, `viewer`) that applies to everything. Viewers are limited by `viewer_device_assignments`.
- All devices of a deployment share one API key.
- `SECRET_KEY` and `HMAC_SALT` are global. Device hashes and encrypted identities depend on them.

Antipastar has to work in three ways from one code base:

1. Standalone extension, no server.
2. Self-hosted server for one organisation.
3. Hosted service run by the maintainer for many organisations, on Hetzner, Azure or AWS.

Decisions already taken:

- A device can be in several groups at the same time (for example a location and a department).
- Service providers can manage several customer organisations.
- The operator of the hosted service never has access to customer data. There is no support access, temporary or otherwise. Support happens by call or screen share on the customer's side.
- The amount of data sent is set by a reporting level. The organisation sets the maximum, a device policy can only lower it.

## Self-hosted is a first-class deployment

The hosted service must never make self-hosting worse. Rules for this and every later change:

- Every feature works self-hosted. The only parts that exist only in the hosted service are signup and billing.
- Delegations and multiple organisations are also available self-hosted with `MULTI_TENANT=true`, for example for a service provider that runs its own instance for its customers.
- A self-hosted installation with one organisation needs no extra configuration after the upgrade. No new required environment variables, no cloud services, no Redis.
- The local key provider is the default and fully supported. Vault and cloud KMS are optional.
- No connection to the maintainer's servers: no telemetry, no licence check, no update check that sends data.
- Native install and container install are tested in CI for every release, including the upgrade from the previous release with data.
- Documentation covers self-hosted first; hosted-only notes are marked as such.

## Goals

- Strict isolation between organisations, enforced twice: in the application and in PostgreSQL.
- Fine-grained access inside an organisation (by location, department, single device).
- Self-hosted stays simple: one organisation, no extra setup, same features.
- No cloud lock-in.
- Upgrade from 0.2 without data loss.

## Non-goals

- Billing, payment, signup anti-abuse (separate ADR).
- Several regions in one deployment. One deployment is one region.
- Custom domains per organisation.

## Decisions

### 1. Hierarchy

```
platform
└── organization            (tenant)
    └── group               (n:m with devices)
        └── device
```

- `organizations`: `id`, `name`, `slug`, `kind` (`customer` | `provider`), `status` (`active` | `suspended` | `deleting`), `reporting_level`, `created_at`.
- `groups`: `id`, `org_id`, `name`, `kind` (free label such as `location`, `department`), unique `(org_id, name)`.
- `device_groups`: `(org_id, device_id, group_id, source)`. `source` is `policy`, `enrollment`, `directory` or `manual`. Memberships from `policy` and `directory` are replaced on every sync; `enrollment` and `manual` ones are kept until removed.

Ways a device gets into a group:

| Source | How | Needs identity on the server |
|---|---|---|
| policy | The managed policy contains `groups: ["Stuhr", "HR"]`. Admins assign different policy values to Entra ID or AD groups in Intune, Google Admin or GPO. Group structure comes from the directory, the server never sees who uses the device. Default. | no |
| enrollment | The enrollment token carries a fixed list of groups. Every device enrolled with it joins them. | no |
| directory | The server syncs group membership from Entra ID (Microsoft Graph) or LDAP/AD using the device's identity. Only available when the effective reporting level is `identity`. | yes |
| manual | An admin, itsec or infosec assigns devices in the dashboard (inside their own scope). | no |

Groups named in a policy or enrollment token that do not exist are created automatically with `kind = 'auto'`, unless the organisation disables this.

Self-hosted: setup creates exactly one organisation. The organisation switcher and platform features are hidden unless `MULTI_TENANT=true`.

### 2. Accounts and memberships

- `users` stay global: one account, one password or SSO identity, one TOTP secret.
- Access comes only from role assignments (section 3). A user without assignments sees nothing.
- SSO (Entra ID, LDAP) is configured per organisation in the database, no longer in `.env`. Signing in through organisation A's identity provider only ever grants assignments in organisation A.
- A session or API token is bound to one organisation. Switching organisation issues a new token. This keeps every request in exactly one tenant context.

### 3. Roles with scope

`role_assignments`: `id`, `user_id`, `org_id`, `role`, `scope_type` (`org` | `group` | `device`), `scope_id` (null for `org`), `granted_by`, `granted_at`, `expires_at` (optional).

| Role | Allowed scopes | Notes |
|---|---|---|
| admin | org | users, settings, groups, enrollment |
| dataprivacy | org | anonymous data, compliance reports, audit log |
| itsec, infosec | org, group | events, reports; identity cleartext only inside their scope, every lookup audited |
| management | org, group | reports only |
| viewer | group, device | only devices in scope, never identity |

- Effective permissions are the union of all assignments of the user in the current organisation.
- An organisation can have any number of admins. The last admin of an organisation cannot be removed, demoted or deactivated. The dashboard warns while an organisation has only one admin.
- Whoever may grant a scoped role may also revoke it. itsec and infosec may manage viewer assignments inside their own scope.
- `viewer_device_assignments` is migrated to `role_assignments` with `scope_type = 'device'`.

### 4. Service providers

- A provider is an organisation with `kind = 'provider'`.
- `delegations`: `id`, `customer_org_id`, `provider_org_id`, `max_role`, `scope_type`, `scope_id`, `allow_overview`, `created_by`, `created_at`, `revoked_at`.
- The customer's admin creates the delegation (the customer decides, never the provider). The provider's admin then assigns its own users inside the delegated limits. Revoking the delegation removes all provider access at once.
- Provider users get assignments in the customer org with a reference to the delegation. These are shown separately in the customer's user list and audit log.
- TOTP is mandatory for any account that holds an assignment through a delegation.
- Cross-customer overview: a provider sees one organisation at a time by default. If the customer's admin sets `allow_overview` on the delegation, the provider's overview page includes that customer with counts only (devices, events per day, top rules). No events, hosts or devices are shown there. Each customer decides for itself.

### 5. Platform roles

- `platform_admin` (create, suspend, delete organisations), `platform_billing` (plan, device counts), `platform_support` (organisation metadata, health).
- Platform roles see: organisation name, status, number of enrolled devices, last activity, version. Nothing else.
- No impersonation, no support access feature, no read access to events, devices, identities, rules or audit entries of an organisation.
- Enforcement: platform endpoints live in their own router and use a separate database role without privileges on tenant tables. Platform accounts cannot hold tenant roles.
- Platform actions that affect an organisation (suspend, delete) also appear in that organisation's audit log.

### 6. Isolation in the database

- Every tenant table gets `org_id uuid NOT NULL`. Foreign keys between tenant tables include `org_id` (composite keys), so a row can never point into another organisation.
- Unique constraints become per organisation: `(org_id, device_hash)`, `(org_id, pattern)` for domain rules, `(org_id, rule_id)` for custom rules.
- PostgreSQL row-level security on every tenant table, `FORCE ROW LEVEL SECURITY`:
  `USING (org_id = current_setting('app.org_id')::uuid)`.
- The application connects as a role that does not own the tables and cannot bypass RLS. Migrations run as the owner role. (Amended, see A1.)
- Each request runs in one transaction with `SET LOCAL app.org_id = …` taken from the token. Without it every query returns nothing.
- Group and device scopes are enforced in the application through one central helper that every query on events, devices and reports goes through. Tests cover every role with every scope type.
- Background jobs (retention, SIEM outbox, aggregation) loop over organisations and set `app.org_id` per organisation.

### 7. Device enrollment

Replaces the shared API key for extensions.

- `enrollment_tokens`: `id`, `org_id`, `token_hash`, `groups` (optional), `expires_at`, `max_uses` (default 1,000, adjustable by the admin), `uses`, `created_by`, `revoked_at`.
- `device_tokens`: `id`, `org_id`, `device_id`, `token_hash`, `created_at`, `last_used`, `revoked_at`.
- `POST /api/v1/enroll` with the enrollment token returns a random 256-bit device token. Only its hash is stored. The device token authenticates ingest and `/config`.
- Rate limits and revocation are per device.
- Sources of the enrollment token: managed policy (`enrollment_token`), dashboard build (`config.js`), or a pairing code entered by the user: `pg1.` + base64url of `{server_url, token}`.
- Existing API keys stay valid as legacy deployment keys bound to the default organisation. They are deprecated with 0.3 and removed in 1.0.

### 8. Reporting levels

| Level | Sent | Stored |
|---|---|---|
| off | nothing | nothing |
| aggregate | hourly counts: day, host, rule, action, count | `event_aggregates`, no device reference |
| device | one event per incident, pseudonymous device | events with device |
| identity | as device, plus identity | events with device and encrypted identity |

- The organisation setting is the maximum. A group can lower it for its devices. A device policy (`reporting_level`) can lower it further. Effective level = the lowest of the three.
- `/config` tells the extension the effective maximum. The extension never sends more. The server drops every field above the effective level before storing (second check).
- `aggregate`: the device token is used only to authenticate and rate-limit the request. The server stores no link between the counts and the device. Device counts for billing come from `device_tokens.last_used`.
- Lowering the level does not delete existing data; it expires through retention.
- Retention is set per organisation (events, aggregates, audit log separately). The deployment can set an upper limit. Raising it does not backfill.
- Default for new organisations: `aggregate`. Default for an upgraded self-hosted installation: `device`, or `identity` if identities were stored before (no silent change of behaviour).

### 9. Keys

- Each organisation has its own data key, used for the device HMAC and identity encryption.
- Data keys are stored encrypted with a key-encryption key behind a `KeyProvider` interface: `local` (key from `.env`, self-hosted default; amended, see A2), `vault` (Transit), `azure-keyvault`, `aws-kms`.
- Deleting an organisation destroys its data key. Identities and device hashes in backups become unreadable.
- Rotation: new key version per organisation, re-encryption in the background, old version kept until finished.

### 10. Organisation lifecycle

- Create: setup wizard (self-hosted) or signup/platform admin (hosted).
- Suspend: ingest answers `403`, dashboard read-only.
- Export: the organisation admin can export all data of the organisation as JSON.
- Delete: 30 days in `deleting`, then data key destroyed and rows removed.

### 11. Operation and cloud neutrality

- Only containers and PostgreSQL are required. Redis is optional for rate limits and queues; without it PostgreSQL is used as today.
- All configuration through environment variables.
- Same images for Hetzner, Azure and AWS. The `KeyProvider` is the only cloud-specific part.
- Hosted default region: EU.

### 12. Migration from 0.2

1. Create a default organisation and set `org_id` on all existing rows.
2. Convert each user's role into an `org`-scoped assignment. Convert viewer device assignments into `device`-scoped viewer assignments.
3. Move `HMAC_SALT` and the identity key into the default organisation's data key, wrapped by the local key provider. Existing device hashes and identities stay valid.
4. Bind existing API keys and reporting tokens to the default organisation.
5. Enable RLS last, after all rows have `org_id`.

A migration test with a 0.2 database is mandatory before release.

## Phases

| Release | Scope |
|---|---|
| 0.3 | Organisations, groups and group memberships (policy, enrollment, manual), scoped role assignments, row-level security, device enrollment with per-device tokens, per-organisation keys (local provider), retention per organisation, migration from 0.2. The data model already contains `organizations.kind` and the `delegations` table. |
| 0.4 | Delegations and provider overview in the dashboard, pairing code in the extension, reporting levels including aggregate mode, directory sync (Entra ID, LDAP), Vault/Azure Key Vault/AWS KMS key providers. |
| 1.0 | Legacy API keys removed, hardening, documentation. |

Each phase ships complete for self-hosted before anything hosted-only is built on it.

## Alternatives considered

- **Schema per tenant / database per tenant**: stronger isolation, but migrations and connection handling grow with every customer, and small organisations are the target group. Shared tables with RLS give enough isolation at a fraction of the cost. A single large customer can still get its own deployment.
- **Application-only filtering**: one missing `WHERE` leaks data. RLS is the second line.
- **Support access with customer approval**: rejected. The operator never sees customer data.

## Consequences

- Every query and every background job needs an organisation context. Code without it returns nothing, which makes mistakes visible early.
- Tests grow: every endpoint × every role × every scope type, plus cross-tenant tests that must always return nothing.
- The extension needs enrollment, pairing and reporting levels before the hosted service can start.
- Self-hosted users see no change unless they use groups or delegations.

## Resolved questions

1. Group membership: policy (per Entra ID / AD group via MDM), enrollment token, directory sync (only with reporting level `identity`) and manual assignment. See section 1.
2. Retention: per organisation.
3. Provider overview: decided by each customer per delegation (`allow_overview`), counts only.
4. Enrollment tokens: default limit of 1,000 devices, adjustable.

## Open questions

None at the moment.

## Amendments

### A1 (2026-12-14): separate database login for the application

- The application logs in as its own role `pastegate_app`: not the owner of any table, not a superuser, `NOBYPASSRLS`, no `CREATEROLE`, no `CREATEDB`. `DATABASE_URL` points to this role.
- Migrations log in as the owner role through `MIGRATION_DATABASE_URL`. The application never uses this connection while serving requests.
- No `SET ROLE` model: the application has no way back to the owner role, so an SQL injection cannot switch to a role that bypasses RLS.
- In the container the application never runs as the PostgreSQL superuser.
- `install.sh` creates the role on a new install and on `--update`, generates its password and writes both URLs into `.env` itself (like `INTEGRATIONS_KEY` in 0.2). An admin who uses `install.sh` sets nothing. Installations set up by hand need the role and the two URLs; the upgrade notes describe this.

### A2 (2026-12-14): key-encryption key of the local provider

- The `local` key provider reads the key-encryption key from `DATA_KEK` in `.env`. There is no key file.
- `install.sh` generates `DATA_KEK` on a new install and on `--update` when it is missing.
- `DATA_KEK` is never derived from `HMAC_SALT` or any other secret. If it is missing, the application does not start and says why.
- `.env` must be backed up together with the database: without `DATA_KEK` the data keys of all organisations cannot be opened.

Note on "Self-hosted is a first-class deployment": A1 and A2 add variables to `.env`. They are written by `install.sh`, so an installation managed with `install.sh` still needs no extra configuration. Only installations set up by hand must add them.
