# Changelog

Antipastar was called Pastegate up to version 0.2.0-alpha.1. Entries of released
versions keep the name they were published with.

## [Unreleased]

## [0.3.0-alpha.1] - 2026-12-19

### Highlights

- **New name:** Pastegate is now called Antipastar. `install.sh --update` moves an
  existing installation to the new paths and names; the former names keep working
  until 0.4. Read [docs/upgrade-antipastar.md](docs/upgrade-antipastar.md) first.
- **Groundwork for several organisations:** every installation now has an organisation
  (the default organisation). Data of each organisation is separated in the database by
  row-level security, and the app logs in with its own database role that cannot bypass
  it. A single-organisation installation works as before and needs no new setting.
- **Keys per organisation:** device hashes and stored identities use a data key of the
  organisation, protected by the new `DATA_KEK`. Existing hashes and identities stay
  valid.
- **Roles with a scope:** a role applies to the whole organisation, a group or single
  devices. Each organisation keeps at least one admin.
- **Safer updates:** `install.sh --update` dumps the database before it changes anything
  and prints the command to go back.

### Upgrade notes (read first)

1. Read [docs/upgrade-antipastar.md](docs/upgrade-antipastar.md) (rename, new paths,
   rollback).
2. In the folder of the new version: `sudo bash install.sh --update`. Before any change
   it checks the free space and dumps the database to
   `/var/backups/antipastar-update` (root only, the newest 3 dumps are kept). It then:
   - creates the database role `pastegate_app` for the app and writes its login to
     `DATABASE_URL` in `backend/.env`. The owner login moves to the root-only file
     `/etc/antipastar/migration.env` and is used only for migrations;
   - adds `DATA_KEK` (64 hex characters) to `backend/.env` if it is missing;
   - runs the migrations `0013` to `0018` with `python -m app.cli migrate`, also on
     native installations. Container installations run them in a separate step before
     the app container starts; the app is down while the image is built.

   At the end it prints where the dump is and how to restore it. To go back to 0.2,
   follow these commands and the rollback section of `docs/upgrade-antipastar.md`.
3. **Back up `backend/.env` again after the update** and keep it with the database
   backups. Without `DATA_KEK` device hashes and stored identities cannot be used, and
   the app does not start.
4. **Everyone is signed out once.** Dashboard sessions are now bound to an
   organisation, and older sessions are refused. API keys of extensions and personal
   reporting tokens keep working; they belong to the default organisation.
5. The update runs `REVOKE CONNECT ON DATABASE pastegate FROM PUBLIC`. Other database
   roles that read this database (monitoring, BI) need
   `GRANT CONNECT ON DATABASE pastegate TO <role>`.
6. **Viewers without assigned devices** now see an empty state instead of statistics of
   the whole installation. Give users who need these statistics the role `management`.
7. **SIEM field names changed** to the new name (`antipastar.*`, `event.module`
   `antipastar`, Sentinel table `AntipastarEvents_CL`, syslog APP-NAME `antipastar`,
   details under Changed). Update Wazuh decoders and rules and the Sentinel table and
   queries with the files in [docs/siem/](docs/siem/README.md), right before or after
   the update.
8. **Former names stop working in 0.4:** API keys starting with `pg_` and personal
   tokens starting with `pgr_` are accepted until 0.4. Create new keys and tokens (they
   start with `ap_` and `apr_`) and replace the old ones before you update to 0.4. The
   same applies to the other former names listed under Changed.
9. Installations made by hand (without `install.sh`), before starting 0.3:
   - create a login role for the app (`LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB
     NOCREATEROLE`), set `DATABASE_URL` to it and `MIGRATION_DATABASE_URL` to the owner
     of the tables. The owner must not be a superuser and must not have `BYPASSRLS`;
   - on PostgreSQL 14 or older: `GRANT CREATE ON SCHEMA public TO <owner>` and
     `REVOKE CREATE ON SCHEMA public FROM PUBLIC`;
   - set `DATA_KEK` (`openssl rand -hex 32`);
   - run `python -m app.cli migrate`, then `python -m app.cli check-db` (exit code 0
     when the login, the schema and row-level security are right).

### Added

- Organisations. Every installation has the default organisation; existing data,
  users and keys belong to it. With `MULTI_TENANT=true` an installation can hold more
  than one organisation: users of several organisations choose one after the login and
  can switch in the top bar. The setup wizard asks for the name of the organisation.
- Row-level security on every table with organisation data. The app logs in as
  `pastegate_app` (not the owner, no superuser, no `BYPASSRLS`) and refuses to start
  with a login that owns tables or could bypass the separation (with `DEBUG=true` it
  only warns). Without an organisation context a query returns nothing.
- `python -m app.cli check-db`: shows the database login, the schema revision and the
  state of row-level security; exit code 0 when everything is right.
- Data key per organisation, wrapped with `DATA_KEK`. The default organisation keeps the
  keys of 0.2, so device hashes and identities stay the same; new organisations get
  random keys. `python -m app.cli rotate-org-key <organisation>` re-encrypts the stored
  identities with a new key version and can be resumed. Retired key versions are deleted
  `ORG_KEY_RETIRED_DAYS` days after the rotation (default 7, at least 1), never while an
  identity still uses them; each deletion is in the audit log (`org_key_deleted`).
- Role assignments with a scope: the whole organisation, a group or single devices,
  optionally with an expiry date (API `/api/v1/admin/role-assignments`). Roles scoped to
  a group cannot open the audit log, rules and SIEM integrations; these need a role for
  the whole organisation. itsec and infosec scoped to a group see the usernames of all
  viewers of the organisation (needed to assign devices), never their e-mail addresses.
- Each organisation keeps at least one admin: the last admin cannot be removed,
  demoted or deactivated. An admin who is the only one sees a notice in the dashboard.
- SSO settings (LDAP, Azure AD) per organisation. The values in `.env` stay as fallback
  for the default organisation. Signing in through the identity provider of one
  organisation grants only roles in that organisation.
- Database dump before every `install.sh --update` (see Upgrade notes).
- The options page of the extension has an "About" section (version, licence, source
  code, author). The dashboard footer shows version, licence and author.

### Changed

- **Renamed from Pastegate to Antipastar** (pronounced an-tee-PAS-tar), because
  "PasteGate" is the name of another product in the same field. Repository:
  https://github.com/Bumihd/antipastar. Read
  [docs/upgrade-antipastar.md](docs/upgrade-antipastar.md) before updating.
  - New paths: `/opt/antipastar`, `/etc/antipastar`, `/var/lib/antipastar`,
    `/var/log/antipastar`, `/var/backups/antipastar` (nightly dumps
    `antipastar_*.sql.gz`) and `/var/backups/antipastar-update`. Service
    `antipastar.service`, service user and group `antipastar`, cron
    `/etc/cron.d/antipastar-backup`, logrotate `/etc/logrotate.d/antipastar`.
    New installations name the nginx files `antipastar`.
  - `install.sh --update` on an installation of the old name moves it after the
    database backup: every directory gets the new name and a symlink stays at the old
    path. Natively it also renames the service user and group (same uid and gid) and
    replaces the systemd unit, backup cron, backup script and logrotate file; the new
    unit answers to `pastegate.service` as well, and copies of the old files are kept in
    `/etc/antipastar/legacy`. nginx is not touched. Container installations keep the
    compose project `pastegate` (containers and database volume). If the move fails, it
    is undone automatically.
  - Unchanged: the database name and roles (`pastegate`, `pastegate_app`,
    `pastegate_owner`), the browser policy keys and the extension ID.
  - SIEM: the field names follow the new name: `antipastar.*` instead of
    `pastegate.*`, `event.module` `antipastar`, `event.dataset` `antipastar.paste`,
    observer `Antipastar`, Sentinel stream `Custom-AntipastarEvents` and table
    `AntipastarEvents_CL` (column `AntipastarVersion`), syslog APP-NAME `antipastar`.
    Queued events and stored default values are renamed by the update. Update Wazuh
    decoders and rules and the Sentinel table and queries with the files in
    `docs/siem/`; [docs/siem/sentinel.md](docs/siem/sentinel.md) explains how to keep
    the existing data collection rule.
  - Extension settings and history move to the new storage keys by themselves; a
    `config.js` built with the old name still works.
  - New API keys start with `ap_`, new personal reporting tokens with `apr_`. Existing
    `pg_` and `pgr_` keys keep working.
  - SSO groups are named `antipastar-<role>`; `pastegate-<role>` still grants the role.
  - The TOTP issuer is "Antipastar". Existing authenticator entries keep working, only
    their label differs.
  - The logger name in the JSON server log is `antipastar` (was `pastegate`). Adjust
    log filters that match on it.
  - The former names (symlinks at the old paths, `pastegate.service` alias, `pg_`/`pgr_`
    tokens, `pastegate-<role>` groups, old extension storage keys and
    `PASTEGATE_CONFIG`) are accepted until 0.4 and removed there. Update to 0.3 before 0.4.
  - What to do: update monitoring and scripts to `antipastar.service` and the new
    paths, and SIEM rules and queries to the new field names.
- Permissions come from the role assignments in the current organisation. The single
  role per user from 0.2 is converted once by the update; viewers keep exactly their
  assigned devices.
- Dashboard sessions and personal tokens belong to one organisation. Switching the
  organisation ends the previous session.
- The app no longer logs in to the database as the owner of the tables (see Upgrade
  notes). The container image no longer migrates when it starts; `install.sh` runs the
  migration as the owner before the app starts.

### Security

- **Failed logins showed whether a username exists.** For an unknown or inactive
  account the server skipped the password check and answered faster. It now checks
  against a dummy hash of the same cost.
- Data of one organisation cannot be read or changed from another, enforced twice: in
  the app and by row-level security in the database. Requests with the IDs of another
  organisation get the same answer as for an unknown ID.
- The database owner login is no longer in `backend/.env`, which the service user can
  read. It is in `/etc/antipastar/migration.env` (root only, mode 600) and reaches the
  migration on stdin, never through the environment. The password of the app role is
  kept out of the PostgreSQL server log when `install.sh` sets it.
- LDAP and Azure AD secrets from `.env` apply only to the server named in `.env`.
  Changing the host, port, bind DN, tenant or client ID in the dashboard clears a
  stored secret, so a changed endpoint never receives the old secret.
- An SSO session cannot change the password or the second factor of the account.
- The Azure client ID must be a GUID, and stored values are encoded in the Azure
  sign-in URLs.
- The check for private keys in SIEM certificate fields runs in linear time on large
  input.

### Known limitations

- Further organisations (`MULTI_TENANT=true`) cannot be created or suspended with a
  command yet; this comes in a later 0.3 release together with retention per
  organisation.
- The dashboard has no pages yet for organisation settings, groups and role
  assignments with a scope; role assignments are only available through the API.
- Groups and device enrollment tokens exist in the database only: devices cannot be
  added to groups and cannot enroll with a token yet. Extensions use the API key as
  before.
- itsec and infosec can point SIEM integrations, and admins the LDAP and Azure AD
  settings, at any host, including internal addresses. An allowlist of target hosts
  is planned.

## [0.2.0-alpha.1] - 2026-12-13

### Highlights

- **Standalone mode:** the extension works without a server. Users get a settings page,
  a local history of the last 50 warnings and an onboarding page; nothing leaves the
  browser. Rules of an organisation always take priority over local settings.
- **SIEM integration:** the server forwards events to Wazuh and other syslog receivers,
  to Microsoft Sentinel or to a local file. Delivery runs in the background and never
  blocks event ingest.
- **Security fixes:** websites can no longer read the API key from the extension, the
  warning dialog can no longer be clicked by the page, and pastes in iframes, web
  components and dropped text are checked. Each API key can register only a limited
  number of new devices per hour.
- **Identity only when the organisation turns it on:** the extension no longer sends the
  browser profile e-mail by default. The organisation enables it in the browser policy
  or in the extension build.
- **Tested installation, no Node.js on servers:** release packages contain the built
  dashboard. CI installs and upgrades from 0.1.1-alpha.1 on Ubuntu 22.04 and 24.04,
  natively and with Docker and Podman.
- **Dependency upgrade:** all backend, dashboard and test dependencies are on current
  versions, with Python 3.13 and Node.js 26 in CI and no known vulnerabilities.

### Upgrade (read first)

1. Make a backup of the database and of `/opt/pastegate/backend/.env` (see 0.1.1-alpha.1).
2. In the folder of the new version: `sudo bash install.sh --update`.
   Migrations `0011_event_client_id` and `0012_siem` run automatically.
   If `backend/.env` has no `INTEGRATIONS_KEY` (or an empty one), `--update` adds a new
   random key (64 hex characters) to it; an existing key is kept. New installations get
   the key from `install.sh` as well. On a native installation `--update` also rewrites
   the systemd unit (adds `LogsDirectory=pastegate`, that is `/var/log/pastegate`) and
   installs `/etc/logrotate.d/pastegate`.
3. Build and roll out the extension again (dashboard page "Build Extension", or your MDM).
   Older extensions keep working; their events are stored as before, without
   duplicate protection.
4. **The extension no longer sends the browser profile email by default.** If you
   want to see names for devices, tick "Send the browser profile e-mail" when you build
   the extension, or set `report_identity: true` (profile email) or `user_identity`
   (fixed value) in the browser policy. The policy wins over the build.
   With the policy on a store install, the `identity` permission is optional: the
   extension popup asks the user to allow it. Extensions updated from 0.1.x keep the
   permission they were granted, so they need no new confirmation.
5. **Back up `backend/.env` again after the update**, because it now contains
   `INTEGRATIONS_KEY`, and keep it with your database backups. Database dumps do not
   contain it. Without the key the stored secrets of SIEM integrations
   cannot be decrypted and have to be entered again.
6. Optional settings in `backend/.env` for SIEM delivery (restart the service after a
   change). The defaults fit most installations:
   - `INTEGRATIONS_KEY_PREVIOUS`: the old key during a key rotation, see below.
   - `SIEM_WORKER_ENABLED` (default `true`): with `false` documents are queued but not
     delivered.
   - `SIEM_MAX_RETRY_HOURS` (default `24`): a document that still fails after this time
     is given up.
   - `SIEM_DELIVERED_RETENTION_HOURS` (default `24`) and `SIEM_DEAD_RETENTION_DAYS`
     (default `7`): how long delivered and given-up rows stay in the queue table.
   - `SIEM_MAX_BACKLOG` (default `500000`): bound on waiting documents per
     integration; the cleanup every 6 hours drops the oldest above it.
   - `SIEM_FILE_DIR` (default `/var/log/pastegate`): directory of the file destination.

   Details: [docs/siem/README.md](docs/siem/README.md).
7. A database downgrade below `0012_siem` is refused once the audit log contains an
   entry without a user (for example `siem_key_rotated`).

### Requirements

- Python 3.13 in CI and in the container image. The direct (native) installation uses
  the system Python if it is 3.11 or newer. On older systems (Ubuntu 22.04 ships 3.10)
  `install.sh` installs Python 3.13.18 with uv into `/opt/pastegate/python`; `--update`
  rebuilds the Python environment with it. uv is downloaded in a pinned version from
  its GitHub release and checked against SHA-256 values in `install.sh`; uv checks the
  Python download. A system `python3.11`, `python3.12` or `python3.13` is used without
  any download (offline installation).
- Release packages contain the built dashboard: servers need no Node.js any more, and
  `--update` with a release package does not touch Node.js. Only an installation from a
  git checkout builds the dashboard and needs Node.js 22.12 or newer (the first
  installation sets up Node.js 26 if none is found). The container image of a release
  package has no Node.js build stage.

### Security

- **The extension's `config.js` could be read by every website.**
  It was listed in `web_accessible_resources`, so any page could load it and read the
  server URL and the API key. The entry is removed.
- **Queued events were lost when the server answered 429.**
  The extension cleared its whole queue on any 4xx answer. Now 429 keeps the queue and
  waits as long as `Retry-After` says, 401/403 keep the queue with a long backoff, and
  400/413/422 drop only the batch that failed.
- **The overlay could be clicked by the page.** It now lives in a closed shadow root.
- **Pastes in iframes, web components and dropped text were not checked.** They are now,
  and domain rules of a page also apply in its `about:blank`, `srcdoc` and `blob:` frames.
- **The browser profile email was sent by default.** The identity is now sent only when
  the policy sets `user_identity` or `report_identity: true`.
- Fewer extension permissions: `clipboardRead`, `scripting` and `activeTab` are removed,
  `identity` is optional.
- **The database password was shown in the terminal on Podman installations.**
  podman-compose prints the commands it runs, including `POSTGRES_PASSWORD=...`, so
  `install.sh` and `install.sh --update` showed the password, and it could end up in
  terminal logs or support tickets. The installer now shows `POSTGRES_PASSWORD=***`.
  Docker installations were not affected. The database port is not published, so the
  password only works inside the container network; if such output was shared, treat the
  password as known.

### Changed

- Dependencies upgraded: FastAPI 0.168, SQLAlchemy 2.1, Pydantic 2.14, Uvicorn 0.56,
  React 19, Vite 8, TypeScript 7, Recharts 3. The database URL in `.env` may stay
  `postgresql://…`; the backend now always uses the psycopg2 driver for it (SQLAlchemy
  2.1 would otherwise pick psycopg 3, which is not installed).
- Extension modes `standalone` (nothing leaves the device), `paired` and `managed`.
  Domain and custom rules from the browser policy work without a server and take
  precedence over rules from the server. New policy keys `enforce` and `allow_bypass`.
- One event per incident (before: `blocked` and `allowed` for the same paste).
- Event ingest is idempotent: the server skips events whose `event_id` it already has
  for the device (migration `0011_event_client_id`).
- Ingest rate limit per device (30 requests/min) in addition to the limit per API key,
  which is raised to 6,000 requests/min for large fleets. Every 429 carries `Retry-After`.
- An API key can register at most `INGEST_NEW_DEVICES_PER_KEY_HOUR` new devices per
  hour (default 100). Further new devices get 429 with `Retry-After` and are not
  created; the extension keeps its events and sends them later. Known devices are not
  affected. The first rejection per key and hour is written to the audit log. For a
  large first rollout on one key, raise the value for that time.
- The extension popup has no language switch any more; the language is chosen on the
  settings page. A language set by the organisation still takes priority.
- The popup counters (today, total) count a warning when the user decides (block, paste
  anyway, Esc, leaving or closing the page), together with its history entry. Before, a
  warning counted as soon as it was shown, also while the dialog was still open.
- Extension builder: new option "Send the browser profile e-mail" (`report_identity`).
  Such a build requires the `identity` permission at install; other builds keep it
  optional. A browser policy value takes precedence, also `report_identity: false`.
- Time limit for custom regex rules is a setting: `CUSTOM_REGEX_BUDGET_MS` (default 100,
  allowed 10–1000). The test suite uses 500 ms, so loaded CI machines no longer fail the check.
- Extension popup switch: switching protection off pauses only the built-in rules. Rules
  of the organisation stay active: custom rules on every site, and on a site with a
  `warn` or `hard_block` domain rule everything stays as it is (with `warn` the user can still
  paste anyway). Only an `allow` rule or no domain rule lets the pause apply. The popup then shows "Paused –
  rules of your organisation stay active". With `enforce` or `allow_bypass: false` the
  switch is locked and marked as managed by the organisation.

### Fixed

- The first login of a new user through LDAP or Azure AD failed: the audit entry was
  written before the user had an ID. SSO logins now create the user and log in.
- With a German UI the severity badge in the warning ("CRITICAL") and the names and
  descriptions of the built-in rules were English. They are now translated in German;
  Spanish and French were already complete.
- **Updating a Docker installation on a host that also has Podman switched it to
  Podman.** `install.sh --update` without `--runtime` picked Podman whenever it was
  installed. It then started a second stack with an empty database next to the Docker
  one (the data stayed in the Docker volume). The update now keeps the runtime that
  holds the database volume, refuses a `--runtime` that does not match it, and asks for
  `--runtime` when it cannot tell. `uninstall.sh` uses the same check to pick the
  compose tool.

### Added

- Extension settings page (right-click the extension icon, then "Options"), stored
  only in the browser:
  - turn the built-in rules off for a website for 1 hour or always, with a list of
    exceptions (custom rules of the organisation are still checked there);
  - rule categories on or off (cloud keys, service API keys, developer tokens,
    passwords and credentials, payment data, personal data);
  - a severity threshold (all, medium and higher, high and critical, critical only);
  - the language. Without a language from the organisation the extension follows the
    browser language and any language can be chosen.

  The organisation always wins: with the policy `enforce: true` or `allow_bypass: false`
  these settings are locked and marked "Managed by your organisation"; stored local
  exceptions, categories turned off and a raised threshold do not apply and are shown as
  "Not in effect", and they work again when the policy is removed. An extension
  connected to a server applies local settings only after it has loaded the server's
  rules at least once. A domain
  rule of the organisation (policy or server) applies on its website whatever the
  local exception says. Rules of the organisation cannot be turned off.
- Local history of the last 50 warnings (time, website, rules, decision), never the
  pasted text or the match. Shown on the settings page with "Clear history"; the popup
  shows the last 3.
- Onboarding page on the first install (not on updates, not for installs by policy):
  what the extension does, the privacy promise and a test field with an example key.
- SIEM integrations: the server forwards every event it stores to one or more
  destinations.
  - Syslog for Wazuh and other syslog receivers, over TLS (default, server certificate
    always verified, optional client certificate), TCP or UDP. TCP and UDP send in
    cleartext and are marked as such.
  - JSON Lines file on the server (`/var/log/pastegate`), read by a local agent such as
    the Wazuh agent.
  - Microsoft Sentinel through the Azure Monitor Logs Ingestion API (Entra ID app with
    client secret; Bicep template for table, data collection rule and role assignment).

  Each integration can filter by action and minimum severity and can include the URL
  hash (off by default).
- New dashboard page "SIEM integrations": itsec and infosec create, change, delete and
  test integrations; admin and dataprivacy can view them. Each integration shows its
  status, waiting and given-up documents and the last error. The same functions are
  available under `/api/v1/admin/siem`. Every change is recorded in the audit log.
- Event document schema version 1, based on the Elastic Common Schema (ECS). It
  contains time, action, website domain, device hash and the rule IDs and severities.
  It never contains the pasted text, a match, the device identity or names of custom
  rules. Sentinel receives a flat projection of the same data.
- Delivery through a queue in the database (outbox): at least once (deduplicate on
  `event.id`), retries with exponential backoff up to 1 hour, given up after
  `SIEM_MAX_RETRY_HOURS`. Event ingest is never blocked or slowed by a SIEM that is
  down; an event the server already has is not queued again (not for extensions older
  than 0.2.0, which send no event ID: a resent event arrives again with a new
  `event.id`). Only events received while an integration is enabled are sent, older
  events are not.
- Each delivery batch has a time budget (60 s) and a lease (120 s); with a slow receiver
  the rest of the batch is picked up again at once instead of holding the batch, without
  a pause. If a SIEM refuses a whole batch, the rows are kept and the integration pauses;
  rows are given up after the third refusal of the same rows. Host and rule IDs are checked before sending. Certificate fields that
  contain a private key are refused. Turning "include URL hash" off also removes the
  hash from waiting documents, at the latest when they are delivered.
- Secrets of integrations (Sentinel client secret, private key of the syslog client
  certificate) are encrypted with `INTEGRATIONS_KEY` (AES-256-GCM) and are write-only:
  the dashboard and the API never return them. Password-protected private keys are
  refused.
- "Send test event" queues a document without real data for an enabled integration
  (`event.dataset` `pastegate.test`).
- Key rotation: `python -m app.cli rotate-integrations-key [--dry-run]` re-encrypts all
  stored secrets with the new `INTEGRATIONS_KEY` after the old one was moved to
  `INTEGRATIONS_KEY_PREVIOUS`. Steps in the documentation.
- Documentation in [docs/siem/](docs/siem/README.md): delivery behaviour, field
  reference, examples, setup for Wazuh and for Microsoft Sentinel.

### Known limitations

- SIEM file destination in container installations: it writes to
  `/var/log/pastegate` on the host (bind mount, owner UID 10001). `install.sh` sets
  up log rotation for native installations only; rotate `/var/log/pastegate/*.jsonl`
  yourself (logrotate with `create`, no `copytruncate`); without it the file grows
  without limit. Not tested in a real container yet.
- itsec and infosec can point a syslog integration at any host and port the server can
  reach, including internal addresses. Restrict outgoing connections of the server
  with a firewall if that matters.
- The deploy API key is shared by every extension of an organisation and can be read
  from an installed extension. Whoever has it can send events under made-up device IDs,
  limited to `INGEST_NEW_DEVICES_PER_KEY_HOUR` new devices per hour (default 100) and
  6,000 requests/min per key. That can still fill the database and the SIEM queues
  over time; once a SIEM queue is over `SIEM_MAX_BACKLOG`, the oldest waiting documents
  are dropped. Such a flood also uses up the new-device allowance, so real new devices
  of the organisation get 429 until the key is replaced; they keep up to 5,000 events
  locally meanwhile. Revoke and replace a leaked key in the dashboard. Keys per device
  are planned.
- SIEM over syslog has no delivery confirmation: over TCP and TLS, messages in transit
  can be lost when the receiver goes away; over UDP, loss is not detected at all. Use
  TLS, or the file destination with a local agent.

## [0.1.1-alpha.1] - 2026-10-27

### Upgrade (read first)

Native installation:

1. Make a backup of the database and of `/opt/pastegate/backend/.env`:
   `sudo -u postgres pg_dump pastegate | gzip > pastegate-0.1.0.sql.gz`
   `sudo cp -a /opt/pastegate/backend/.env /root/pastegate-env-0.1.0.bak`
   Without this file (`HMAC_SALT`) devices and stored names cannot be recovered.
2. Delete the old setup token: `sudo rm -f /opt/pastegate/SETUP_TOKEN`
3. In the folder of the new version: `sudo bash install.sh --update`

Container installation:

1. Make a backup of the database and of `/opt/pastegate/backend/.env`:
   `cd /opt/pastegate && sudo podman compose exec db pg_dump -U pastegate pastegate | gzip > pastegate-0.1.0.sql.gz`
   (with Docker: `docker compose`)
   `sudo cp -a /opt/pastegate/backend/.env /root/pastegate-env-0.1.0.bak`
   Without this file (`HMAC_SALT`) devices and stored names cannot be recovered.
2. Delete the old setup token: `sudo rm -f /opt/pastegate/SETUP_TOKEN`
3. In the folder of the new version: `sudo bash install.sh --update`.
   This builds a new image and migrates the database when the container starts.
4. Delete the old images: `sudo podman image prune` (or `sudo docker image prune`).
   They contain your `.env`, see Security.

Do not run `install.sh` without `--update` on an existing installation. It now stops
with an error, because it would create new secrets.

### Security

- **The setup token stayed valid after setup.**
  Affects all versions up to and including 0.1.0-alpha.3.
  The server could not delete it
  (systemd sandbox, read-only mount in the container). Anyone with the token could
  still reset the 2FA of the first admin, create API keys and change the organisation
  language. Now setup is locked in the database when it is finished: all
  `/api/v1/setup/*` requests return 403, also with the correct token. Failed token
  checks are limited to 10 per minute per IP. Setup is also locked as soon as an
  admin logs in for the first time, so an unfinished wizard no longer keeps the
  token valid. Setup can no longer replace an active 2FA. The token is now stored in
  `/var/lib/pastegate/` and readable only by the service.
  To check whether this was used: look for `POST /api/v1/setup/` requests after
  your setup in the server log, check the API key list for keys you do not know,
  and check that 2FA is still on for your admin.
- **File permissions under /opt/pastegate.** The service could change its own code
  and its `.env`. Now the code belongs to root and is read-only for the service,
  `.env` is `root:pastegate 640`, and the service has no write access under
  `/opt/pastegate`. During installation `.env` is never readable for other users,
  not even for a moment. In container installations `compose.yml`, which contains
  the database password, was readable for all local users; it is now `600`.
- **Client IP in container installations could be faked.** The server trusted the
  `X-Forwarded-For` header from every address. A client could send any IP, which
  got around the login and setup rate limits and put a wrong IP into the audit log.
  Now the server trusts only the nginx on the host, and nginx passes on only the
  address it sees itself (or the one from `--trusted-proxy`).
- **`.env` in container images.** Images built with earlier versions contain
  `backend/.env` with `SECRET_KEY`, `HMAC_SALT` and the database password. The app
  in the container also ran as root. New images do not contain `.env` and run as
  their own user (UID 10001).
  - Image only on this server: delete the old images (see Upgrade).
  - Image was pushed to a registry: delete it there, then change the database
    password and `SECRET_KEY` as described below.
  - **Never change `HMAC_SALT`.** Device hashes are built from it, and the key that
    encrypts device owner names is derived from it. After a change, all devices
    appear as new devices and stored names can no longer be read.

  Change `SECRET_KEY`:
  1. Create a new value: `openssl rand -hex 32`
  2. Put it into `SECRET_KEY=` in `/opt/pastegate/backend/.env`.
  3. Restart: `sudo systemctl restart pastegate`
     (container: `cd /opt/pastegate && sudo podman compose up -d --force-recreate app`).
  4. Effect: everyone is logged out. **All API keys stop working**, so installed
     extensions stop reporting. **All personal API tokens (`pgr_…`) stop working.**
     Azure SSO logins that are running at that moment fail once and have to be
     started again.
  5. In the dashboard: create a new API key (API Keys), build the extension again
     (Build Extension) and roll it out again. Users create new personal tokens
     (API access). Delete the old keys.

  Change the database password (set it interactively with `\password pastegate`,
  then `\q`. This keeps the password out of the shell history). `DATABASE_URL` is a
  URL: if the password contains characters such as `@`, `:`, `/`, `#` or `%`, write
  them percent-encoded there (for example `@` as `%40`), otherwise the server does
  not start:
  - Native: `sudo -u postgres psql`, then `\password pastegate`.
    Change the password in `DATABASE_URL` in `/opt/pastegate/backend/.env`,
    then `sudo systemctl restart pastegate`.
  - Container: `cd /opt/pastegate && sudo podman compose exec db psql -U pastegate -d pastegate`,
    then `\password pastegate`. Change it in `POSTGRES_PASSWORD` in `compose.yml`
    and in `DATABASE_URL` in `backend/.env`, then
    `sudo podman compose up -d --force-recreate app`.
    Changing only `compose.yml` is not enough: the database image uses that value
    only when the database is created.

### Added

- `python -m app.cli migrate`: brings the database to the newest version.

### Changed

- `install.sh --update` updates an existing installation: code, dependencies,
  dashboard, database, permissions and the systemd service. It does not touch nginx,
  TLS, `.env` or your data. It stops the service for the whole update, removes old
  files in `backend/` and `extension/` before copying, sets permissions before any
  installed code runs, and runs the migrations as the service user, not as root.
  It stops with an error if `.env` or `compose.yml` is a link.
- The installer stops if the source folder contains symbolic links (outside
  `node_modules`).
- Containers run in their own network `10.231.250.0/24` (change it with
  `--container-subnet`). `--update` rewrites `compose.yml` and keeps the database
  password and the network.
- The database schema now comes only from the migrations (Alembic). The server no
  longer creates tables when it starts. New native installations run
  `alembic upgrade head`.
- Containers update the database on every start, before the server starts.
  Containers from earlier versions had no recorded database version. It is detected
  from the existing tables on the first start.
- The service user `pastegate` gets its own group `pastegate`. The installer stops
  if the user has a different main group.
- The installation no longer contains `.git`, other hidden files, `docs/` or `scripts/`.
  `scripts/dev-perms.sh` was removed.
- If the setup wizard was not finished: admins can create API keys and set the
  organisation language in the dashboard (API Keys, Settings).
- Documentation: installation with all four HTTPS options (including behind a
  reverse proxy or gateway), Edge for MDM rollout, the new setup token location.

### Fixed

- `alembic upgrade head` works on an empty database.
- User guide: 100 detection rules (was "more than 80"). The severity examples now
  match the actual rules. Built-in rules use critical, high and medium only.

### Detection

- No changes to the detection rules.

### Known limitations

- The container path (new image, own user, migration at start) was not tested in a
  real container yet.
- Very old container installations whose tables do not match one database version
  stop at the migration with an error. In that case, open an issue on GitHub with
  the error message.
- If `10.231.250.0/24` is already used on the host, the containers do not start.
  Choose another network with `--container-subnet`, for example
  `sudo bash install.sh --update --container-subnet 10.232.0.0/24`.
- `--update` does not change the nginx configuration. Existing native installations
  keep their old `X-Forwarded-For` line. This is safe, because the server trusts
  only nginx on `127.0.0.1`. Behind a gateway without `--trusted-proxy`, all clients
  share one rate limit.

## [0.1.0-alpha.3] - 2026-09-29

- New license: Apache License 2.0 (was AGPL v3). If you share or sell Pastegate,
  you must include the LICENSE and NOTICE files.
- "Pastegate by Bumihd" in the dashboard and extension popup stays, but is no longer required.

## [0.1.0-alpha.2] - 2026-09-29

- New license: GNU AGPL v3 (was MIT). If you share or sell a changed version,
  you must publish its source code. The attribution "Pastegate by Bumihd" must
  stay visible in the dashboard and the extension popup (see NOTICE).
- The dashboard and extension popup now show "Pastegate by Bumihd".

## [0.1.0-alpha.1] - 2026-09-29

First public release.

- Browser extension for Chrome and Edge with 100 built-in detection rules
- Your own rules and per-website settings (warn, block, allow)
- Server with dashboard, user roles and audit log
- Setup in the browser after installation
- Login with Azure AD, LDAP or local accounts with 2FA
- API for reports (Grafana, Jira, BI tools)
- Dashboard in English, German, French and Spanish
- Installer for all common Linux systems, and an uninstaller

[0.3.0-alpha.1]: https://github.com/Bumihd/antipastar/releases/tag/v0.3.0-alpha.1
[0.2.0-alpha.1]: https://github.com/Bumihd/antipastar/releases/tag/v0.2.0-alpha.1
[0.1.1-alpha.1]: https://github.com/Bumihd/antipastar/releases/tag/v0.1.1-alpha.1
[0.1.0-alpha.3]: https://github.com/Bumihd/antipastar/releases/tag/v0.1.0-alpha.3
[0.1.0-alpha.2]: https://github.com/Bumihd/antipastar/releases/tag/v0.1.0-alpha.2
[0.1.0-alpha.1]: https://github.com/Bumihd/antipastar/releases/tag/v0.1.0-alpha.1
