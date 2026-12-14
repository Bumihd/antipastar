# Changelog

## [Unreleased]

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

[0.1.1-alpha.1]: https://github.com/Bumihd/pastegate/releases/tag/v0.1.1-alpha.1
[0.1.0-alpha.3]: https://github.com/Bumihd/pastegate/releases/tag/v0.1.0-alpha.3
[0.1.0-alpha.2]: https://github.com/Bumihd/pastegate/releases/tag/v0.1.0-alpha.2
[0.1.0-alpha.1]: https://github.com/Bumihd/pastegate/releases/tag/v0.1.0-alpha.1
