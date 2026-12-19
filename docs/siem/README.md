# SIEM integration

Antipastar can forward every paste event it receives to a SIEM. This page covers what is
sent, when it is sent, how delivery behaves when the SIEM is down, and what this means
for security and privacy.

Other pages:

- [schema.md](schema.md): field reference of the event document (schema 1.x) and of the
  flat Microsoft Sentinel row
- [examples/](examples/): one document per action, as JSON, as a Sentinel row and as a
  syslog message
- [wazuh.md](wazuh.md): setup for Wazuh (syslog or file with the Wazuh agent)
- [sentinel.md](sentinel.md): setup for Microsoft Sentinel (Logs Ingestion API)
- [sentinel/antipastar-sentinel.bicep](sentinel/antipastar-sentinel.bicep): custom table,
  data collection rule and role assignment for Sentinel

The product was called Pastegate up to 0.2. Since 0.3 the field names and constants
carry the new name (`antipastar.*`, `event.module` `antipastar`, syslog APP-NAME
`antipastar`, Sentinel table `AntipastarEvents_CL`). The update renames queued documents
and stored default values; SIEM rules and queries written for the old names have to be
updated, see [docs/upgrade-antipastar.md](../upgrade-antipastar.md#what-changes-in-the-siem).

## What is sent and when

- One document per event and destination. A destination is called an integration.
- The extension reports an event to the server. When the server stores the event, it
  queues one document for every enabled integration whose filter matches. Queueing
  happens in the same database transaction as the event: an event is stored and queued,
  or neither.
- A background worker delivers the queued documents. The worker runs in every server
  process; several processes never send the same queued row at the same time.
- An event the server already has (the extension retried a batch) is not stored again
  and is not queued again. This needs the event ID that extensions from 0.2.0 on send
  with every event. Older extensions send none: when such an extension retries a
  batch, the server stores the events again, each copy with its own `event.id`, and
  queues every copy. These duplicates cannot be removed by deduplicating on `event.id`.
- Only events received while an integration is enabled are queued. There is no
  backfill of older events.
- The document is built when the event is queued. Turning "include URL hash" on
  applies to events queued after the change. Turning it off also removes the hash from
  documents still waiting in the queue, but not from a batch that is being sent at that
  moment.

Filter of an integration:

| Setting | Effect |
|---|---|
| Actions | Only events with one of the selected actions (`allowed`, `blocked`, `blocked_hard`) are sent. |
| Minimum severity | Only events whose highest finding reaches this severity (`low` < `medium` < `high` < `critical`) are sent. An event without findings counts as `low`. |
| Include URL hash | Adds `antipastar.url_hash` (SHA-256 of the full URL). Off by default. When it is turned off, the hash is also removed from documents still waiting in the queue, at the latest when they are delivered. |

Every integration receives schema major version `1`, the only one today; it cannot be
changed yet. A new integration is disabled until you enable it.

## Transports

| Kind | Destination | Format on the wire | Batch size |
|---|---|---|---|
| `syslog` | Syslog receiver (Wazuh manager, rsyslog, syslog-ng, any SIEM collector) | RFC 5424 message, the document as compact JSON in MSG | 100 |
| `file` | JSON Lines file on the Antipastar host, read by a local agent (for example the Wazuh agent) | One document per line, compact JSON, UTF-8 | 500 |
| `sentinel` | Microsoft Sentinel through the Azure Monitor Logs Ingestion API | Flat row per event, JSON array, gzip | 500 (split into calls of at most 1 MB) |

### Syslog

- Transport `tls` (RFC 5425, default), `tcp` (RFC 6587) or `udp` (RFC 5426).
- Message: `<PRI>1 TIMESTAMP HOSTNAME APP-NAME - MSGID - MSG`
  - PRI: facility (default `local4`) × 8 + syslog severity derived from the highest
    finding: `critical` → 2 (crit), `high` → 3 (err), `medium` → 4 (warning),
    `low` → 5 (notice), no findings → 6 (info).
  - TIMESTAMP: the time the server received the event (`event.created`).
  - HOSTNAME: the configured host name, otherwise the host of `SERVER_URL`.
  - APP-NAME: configurable, default `antipastar`.
  - PROCID and STRUCTURED-DATA: always `-`.
  - MSGID: the action (`allowed`, `blocked`, `blocked_hard`).
  - MSG: the document as compact JSON. Non-ASCII characters are escaped as `\uXXXX`, so
    the message is pure ASCII and has no BOM.
- Framing on TCP and TLS: `lf` (one message per line) or `octet` (octet counting,
  `<length> <message>`). Default: `octet` for TLS, `lf` for TCP.
- UDP: one datagram per message, at most 2048 bytes. If a message is larger, findings
  are removed from the end of `antipastar.findings` until it fits, and
  `antipastar.findings_truncated: true` is added. A message that does not fit even
  without findings is not sent (the row becomes dead, see below).
- TLS: TLS 1.2 or later. The server certificate and host name are always verified,
  against the configured CA certificate (PEM) or the system trust store. There is no
  option to turn verification off; for a self-signed receiver, enter its certificate
  as the CA. Optional client certificate (mutual TLS); its private key is stored
  encrypted. The verified name is the configured TLS server name, otherwise the host.
- Connections stay open between batches. A connection closed by the receiver is
  detected before the next batch and opened again.
- TCP and UDP send events in cleartext. Such integrations are flagged as
  `insecure_transport` in their health.

### File

- Writes to `SIEM_FILE_DIR/<file name>` (default `/var/log/antipastar/events.jsonl`).
  Only a plain file name ending in `.jsonl` can be configured, so no path outside this
  directory is possible. A symlink at the file name is refused.
- New files are created with mode `0640`. On a native installation the directory is
  the systemd `LogsDirectory` (`/var/log/antipastar`, mode `0750`, owned by the service
  user); root, and so the Wazuh agent, can read it.
- A batch counts as delivered once it is written and `fsync`ed.
- All server processes append to the same file and hold an exclusive lock on it while
  they write a batch. If a batch fails half-way, the partly written part is cut off
  again before the retry, so the file never contains a broken line from a retry.
- Rotation: before every batch the worker compares the file behind the path with the
  file it has open. If the file was renamed or removed, it opens the path again. Use
  rotation with `create`, never `copytruncate`. A native `install.sh` installs
  `/etc/logrotate.d/antipastar` for `/var/log/antipastar/*.jsonl`. Container
  installations write to `/var/log/antipastar` on the host (bind mount, owner UID 10001);
  `install.sh` does not set up rotation there, so the file grows until you rotate it.
  Use the template in [wazuh.md](wazuh.md#rotation) with that owner in `su` and
  `create`.

### Microsoft Sentinel

- OAuth 2.0 client credentials against Entra ID, then
  `POST <endpoint>/dataCollectionRules/<DCR immutable id>/streams/<stream>?api-version=2023-01-01`.
- Sends the flat projection of the document (see [schema.md](schema.md#sentinel-projection)),
  gzip-compressed, at most 1 MB (uncompressed) per call. A single row larger than that
  is refused alone.
- Clouds: `public`, `usgov`, `china`. The endpoint must be an Azure Monitor ingestion
  host of the selected cloud (`*.ingest.monitor.azure.com`, `.us`, `.cn`). Redirects
  are never followed, so the access token only goes to Azure.

## Configuration

Integrations are configured in the dashboard, on the page **SIEM integrations**
(sidebar group **Security**; for the role dataprivacy in the group **Privacy**). Users
with the role itsec or infosec can create, change, delete and test integrations; admin
and dataprivacy can view them. The same functions are available as an API under
`/api/v1/admin/siem` (dashboard login required, same roles). Every change is recorded
in the audit log, without secret values.

Secrets are write-only. The page and the API only show whether a secret is set, never
its value. When you edit an integration, leave a secret field empty to keep the stored
value, enter a new value to replace it, or click **Clear** to remove it (this takes
effect at once). In the API a missing field or an empty string keeps the value, a
string replaces it and `null` clears it. Storing a secret requires `INTEGRATIONS_KEY`;
without it the page shows a notice and the API answers 409.

The private key of a syslog TLS client certificate must be an unencrypted PEM key
(PKCS#8, RSA, EC or DSA). Password-protected keys are refused; export the key without
a password.

**Send test event** (itsec, infosec) queues a test document for an enabled integration;
for a disabled one the API answers 409. The document is delivered like an event, has
`event.dataset` `antipastar.test` and contains no real data, see
[schema.md](schema.md#test-documents). A running backoff pause of the integration ends,
so the test is tried at once.

Server settings in `backend/.env`:

| Setting | Default | Meaning |
|---|---|---|
| `INTEGRATIONS_KEY` | empty | Key that encrypts the secrets of integrations: 64 hex characters (`openssl rand -hex 32`). Empty: integrations cannot store secrets. `install.sh` creates it on a new installation; `install.sh --update` adds it if it is missing or empty and keeps an existing key. Must differ from `SECRET_KEY` and `HMAC_SALT`. |
| `INTEGRATIONS_KEY_PREVIOUS` | empty | Previous key during a rotation, used for decryption only. |
| `SIEM_WORKER_ENABLED` | `true` | Runs the delivery worker in every server process. With `false` documents are still queued but not delivered. |
| `SIEM_MAX_RETRY_HOURS` | `24` | A queued document that still fails after this many hours becomes dead. |
| `SIEM_DELIVERED_RETENTION_HOURS` | `24` | How long delivered rows stay in the queue table. |
| `SIEM_DEAD_RETENTION_DAYS` | `7` | How long dead rows stay in the queue table. |
| `SIEM_MAX_BACKLOG` | `500000` | Bound on pending rows per integration. The cleanup (every 6 hours) drops the oldest rows above it; in between, the queue can grow beyond it. |
| `SIEM_FILE_DIR` | `/var/log/antipastar` | Directory of the `file` transport. |

## Delivery semantics

- **At least once.** A document can arrive more than once, for example when a server
  process stops after sending a batch but before recording it, or when Azure accepted
  a call but the answer was lost (timeout). Deduplicate on `event.id` (Sentinel:
  `EventId`). Duplicates from older extensions are an exception, see
  [What is sent and when](#what-is-sent-and-when).
- **Lease and time budget.** A claimed batch has a time budget of 60 seconds and a
  lease of 120 seconds. After the time budget the transport starts no new message or
  call; what was delivered counts, and the rest of the batch is picked up again at once
  by the next pass, without a pause (for example with a slow syslog receiver). Only if
  nothing was delivered in that time is it handled like a transient failure. If the outcome of a batch is never recorded, its rows are sent again after
  the lease ends. A process whose lease ran out can no longer change the rows.
- Syslog has no delivery confirmation. Over TCP and TLS a message counts as delivered
  once it is written to the connection; if the receiver goes away at that moment,
  messages in transit can be lost. Antipastar checks before every batch whether the
  receiver closed the connection, and over TLS it waits briefly after the handshake for
  a rejection of the client certificate. Over UDP, loss is not detected at all. The
  file and Sentinel transports confirm every batch (`fsync`, HTTP 2xx).
- **No strict ordering.** Several server processes deliver in parallel, retries arrive
  later than newer events, and the extension may report events late (offline queue).
  Sort by `@timestamp` (Sentinel: `TimeGenerated`), the time of the paste rounded to
  the minute; use `event.created` (`ReceivedAt`) as a tie-breaker.
- `event.id` is the ID the server assigned to the stored event. It is the same for all
  integrations and in every delivery retry.

## When the SIEM is unreachable

Event ingest is never blocked or slowed by the SIEM. Queueing runs in a savepoint: if
it fails, the event is still stored (it is then not forwarded) and a warning is
logged. Delivery happens only in the worker, never in the request.

Failures are handled like this:

| Failure | Examples | Effect |
|---|---|---|
| Transient | Network or DNS error, TLS handshake or certificate error, connection closed, file not writable, HTTP 3xx, 401 (after one token renewal), 403, 404, 408, 429, 5xx, token request refused | Rows of the batch are retried later. The integration is paused. |
| Permanent | HTTP 400, 413 and other 4xx from Sentinel | If part of the batch was accepted, the remaining rows become dead at once; the integration is not paused. If nothing was accepted (usually a configuration error), the rows stay queued and the integration is paused like after a transient failure; rows become dead after the third refusal of the same rows (other failures do not count), the others stay queued. |
| Single document refused | Syslog over UDP: message too large even without findings. Sentinel: row larger than 1 MB | Only that row becomes dead; the rest of the batch is delivered. |
| Configuration unusable | Missing secret, invalid settings, `INTEGRATIONS_KEY` missing or wrong | The integration is paused; rows stay queued. |

Retries use exponential backoff: 10 s after the first failure, doubling with every
further failure, at most 3600 s (1 hour), each delay with a random jitter of 50–100 %.
The backoff applies to the row (by its number of attempts) and to the whole
integration (by its number of consecutive failures). If the SIEM sends `Retry-After`
(in seconds; Sentinel transport), the pause is at least that long, but never longer
than 1 hour.

Sentinel answers 401, 403 and 404 are treated as transient on purpose: they usually
mean a missing role assignment or a wrong DCR or stream name. Events stay queued
until the configuration is fixed, within `SIEM_MAX_RETRY_HOURS`.

Limits:

- A row that fails and was queued more than `SIEM_MAX_RETRY_HOURS` ago becomes dead
  and is not retried.
- Pending rows older than `EVENT_RETENTION_DAYS` are deleted.
- Above `SIEM_MAX_BACKLOG` pending rows per integration, the cleanup deletes the oldest
  rows. This is recorded as an error of the integration. The limit is checked only by
  the cleanup, so the queue can grow beyond it in between; it is a bound, not an exact
  limit.
- Delivered rows are deleted after `SIEM_DELIVERED_RETENTION_HOURS`, dead rows after
  `SIEM_DEAD_RETENTION_DAYS`.
- The cleanup runs at server start and every 6 hours.
- Dead rows are not sent again.
- Pending rows of a disabled integration stay in the queue (within the limits above)
  and are delivered when it is enabled again.

### Monitoring

Every integration has a health block in the dashboard and the API:

| Field | Meaning |
|---|---|
| `state` | `disabled`, `paused` (backoff running), `failing` (last delivery failed), `ok`, or `new` (nothing delivered yet) |
| `insecure_transport` | `true` for syslog over TCP or UDP (cleartext) |
| `last_success_at` | Time of the last successful delivery |
| `last_error_at`, `last_error` | Time and text of the last error, including refused single documents. Kept after a later success. |
| `consecutive_failures` | Failed deliveries in a row; reset by a success |
| `backoff_until` | The integration is paused until this time |
| `queued` | Rows waiting for delivery |
| `dead` | Rows given up and not yet cleaned up |

Stored secrets of the integration are replaced by `[redacted]` in `last_error`.

The server log (JSON) contains these warnings, each with an `event` field:
`siem_delivery_failed`, `siem_destination_failed`, `siem_documents_rejected`,
`siem_render_failed`, `siem_enqueue_failed`, `siem_backlog_dropped`,
`siem_worker_failed`, `siem_cleanup_failed`. Alert on them if Antipastar's own log is
collected.

### Shutdown

When a server process stops, its worker loop is cancelled and open connections and
files are closed. Rows claimed by a pass whose outcome was not recorded are sent again
after their 120-second lease (at least once).

## Security

- Secrets of integrations (Sentinel client secret, private key of a syslog TLS client
  certificate) are encrypted with AES-256-GCM using `INTEGRATIONS_KEY`. The associated
  data binds every encrypted value to its integration and field; a value copied into
  another row does not decrypt.
- `INTEGRATIONS_KEY` is independent of `SECRET_KEY` and `HMAC_SALT` and can be rotated
  on its own.
- Certificate fields (`tls_ca_pem`, `tls_client_cert_pem`) are not secret: every role
  that can view integrations can read them. A value that contains a private key is
  refused; the private key goes into the secret field `tls_client_key`.
- The syslog host and the Sentinel endpoint are contacted from the Antipastar server.
  itsec and infosec can point a syslog integration at any host and port the server can
  reach, including internal addresses. If that matters, restrict outgoing connections
  of the server with a firewall. The Sentinel endpoint is limited to Azure Monitor
  ingestion hosts, and redirects are never followed.
- **Back up `INTEGRATIONS_KEY` together with the database backups.** Without it the
  stored secrets cannot be decrypted; the affected integrations pause and their secrets
  have to be entered again.

Key rotation:

1. In `backend/.env`, move the current value of `INTEGRATIONS_KEY` to
   `INTEGRATIONS_KEY_PREVIOUS` and set a new `INTEGRATIONS_KEY`
   (`openssl rand -hex 32`).
2. Restart the service (native: `sudo systemctl restart antipastar`; container: recreate
   the app container in `/opt/antipastar`, for example
   `sudo podman compose -p <project> -f compose.yml up -d --force-recreate app`, so it
   reads the new `.env`). `<project>` is the name in the `# compose-project:` line of
   `compose.yml`: `antipastar`, or `pastegate` for an installation made before the rename.
3. Re-encrypt the stored secrets with `python -m app.cli rotate-integrations-key`:
   - native:
     `sudo -u antipastar sh -c 'cd /opt/antipastar/backend && exec /opt/antipastar/venv/bin/python -m app.cli rotate-integrations-key'`
   - container: `sudo podman compose -p <project> -f compose.yml exec app python -m app.cli rotate-integrations-key`
     (or `docker compose`)

   Add `--dry-run` to see first how many secrets would change. The command changes all
   secrets or none: if a secret opens with neither key, it names the integration and
   writes nothing. A successful run creates the audit entry `siem_key_rotated`.
4. Remove `INTEGRATIONS_KEY_PREVIOUS` from `.env` and restart again.

## Privacy

What a document contains:

| Data | Field | Note |
|---|---|---|
| Time of the paste, rounded to the minute | `@timestamp` | Set by the extension |
| Time the server received the event | `event.created` | |
| Action | `event.action` | `allowed`, `blocked`, `blocked_hard` |
| Website domain | `url.domain` | Host name only, no path or query |
| Device hash | `antipastar.device_hash` | HMAC-SHA256 of the random device ID with `HMAC_SALT` |
| Rule IDs and severities of the findings | `antipastar.findings`, `rule.id`, `antipastar.severity`, `event.severity` | Custom rules appear as `custom_<8 hex characters>` |
| URL hash (only if enabled per integration) | `antipastar.url_hash` | SHA-256 of the full URL |
| Antipastar server name and version | `observer.*` | |

Never sent: the pasted content or any part of a match, the device identity (e-mail or
`user_identity`), the device label set in the dashboard, names and descriptions of
custom rules, the API key or anything about the user of the dashboard. The document
builder only has access to the fields above, so these values cannot be added by
mistake.

The device hash is pseudonymous: the SIEM cannot turn it into a person. It is stable,
though: all events of one browser profile carry the same hash, so the SIEM can
correlate them, and anyone who can reveal identities in Antipastar (roles itsec and
infosec, audited as `identity_viewed`) can link a hash to a person. The URL hash
can be matched against known URLs. Treat the SIEM as a recipient of pseudonymous
personal data and include it in the data protection impact assessment (DPIA), with its
retention period and its access rights.

## Database migration

Migration `0012_siem` adds the tables `siem_integrations` and `siem_outbox` and lets
the audit log store system entries without a user (`actor_kind = 'system'`, for
example `siem_key_rotated`). A downgrade below `0012_siem` is refused as soon as the
audit log contains an entry without a user (`actor_id IS NULL`), because earlier
revisions cannot store it. Audit entries are never deleted to make a downgrade
possible.
