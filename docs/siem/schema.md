# Event document, schema 1.x

Every event leaves Antipastar as one JSON document. The structure loosely follows the
Elastic Common Schema (ECS) 8.11; product-specific data is under `antipastar.*`.
Source: `backend/app/siem/schema.py`.

- Syslog: the document is the MSG part of the message, compact JSON, ASCII only.
- File: one document per line, compact JSON, UTF-8.
- Microsoft Sentinel: a flat projection of the document, see
  [Sentinel projection](#sentinel-projection).

Examples for every action are in [examples/](examples/).

## Versioning

- `schema_version` is `"MAJOR.MINOR"`, currently `"1.0"`.
- A minor version only adds fields. Rules and queries written for `1.0` keep working
  with `1.x`. Ignore fields you do not know.
- A major version renames or removes a field or changes its type.
- Every integration is pinned to a major version. A new major version is never sent to
  an existing integration until it is switched over.
- The document is built when the event is queued and carries its version along.
- Exception: with the rename from Pastegate to Antipastar in 0.3 the product names in
  the document changed (`pastegate.*` to `antipastar.*`, `event.module`,
  `event.dataset`, `observer.*`, the Sentinel column `PastegateVersion`) without a new
  major version. See [docs/upgrade-antipastar.md](../upgrade-antipastar.md#what-changes-in-the-siem).
- `ecs.version` names the ECS version the field names are based on (`8.11`). It does not
  change with `schema_version`.

## Fields

Types: `string`, `integer`, `array`, `object`. Timestamps are strings in ISO 8601,
UTC, with a `Z` suffix.

| Field | Type | Example | Meaning | Present |
|---|---|---|---|---|
| `@timestamp` | string (timestamp) | `2026-12-11T09:43:00Z` | Time of the paste in the browser, rounded to the minute by the extension | always |
| `schema_version` | string | `1.0` | Version of this document format | always |
| `ecs.version` | string | `8.11` | ECS version the field names follow | always |
| `event.id` | string (UUID) | `b3e8d0f4-1c6a-4f59-8a27-5e9c4d2b7a10` | ID of the stored event, assigned by the server. Same for every integration and every delivery retry; use it to deduplicate. Extensions older than 0.2.0 send no event ID: if they resend an event, the server stores a new copy with a new `event.id`. | always |
| `event.kind` | string | `alert` | Constant | always |
| `event.module` | string | `antipastar` | Constant | always |
| `event.dataset` | string | `antipastar.paste` | Constant | always |
| `event.category` | array of string | `["intrusion_detection"]` | Constant | always |
| `event.type` | array of string | `["denied"]` | `["allowed"]` for action `allowed`, otherwise `["denied"]` | always |
| `event.action` | string | `blocked` | What happened: `blocked` (warning shown, user did not paste), `allowed` (warning shown, user chose to paste anyway), `blocked_hard` (website with a hard block domain rule: warning without the option to paste) | always |
| `event.created` | string (timestamp) | `2026-12-11T09:43:05.104000Z` | Time the server received the event (microseconds) | always |
| `event.severity` | integer | `4` | Severity of the highest finding: `1` low, `2` medium, `3` high, `4` critical | only with findings |
| `rule.id` | string | `aws_access_key` | Rule ID of the highest finding (the first one if several have the same severity). Same format as `antipastar.findings[].rule_id`. | only with findings |
| `url.domain` | string | `gist.github.com` | Host name of the website where the paste happened, without path or query, lower case. Only letters, digits, `.`, `-` and `_`, or an IPv6 address in brackets (`[2001:db8::1]`). | if the extension sent a host of this form |
| `observer.vendor` | string | `Antipastar` | Constant | always |
| `observer.product` | string | `Antipastar` | Constant | always |
| `observer.version` | string | `0.2.0` | Version of the Antipastar server | always |
| `observer.hostname` | string | `antipastar.example.com` | Host of the server's `SERVER_URL` | if `SERVER_URL` has a host |
| `antipastar.device_hash` | string (64 hex) | `b5facd81…62cd` | Pseudonymous device ID: HMAC-SHA256 of the device's random ID with the server's `HMAC_SALT`. Stable per browser profile. | always |
| `antipastar.severity` | string or `null` | `critical` | Severity of the highest finding: `low`, `medium`, `high`, `critical`. `null` without findings. | always (may be `null`) |
| `antipastar.findings` | array of object | see below | All findings of the event, in the order the extension reported them (at most 50). May be empty. | always |
| `antipastar.findings[].rule_id` | string | `aws_secret_key` | Rule ID. Built-in rules have fixed IDs (for example `aws_access_key`, `github_token`, `iban`); custom rules of the organisation appear as `custom_` plus 8 hex characters (for example `custom_3f9a2c1e`). Names of custom rules are never sent. Only `A–Z`, `a–z`, `0–9`, `_`, `.`, `:` and `-`, at most 64 characters; any other value sent by the client becomes `invalid`. | per finding |
| `antipastar.findings[].severity` | string | `critical` | `low`, `medium`, `high` or `critical` | per finding |
| `antipastar.url_hash` | string (64 hex) | `b7dd251d…77dc` | SHA-256 of the full URL (with path and query), computed by the extension | only if "include URL hash" is enabled for the integration |
| `antipastar.findings_truncated` | boolean | `true` | Findings were removed from the end to fit a UDP datagram (2048 bytes) | syslog over UDP only, only when truncated |

Notes:

- `url.domain` is missing when the extension sent no host (old extension versions, or
  pages without a host name) or a host of another form. The server checks host and rule
  IDs before sending because they come from the client unchecked.
- Findings come from the extension. Current extensions report at least one finding per
  event, but the server accepts events without findings. Write rules that handle a
  missing `rule.id` and `event.severity`.
- `event.severity`, `rule.id` and `antipastar.severity` describe the same finding: the
  one with the highest severity.

## Test documents

A test document queued from the dashboard is a regular 1.x document without real data,
with these differences:

| Field | Value |
|---|---|
| `event.dataset` | `antipastar.test` |
| `event.action` | `allowed`, without findings (`antipastar.findings` is `[]`, no `rule.id`, no `event.severity`, `antipastar.severity` is `null`) |
| `antipastar.device_hash` | `antipastar-test` |
| `antipastar.test` | `true` |
| `message` | `Antipastar test event (no real data)` |
| `tags` | `["antipastar-test"]` |
| `url.domain` | missing |
| `antipastar.url_hash` | 64 zeros, if the integration includes the URL hash |

Test documents bypass the filter of the integration. Exclude them in rules with
`event.dataset` or `antipastar.test`. In the Sentinel row they appear with
`DeviceHash == "antipastar-test"`, `Action == "allowed"` and an empty `Findings` array.

## Sentinel projection

For Microsoft Sentinel the document is flattened into one row (`to_sentinel` in
`backend/app/siem/schema.py`). The custom table `AntipastarEvents_CL` and the stream
`Custom-AntipastarEvents` in
[sentinel/antipastar-sentinel.bicep](sentinel/antipastar-sentinel.bicep) declare the same
columns.

| Column | Type | Source field | Empty when |
|---|---|---|---|
| `TimeGenerated` | datetime | `@timestamp` | never |
| `EventId` | string | `event.id` | never |
| `SchemaVersion` | string | `schema_version` | never |
| `Action` | string | `event.action` | never |
| `Severity` | string | `antipastar.severity` | no findings |
| `SeverityLevel` | int | `event.severity` | no findings |
| `RuleId` | string | `rule.id` | no findings |
| `Domain` | string | `url.domain` | no host, or a host of another form |
| `DeviceHash` | string | `antipastar.device_hash` | never |
| `UrlHash` | string | `antipastar.url_hash` | URL hash not enabled |
| `Findings` | dynamic | `antipastar.findings` (array of `{rule_id, severity}`) | never (may be `[]`) |
| `ReceivedAt` | datetime | `event.created` | never |
| `AntipastarVersion` | string | `observer.version` | never |

`TimeGenerated` is the time of the paste (rounded to the minute), not the time of
ingestion. Use `ingestion_time()` for the time the row arrived in Log Analytics.

`RuleId`, `Domain` and the rule IDs in `Findings` are checked again when the row is
built, with the same rules as in the document.

Constant ECS fields (`event.kind`, `event.module`, …) and `observer.hostname` are not
part of the row. A new minor version of the schema may add columns; the table and the
data collection rule then need the same columns.
