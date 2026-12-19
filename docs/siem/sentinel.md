# Microsoft Sentinel

Antipastar sends events to a custom table in the Log Analytics workspace of Sentinel,
through the Azure Monitor Logs Ingestion API:

1. Antipastar gets a token from Entra ID with the client credentials of an app
   registration.
2. It posts the events to the logs ingestion endpoint of a data collection rule (DCR),
   stream `Custom-AntipastarEvents`.
3. The DCR writes them unchanged to the table `AntipastarEvents_CL`.

The template [sentinel/antipastar-sentinel.bicep](sentinel/antipastar-sentinel.bicep)
creates the table, the DCR and the role assignment. The DCR is of kind `Direct`: it has
its own logs ingestion endpoint, so no separate data collection endpoint (DCE) is
needed.

Columns of the table: see [schema.md](schema.md#sentinel-projection). Example rows:
[examples/](examples/).

## Prerequisites

- A Log Analytics workspace with Sentinel enabled.
- Azure CLI (`az`) with Bicep, logged in with rights to create resources in the
  resource group of the workspace and to assign roles there (for example Owner, or
  Contributor plus User Access Administrator).
- Rights in Entra ID to create an app registration.
- Antipastar can reach `login.microsoftonline.com` and
  `*.ingest.monitor.azure.com` over HTTPS (port 443).

## 1. App registration

```sh
# Application (client) ID
APP_ID=$(az ad app create --display-name antipastar-sentinel --query appId -o tsv)

# Service principal; its object ID is needed for the role assignment
SP_ID=$(az ad sp create --id "$APP_ID" --query id -o tsv)

# Client secret: shown once, enter it in Antipastar
az ad app credential reset --id "$APP_ID" --display-name antipastar --years 1 --query password -o tsv
```

In the portal: Entra ID → App registrations → New registration (no redirect URI),
then Certificates & secrets → New client secret. The service principal object ID is
under Enterprise applications → the app → Object ID. Do not confuse it with the
application (client) ID.

The client secret expires. Plan the renewal: create a new secret, enter it in the
Antipastar integration, then delete the old one.

## 2. Table, data collection rule and role (Bicep)

```sh
az deployment group create \
  -g <resource group of the workspace> \
  --template-file docs/siem/sentinel/antipastar-sentinel.bicep \
  --parameters workspaceName=<workspace name> principalId="$SP_ID" \
  --query properties.outputs
```

Parameters:

| Parameter | Required | Default | Meaning |
|---|---|---|---|
| `workspaceName` | yes | | Name of the existing Log Analytics workspace, in the resource group of the deployment |
| `principalId` | yes | | Object ID of the service principal of the app registration |
| `location` | no | location of the resource group | Region of the DCR. Set it to the region of the workspace if the resource group is in another region. |
| `dcrName` | no | `dcr-antipastar` | Name of the DCR |

The template creates:

- the table `AntipastarEvents_CL` with the columns of the Sentinel projection,
- the DCR (kind `Direct`) with the stream `Custom-AntipastarEvents` and the data flow
  into the table (`transformKql: source`, no transformation),
- the role assignment "Monitoring Metrics Publisher" for the service principal on the
  DCR.

Outputs: `tenantId`, `logsIngestionEndpoint`, `dcrImmutableId`, `streamName`.

Without the template, assign the role yourself:

```sh
az role assignment create \
  --assignee-object-id "$SP_ID" --assignee-principal-type ServicePrincipal \
  --role "Monitoring Metrics Publisher" \
  --scope <resource ID of the DCR>
```

A new role assignment can take some minutes to apply. Until then Azure answers 403;
Antipastar keeps the events and retries (see [README.md](README.md#when-the-siem-is-unreachable)).

## 3. Antipastar integration

Create an integration of kind `sentinel` on the SIEM integrations page:

| Field | Value | Format |
|---|---|---|
| Tenant ID | Directory (tenant) ID of the app registration; output `tenantId` if the app is in the tenant of the subscription | GUID |
| Client ID | Application (client) ID (`$APP_ID`) | GUID |
| Client secret | Value from step 1 | stored encrypted |
| Endpoint | Output `logsIngestionEndpoint` | `https://<host>` without path; host must end in `.ingest.monitor.azure.com` (`.us` for `usgov`, `.cn` for `china`) |
| DCR immutable ID | Output `dcrImmutableId` | `dcr-` followed by 32 hex characters |
| Stream name | Output `streamName` (default `Custom-AntipastarEvents`) | `Custom-` plus letters, digits, `_` |
| Cloud | `public`, `usgov` or `china` | |

Saving the client secret needs `INTEGRATIONS_KEY` on the server.

Then set the filter (actions, minimum severity) and whether to include the URL hash.
Events appear in the table a few minutes after the first delivery.

### Errors

The integration's `last_error` shows the HTTP status and Azure's error code.

| Error | Likely cause | Effect |
|---|---|---|
| `token request refused (HTTP 400/401)` | Wrong tenant ID, client ID or client secret, or the secret expired | Events kept, retried |
| `HTTP 403` | Role assignment missing or not yet applied | Events kept, retried |
| `HTTP 404` | Wrong DCR immutable ID, stream name or endpoint | Events kept, retried |
| `HTTP 429`, `HTTP 5xx`, network errors | Throttling or Azure problem | Events kept, retried; `Retry-After` honoured (at most 1 hour) |
| `HTTP 400`, `HTTP 413` | Rows refused, for example columns of the table and the DCR do not match the rows | If an earlier call of the batch was accepted: the remaining rows are dead at once, the integration is not paused. If nothing was accepted (usually a configuration error): rows kept, integration paused like for a transient error; rows are dead after the third refusal of the same rows |

Events are kept for at most `SIEM_MAX_RETRY_HOURS` (default 24 hours) from queueing.

### Setup from 0.2 (Pastegate)

Up to 0.2 the stream was `Custom-PastegateEvents` and the table `PastegateEvents_CL`.
The update to 0.3 changes the stream name of the integration to
`Custom-AntipastarEvents` if it had the old default. Deploy the template again with the
name of the existing DCR (`--parameters dcrName=dcr-pastegate`, or the name you chose):
the DCR keeps its immutable ID and endpoint and gets the new stream and table, so the
integration needs no other change. Do this right before or after the update; until
then Azure rejects the events and Antipastar keeps them and retries (see above). The old
table stays with its data; to query both, use
`union PastegateEvents_CL, AntipastarEvents_CL`.

## Queries

Events may arrive twice (at-least-once delivery). The queries remove duplicates on
`EventId` first and skip test documents. `TimeGenerated` is the time of the paste,
rounded to the minute.

Blocked pastes on hard-blocked websites, per website:

```kusto
AntipastarEvents_CL
| where TimeGenerated > ago(7d)
| where DeviceHash != "antipastar-test"   // test documents
| summarize arg_max(ReceivedAt, *) by EventId
| where Action == "blocked_hard"
| summarize Events = count(), Devices = dcount(DeviceHash), LastSeen = max(TimeGenerated) by Domain
| order by Events desc
```

Top rules, counting every finding of an event (not only the highest):

```kusto
AntipastarEvents_CL
| where TimeGenerated > ago(30d)
| where DeviceHash != "antipastar-test"   // test documents
| summarize arg_max(ReceivedAt, *) by EventId
| mv-expand Finding = Findings
| extend Rule = tostring(Finding.rule_id), FindingSeverity = tostring(Finding.severity)
| summarize Events = dcount(EventId), Devices = dcount(DeviceHash),
            PastedAnyway = dcountif(EventId, Action == "allowed")
    by Rule, FindingSeverity
| top 20 by Events
```

Devices with many events (for example as a scheduled analytics rule):

```kusto
AntipastarEvents_CL
| where TimeGenerated > ago(1h)
| where DeviceHash != "antipastar-test"   // test documents
| summarize arg_max(ReceivedAt, *) by EventId
| summarize Events = count(),
            Critical = countif(Severity == "critical"),
            PastedAnyway = countif(Action == "allowed"),
            BlockedHard = countif(Action == "blocked_hard"),
            Domains = make_set(Domain, 20),
            Rules = make_set(RuleId, 20)
    by DeviceHash
| where Events >= 10
| order by Events desc
```

Ingestion delay: from the paste to the server (includes the rounding to the minute
and the extension's offline queue) and from the server to Log Analytics:

```kusto
AntipastarEvents_CL
| where TimeGenerated > ago(1d)
| where DeviceHash != "antipastar-test"   // test documents
| extend Ingested = ingestion_time()
| extend PasteToServer = ReceivedAt - TimeGenerated,
         ServerToSentinel = Ingested - ReceivedAt
| summarize Events = count(),
            ServerToSentinelP50 = percentile(ServerToSentinel, 50),
            ServerToSentinelP95 = percentile(ServerToSentinel, 95),
            ServerToSentinelMax = max(ServerToSentinel),
            PasteToServerP95 = percentile(PasteToServer, 95)
    by bin(ReceivedAt, 1h)
| order by ReceivedAt desc
```

`DeviceHash` is pseudonymous. To find the person, an itsec or infosec user reveals the
identity in the Antipastar dashboard; every reveal is in Antipastar's audit log.
