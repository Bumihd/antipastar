# ADR-0003: Hosted service, plans and trials

- Status: proposed
- Date: 2026-12-19
- Target release: 0.5.0
- Related: ADR-0001 (multi-tenancy), ADR-0002 (hosted authentication), PRINCIPLES.md

## Context

Antipastar will be offered as a hosted service in addition to self-hosting. Organisations need to try it before paying, the operator needs to grant longer trials to selected organisations, and small organisations should be able to use it for free. The operator has no access to tenant data (ADR-0001), so everything here works on organisation metadata only.

## Decisions

### 1. Signup

1. A person enters name, organisation name and e-mail, confirms the e-mail address and sets up a password with a second factor (ADR-0002, section 5).
2. The organisation is created with plan `trial`, the person becomes its admin.
3. The dashboard starts with the setup checklist (ADR-0002, guiding principle).

Signup protection: rate limits per IP, disposable e-mail domains refused, a challenge after repeated signups from the same source. Signup can be switched off for the deployment (invitation only).

Self-hosted: there is no signup. Everything in this ADR except plans and trials is off unless `HOSTED_SERVICE=true`.

### 2. Plans

| Plan | Devices | Duration | Features |
|---|---|---|---|
| `trial` | unlimited | 30 days by default | everything |
| `free` | up to a limit (default 25) | unlimited | dashboard, rules, SSO, second factor, history 30 days |
| `business` | as agreed | while paid | everything in `free`, plus SIEM integrations, groups and scoped roles, SCIM, retention chosen by the organisation |
| `provider` | as agreed | while paid | everything in `business`, plus delegations and the provider overview |

Security features (SSO, second factor) are in every plan. Organisations managed through a delegation are billed to the provider from the first device; the `free` plan applies only to organisations without a provider. When a customer revokes its last delegation, it becomes a direct customer with a new 30-day trial; no data is lost.

Prices are not part of the code or this repository. Limits and the feature set per plan are configuration, not code, so they can change without a release.

### 3. Trials

- Every new organisation starts a 30-day trial.
- A platform admin can, for any organisation:
  - extend a trial to a total of up to 90 days (or another length up to a configurable maximum),
  - start a new trial for an organisation whose trial has ended,
  - end a trial early,
  - convert a trial to `free`, `business` or `provider`.
- Every change records who made it, when, the old and new end date and a required reason. The change appears in the platform audit log and in the organisation's own audit log ("Trial extended to 2027-03-31 by the Antipastar team").
- Organisation admins see the remaining trial time in the dashboard and get e-mails 7 days and 1 day before the end.
- A platform admin sees only organisation metadata to do this (name, plan, trial end, number of enrolled devices, last activity). Never events, devices, users, rules or audit details (ADR-0001, section 5).

### 4. What happens when a trial or plan ends

Protection in the browser never stops. The extension keeps warning with the rules it has, whatever the plan state.

| State | Dashboard | Ingest | Data |
|---|---|---|---|
| trial or plan active | full | accepted | kept per retention |
| ended, grace period (14 days) | full, with banner | accepted | kept |
| suspended | read-only, export allowed | refused with a clear status; extensions keep their queue | kept |
| suspended for more than 90 days | — | — | organisation deleted as in ADR-0001, section 10, after e-mail warnings at 30, 7 and 1 days |

An organisation that ends a trial can move to `free` itself if it is within the free limits. Data is kept when moving between plans.

### 5. Device counting

Billing and limits count enrolled devices that sent data or fetched configuration in the last 30 days (`device_tokens.last_used`). With reporting level `aggregate` no event is linked to a device; counting uses only the token's last use. A device over the limit keeps its local protection; the server refuses its enrollment with a clear message to the organisation admin.

### 6. Platform console

- Separate application on a separate host, reachable only through VPN or zero-trust access, passkey required (ADR-0002, section 9).
- Functions: list and search organisations by name; show plan, trial end, device count, last activity, status; extend or start trials; change plans; suspend and resume; start deletion. Nothing else.
- Uses its own database role without access to tenant tables; reads only organisation metadata and aggregated counts through dedicated functions.
- Every action is audited with a required reason.

### 7. Billing

Not part of 0.5. Paid plans are set by a platform admin after an invoice is paid outside the system. A payment provider integration (for example Paddle as merchant of record) is a later decision and must not require storing payment data in Antipastar.

### 8. Legal and operational texts

The hosted service needs: terms of service, privacy policy, data processing agreement (GDPR Art. 28), list of subprocessors, technical and organisational measures, imprint. These are documents, not code; the dashboard links to them and the signup records which version was accepted.

## Phases

| Release | Scope |
|---|---|
| 0.5 | `HOSTED_SERVICE` switch, signup, plans as configuration, trials with platform extension (30/90 days), states and grace period, device counting, platform console, trial e-mails, acceptance of terms versions |
| later | payment provider, self-service plan change to `business` |

## Consequences

- Transactional e-mail is required (also for ADR-0002).
- The extension must handle "organisation suspended" without losing protection or events (keep queue, back off, show a neutral notice to admins only).
- Tests: every state transition, every platform action audited, platform role cannot read tenant data (cross-check like ADR-0001), trial end and grace period with a fixed clock.

## Open questions

1. Free plan limit: 25 devices, or another number?
2. Should SIEM integrations be part of the free plan for very small organisations?
