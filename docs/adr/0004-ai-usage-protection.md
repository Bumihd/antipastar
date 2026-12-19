# ADR-0004: AI usage protection (browser AIDR)

- Status: proposed
- Date: 2026-12-19
- Target release: 0.6.0
- Related: ADR-0001, ADR-0002, ADR-0003, PRINCIPLES.md

## Context

"AI detection and response" (AIDR) is an emerging product category: visibility into the use of generative AI, detection of risky use, and response. Large vendors offer it as part of their platforms, usually priced on request and often with collection of prompts.

Antipastar already covers the most common risk: secrets and personal data pasted into AI tools, detected in the browser, reported to the organisation's SIEM. This ADR adds three features around that core without collecting content and without weakening the principles.

Not in scope: prompt injection, jailbreak detection, monitoring of AI agents or MCP traffic. These need the model's input and output and do not fit a privacy-first browser extension.

## Decisions

### 1. AI app catalog

- The extension ships a catalog of AI services: hostnames, display name, category (chat, coding assistant, image, meeting, translation) and vendor.
- The catalog is data, updated with extension releases. Organisations can add their own entries (internal AI tools) by policy or server, and mark entries as approved or not approved.
- The catalog is used by sections 2 to 4. It contains no code.

### 2. Shadow AI overview

The organisation sees which AI services are used, how often, and whether they are approved.

- Off by default. The organisation turns it on explicitly; the dashboard explains what is collected and recommends informing employees (works council, privacy notice).
- Collected per device per day: the catalog entry IDs of AI services that were opened. Nothing else: no URL, no page title, no time of day, no content.
- Reporting level decides the link to people (ADR-0001, section 8):
  - `aggregate`: counts per AI service per day for the whole organisation, no device reference. Default when the feature is on.
  - `device`: per pseudonymous device.
  - `identity`: only if the organisation's maximum level is `identity`, and shown only to itsec and infosec, audited.
- The dashboard shows: services in use, trend, first appearance of a new service, approved versus not approved. A new, not approved service can trigger a SIEM event.
- Standalone: the user sees their own AI service list locally, nothing is sent.

### 3. File uploads to AI services

The same check as for pasted text is applied to files that are uploaded or dropped into pages of catalog AI services (and to any site, if the organisation chooses).

- Covered: file inputs and drag and drop of files.
- Phase 1: text files read in the browser (`.txt`, `.csv`, `.json`, `.env`, `.yaml`, `.xml`, `.log`, `.pem`, `.key`, source code), up to a size limit (default 5 MB). Files over the limit or in other formats: optional warning "file could not be checked", configurable per organisation.
- Phase 2: text from Office files and PDFs, extracted locally in the browser. Only if it fits the performance budget of the extension.
- The file content never leaves the browser. Events carry the same fields as paste events, plus `kind: "file"` and the file extension, never the file name.
- Same decisions as for paste: warn, hard block, allow; same domain rules and policy precedence.

### 4. Approved accounts on AI services

Organisations often allow an AI service only with the company account (for example a business workspace), not with private accounts on the same domain.

- Where the vendor offers a documented header-based tenant restriction, the managed extension sets that header for the vendor's domains through `declarativeNetRequest`. Configured by policy only (`enforce` required), never by the user.
- Where no such mechanism exists, the extension does not guess the account from the page. The organisation can instead set the service to "warn" or "hard block" and allow its approved service by domain.
- The list of supported vendors and their mechanisms is part of the catalog and documented. A vendor is added only with a test.

### 5. Response

- Every finding of sections 2 to 4 is an event in the existing SIEM schema (new `event.action` values, schema version 2, documented).
- No automatic response beyond the extension's own decision (warn, block). Further response stays in the organisation's SIEM or SOAR.

## Principles check

- Protection never stops: all checks run locally, with or without server.
- Nothing leaves the device by default: section 2 is off by default and aggregate by default; sections 3 and 4 send no content.
- Local settings never weaken the organisation: approved/not approved and account restrictions come only from policy or server.

## Consequences

- New permission use: `declarativeNetRequest` with header modification (managed builds and policy only). The store listing must explain it.
- Performance budget for file checks in the extension, with tests on large files.
- Catalog maintenance: a small, reviewed data file with tests that every entry has a category and a vendor.

## Open questions

1. Should the shadow AI overview be available in the free plan of the hosted service?
2. Which vendors with documented tenant restriction headers are added first?
