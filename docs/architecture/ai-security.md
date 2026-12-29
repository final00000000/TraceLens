# AI assistant security and privacy

## Data access

- Built-in evidence summary is the default and makes no model request.
- The assistant only reads already stored TraceLens observations through typed
  `StorageService` APIs.
- Questions are converted to fixed typed query plans. The model cannot choose
  a query, table, SQL fragment, tool, command, or collector.
- Time windows, data sources, process/session scope, return fields, and record
  counts are validated before querying.
- External requests require a per-request confirmation after the UI shows the
  destination, time range, selected sources, record count, identifier fields,
  and whether sensitive details are included.
- External connection tests use a separate confirmation and send only a
  generic test prompt with no TraceLens telemetry.
- Sensitive process names, command lines, file paths, and network addresses
  are omitted from model payloads by default. Raw ETW payload bytes are not
  stored in assistant evidence and are never sent.

## Provider isolation

The model has no callable tools and the assistant crate has no database or
platform dependency. User questions and evidence are labeled untrusted in the
system prompt. Model output is parsed as a strict `ModelDraft`, then checked
against the source-reference allowlist and bounded field sizes. Extra fields
such as a tool call are rejected. The host constructs confirmed facts from
observations. Model text is still untrusted and is displayed as an
evidence-backed inference or an unverified hypothesis according to its typed
class.

Local model endpoints must use a loopback IP and HTTP or HTTPS. External
endpoints must use HTTPS, cannot contain URL credentials, query strings, or
fragments, and cannot target loopback. Redirects are disabled. A user-configured
external address can still be a private or organization-managed endpoint. The
UI shows the full configured endpoint before consent because the user is
responsible for verifying the selected recipient.

## Credentials and retention

An external API key is stored as a generic credential in Windows Credential
Manager for the current Windows user. It is not written to SQLite, ordinary
settings, reports, or application logs. The key is held in process memory only
while a provider request is prepared and active. Windows Credential Manager
protection follows the current Windows account and device security boundary.
On non-Windows hosts, secure key storage reports unsupported and external
provider requests are unavailable.

Assistant conversation history is memory-only and capped at 20 reports. Local
JSON exports are written beneath `%LOCALAPPDATA%\TraceLens\exports`. Reports
can still contain user-provided questions and normalized observation summaries.
Review the destination before sharing an exported report.

## Residual risks

Evidence citations prove that a referenced row was returned, not that a model's
natural-language interpretation is logically entailed by it. Treat inferred
causes and advice as review material. Data supplied to an external endpoint is
under that endpoint's own handling policies. API keys cannot be reliably
zeroized from all transient allocations after a request. Model prompts and
provider implementations remain subject to model and network failure.
