# ADR-0012: Evidence-bounded AI assistant

- Status: Accepted for P12 implementation
- Date: 2026-12-29
- Decision makers: TraceLens maintainers

## Context

P12 needs natural-language diagnostics across heterogeneous event, metric,
file, network, relation, and rule records while preserving evidence scope and
local-first privacy. Giving a model SQL or database access would bypass those
boundaries and make evidence provenance difficult to validate.

## Decision

Add `tracelens-assistant` as a dependency-light domain crate. Convert supported
questions into validated `QueryPlan` values with fixed source enums, bounded
time windows, typed scope/filter fields, explicit return fields, and record
limits. The desktop performs only typed read-only storage calls in a background
worker. The provider receives a normalized evidence bundle, not database
access or tools. Host-generated facts and model-written claims are separate,
and every model-written summary or inference must cite evidence from that
bundle.

The default path is a local evidence summary. Local models use loopback
OpenAI-compatible endpoints. External HTTPS requests require an explicit
per-request consent after a data preview. External API keys use Windows
Credential Manager. Raw ETW payloads are not sent.

## Consequences

The storage boundary remains authoritative and model output cannot issue
commands or choose queries. Query and model work stay off the UI thread and
are cancellable. The current natural-language classifier is intentionally
limited, so arbitrary time-expression and entity parsing are not supported.
Conversation history is memory-only. Exact by-ID service queries do not exist
for every evidence kind, so non-process-event evidence navigation focuses the
record already present in the bounded query context.

## Validation

P12 tests cover fixed intent selection, query validation, payload redaction,
query and response limits, unknown evidence rejection, strict response fields,
provider endpoint policy, cancellation, timeout, and Windows Credential
Manager round trips. Workspace gates and local environment results are
recorded in `docs/WORKLOG.md`. Elevated ETW integration and Windows 10
acceptance are not implied by these checks.
