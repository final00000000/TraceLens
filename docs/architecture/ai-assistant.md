# AI-assisted diagnostics

## Status and scope

P12 adds an opt-in assistant over observations already persisted by TraceLens.
The assistant does not start collection, mutate the operating system, write to
the database directly, or execute provider-generated tools. It is a query and
presentation layer over the existing read-only `StorageService` methods.

`tracelens-assistant` owns the query plan, evidence types, payload limits,
provider interface, response validation, and report assembly. It has no
dependency on SQLite, ETW, or egui. `apps/desktop` owns background orchestration
and UI state. `tracelens-platform-windows` owns Windows Credential Manager
calls.

## Query boundary

The current natural-language planner maps supported Chinese and English
keywords to a fixed `QueryGoal` and allowlisted `SourceKind` set. It never asks
a model to generate SQL or a storage method name. A `QueryPlan` explicitly
contains the question, goal, absolute UTC interval, session and monitor-run
scope, optional PID filter, allowed sources, return fields, and record limits.
Plans are validated before any storage call. The maximum window is seven days,
the per-source page limit is 100, and the total evidence bundle is limited to
300 records and 256 KiB of serialized provider input.

Storage requests run on a dedicated assistant worker. That worker calls typed
read-only service queries and polls their replies with cancellation checks.
Provider requests run on a separate worker with an isolated Tokio runtime.
Neither storage waits nor HTTP requests execute in the egui update loop.

The current planner is deliberately narrow. It recognizes a fixed set of
diagnostic goals and provides a UI time-window selector and optional session,
run, and PID filters. It does not parse arbitrary calendar expressions,
entities, or free-form query syntax.

## Evidence and reports

Evidence identifiers are scoped by their actual storage namespace. Process
events use `(session_id, event_id)`, metrics use `(monitor_run_id, metric_id)`,
file and network observations use their session scope and stored row ID,
relations use session plus relation ID, and rule results use task, rule, and
version. A model response is accepted only when its summary and every
evidence-based inference cite references present in the exact query result.
Unknown references, malformed JSON, extra draft fields, and unbounded values
are rejected. Confirmed observations are assembled by the host from returned
records, never from model claims.

Reports distinguish host-derived confirmed observations, cited
evidence-based inferences, and unverified hypotheses. Coverage preserves
available, partial, unsupported, no-data, and failed states. Temporal overlap
is explicitly described as timing evidence and does not establish causation.
Process metrics that only contain PID and creation-time keys are not coerced
into the different `(session_id, start_event_id)` process-instance identity.

Clicking process-event evidence opens the exact stored event detail. Metric,
file, network, relation, and rule evidence opens its corresponding page and
keeps the exact evidence record visible in a focus panel. File, network, and
rule pages do not yet have general storage-service `get_by_id` methods, so the
assistant focus uses the record already returned by the bounded evidence query.
Conversation history and prepared evidence are retained in memory for up to 20
reports and are not persisted across app restarts.

## Performance and failure behavior

Every source query is bounded. Broad queries that reach session scan limits are
marked partial. A session index failure fails the assistant query instead of
being presented as an empty result. Cancellation is cooperative for storage
polls and HTTP. Dropping the assistant cancels and joins its workers. Provider
failure changes only assistant status and leaves collection, storage, and
non-AI diagnostics available.

The stored process-start observation is not an application-ready signal. The
assistant reports this measurement boundary for startup questions. It also
cannot infer function-level CPU stacks, uncollected hardware values, or other
data absent from a recording.
