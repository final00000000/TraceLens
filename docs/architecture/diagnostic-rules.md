# Diagnostic rules and workflows

## Ownership

`tracelens-analysis` owns versioned rule definitions, validation, bounded
evaluation, and typed executions. It is a pure library and neither collects
data nor queries SQLite. `tracelens-storage` owns durable definitions, tasks,
execution history, state transitions, and indexes. The desktop Diagnostics
page coordinates an explicitly requested one-time workflow on worker threads.

## Rule contract

Each `RuleDefinition` has a schema version, stable rule ID, positive immutable
rule version, priority, enabled state, conditions, declared sources, severity,
and descriptions. `conditions` supports event matching, metric comparisons,
metric trends, window counts, conjunction, disjunction, and conjunction within
a time window. Rules declare their source before evaluation. Unknown source
or required metric data is `InsufficientData`, not a negative measurement.
Higher priority determines stable evaluation order and does not suppress other
rules.

An optional, default-empty `evidence_references` field is available for
author-supplied calibration or regression references. It is metadata only.
The evaluator never treats those references as observations or finding
evidence. A runtime `RuleMatch` contains references from matched host-supplied
observations. Hosts must authorize and resolve each runtime reference.

Rules are validated at storage ingress and replay. Schema version 1 limits a
set to 1,000 rules and 100,000 observations, condition depth to 8, nodes to 64,
windows to 7 days, and output to 128 matches, 1,024 evidence references per
match, and 8,192 per rule. The whole replay shares a 10,000,000-unit operation
budget across all rules. Budget exhaustion returns `ResourceLimit` and fails
the task explicitly. An atomic cancellation flag is checked during validation,
scans, sorting, and combination.

SQLite migration `0006_diagnostics.sql` stores all rule versions under
`(rule_id, rule_version)` and enforces at most one enabled version per rule.
An existing version's definition is immutable. Its enabled state can be
changed. Editing creates a new version, and the previous enabled version is
disabled in the same transaction. A failed update rolls back both changes.
Tasks reference scenario and source IDs and record a finite timeout. Executions
store the exact rule ID and version used.

## Scenario workflow

Seven built-in templates describe required providers and metrics, recommended
duration, relevant rule IDs, output sections, and measurement limits. The
desktop presents a preflight and consent dialog before creating a task. On
Windows, the preflight checks whether the current token is elevated. Elevation
is advisory because provider access is decided by Windows per session.
Non-Windows builds reject live collection but allow stored-history replay.

After explicit consent, the background worker starts a process ETW session
with the bundled process, file, and network provider set. It starts the metric
sampler only for scenarios/rules that declare system metrics. Provider
selection is not yet scenario-specific. Startup failures remain in the report,
and data-source coverage marks unavailable, partial, and query-limited sources.
No long-running task is started without the user's action. The stop button
requests cooperative cancellation, stops active collectors, and records a
terminal state.

History reload uses the exact stored task, session, monitor-run and report
interval. It starts no collector and writes a new task and execution rows.
The rule test action evaluates the currently edited JSON as a transient next
version and does not persist that definition. Normal history replay uses the
currently enabled rule versions. These replay inputs are bounded to 10,000
rows per source. A reached limit is explicit in coverage. Process, file,
network and metric source availability follows each adapter's persisted or
live status. An unavailable source is not synthesized as a zero-value event.

The network and process rules use normalized host event names and store
event/sample evidence IDs. Time-window overlap is reported as temporal
evidence. It is not presented as causality. File activity rows have their own
stored identity and are not mislabeled as process `events.event_id` rows.

## Failure and thread boundaries

SQLite, rule replay, event queries, plugin registration, and plugin execution
run outside the egui update loop. Service APIs use asynchronous request/reply
channels; the workflow thread may wait for the storage worker, then the UI
polls its result. If collection-state persistence fails after a collector
starts, cleanup is attempted before returning. Errors are shown in task state,
diagnostic notes, or UI status when the storage service remains available.
Storage failures can prevent a terminal task state from being committed.

Cancellation is cooperative. The worker checks between collection polling,
source query phases, rule evaluation, and result writes. A storage request
already waiting on the storage worker cannot be interrupted. On app shutdown,
the Diagnostics state requests cancellation and joins the task worker so that
collector stop and resource release can finish. This can wait for an in-flight
storage operation.

The workflow currently starts the fixed combined ETW provider set. It cannot
reliably preflight each provider's effective access without starting its real
session. Windows ETW integration acceptance still requires a suitable token.
FileIo collector start status is not separately persisted, so zero file rows
cannot distinguish a quiet interval from every possible FileIo provider
startup failure. Source attribution and loss details are limited to the
available session statistics.

## Validation

Rule unit tests cover schema and source validation, multi-condition matching,
stable priorities, immutable history versions, static-reference separation,
insufficient input, history ordering, cancellation, operation budget, and
bounded output. Storage tests cover schema migration, version/toggle rules,
atomic rollback, task recovery, exact session/run lookup, and execution
history. Desktop tests cover seven scenario definitions, normalized metric and
network names, rule filtering/version choice, coverage and losses, and task
terminal decisions. WASM boundaries are described separately in
[`plugin-api.md`](plugin-api.md).

## P15 evidence ranking

P15 consumes a saved report and, on a background worker, re-queries the task's
saved interval from SQLite for process events, metrics, file activity, and
network events. Each source is bounded to 10,000 rows and its query limit,
coverage, and available loss counters are carried into the case. Original
event, metric, file-activity, and network-event row identities are retained.
Historical network queries use persisted rows even after the live collector
stops. If only session-wide loss counters are available, the case says so.

The P15 detectors describe threshold crossings and event-rate bursts. In
addition to saved P11 matches, the adapter reports sustained system CPU at
95% or above and sustained process CPU at 90% or above when at least 30 seconds
of high samples are present, with at least three samples and no observed
inter-sample gap greater than five seconds. A larger gap starts a new run. Each
finding retains its exact metric row references. Shorter runs may still appear
as ordinary threshold observations, but are not labeled sustained. These CPU
signals describe utilization and do not identify a scheduler, thread, or
function-level cause.

Detectors do not treat disabled rules, no-match executions, or missing rows as
negative proof. The current report and row adapters do not provide sufficient
time-scoped counter-evidence or confirmed cross-source process-instance joins
to establish a root cause.

Candidate scores are deterministic, bounded ordinal support values. They
combine evidence classification, severity, unique references, independent
source categories, window overlap, collection quality, and explicit counter-
evidence. `TemporalCorrelation` remains a relationship label and is never
rewritten as a cause. The detailed score and evidence contract is in
[`diagnostic-evidence.md`](diagnostic-evidence.md).
