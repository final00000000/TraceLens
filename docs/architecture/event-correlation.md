# Event correlation architecture

## P7 scope and evidence boundary

P7 adds deterministic, versioned analysis over persisted process lifecycle
events. The current ETW parser supplies process start and stop observations
with PID, optional parent PID, image name, command line, and timestamp. SQLite
assigns each persisted record a stable `event_id` within its trace session.
Those IDs are the canonical source references for analysis results.

The live production event stream does not currently include thread lifecycle,
file operations or file identity, TCP connection create/close records, or
process exit status. P7 must not invent those records. Process-to-file and
process-to-connection relations remain unavailable until a real provider and
persisted event schema supply their evidence. Interface-level P6 network
metrics do not establish process ownership.

## Process instances and PID reuse

A PID is an operating-system slot that can be reused. Analysis assigns each
observed process instance a session-scoped identity derived from the session
and its start event ID. The start event is retained as evidence. An exit is
matched only to the currently active instance for that PID in timestamp order.
An exit without a unique active start remains orphaned. A repeated start while
the same PID is already active is retained as an ambiguity rather than silently
closing or replacing the earlier instance. A later start after a matched exit
creates a new instance even when the PID is identical.

Parent PID values are associated with a parent process instance only when one
unique instance is active at the child start timestamp. Otherwise the parent
PID remains recorded and the parent instance is unknown. Parent/child edges
reference the child start event and any resolved parent start event. Process
duration is available only when both matched start and exit timestamps exist.
The current provider has no exit status, so an observed exit is not labeled a
crash or abnormal termination.

## Relation contract

Derived relations are versioned and separate from immutable raw events. Each
relation records a stable relation ID, session, source event IDs, source entity
IDs, relation type, confidence level, evidence description, closed timestamp
range, and algorithm version. A result can be deleted and recomputed from raw
events without rewriting them.

Confidence is evidence strength. `Direct` means a source record explicitly
identifies the relation. `Strong` means multiple consistent identity-bearing
records resolve an entity association. `Temporal` means only that observations
are near each other in time. `Inferred` means a documented rule or context
supports a tentative link. Temporal proximity alone never establishes
causation, and UI text must describe it as temporal co-occurrence.

## Analysis, storage, and cancellation

The correlation crate is independent of egui and SQLite. It accepts ordered,
event-ID-referenced process records and returns process instances, relation
records, and explicit coverage/ambiguity information. Its stateful analyzers
can accept live ordered events incrementally. Historical analysis reads a
bounded event-ID snapshot through keyset event pages. A cancellation token is
checked between pages, during event processing, and while results are written.
Results are transactionally replaced for the same session and algorithm
version after a complete analysis. A cancelled or failed run must not be
reported as a completed recomputation.

## Process-start burst rule

The current event stream can support one initial anomaly rule. The detector
counts observed process-start events in deterministic rolling windows and
merges overlapping qualifying windows into one episode. The default flags at
least 20 starts within 5 seconds. Every cluster includes its rule and algorithm
versions, exact source event IDs, process-instance IDs, distinct PIDs, total
observed count, peak rolling-window count, qualifying-window count, threshold,
time interval, and an `Inferred` confidence label. The description states that
the rule identifies an unusual pattern and establishes neither cause nor
intent. The algorithm is `process-start-burst-v2` and the rule version is `2`.

Collection completeness is separate from the pattern match. A known positive
ETW, buffer, collector, storage, or decode loss marks evidence incomplete.
Zero recorded loss does not prove complete provider coverage, so completeness
remains unknown without affirmative coverage evidence. File-activity,
disk-throughput, network-connection, and broad resource-anomaly rules require
their respective real persisted input sources and are not emitted from
process-start data.

The storage service exposes asynchronous raw-event lookup, cancellable
historical process-session analysis, and bounded time-range/keyset queries for
process instances, relations, unmatched exits, and start-burst clusters. The
correlation analyzers also accept ordered events incrementally. The current
live collector path does not persist incremental relation updates. The desktop
receives an analysis summary and requests rows in pages, retaining bounded
windows. It never performs SQLite scans or correlation on its update thread.
Selecting a relation, process instance, or burst can query its original event
IDs.

## Timeline and anomaly limits

The current Advanced Analysis view operates on bounded process-instance
timestamp windows and retains original event references. It displays process
start/exit activity and persisted parent-child relations. It is not a full
multi-provider event-density timeline and does not run arbitrary historical
scans from the UI. The process provider cannot support file activity, TCP
connection timelines, thread views, or event-level process I/O without
additional real sources. CPU and disk findings can only be surfaced when
adapters query real persisted P6 samples and preserve source IDs, status, and
scope. Unavailable inputs are presented as unavailable, not as zero.

## Validation

Regression tests should include PID reuse, unmatched and duplicate lifecycle
events, parent resolution ambiguity, same-timestamp ordering, deterministic
relation IDs, source-event traceability, cancellation, and recomputation from
stored source records. Windows provider access remains subject to the ETW
privilege and runtime-validation limits recorded in `WORKLOG.md`.
