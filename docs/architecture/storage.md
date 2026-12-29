# Storage architecture

## Scope and ownership

This document records the storage behavior used by P2 and later storage
extensions, including P7 historical analysis, P9 file activity, P10 network
evidence, P11 diagnostics, P16 profiler runs/samples, and P17 knowledge
metadata. SQLite remains the source of truth for normalized events. Process
instances, relations, and process-start bursts are versioned derived data.
Analysis never mutates or removes raw event rows.

## Ownership and threading

`StorageService` owns one named storage worker. That worker owns the
`EventStore`/SQLite connection and serializes database writes, queries, session
transitions, ETW start/stop, and ETL replay. The desktop update loop must not
call blocking `EventStore` methods or `submit_blocking`. `StorageService::start`
waits for the worker to open, migrate, and recover the database, while
`shutdown` waits for drain, checkpoint, and join. Call both from background
orchestration. Request methods return standard-library receivers so UI work can
poll replies without waiting on storage.

Historical process analysis runs on a separate named analysis thread with its
own read/write SQLite connection. The service first requests a storage flush,
then the analysis thread captures a maximum event ID and streams process events
through 1,024-row keyset pages. It feeds the same normalized process records to
the lifecycle analyzer and process-start burst detector. Event IDs above the
captured maximum are excluded from that pass, while event writes can continue.
Only one historical analysis task may run per service instance. The result
receiver reports an `AnalysisSummary`, and the UI can fetch bounded result
pages independently.

The external ingestion queue is a bounded `sync_channel`. `try_submit` returns
the event when full and increments the saturation and dropped counters.
`submit_blocking` is intended for non-UI import or producer threads. When the
queue is full it waits for capacity and increments the backpressure-wait count.
Events accepted before a session finish request are drained before its terminal
state is committed. Ingress is closed synchronously at the service boundary so
later submissions are rejected. The database also rejects inserts and repeated
finish transitions for terminal sessions.

Live ETW events use the P1 bounded collector queue. The storage worker drains
that queue into its in-memory batch and commits each batch transactionally. ETL
replay uses a separate bounded decoder channel and blocks its decoder worker
when the channel is full. ETL replay is rejected while live ETW recording is
active, since replay occupies the single storage worker and would otherwise
starve live collection.

## SQLite schema and migrations

The database uses SQLite WAL mode, `synchronous=FULL`, foreign-key enforcement,
a five-second busy timeout, and automatic WAL checkpoints. The current schema
version is 8 (`0001`–`0008`). A startup migration reads `PRAGMA user_version`.
Each migration is applied in an immediate transaction and updates
`user_version` only after all DDL succeeds. Migration
files are versioned and should remain immutable after a schema has been
released. A future schema change adds a new migration rather than editing an
already released migration.

`sessions` stores identity, name, recording state, start/end time, optional ETL
path, persisted event count, ETW loss counters, collector and storage queue
drops, callback/decode failures, and the latest diagnostic. `events` stores one
normalized process lifecycle event with a session foreign key, Unix nanosecond
timestamp, process action, PID, optional parent PID, image name, and command
line. P2 does not claim persistence for other event kinds.

The indexes match implemented lookups:

- `(session_id, timestamp_unix_ns, event_id)` supports ascending time-range
  pages with stable keyset cursors.
- `(session_id, process_id, timestamp_unix_ns, event_id)` supports PID-filtered
  pages.
- `(started_at_unix_ns DESC, session_id DESC)` supports reverse chronological
  session listings.

Migration `0003_analysis.sql` leaves `events` unchanged and adds versioned
derived tables for process instances, relations, unmatched lifecycle event
IDs, and process-start burst clusters. Process-instance lifecycle rows keep
`superseded_without_observed_exit` distinct from confirmed PID reuse because a
missing exit can also be caused by incomplete collection. Derived rows are
keyed by session, algorithm version, and stable relation/instance/cluster ID.
JSON columns hold entity and source-ID collections while timestamps, PID,
relation type, confidence, and algorithm version remain directly
indexable/queryable. Unmatched exits store the reported PID, a reason code, and
candidate process-instance IDs when ownership is ambiguous. The async detailed
query returns those candidates without assigning the exit to one of them.
Indexes support session/version/time scans, session/version/PID/time instance
queries, and unmatched-event lookup. Migrations 0004–0006 add file
activity/USN state, network evidence, and P11 diagnostic rule/task/report/
execution tables. Migration 0007 adds `profiler_runs` and `profiler_samples`;
migration 0008 adds `diagnostic_history`, history process/tag indexes,
`knowledge_cases`, `knowledge_case_tags`, and `knowledge_exports`. Their
semantics are summarized below and in the [data model](data-model.md).

Before publishing a replacement, storage verifies that each referenced source
event exists in the target session. The replacement transaction deletes and
inserts the selected algorithm-version rows as a unit. Cancellation is checked
before transaction start, while validating and inserting records, and before
commit. Returning a cancellation error drops the transaction and rolls back,
so a canceled recompute preserves the prior derived result set. Other algorithm
versions are retained. Raw evidence remains available through
`query_event_by_id`.

Process-start burst results retain their exact source event IDs, process
instance IDs, threshold, observed count, time window, confidence, completeness,
and algorithm/rule versions. Completeness is derived from persisted ETW event
loss, ETW buffer loss, collector/storage queue drops, decode errors, and
callback panic counters. Any nonzero counter yields `Incomplete`. The evidence
text reports the individual counters and their aggregate counter units. Buffer
counts are not represented as a count of missed events. All-zero counters yield
`Unknown`, since zero counters do not establish provider coverage or prove that
the trace contains every relevant event.

Result APIs return bounded pages for process instances, relations, unmatched
exit IDs or detailed candidate evidence, and process-start bursts, with stable
cursors and time/PID filters.
The analysis thread does not materialize raw event history. Derived graph pages
can therefore be displayed without loading the entire trace into UI memory.

Event pages have a maximum size of 10,000. A cursor compares timestamp and row
ID to avoid duplicates when multiple events share a timestamp. SQLite batch
inserts use `BEGIN IMMEDIATE` to acquire the write reservation before checking
session state and inserting a batch.

## File activity and USN Journal

Migration 0004 stores file activity separately from process lifecycle events.
It indexes session/time, file identity/time, path/time, PID/time, and source/time
and adds a partial unique index for USN `(volume_id, journal_id, usn)` records.
Typed file identity columns distinguish a session-scoped ETW file-object key
from a volume-scoped NTFS file ID. Missing timestamps, paths, identities, and
process values remain SQL `NULL`.

The storage worker drains bounded live FileIo collector batches and serves
asynchronous keyset-page and file-ranking requests. PID attribution uses the
same session's stored process lifecycle intervals and remains unknown when the
time is missing or no unique instance matches. UI queries do not open SQLite.

USN Journal state persists stable volume identity, journal ID, cursor, bounds,
continuity status, and any gap explanation. Each imported batch and its
advanced cursor are written in one SQLite transaction. A process restart can
replay a committed range without duplicating rows. Journal identity changes
and expired cursors record an explicit gap. A detected gap remains durable if
journal refresh or restart fails before a new batch can commit. File activity
queries derive a rename pair only from matching volume/journal/file identity,
complementary rename reasons, and no intervening rename record for that file
identity in USN order. A changed parent file ID is exposed as a move between
directory IDs. The relation does not resolve an absolute path and leaves the
original USN rows intact. USN access is read-only and does not create, delete,
or reset journals. See [file-system activity](filesystem.md) for source
evidence limits and UI behavior.

## Session lifecycle and recovery

Sessions transition from `recording` to `completed`, `failed`, or `interrupted`.
The service prevents submissions after a terminal request. At startup, any
persisted `recording` session is marked `interrupted`, with an end timestamp and
a recovery diagnostic. Rows from committed batches remain queryable. A batch
transaction is atomic, so an interrupted database write is fully committed or
rolled back.

Only one process may open a given database at a time. `EventStore` holds an OS
file lock on the adjacent `.lock` file for its lifetime. A second process gets
an explicit `DatabaseInUse` error before recovery runs, which prevents it from
marking another live process's session interrupted. The empty lock file remains
beside the database after normal close because the OS releases the lock when
the handle closes.

`StorageService::shutdown` is the deterministic lifecycle path. It marks an
active analysis cancellation flag, joins the analysis worker so its SQLite
connection and any transaction are released, then shuts down and joins the
storage worker. Call it from background orchestration because it waits for
worker completion. `Drop` requests cooperative analysis
cancellation and asks the storage worker to stop, but does not join the
analysis handle. This avoids an unbounded wait if `Drop` runs on the egui close
path. Cooperative analysis checks cancellation between pages, process records,
source validation chunks, and transaction rows.

## ETL files

Live capture writes a native ETL file under the configured ETL directory and
stores its path on the session. Replaying an existing ETL file creates a new
session and reads supported process lifecycle events through ferrisetw
`FileTrace`. The original ETL is retained and referenced by path. Replay
returns counts for decoded process records, persisted events, ignored events,
decode errors, callback panics, write-failed events, discarded queued events,
decoder backpressure waits, and committed batches, plus the last decode error.

A successful replay finalizes the session as completed and persists decode
errors, callback panics, and any callback-panic note in the session error. A
write or decoder failure finalizes the session as failed; unpersisted
write-failed and discarded queued rows are recorded in the session's
storage-queue drops, and the error message includes read, persisted,
write-failed, and discarded counts. Read and close failures are returned with
path context. ETL replay occupies the storage worker and is rejected while
live ETW recording is active. There is no user-facing ETL cancellation path:
the internal cancellation flag only stops the decoder after a storage write
failure or a disconnected channel. The bounded decoder channel blocks the
decoder under backpressure and counts waits. No resume marker is written, so
re-importing the same ETL file creates another replay session.

## Profiler storage, flush, and recovery

Migration 0007 adds profiler runs and samples. `StorageService` exposes
asynchronous create/insert/finish/list/get/query methods so desktop callers do
not open SQLite. `profiler_runs` records lifecycle state, light/deep depth, bounded
config and statistics JSON, sample and drop totals, and last error.
`profiler_samples` stores per-run unique sample IDs, raw QPC timestamps,
optional PID, non-null TID, optional process-instance ID, stack and symbol
status, and a bounded sample payload with keyset indexes. A sample insert batch
is atomic and capped at 10,000 samples; duplicate sample IDs in the same run
are ignored, and inserts are rejected after the run reaches a terminal state.

The desktop Advanced Profiler worker flushes collected samples in batches of
256 or every 250 ms and splits every write into storage-capped chunks of at
most 10,000 samples. On stop it drains accepted samples and calls
`stop_with_samples`; retained queued samples and counters are persisted even
when ETW shutdown reports an error. A sample chunk that fails to persist is
counted as a storage drop and recorded in run statistics and last error.
Startup recovery marks a persisted `recording` profiler run `interrupted` with
an end time and error; committed sample batches remain available. Samples that
were accepted into worker memory but never committed are lost, and there is no
resume path. The main function waits for background storage holders, including
the profiler worker completing final ETW stop and run finalization, before
shutting the storage service down.

QPC bounds in profiler sample queries are compared only within one run. QPC
timestamps are not wall-clock timestamps, and PID/TID do not by themselves
establish a process instance.

## Knowledge storage and archive semantics

Migration 0008 adds local knowledge metadata. `diagnostic_history` stores a
versioned P15 report snapshot with task ID, exact interval, scenario, case
type, severity, algorithm version, editable notes, tags, and archive state;
process filters and tags use separate indexed tables. `knowledge_cases` stores
user-authored case fields, bounded evidence and candidates with separate
`RuleFinding`/`AiInference` origins, optional explicit confirmation, and
archive state. `knowledge_exports` stores metadata for successful exports only
(template, format, redaction flag, optional history reference, creation time),
never report content or destination path.

Deleting a history row is reference-aware: if any `knowledge_cases` or
`knowledge_exports` row references it, the transaction archives the history
row instead of removing it, preserving the link and full P15 snapshot. Only an
unreferenced history row is deleted. The originating diagnostic task and raw
evidence are never deleted by knowledge operations. Case archival is
independent and reversible. Search and listing use validated keyset pages
(maximum storage page size 100); archived rows are excluded unless requested.
Case evidence is capped at 256 references and candidates at 32 per origin, with
separate `evidence_truncated` and `candidates_truncated` flags; see the
[data model](data-model.md). The desktop's 50-row pages with look-ahead,
background reply correlation, and case-draft isolation are UI-level behavior
over these storage APIs.

## Metric retention

Metric retention is configured through `StorageService::set_metric_retention`
and is disabled by default. It deletes only `metric_samples` older than the
cutoff; monitor run rows, profiler runs/samples, diagnostics, knowledge, and
ETL files are not purged by this path. The storage worker checks due retention
about every 60 seconds. Each pass deletes bounded batches of up to 4,096 rows
until the expired backlog is drained, a pass row budget of 131,072 rows is
reached, or the first batch has consumed the 10 ms time budget. If a budget
ends the pass while a full batch was deleted, the worker records the backlog as
pending and continues on a later loop tick after servicing pending controls and
events. A deletion error stops that pass, is recorded in metric statistics,
and does not set the pending flag. Callers can also invoke the bounded
single-batch `purge_metrics_before` API directly. No unbounded cleanup
transaction is used.

## Errors and loss accounting

The live statistics keep ETW lost events/buffers separate from collector queue
drops. Storage-wide statistics count accepted submissions, persisted records,
queue-full drops, blocking backpressure waits, failed-write events, failed
writes, and committed batches. `last_error` retains the latest write failure.
Session-scoped `storage_queue_drops` records bounded-queue losses for that
session. A storage batch that fails is counted as failed and dropped, its
transaction rolls back, and the caller receives the error when the operation
was synchronous. Background batch failures are also reflected in the shared
statistics and written to stderr. The service does not silently retry an
ambiguous transaction.

## Operational limits

- Historical process analysis runs on a separate read/write connection after a
  storage flush and captures a maximum event ID. Events written after that
  snapshot are excluded from the pass. Only one historical analysis task may
  run per service instance, and cancellation is cooperative at page, record,
  validation-chunk, and transaction boundaries rather than an interrupt of an
  active SQLite call.
- Live ETW recording and ETL replay cannot run together on the storage worker.
  ETL replay has no user cancellation and no resume marker across repeated
  imports.
- Profiler startup recovery only marks an interrupted run; samples still in
  worker memory are not recovered. There is no profiler retention or delete API
  in this version.
- Metric retention is the only automatic cleanup path and covers only metric
  samples. Diagnostics, knowledge, profiler, and ETL files are not purged
  automatically, and retention is disabled by default.
- Knowledge deletion archives a history row whenever a case or export links to
  it; content removal is not immediate while links remain. Source diagnostic
  tasks and raw evidence are never deleted by knowledge operations.
- Plugin package state lives outside SQLite and is serialized only within one
  process; there is no cross-process store lock.

## Validation boundaries

Unit and integration tests cover schema migrations (including v2-to-v3,
v5-to-current, and v7-to-v8 upgrades), WAL mode, keyset and PID queries,
session terminal enforcement, exclusive database ownership, bounded queue
pressure, accepted-event draining, abrupt-process recovery, profiler run/sample
lifecycle and recovery, knowledge delete/archive preservation and truncation
flags, bounded multi-batch retention, and a one-million synthetic-event
persistence/query workload. A Windows integration test starts
real ETW, captures ETL, checks a child process's persisted start/exit events,
then replays the ETL. P7 storage tests check burst evidence and raw-event
traceability, unknown versus incomplete collection status, canceled recompute
preservation, and explicit shutdown joining. That ETW integration requires
sufficient provider tracing rights and cannot be accepted from a compile-only
result.
