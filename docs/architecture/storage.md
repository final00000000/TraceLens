# Storage architecture

## Scope and ownership

This document records the storage behavior used by P2 and the P7 historical
analysis extension. SQLite remains the source of truth for normalized events.
Process instances, relations, and process-start bursts are versioned derived
data. Analysis never mutates or removes raw event rows.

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
a five-second busy timeout, and automatic WAL checkpoints. A startup migration
reads `PRAGMA user_version`. Each migration is applied in an immediate
transaction and updates `user_version` only after all DDL succeeds. Migration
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
queries, and unmatched-event lookup.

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
stores its path on the session. Replaying an existing ETL file creates a
completed session and reads supported process lifecycle events through
ferrisetw `FileTrace`. The original ETL is retained and referenced by path.
Replay counts decoded process records, ignored events, parse errors, batches,
and decoder backpressure. ETL read and close failures are returned with path
context.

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

## Validation boundaries

Unit and integration tests cover migration (including v2-to-v3 upgrade), WAL
mode, keyset and PID queries,
session terminal enforcement, exclusive database ownership, bounded queue
pressure, accepted-event draining, abrupt-process recovery, and a one-million
synthetic-event persistence/query workload. A Windows integration test starts
real ETW, captures ETL, checks a child process's persisted start/exit events,
then replays the ETL. P7 storage tests check burst evidence and raw-event
traceability, unknown versus incomplete collection status, canceled recompute
preservation, and explicit shutdown joining. That ETW integration requires
sufficient provider tracing rights and cannot be accepted from a compile-only
result.
