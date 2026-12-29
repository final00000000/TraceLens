# ADR-0002: Dedicated SQLite storage worker and recoverable sessions

- Status: Implemented, privileged ETW runtime validation pending
- Date: 2026-12-28
- Decision makers: TraceLens maintainers

## Context

P2 needs durable historical process events without blocking the desktop update
loop. The service must preserve a bounded ingestion contract, expose queue and
write loss, survive abrupt process termination, and retain native ETL files for
later replay. Concurrent SQLite writers could also make startup recovery mark a
live session incorrectly.

## Decision

Use one dedicated storage worker with a bounded standard-library sync channel.
The worker owns one SQLite connection configured for WAL and `synchronous=FULL`.
Writes are grouped by session in `BEGIN IMMEDIATE` transactions. Historical
queries and lifecycle commands are posted to the worker and return receivers.

Persist sessions and normalized process events in migration 0001 with indexes
for session/time, session/PID/time, and reverse chronological session listing.
Use timestamp plus event ID keyset cursors with a maximum page size of 10,000.
Mark leftover `recording` sessions `interrupted` during startup recovery.
Enforce recording state on inserts and terminal transitions. Hold an exclusive
OS lock on an adjacent database lock file so only one TraceLens process performs
recovery and writes a database at a time.

Keep native ETL files in the configured archive directory. Replay supported
process events through ferrisetw `FileTrace` on a bounded decoder channel.
Reject replay while live ETW capture is active because the single storage worker
must continue draining the live collector queue.

## Consequences

- SQLite and ETL work stay off the UI thread.
- A queue-full `try_submit` is observable and returns the unsaved event.
- Background batch failures remain visible in counters and diagnostics.
- A blocking producer can apply backpressure without dropping accepted events.
- Database access is single-process and startup recovery is conservative.
- ETL replay and live capture are serialized at the service boundary.
- A lock file remains beside the database after close and may require cleanup
  by packaging or user support tools.
- The P2 real ETW integration still requires a Windows token with provider
  tracing rights.

## Validation

- Storage unit tests pass for WAL migration, keyset queries, terminal-state
  enforcement, exclusive open, and abrupt-process recovery.
- Backpressure tests pass for queue-full accounting, blocking acceptance,
  finish draining, and rejection after terminal transition.
- Release one-million-event workload passed on Windows 11 Pro build 10.0.26200
  with 1,000,000 persisted events, zero losses, and observed throughput of
  about 80,244 events/s.
- The privileged real ETW plus ETL integration test is present and wired into
  Windows CI. The local invocation on 2026-12-28 failed at provider startup
  with Win32 error 5 (`ERROR_ACCESS_DENIED`) and is not accepted as passed.
