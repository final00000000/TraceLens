# ADR-0006: Versioned, evidence-referenced process event correlation

- Status: Accepted for P7 implementation
- Date: 2026-12-28
- Decision makers: TraceLens maintainers

## Context

P7 needs historical process lifecycle and parent/child analysis with stable
event traceability. Current stored ETW records provide process start/exit,
PID, optional parent PID, image name, command line, and timestamp. They do not
provide file identities, TCP connection identities, thread IDs, or exit status.
PID reuse means PID alone cannot identify a process lifetime.

## Decision

Use `(session_id, start_event_id)` as the stable derived process-instance
identity. Match exits only to a uniquely active instance for the same PID in
timestamp order. Resolve a parent PID to a process instance only when exactly
one matching parent instance is active at the child start. Preserve orphaned
and ambiguous lifecycle observations explicitly.

Keep analysis in an independent correlation crate. Version the lifecycle
algorithm as `process-lifecycle-v2` because PID-overlap cases are quarantined
as ambiguous instead of being forced into a prior instance. Detect process
start bursts with rolling windows, merge overlapping qualifying windows, and
version this behavior as `process-start-burst-v2` with rule version `2`.
Persist process instances
and relations in separate versioned SQLite tables, leaving raw event rows
unchanged. Relations retain their source event/entity IDs, confidence,
description, timestamp range, and algorithm version. Historical analysis and
queries use the background storage service, bounded event pages, and
cancellation tokens. The desktop renders persisted analysis asynchronously.

File, thread, and TCP connection relations are unavailable until their real
event sources and identities are collected and stored. P6 interface-level
network metrics are not attributed to processes. Temporal co-occurrence alone
is never presented as causation. Missing process exit status prevents a claim
that an exit was abnormal.

## Consequences

- PID reuse cannot merge successive observed process lifetimes.
- Re-analysis can replace derived records by algorithm version without
  modifying original evidence.
- Incomplete or ambiguous source data remains visible as unresolved evidence.
- The current P7 result has narrower entity coverage than the future target
  until file and connection provider records are added.
- Process startup/exit collection coverage remains limited by ETW privilege,
  provider loss, and the currently unverified Windows 10 path.

## Validation

Implementation validation is recorded in the P7 section of `WORKLOG.md`.
Required regression cases include PID reuse, unmatched exits, repeated starts,
parent ambiguity, same-timestamp ordering, cancellation, source-event lookup,
and deterministic recomputation. Windows privileged ETW results are reported
separately from cross-platform or local database tests.
