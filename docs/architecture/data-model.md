# Event and entity data model

## Raw events

`TraceEvent` is the normalized in-memory P1 event. Its current supported kind
is `ProcessEvent`, with a wall-clock timestamp, start/exit action, process ID,
optional parent PID, optional image name, and optional command line. Persisted
events receive a SQLite `event_id` scoped by `session_id`. The pair
`(session_id, event_id)` is the stable reference used by diagnostics and P7
analysis. The database row ID is not part of the original ETW payload.

Provider ID, provider event ID, thread ID, and exit status are not retained in
the process-event table. File activity is stored in a separate typed table and
is not assigned a `TraceEvent` ID. Queries and UI must not imply that a
normalized file observation is a preserved raw ETW payload or can be looked up
through `events.event_id`.

## File activity observations

P9's `FileActivityEvent` records source (`RealtimeEtw` or `UsnJournal`),
observation semantic, operation, optional outcome and timestamp, optional PID
and TID, optional identity, path, size, and optional raw USN record. A
`KernelFileObject` is scoped to one ETW session. A `VolumeFileId` is scoped to
one NTFS volume and preserves its USN record width. These identity types cannot
be equated. Unknown process, path, size, timestamp, or identity values remain
absent.

Live FileIo operation observations may report create, read, write, rename, and
delete activity. They do not necessarily prove that an operation succeeded or
establish exact content changes. USN records preserve the change-reason mask,
sequence number, file and parent IDs, FILETIME, and UTF-16 name. Data-change
reasons remain `ContentDataChanged` observations and are not converted into
read/write event counts. If one USN record has several recognized reason
categories, its summary operation is `MultipleChangeReasons` while the exact
mask remains on the record. USN records do not identify the actor.

FileIo PID/time attribution is resolved only when exactly one process instance
in the same session contains the observation time. Multiple candidates are
marked ambiguous. Missing matches or timestamps stay unknown. PID alone is not
a stable process identity.

## P15 diagnostic evidence

P15 cases preserve event, metric, file-activity, network-event, rule-execution,
process-instance, and relation references in separate typed namespaces. Metric
references include the monitor run ID and metric row ID. Event, file, and
network references retain their own session-scoped row IDs. P15 source
observations are re-queried only within a saved diagnostic task's time window
and are bounded per source. Missing identity joins stay unknown. Candidate
scores represent evidence support and do not change the semantics or identity
of the original source rows.

## USN checkpoint and continuity

Per-volume journal state contains stable volume ID, drive root, journal ID,
last-read USN, retained `FirstUsn`/`NextUsn` bounds, continuity status, and a
gap explanation. USN records are deduplicated by `(volume ID, journal ID,
USN)`. The batch rows and next cursor commit in one transaction. Journal
replacement or an expired cursor is recorded as a gap before reading resumes
at the current retained boundary. The cursor does not imply that older records
or every read and write operation were observed.

Stored file-activity queries may expose a derived rename pair when old-name and
new-name records have the same volume, journal ID, and file ID, with no other
rename reason for that file ID between their USNs. Both source rows remain
unchanged. Different parent file IDs indicate a move between directory IDs.
Names remain individual directory-entry names. No absolute path or hard-link
target is inferred, and unmatched records remain unpaired.

## Network observations and connections

P10 `NetworkEvent` records provider GUID/name, event ID and version, timestamp,
semantic kind, optional protocol and local/remote tuple, optional PID and
`ProcessStartKey`, optional provider connection key, status, byte size,
provider-reported retransmission count, timeout kind, direction, and
process-attribution state. SQLite assigns a network-event row ID scoped to a
trace session. It is separate from `events.event_id`; it identifies the
normalized ETW evidence row and does not imply that original binary payload
bytes were retained.

Connection identity uses `(session, provider GUID, provider key, generation)`.
Kernel-Network `connid` and TCPIP `Tcb` values therefore remain separate even
when tuples and timestamps match. Tuple reuse does not merge connection
instances. Key reuse increments generation, while an observed reuse without a
close is labeled uncertain. Missing provider keys remain unassociated.
Connection summaries keep the count of observed retransmit records separate
from the latest provider-reported retransmission count. Timeout lifecycle
records retain their provider-reported subtype.

Process attribution requires a unique process-instance match. Comparable
provider and process-instance start keys must match. When the process model
does not retain a comparable key, a unique same-session PID lifecycle interval
may resolve attribution. Missing or multiple candidates remain unknown or
ambiguous. Interface-level metric samples never receive a process identity.

## Network analysis findings

Network findings retain a versioned rule ID, type, start/end interval,
threshold, observed value, original network-event IDs, connection IDs,
process-attribution evidence, confidence, and interpretation limits. The
implemented rules cover overall and resolved-process connection-attempt
bursts, repeated connection failures, timeout bursts, reset bursts, and
provider-reported byte volume. Event-backed patterns do not establish application behavior or
causality. Overlapping P6 samples may be attached as temporal associations
only when a caller supplies their source IDs and aligned interval, and the
association text explicitly rejects causal interpretation.

## Process instances

P7 derives process instances from stored lifecycle events. The process instance
identity is scoped to its session and start event ID, not only to PID. Each
instance retains PID, optional parent PID and resolved parent instance,
start/end timestamps, image name, command line when supplied, start/exit event
references, and lifecycle-resolution status. The event ID makes multiple uses
of a recycled PID distinct and gives an auditable origin for each identity.

An instance with no matching exit has an unknown end time and duration. An
exit with no unique active instance remains an orphan event. If overlapping
starts make PID ownership ambiguous, the algorithm records the ambiguity
instead of forcing an association. No exit status is available in the current
source, so abnormal-exit status remains unknown.

## Relations

Relations are derived records with a session-local stable ID, algorithm
version, relation type, source event IDs, source entity IDs, confidence,
evidence text, and time range. Parent/child identity links can only be emitted
when the child start event supplies a parent PID and a unique matching parent
instance is active at that time. Unresolved parent PIDs are retained as
unresolved evidence. File and network entities require source-specific IDs
that the current ETW model does not provide.

## Process-start anomaly cluster

The first event-backed anomaly cluster is a configurable process-start burst.
Its result includes a stable cluster ID, rule ID/version, algorithm version,
window and threshold, observed count, start/end timestamps, process-instance
IDs, distinct PIDs, exact source event IDs, confidence, and collection
completeness. The default rule uses rolling five-second windows and at least
20 observed process starts. Overlapping qualifying windows merge into an
episode that retains the exact event set, peak window count, and
qualifying-window count. It is an inferred activity pattern and does not imply
malicious intent or causation. Completeness defaults to unknown unless the
persisted session provides loss evidence, in which case it is marked
incomplete with the known counters. The current rolling-window semantics use
algorithm `process-start-burst-v2` and rule version `2`.

## Metrics and events

P6 metrics have their own database identity and may use `(PID, process
creation-time)` for process-scoped samples. That identity is not automatically
equivalent to a P7 process instance because the data comes from a separate
sampling run and clock/session boundary. An explicit cross-source adapter must
define matching, time coverage, and confidence before joining metric samples
to trace-session process instances.

## Storage invariants

- Raw event rows are append-only evidence for the current storage API.
- Derived analysis rows are versioned and can be replaced by recomputation.
- Every relation source event must resolve to an event in the same session.
- A missing source event, PID ambiguity, missing status, or unsupported event
  family stays explicit and must not become a fabricated value.
- Time-window queries use bounded pages and stable timestamp/row-ID ordering.
- File activity uses independent indexes and keyset pages. Missing timestamps
  and unresolved paths remain absent rather than becoming zero or guesses.
- Network events and provider-key connection generations use separate indexed
  rows and preserve provider namespace. Interface metrics remain separate from
  provider-reported process and connection byte observations.
- USN Journal access never creates, deletes, or resets a system journal.

## P15 diagnostic cases and evidence

P15's `DiagnosticCase`, `DiagnosticFinding`, `CandidateCause`,
`DiagnosticTimeline`, and `DiagnosticReport` are derived in-memory models over
a stored P11 task report. A candidate retains its source finding IDs and
exact source-row references. Process metrics use `(monitor_run_id, metric_id)`
and are not implicitly joined to ETW `session_id` values. File and network
rows retain their own table IDs, while P7 process and relation IDs remain
session scoped.

`CauseEvidenceLevel` distinguishes direct source evidence, strong correlation
through a shared stable process-instance identity, temporal correlation,
inference, and unknown evidence. The score is ordinal and its per-factor
rationale is stored with each candidate. A confidence field describes
observation support and source quality, not a probability of causation. No
candidate removes, rewrites, or replaces the raw evidence. Reports preserve
collection coverage and known loss/truncation state. A dedicated durable P15
table is not added because the current report can be deterministically
recreated from the existing saved rule report.
