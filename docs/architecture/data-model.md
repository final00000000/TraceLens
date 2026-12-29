# Event and entity data model

The SQLite schema is at version 8, covering migrations 0001–0008. Migration
0007 adds profiler run/sample persistence and migration 0008 adds local
knowledge history, case, and export metadata; both are described below.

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

## Profiler runs and samples

Migration 0007 persists P16 profiler runs and samples separately from the
process-event and metric tables.

`profiler_runs` stores `run_id`, a nonblank name, state (`recording`,
`completed`, `failed`, or `interrupted`), depth (`light` or `deep`), run
start/end wall-clock metadata, bounded `config_json` and `stats_json`, sample
and dropped-sample counts, and `last_error`. Run start/end times describe run
lifecycle only; individual sample time is not converted to wall-clock time.

`profiler_samples` stores `sample_row_id`, owning `run_id` (foreign key with
cascade delete), `sample_id` unique per run, raw `qpc_timestamp`, optional
`process_id`, non-null `thread_id`, optional `process_instance_id`,
`stack_status`, `symbol_status`, and a bounded JSON sample payload. Indexes
cover run/QPC/row ID, run/PID/QPC/row ID, and run/TID/QPC/row ID for stable
keyset pages. The payload retains raw instruction pointer and stack addresses,
stack and symbol status, and frames as received; it does not invent module or
function names or process instances. QPC timestamps are meaningful only inside
the same profiler run's session clock domain and must not be treated as
wall-clock timestamps or joined across runs without explicit conversion.
Repeating a `sample_id` in the same run is ignored rather than duplicated.
Startup recovery marks a persisted `recording` run `interrupted`; committed
sample batches remain queryable and no in-memory sample backlog is replayed.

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
- Profiler samples keep raw QPC timestamps in their run/session clock domain.
  PID or thread ID alone does not establish a process instance, and unknown
  module/symbol identity remains unknown.
- Knowledge history deletion preserves linked cases and exports by archiving
  the history entry instead of deleting it. The originating diagnostic task and
  raw evidence are never deleted by knowledge operations. Archived histories
  and cases are excluded by default and remain queryable when requested.
- Knowledge candidate provenance (`RuleFinding` versus `AiInference`),
  candidate counts, and separate evidence/candidate truncation flags are
  persisted; an inferred candidate never becomes a user-confirmed cause.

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

## Knowledge histories, cases, and exports

Migration 0008 adds P17 local knowledge storage; it references existing
diagnostic tasks and does not replace the source tables.

`diagnostic_history` stores `history_id`, `task_id` (foreign key to the saved
P11 task), editable title and notes, `tags_json`, `archived`, creation and
update times, exact start/end interval, scenario, case type, severity,
root-analysis algorithm version, and a versioned P15 `report_json` snapshot.
Process filters are indexed in `diagnostic_history_processes` by
`(session_id, process_instance_id, pid)`; tags are indexed in
`diagnostic_history_tags`. Search uses bound parameters, validated limits, and
keyset cursors over creation time and history ID. Archived rows are excluded
unless explicitly requested.

Deleting a history entry never deletes the originating diagnostic task or raw
evidence. If any `knowledge_cases` or `knowledge_exports` row still references
the history entry, deletion archives the history row instead so the linked
references and full P15 snapshot remain consistent; only an unreferenced
history row is removed. Archiving can be reversed through the update path.

`knowledge_cases` stores a user-authored title, problem description,
environment, symptoms, diagnostic process, solution, tags, creation time, and
bounded evidence and candidate JSON, with `task_id` retained. `history_id` is
optional and declared `ON DELETE SET NULL`, but linked histories are archived
rather than deleted as described above; the underlying task persists. Cases
are archived independently. `evidence_json` holds deduplicated evidence
references. `candidates_json` holds indexed candidates with origin
`RuleFinding` or `AiInference`; the envelope carries `candidates_truncated`,
which is distinct from the `evidence_truncated` column. `evidence_truncated`
reports that top-level case evidence or per-candidate evidence references were
dropped; `candidates_truncated` reports that rule-derived candidates or AI
inferences were dropped. Legacy bare candidate arrays decode with
`candidates_truncated = false`, while new writes always retain both flags.
Top-level case evidence is capped at 256 references; rule-derived candidates
and AI inferences are each capped at 32 (64 combined), and each candidate
keeps at most 32 evidence references. Tags are indexed through
`knowledge_case_tags`, and case search uses keyset cursors and validated
bounds.

`knowledge_exports` stores successful export metadata only: optional
`history_id`, template key, format (`json`, `markdown`, `html`, or `pdf`),
redaction flag, and creation time. It does not store report content,
destination path, or file name. A linked history entry is archived rather than
deleted so export references remain valid.

Case confirmation is optional and is populated only from an explicit user
confirmation. Saving a rule-derived or AI-inference candidate never promotes it
to confirmed status. The storage API can append AI-inference candidates while
preserving existing rule candidates, evidence flags, and confirmation; the
current desktop case form saves rule-derived candidates and explicit
confirmation rather than automatically persisting model output as case
candidates.
