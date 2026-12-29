# Diagnostic evidence and root-cause ranking

## P15 ownership and data boundary

`tracelens-analysis::root_cause` owns the unified P15 case, finding, timeline,
evidence and candidate-cause models. It consumes a persisted P11
`DiagnosticRunReport` and an optional bounded set of source observations
provided by the desktop host. The analysis crate does not open SQLite, collect
telemetry, call a model, or mutate source rows. The desktop re-queries process,
metric, file, and network rows for the task's exact saved interval on a named
background worker. Each source query is capped at 10,000 records, with coverage
and query-limit state carried into the case. Historical network rows do not
depend on current live-collector status. Where only session-wide loss counters
exist, the UI identifies that measurement scope.

## Evidence identity

`DiagnosticEvidenceReference` keeps storage namespaces distinct:

- Process events use `(session_id, event_id)`.
- Metrics use `(monitor_run_id, metric_id)`. Metric run IDs are not treated as
  ETW session IDs.
- File observations use `(optional session_id, activity_id)`.
- Network events use `(session_id, network_event_id)`.
- Process-instance references carry their session-local identity after the
  host resolves one unique P7 lifecycle by PID and observation time. P7
  relation IDs are not joined into P15 cases yet.
- Rule references retain `(task_id, rule_id, version)`.

References are preserved from the P11 report and bounded source re-query.
Reference kind must match the declared source and invalid or context-mismatched
references are rejected or become visible limitations. A rule match window is
not used as a fabricated per-row timestamp. The UI's evidence actions reuse the
existing event, metric, file, network, relation, and rule navigation paths.
The file and network views may display a focus notice when the exact row is
outside their current bounded page.

The host queries P7 process lifecycles in the task's session and attaches an
instance only when exactly one lifecycle matches both the observation PID and
timestamp. A no-match or ambiguous match stays unknown. Metric samples may be
joined by the same unique session-scoped lifecycle check when their sample has
a process PID. P7 relation IDs are not joined into the case yet. PID-only or
timestamp-only matches never qualify as process identity.

## Candidate classification

`CauseEvidenceLevel` is an evidence-strength label, not a probability that a
candidate caused the issue.

- `DirectEvidence` means the matched rule has exact source-row references for
  the reported condition.
- `StrongCorrelation` requires overlapping evidence from independent source
  categories joined by the same stable process-instance identity.
- `TemporalCorrelation` means a different source has an overlapping finding
  window without a stable entity join.
- `Inference` means a candidate has support but no direct source observation.
- `Unknown` means no resolvable source reference is available.

Time overlap never becomes a causal statement. Multi-source overlap is shown
as temporal correlation unless a stable entity is shared. PID equality alone
does not establish identity, so PIDs from separate process instances are not
merged.

## Ranking algorithm

Algorithm version `evidence-ranking-v1` ranks candidates deterministically.
It starts with 45 points for direct evidence, 55 for strong correlation, 35
for temporal correlation, 20 for inference, or 0 for unknown evidence. It adds
3, 10, or 15 points for informational, warning, or high finding severity. Each
of the first ten unique source references adds two points. Independent source
categories add eight points each after the first, capped at three additions.
The fraction of the case window overlapped by the finding adds up to ten
points. The score subtracts coverage penalties for partial, unavailable, or
not-requested sources, reported loss units, query truncation, and explicit
counter-evidence. Coverage penalties cap at 35 points and counter-evidence
penalties cap at 32 points. The result is clamped to 0 through 100.

The score is an ordinal triage aid. It is not a calibrated likelihood, impact
estimate, or causal confidence. Ranking reasons expose each component. Unknown
evidence remains at zero. In the current P11 adapter, counter-evidence is not
automatically derived from non-matching rules because those executions do not
retain enough time-scoped evidence to support that interpretation.

Source-window association uses source-specific interval indexes. The
implementation avoids a full pairwise scan. A report is limited to 10,000
findings and 100,000 total evidence references. Exceeding either limit
returns an explicit resource-limit error.

## Confidence and limitations

The case confidence describes evidence support for reported observations. It
does not indicate causal probability. It is `Low` when there are no matched
findings, evidence references are absent, source coverage is partial,
unavailable, or not requested, loss is reported, or the query limit is
reached. Other accepted cases are `Moderate`. P15 does not emit `High` from a
rule report because zero loss counters and successful queries do not prove
complete provider coverage.

The system-stall case reports correlated observations, not a confirmed cause.
Current signal detectors cover sampled system/process CPU thresholds, sampled
disk throughput/IOPS/latency/queue/process-I/O values, total network
throughput/TCP counts, sampled physical-memory pressure, process memory trends,
bounded process/file/TCP event bursts, and process-creation to first observed
associated file/TCP activity delays. CPU thresholds do not explain why a
process used CPU. Thread scheduling events,
sampled call stacks, PDB symbolization, and function-level evidence are not
available. Memory growth remains a trend, not a memory-leak claim, because heap
allocation evidence is absent. Startup timing stops at the first observed
associated file or TCP activity and cannot report application readiness. Disk
process I/O counters retain their process-level measurement scope. TCP events
remain transport-layer evidence and do not establish application-layer
failure. File activity does not prove file-content changes, and USN changes do
not identify an actor.

Sustained CPU findings require at least 30 seconds of qualifying samples, at
least three samples, and no observed gap greater than five seconds. Larger
gaps split runs. A sustained finding preserves all metric references in its
run and does not attribute use to a thread or function. The system-stall
scenario still has no independent stall-window detector or pre/post baseline.
Startup observations currently measure only process creation to first
associated file or TCP activity. They do not compare separate launches or
include complete CPU, disk, or child-process startup phases. Event-burst
analysis currently returns the densest qualifying 60-second window per event
category. If one finding contains multiple process instances, its candidate
does not select one PID as the owner.

P15 does not add a database migration. The structured report is derived from
the stored P11 task report in memory and can be serialized by its serde model,
but a dedicated P15 export workflow and durable P15 result table are not yet
implemented.

## Validation

Unit tests cover exact event and metric reference preservation, bounded source
observation conversion, metric threshold and memory-growth signals, sustained
system/process CPU runs and gap splits, memory pressure pairing, process-start
and TCP-reset bursts, multi-process candidate ownership, time-window
validation, reference/source validation, coverage merging, history report
conversion, direct evidence, multi-source temporal overlap, shared stable
process identity, PID reuse separation, missing evidence, counter-evidence
penalties, no-match false-positive control, and large-report rejection. These
tests validate deterministic analysis behavior. They do not establish
privileged ETW or USN collection on Windows.
