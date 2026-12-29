# Diagnostics architecture

## P4 scope and current boundary

`tracelens-analysis` implements deterministic rule evaluation over caller-
supplied typed observations. It does not collect data, query SQLite, or run on
the desktop update loop. `tracelens-export` serializes and reloads the
diagnostic report as versioned JSON.

The production collector and store currently cover process lifecycle events
only. They do not provide CPU samples, disk I/O samples, file operation events,
or process exit status. Therefore the diagnostics library can evaluate these
rules when an adapter supplies the required records, while current desktop and
stored-session flows cannot produce those findings. Missing input is represented
by an `InsufficientData` rule assessment rather than an empty success claim.

## Input and evidence contract

An `AnalysisInput` contains one explicit time range, optional stored session ID,
metric samples, file activity observations, process exit observations, and
source completeness records. Inputs outside the requested range, non-finite
metrics, invalid IDs, or cross-session stored-event references are rejected.

Metric samples include a stable source and sample ID, metric family, interval,
scope, and value. CPU is represented as percent in the range 0 through 100.
Disk I/O is represented as bytes per second. Each file operation and process
exit observation carries a stable evidence reference. Stored events use their
session and event row IDs. Metric samples use their source and sample IDs.

Each finding embeds a bounded list of references and evidence summaries. If a
finding exceeds the configured evidence limit, its `evidence_truncated` flag
and exact `total_evidence_count` state that fact. The default limit is 10,000
references per finding. Callers choose the source label used for file activity,
which allows a path to be redacted or bucketed before analysis and export.

## Rules

Rule IDs and version 1 parameters are included in every finding.

- **CPU threshold run** groups samples by process and device scope. The default
  threshold is 90 percent for at least two consecutive samples, with no more
  than a two-second gap. A configured threshold match describes measured CPU
  utilization and does not attribute a cause.
- **Disk I/O threshold run** groups bytes-per-second samples by process and
  device scope. The default threshold is 100,000,000 bytes per second for at
  least two consecutive samples, with no more than a two-second gap. Adapters
  must document whether their measurement represents requested or physical I/O.
- **Unexpected process exit status** compares a recorded status with the
  configured expected status, which defaults to zero. A mismatch is reported as
  a status deviation. It is not described as a crash, and it does not explain
  why the process exited. A missing status makes that record unevaluable.
- **High-frequency file activity** counts operations by process and optional
  caller-provided resource label in fixed windows aligned to the requested
  interval. The default threshold is 100 operations in 60 seconds. A partial
  final window is not evaluated.

These are explicit threshold rules rather than learned baselines. Their
parameters are configurable and are serialized into each finding so the result
can be interpreted and reproduced.

## Completeness and confidence

Completeness is supplied by the source adapter and scoped by source and time
range. It includes a state (`Complete`, `Partial`, or `Unknown`), observed and
optional expected record counts, separate ETW event/buffer, collector queue,
storage queue, and decode-loss counters, missing intervals, and notes. Zero
loss counters by themselves do not establish complete data.

Confidence describes how strongly the supplied evidence satisfies the stated
rule. High confidence requires an explicit complete coverage record spanning
the finding, no reported loss or gap, and no conflicting incomplete coverage
metadata. Unknown or partial coverage and any recorded loss reduce confidence
to low. Confidence is not a probability of causation.

## Export and thread behavior

`DiagnosticReport` has schema version 1 and includes rule assessments, findings,
evidence references, completeness, and confidence rationale. JSON export is
deterministic for the same report and can be parsed only when the schema version
is supported. The APIs are synchronous and pure except for the explicit
path-based export function. Callers must keep file I/O off the egui update loop.

No diagnostic data is uploaded. Export may contain caller-provided process
names and resource labels, so the caller is responsible for the destination and
for applying its privacy policy before constructing observations.

## Validation boundary

Regression tests use clearly local in-memory observation fixtures. They verify
threshold boundaries, consecutive samples and gaps, missing status, empty and
unavailable sources, fixed-window file counts, evidence identity and truncation,
loss-degraded confidence, session reference validation, and JSON round trips.
These fixtures validate rule semantics. They do not establish that Windows ETW
or a performance counter adapter supplies the required production data.

## P15 system issue localization

P15 adds the unified case and evidence models in
[`diagnostic-evidence.md`](diagnostic-evidence.md). The `Diagnostics` page
performs bounded SQLite queries for the saved P11 task's exact session, metric
run, and time interval on a background worker. It then shows source coverage,
findings, candidate ordering, limitations, recommendations, and evidence
navigation. Per-source source-row queries are capped at 10,000 rows.

The host also queries P7 process lifecycle instances and attaches a process
reference only when one same-session instance uniquely matches both PID and
observation time. Ambiguous or missing matches remain unknown. P7 relation IDs
are not joined into the P15 case. Current detectors report sampled CPU
thresholds plus sustained system CPU at or above 95% and process CPU at or
above 90% for at least 30 seconds. Sustained runs require at least three
samples and are split at observed gaps over five seconds. They retain exact
metric references and report utilization only. Other signals include
physical-memory pressure and per-process memory trends, disk and network
thresholds, process/file/TCP event-rate bursts, and process creation to first
observed associated file/TCP activity delays of at least five seconds. That
startup interval is not application-ready time. These signals do not establish
causation. There is no standalone before/after stall baseline,
thread scheduling attribution, call-stack cause, heap-leak proof, or
request-level disk latency percentile source. A no-match result remains
distinct from proof of no issue.
