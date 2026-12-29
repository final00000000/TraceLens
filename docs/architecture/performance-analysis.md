# Performance analysis architecture

## Scope and evidence boundary

P8 analyzes persisted P6 metric samples and P7 process lifecycle evidence. It
does not add a new ETW provider or infer measurements that the current sources
do not produce. Each aggregate retains the IDs, source, scope, time interval,
sample count, and collection status of the observations used to calculate it.

P6 supplies sampled system/core/process CPU utilization, cumulative process CPU
time, context-switch rate, system and process memory, disk throughput/IOPS and
interval-average response counters, plus process I/O byte rates. The samples
are stored independently from P7 ETW sessions. A P6 process identity is
`(PID, creation FILETIME)` and must be preserved when aggregating process data.
An unavailable or invalid sample is excluded from numeric calculations and
reported as incomplete evidence, never converted to zero.

The P8 process-event schema contains process start and exit events only. It
does not contain thread scheduling, sampled instruction pointers, call stacks,
module maps, file I/O requests, or per-request disk completion latency.
Performance Lab therefore does not provide thread CPU or scheduler analysis,
stack-based function/module hotspots, call trees, Flame Graphs, or
request-level disk latency, and it must show that source boundary instead of
drawing an empty or synthetic stack view.

P16 adds a separate sampled-profiling path instead of retrofitting P6/P7
records: `tracelens-etw` owns a kernel SampledProfile and optional StackWalk
collector, `tracelens-analysis::profiler` parses bounded StackWalk payloads
and computes call-tree, hotspot, module, and folded-stack analysis for
caller-supplied records, and `tracelens-platform-windows` provides a local
DbgHelp-backed `SymbolResolver`. SQLite migration 0007 and `StorageService`
persist profiler runs and raw QPC samples, and the Advanced Profiler page
drives collection and bounded sample-detail views. These P16 APIs do not feed
Performance Lab, which still analyzes persisted metric runs. Product call-tree
and Flame Graph views remain withheld until real StackWalk frame order and
completeness are validated; the local symbol resolver is not yet connected to
the profiler's sampled module mappings.

## Sample-based calculations

The analysis crate receives typed, already-persisted observations. It performs
bounded aggregation over caller-provided pages and does not open SQLite or
collect telemetry. CPU summaries distinguish system, processor-instance, and
process-instance scopes. Process CPU utilization distributions rank processes
with valid samples. Process CPU time is calculated as a first-to-last delta of
the cumulative `GetProcessTimes` user-plus-kernel counter, grouped by
`(PID, creation FILETIME)`. A single cumulative observation is not treated as
CPU time consumed, and a counter rollback invalidates that process summary.
CPU utilization percentiles describe sampled observations rather than the
share of scheduled CPU time or thread wait time.

Memory summaries keep working set and private bytes separate. They report
observed peak and first-to-last change over the covered sample interval. A
growth rate is calculated only with at least two valid samples and a positive
elapsed interval. This is a reported trend and does not by itself classify an
abnormal growth incident because no user/profile threshold or validated
baseline exists. A sample gap, a process identity change, unavailable sample,
or a counter reset is retained as a coverage limitation.

Disk read/write bytes per second, IOPS, and PDH average response values are
summarized separately by physical/logical device scope. Any percentile across
PDH average response samples is a percentile of interval-average values. It is
not a request-level P50/P95/P99 latency. The current schema has no individual
request latency observations, so request-level latency percentiles and request
size distributions are unavailable. Every summary names its aggregation
method, sample count, time range, unit, and source scopes.

## P16 sampled profiling extension

P16 is a separate evidence path from P8 metric analysis. The collector uses
ferrisetw raw QPC callbacks in an owned kernel trace, with light mode capturing
sampled instruction pointers and deep mode requesting StackWalk records plus a
consumer-side frame cap. The Windows profile source chooses the sampling
interval; TraceLens does not configure or promise a fixed frequency. Raw QPC
timestamps stay in the run's session clock domain and are not wall-clock
times. Process-instance identity is unknown unless separate lifecycle evidence
proves it.

`tracelens-analysis::profiler` requires a caller-supplied validated
`StackFrameOrder`. Unknown order preserves records for inspection but
withholds call-tree and folded-stack output. When order is validated by the
caller, counts estimate the distribution of captured samples rather than
function execution time. The local DbgHelp resolver maps supplied PE images
and adjacent symbols without a symbol server or network access, but no
collector module load/unload stream is connected to it yet; unresolved frames
remain addresses.

The Advanced Profiler worker batches samples into storage, chunks final
flushes under the storage batch cap, and records failed writes as dropped
samples. Storage startup recovery marks an interrupted recording run
`interrupted`. The page reads stored samples only for a bounded detail view; it
does not aggregate stored data into call-tree or folded-stack/Flame Graph views
while frame order is unvalidated. A real privileged Windows run has not
delivered samples: session start failed with `ERROR_ACCESS_DENIED` on the local
non-elevated token.
Therefore frame ordering, stack completeness, sampling overhead, Windows 10
behavior, and symbol quality against real PDBs remain unvalidated.

## Run comparison and startup boundary

The analysis module validates recording metadata and offers exact-offset
comparison for caller-supplied aligned scalar series. The desktop currently
shows the compatibility assessment only. The persisted monitor schema has no
host identity/model, Windows build, declared cadence, aligned-window origin,
executable version, or missing-interval report. Consequently, every pair of
current persisted runs is marked not comparable and the UI withholds numeric
deltas and regression scores. This leaves P8's end-to-end comparison workflow
incomplete until those fields can be collected reliably. Differences, when
future data permits comparison, remain descriptive and do not establish a
cause.

The process provider's start timestamp is an observed process creation event,
not an application readiness marker. Metric runs are independent from ETW
sessions, so current data cannot reliably identify the first application
activity or join a process start to a metric run. Internal startup phases,
startup resource attribution, and a validated application startup duration are
therefore unavailable. Any future proxy based on the first sampled metric must
include sampling-interval uncertainty and must not be called application-ready
time.

## UI and task lifecycle

Performance Lab queries run through the asynchronous storage service and use
the existing bounded metric query limit of 4,000 rows. Analysis runs in a
cancellable background task, rejects stale results after filters or samples
change, and keeps charts and virtualized summaries within the selected window.
The UI discloses the cap, partial-run state, and dropped-sample count. Page
navigation does not start a monitor run. Local JSON export includes the
calculation version, selected run/result, sample IDs, source/scope, and
unsupported-data explanations. Recording comparison and startup readiness are
shown as unavailable when source metadata or ETW joins are absent. P16
collection and bounded sample-detail browsing are presented separately on the
Advanced Profiler page; no call-tree or Flame Graph product view is rendered
while frame order remains unvalidated.

## Validation

Unit tests cover percentile edge cases, empty and invalid samples, CPU
utilization and cumulative process CPU-time aggregation, memory trends, counter
resets, differing sampling cadence, run comparability, cancellation, and
source limitations. A 100,000-value synthetic distribution test checks
calculation behavior and is not a collector-throughput benchmark. P16 tests
cover 32/64-bit StackWalk payload parsing, truncation and malformed input, frame
order handling, inclusive/exclusive sample accounting, module/function
hotspots, folded paths, filters, DbgHelp address-range and missing-symbol
states, and profiler storage lifecycle/query behavior. Those are unit checks
with synthetic inputs; the ignored real kernel profiler test failed at session
start with `ERROR_ACCESS_DENIED` in the current environment. Real Windows
metric evidence remains governed by the P6 integration test. No P8 or P16
result claims thread scheduling, a fixed sampling frequency, validated frame
order or stack completeness, real PDB symbol resolution against application
symbols, request-level disk latency, internal startup phases, or a complete
cross-run comparison workflow.
