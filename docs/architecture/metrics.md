# System metrics architecture

## Scope and boundary

P6 adds system monitoring without extending ETW event collection or coupling
sampling to egui. `tracelens-metrics` owns the normalized metric model,
counter-delta calculations, independent group schedules, and sampler lifecycle.
`tracelens-platform-windows` owns Windows API and PDH calls. `tracelens-storage`
owns run metadata, bounded metric ingress, SQLite batches, history queries,
loss accounting, and bounded retention cleanup. The desktop posts asynchronous
service requests and renders bounded result sets.

The persisted `metric_id` is assigned by SQLite. Each typed sample stores a
timestamp, metric type, optional numeric value, unit, source label, scope,
optional process-instance identity, collection status, and optional error. A
sample marked `FirstSample`, `CounterReset`, `NoData`, `Unsupported`, or
`Failed` has no numeric value. `Failed` also carries a useful error message.
This prevents failed reads from being represented as zero.

## Sampling and lifetime

`MetricCollector` starts one named worker per monitor run. A source factory is
invoked on that worker so thread-affine handles such as PDH queries are created,
used, and dropped on the same thread. CPU, memory, disk, network, and GPU groups
have independent due intervals. Calls on one source instance are serialized.
The default intervals are 1 second for CPU, disk, and network, and 2 seconds
for memory and GPU. Callers may provide a different non-zero schedule.

The sampler submits batches through a non-blocking bounded metric queue. The
storage service records submitted, persisted, queue-saturated, failed-write,
and dropped sample counts. A rejected batch is counted and surfaced. Stopping a
run signals the sampler and joins it from the storage worker. The sampler
checks stop at least every 250 ms while idle. A synchronous Windows API call
must return before its worker can finish. The UI only submits the stop request
and polls its asynchronous response.

## Windows sources and measurement semantics

| Metric family | Source and scope | Notes |
| --- | --- | --- |
| System CPU | `GetSystemTimes` cumulative idle, kernel, and user times | Utilization is calculated from deltas. Windows kernel time includes idle time, which is subtracted once. The first sample has no rate. |
| Per-processor CPU, frequency, context switches | PDH `Processor Information` and `System` counters | Processor instance labels are retained. PDH rate counters require a subsequent collection. |
| Process CPU and CPU time | `EnumProcesses` and `GetProcessTimes` | Process identity includes PID and creation FILETIME to prevent baseline reuse across PID reuse. Process CPU percent is normalized to total logical processor capacity. CPU time is cumulative and emitted in nanoseconds. |
| System memory and commit | `GetPerformanceInfo` page counts multiplied by the returned page size | Total, used, available, commit used, and commit limit are stored in bytes. |
| Process memory | `GetProcessMemoryInfo` with `PROCESS_MEMORY_COUNTERS_EX` | Working set and private usage are stored in bytes. Private-usage deltas are per process instance and can be negative. Access failures are explicit. |
| Disk | PDH `PhysicalDisk` and `LogicalDisk` counters | Scope labels preserve physical versus logical instances. Read/write rates and IOPS are per second. Average response counters are converted from seconds to milliseconds. Process `GetProcessIoCounters` rates represent process I/O and are not attributed to a physical disk. |
| Network | `GetIfTable2` cumulative interface octets | Download and upload are per operational non-loopback interface. Aggregate totals sum operational interfaces. Virtual, bridged, or layered interfaces may overlap, so the aggregate can double count. A reset or a new interface starts a new baseline. |
| TCP | `GetExtendedTcpTable` owner-PID tables for IPv4 and IPv6 | The overall count includes all TCP states, with established count recorded in scope. Per-process samples count owner-PID rows and do not imply byte-rate attribution. |
| GPU | PDH GPU Engine, GPU Adapter Memory, and GPU Process Memory counters | Engine and adapter/process scopes are retained. Multiple engine values are not summed into a fabricated device-wide percentage. Availability depends on Windows counters and the active driver. |
| Temperature and power | No vendor-neutral source is used | Samples explicitly report `Unsupported`. They are never inferred from utilization. |

Process snapshots use current Windows process handles and creation times. A
process that exits or cannot be queried has no fabricated per-process value.
The CPU source emits a separate no-data coverage record with unavailable
snapshot counts. The next successful sample for an identity after its baseline
was removed is marked as a first sample. Process-level network byte rates are
not emitted because the interface source does not identify owning processes.

## SQLite schema and query strategy

Migration `0002_metrics.sql` adds `monitor_runs` and `metric_samples`. A monitor
run is independent of an ETW trace session and transitions through
`recording`, `completed`, `failed`, or `interrupted`. Samples reference their
run and are deleted when that run is removed.

The schema indexes run/time/ID for range scans, run/type/time/ID for metric
selection, run/process-identity/time/ID for process queries, and timestamp/ID
for retention cleanup. Time and metric-type filters compose with the run
predicate. Queries have a maximum of 10,000 records. The UI uses a 4,000-row
cap for the selected time window and can narrow by PID. Older history remains
available through the storage query API rather than loading the full database
into the UI.

The storage worker batches metric records with SQLite transactions and flushes
on batch size or its configured flush interval. Metric ingress uses a separate
bounded channel from process events. `set_metric_retention` enables periodic
deletion in bounded batches and `purge_metrics_before` exposes one bounded
cleanup request. Automatic retention is disabled by default. Operators must
configure it when database growth limits are desired. Retention removes raw
metric samples and is not a roll-up or archival process.

## UI behavior

System Monitor is a page in the existing eframe app. The user starts and stops
one monitor run through `StorageService`. Navigation does not create another
run. CPU, memory, disk, network, processor, process-memory, GPU, and detail
views read stored samples. Queries run on the storage worker and egui polls
receivers without waiting. Detail and process lists use egui row
virtualization. A time-window query is capped at 4,000 rows and visibly warns
when it reaches that limit. Status, source, unit, scope, and error are retained
for sample details. No product runtime data is synthesized for unsupported
platforms.

## Validation boundary and risks

Unit tests cover CPU formulas, process normalization, page conversion, counter
resets, sampling intervals, error states, and stop/join lifecycle. SQLite tests
cover run persistence, filtering, bounded retention cleanup, backpressure,
interrupted-run recovery, and storage accounting. The Windows integration test
uses real system APIs and checks CPU, physical memory, the test process working
set, device counter status, and explicit unsupported temperature and power.
Its current assertions do not require positive numeric disk, network, or GPU
activity because those values can legitimately be zero or unavailable on a
host. Windows 10, multiple GPU vendors, high processor-group counts, and manual
interactive page acceptance remain unverified.

The aggregate network rate can overlap across virtual interfaces. PDH counter
availability varies by system language, installed counter set, and driver.
Process enumeration has per-process access limits. High process counts can
create many sample rows per interval. Retention is opt-in, so long-running
monitoring can grow the database until a retention policy is configured.

## P8 performance analysis

Performance analysis consumes stored `MetricSample` values and preserves the
SQLite `metric_id`, run, interval, source, scope, status, and process creation
identity. System/core/process CPU utilization is summarized as sampled-value
distributions. Process CPU-time consumption is the first-to-last delta of the
cumulative `GetProcessTimes` user-plus-kernel counter, grouped by PID and
creation FILETIME. One sample cannot establish consumed time, and counter
rollback invalidates that process summary. Process working set, private bytes,
and system commit values stay distinct. Memory trends and peaks use only
available samples for the same process instance. Growth rate is descriptive
and has no configured abnormal-growth threshold. Disk read/write rates, IOPS,
queue values, and PDH interval-average response samples remain tied to their
physical or logical scope. Percentiles over the interval-average response
series describe the distribution of sampled averages and are not presented as
individual-request P50/P95/P99.

The existing tables do not persist run environment fingerprints, a declared
sampling plan, aligned-window origin, or executable versions. Monitor runs
remain separate from ETW sessions. The analysis crate validates comparison
metadata and exact-offset series, but the desktop has no baseline-sample
comparison path. Every current pair is therefore marked incomparable and no
regression score is shown. P8 also cannot join process creation to first
activity or run-scoped metrics, so startup readiness and internal startup
phases remain unavailable. Thread, call-stack, symbol, module-hotspot, and
request-level latency analysis remain outside the current sources.
