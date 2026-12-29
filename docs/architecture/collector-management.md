# Collector management and data quality

## Scope

P14 adds a shared control-plane model in `tracelens-collector` and a Data
Sources page in the desktop application. It catalogs current sources, records
capability and observed health, validates preset configuration, reports
instrumented data-quality counters, and makes lifecycle conflicts visible.
It does not replace the source-specific collection implementations.

## Collector catalog

`CollectorId` currently covers Process ETW, Thread ETW, Kernel FileIo, Network
ETW, CPU, memory, disk, network-interface, and GPU metrics, plus NTFS USN
Journal queries. Each registered entry has a descriptor, capability record,
health snapshot, optional configuration, and an explicit conflict domain.
Capability states distinguish available, unavailable, unsupported,
permission-denied, degraded, and error. Runtime status is tracked separately.

`CollectorManager` is a registry and lifecycle coordinator. Start and stop
requests are still executed by the existing typed runtime paths in the desktop
and storage service. The manager records transition requests and results. It
does not own or dynamically dispatch collector implementations, and its
automatic-recovery enum is currently descriptive state only. There is no
automatic restart policy.

## Existing runtime groupings

- Process, Kernel FileIo, and Network ETW are started together by the live
  storage-session API. Network provider startup may fail independently while
  Process and FileIo remain active. The current application cannot start one
  of these ETW sources alone from a preset.
- The metric storage API starts one sampler run with CPU, memory, disk,
  network-interface, and GPU schedules together. Presets vary the schedule but
  cannot currently select one metric group for collection. Per-group runtime
  success and freshness are not exposed by the current storage status API.
- USN Journal access is an explicit, read-only, bounded operation owned by the
  File System workflow. Listing USN in a preset does not run a journal query.
  The probe only queries mounted NTFS journal state and never creates, resets,
  or modifies a journal.

The UI displays the configured source list and describes these runtime
groupings before a preset is started. Starting a preset does not imply every
listed source is a continuously running worker.

## Capability probes

Probes run on a background thread and return a bounded snapshot to the UI.
Windows environment data includes version, build, and native architecture.
ETW probes check provider catalog registration only. Registration and token
elevation do not prove that session creation or provider enablement will
succeed. Those entries remain degraded until an actual capture reports
runtime state. FileIo uses a kernel logger and cannot be validated by the
provider catalog alone.

Metric capability checks make one real local sample per group and discard the
sample. This confirms only the result of that attempt. First-sample, counter
reset, and no-data results are not treated as zero or as durable availability.
USN probes check real mounted NTFS volumes and classify absent journals,
permission failures, and other errors separately. Windows 10 compatibility and
privileged source startup remain unverified where the P13 matrix says so.

## Configuration and resource bounds

`CollectorConfig` contains the preset, enabled source identifiers, group
sampling intervals, duration, collector queue capacity, and metric retention
period. Validation rejects empty source lists, zero duration/retention, queue
capacity above 262,144, and sampling intervals below 50 ms. The preset queue
sizes are at most 32,768. These constraints bound configuration requested via
the public management model.

The seven presets are explicit about their configured source IDs and retention.
CPU, disk, and network profiles use different sampling focus while the current
shared metric runtime still schedules all five groups. `history_retention` is
currently applied to metric history by the desktop. It does not configure ETW
event or USN retention.

## Data quality and health

The model records optional event totals, ETW loss, queue drops, parse failures,
storage failures, duplicate counts, association failures, observed event rate,
and last-success time. `None` means that a counter is not instrumented. A
bounded rate window drops out-of-order timestamps and excludes the first
retained delta because its interval begins before the visible window.

The Data Sources page shows available storage totals, network ETW live loss,
queue drops and decode failures, combined Process/FileIo session loss counters,
last errors, runtime state, and capability details. Process and FileIo loss
counters are not separated by provider. Metric status represents the shared
sampler task, not per-group sample success. The network event-rate observation
is updated while the Data Sources page is rendered, so it is a UI-observation
window rather than a continuous telemetry rate. Recovery status is shown as
not configured because no automatic restart executor exists.

Queue depth, end-to-end collection latency, timestamp anomalies, duplicate
event counts, relation failures, and complete source coverage gaps are not
currently instrumented across the application. They remain unavailable. No
composite data-quality score is produced.

## Threading and lifecycle

Capability probes run outside the UI thread. ETW start/stop and storage
operations continue through `StorageService` requests, and metric sampling
continues in `MetricCollector` workers. The UI consumes snapshots and requests
actions. A preset timer only sends stop requests for ETW or metric runs that
the preset requested to start while no corresponding run was already active.
USN is not automatically started or stopped by the preset timer.

The manager detects registered conflict domains before it records a start
transition. This does not yet provide a global lock over independent storage
services or other applications' ETW sessions. Existing ETW session creation
remains the source of truth for OS-level conflicts.

No dedicated benchmark has measured P14 registry or UI-refresh overhead. The
registry is small and its rate window has a configured capacity, but measured
performance results are not available yet.
