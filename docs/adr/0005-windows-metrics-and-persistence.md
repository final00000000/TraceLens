# ADR-0005: Windows metric sources and shared SQLite persistence

- Status: Implemented, Windows 11 host integration passed, Windows 10 validation pending
- Date: 2026-12-28
- Decision makers: TraceLens maintainers

## Context

P6 needs live system metrics, process-scoped measurements where the Windows
source identifies a process, explicit unsupported states, bounded ingestion,
historical queries, and a UI that does not block on collection or SQLite. ETW
process events remain a separate event pipeline. Windows CPU, memory, storage,
network, GPU, and hardware telemetry interfaces have different scopes and
availability characteristics.

## Decision

Add `tracelens-metrics` for typed metric observations, status semantics,
cumulative-counter calculations, sampling schedules, and lifecycle. Keep
Windows-specific sources in `tracelens-platform-windows`. Use Win32 system and
process APIs for CPU, memory, process I/O, interface counters, and TCP owner
tables. Use persistent PDH queries for processor, disk, and GPU counter families.
Keep API handles owned by the metric worker that creates them.

Persist monitor runs and metric samples in migration 0002 of the existing
SQLite database. Route samples through a separate bounded queue and batched
transactions on the storage worker. Keep metric queries time-, type-, and
process-filterable. Provide bounded explicit and periodic retention cleanup.
Use the existing asynchronous storage-service request pattern in the desktop.
When no vendor-neutral temperature or power source is present, return an
explicit unsupported sample.

## Consequences

- Sampling and source handles remain outside the egui update loop.
- Metric status and loss are visible and missing readings cannot masquerade as
  zero.
- Per-process CPU snapshot gaps are surfaced as no-data coverage records, and
  the UI keeps device scope visible when selecting disk and GPU summary values.
- Windows sources preserve distinct physical, logical, adapter, engine,
  interface, and process scopes where available.
- Process I/O counters do not identify a physical disk, and interface counters
  do not provide process network byte attribution.
- Summing virtual or bridged network interfaces can double count traffic.
- Driver and counter-set differences can make GPU, frequency, or disk values
  unavailable. Temperature and power are explicitly unsupported.
- Retention is disabled until configured. Unbounded retention can grow the
  database during extended high-frequency monitoring.
- The P4 rule engine is not yet connected to persisted P6 metrics.

## Validation

- `cargo fmt --all --check` passed on Windows 11 x64.
- `cargo test --workspace` passed. The real P6 Windows metric integration test
  ran and passed. Three unrelated P1/P2 ETW-privilege and million-event tests
  remained ignored by the aggregate command.
- `cargo clippy --workspace --all-targets -- -D warnings` passed.
- The P6 integration test observed real system CPU, physical memory, and the
  current test process working set. It also observed non-failed disk, network,
  and GPU counter statuses and explicit unsupported temperature and power.
- This does not establish numeric activity on every disk, interface, or GPU,
  compatibility with Windows 10, or successful privileged process ETW capture.
