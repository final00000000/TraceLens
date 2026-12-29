# TraceLens

TraceLens is an open-source Windows system observability and diagnostics application built around real Event Tracing for Windows (ETW) collection. Its planned capabilities include process and system activity correlation, interactive timelines, historical trace storage, and explainable diagnostics.

The repository contains the P0–P4 foundations, P6 system monitoring, P7 advanced event analysis, a partial P8 performance lab, P9 file-system analysis, a partially runtime-validated P10 Network Lab, P11 local diagnostics and WASM extensions, P12 evidence-bounded AI-assisted diagnostics, and the P14 collector control plane. The eframe application connects to the SQLite storage service and provides Dashboard, Process Explorer, Event Explorer, Timeline, Sessions, System Monitor, Performance Lab, Advanced Analysis, File System, Network Lab, Data Sources, Diagnostics, AI Assistant, and Settings.

The Data Sources page reports configured collector capabilities, observed runtime state, bounded preset settings, and available quality counters. Existing ETW and metric workers retain their grouped lifecycles, and USN remains read-only and on-demand. Provider registration does not prove ETW session rights, per-metric freshness and complete Process/FileIo loss data are not yet exposed, and P13's privileged Windows validation backlog remains open. See [collector management architecture](docs/architecture/collector-management.md) and ADR-0013.

P15 adds an evidence-bounded system-issue analysis view to Diagnostics for saved P11 tasks. On a background worker it re-queries the task's saved time interval from SQLite, with a 10,000-row cap per source, then ranks observed CPU, memory, disk, process, file, and TCP signals with their exact source-row IDs and coverage limits. Process references are attached only when a unique P7 lifecycle instance matches the PID and event time. A startup signal measures process creation to first observed associated file or TCP activity, not application readiness. Scores describe evidence support and do not claim causation. Ambiguous PID/time matches and unavailable P7 relation joins stay unknown. Thread/function attribution, heap-leak proof, arbitrary historical windows, and dedicated P15 report export remain unavailable. See [diagnostic evidence and root-cause ranking](docs/architecture/diagnostic-evidence.md).

P11 extends the existing typed analysis engine with versioned event/metric
rules, rule-source validation, explicit insufficient-data results, and a shared
operation budget for an entire replay. SQLite migration 0006 stores immutable
rule versions, tasks, task state, reports, and versioned executions. Seven
templates describe system stall, CPU, memory, disk, startup, network, and file
activity investigations. Live collection requires an explicit confirmation,
runs on background workers, and supports cooperative cancellation, bounded
source replay, and task history. Historical task replay and a transient test
of the edited rule use already persisted observations and do not start
collectors. Plugin packages use the Wasmi-based no-import core-WASM API. Only
explicitly supplied JSON is passed to plugins, and they cannot directly access
ETW, SQLite, or OS APIs. Plugin registration, enablement, and execution are
performed by a bounded background worker. Plugin state currently lasts for the
desktop process only. See the [diagnostic rules](docs/architecture/diagnostic-rules.md),
[plugin API](docs/architecture/plugin-api.md), and P11 worklog entry for
resource limits, source coverage boundaries, and validation.

P12's AI Assistant defaults to a local evidence-only summary and reads persisted
TraceLens data through typed read-only queries. Model responses cannot run SQL
or tools and must cite exact returned evidence. External requests require a
visible payload preview and per-request authorization. API keys are stored in
Windows Credential Manager. See the [assistant guide](docs/AI_ASSISTANT.md) and
[AI architecture](docs/architecture/ai-assistant.md) for limitations and
privacy details.

P9 collects real Kernel FileIo observations through a bounded ETW queue and reads NTFS USN Journal batches through read-only Windows APIs. SQLite stores the sources separately, deduplicates USN records, commits records and cursors atomically, and supports indexed historical queries and rankings. Process attribution keeps unknown and ambiguous states. Matching USN rename-old/new records can be presented as a rename or a move between parent directory IDs. USN does not provide a complete file-operation audit or identify the actor. Absolute path reconstruction and a directory tree are not implemented. The real Windows FileIo and NTFS integration tests remain unverified under a token with sufficient tracing and volume access rights.

P10 decodes supported `Microsoft-Windows-Kernel-Network` and `Microsoft-Windows-TCPIP` ETW records into source-specific connection generations and process-attributed byte observations. SQLite stores bounded event batches, connection evidence, and collector-loss statistics. Network Lab shows P6 interface counters separately from ETW byte observations, plus connection history, process rankings, anomalies, and source status. No packet payloads are collected. Windows 11 provider metadata was checked against the parser, while the real loopback ETW test returned `ERROR_ACCESS_DENIED` under the current token. Windows 10 provider compatibility and privileged real-session validation remain pending. See the network architecture and P10 worklog entry for details.

P7 derives versioned process instances, parent-child relations, unresolved-exit evidence, and process-start burst clusters from stored process lifecycle events. P8 analyzes bounded persisted CPU utilization and process CPU-time deltas, memory trends, disk counters, and process I/O with metric provenance. P16 adds a real Windows kernel SampledProfile/optional StackWalk collector, persisted run/sample APIs, and an Advanced Profiler page. The current privileged Windows run failed to start with `ERROR_ACCESS_DENIED`, so real sample delivery and stack frame order remain unvalidated. Call-tree and Flame Graph views are withheld, and automatic PDB resolution is not connected to sampled module mappings. Thread scheduling and function-level hotspots remain unavailable. The disk source has sampled average-response counters but no individual request latencies, so request P50/P95/P99 are unavailable. Monitor runs lack environment, declared sampling-plan, aligned-window, and executable-version metadata, so numeric comparisons and regression claims are withheld. Temperature and power remain unsupported. P4 rules are not wired to production P6 history. Windows 10 and interactive full-page acceptance remain pending. Verified commands and limitations are recorded in the worklog.

## Project status

See [the roadmap](docs/ROADMAP.md) for milestone scope and [the worklog](docs/WORKLOG.md) for verified changes and checks. Read [the architecture overview](docs/architecture/overview.md) before making structural changes.

## Quick start

The supported build target is Windows 10 or 11 x64 using the MSVC Rust target. Install the pinned Rust toolchain from `rust-toolchain.toml` and the Visual Studio C++ Build Tools with the Windows SDK. Then run:

```text
cargo build --workspace
cargo run -p tracelens-desktop
```

For formatting, tests, and linting, see [DEVELOPMENT.md](DEVELOPMENT.md). The real process ETW integration test requires Windows tracing privileges and is run explicitly by Windows CI. The current local non-administrator process received `ERROR_ACCESS_DENIED`, so successful ETW runtime behavior has not yet been verified. Windows 10 runtime behavior and broader graphics/device compatibility remain unverified.

## Workspace map

- `apps/desktop` — eframe desktop entry point and UI shell.
- `crates/tracelens-*` — isolated library boundaries, including process ETW, metric sampling, storage, analysis rules, and diagnostic JSON export.
- `docs/architecture` — architecture and responsibility boundaries.
- `docs/adr` — architecture decision records.

P2 persists normalized process lifecycle events and session metadata in SQLite. P6 adds separate metric tables and bounded batch ingestion to the same storage worker. The desktop reads through asynchronous service requests, uses bounded time-window queries and virtualized rows, and never inserts demo telemetry into the user's database. Read [storage architecture](docs/architecture/storage.md), [metrics architecture](docs/architecture/metrics.md), [desktop UI architecture](docs/architecture/desktop-ui.md), and [diagnostics architecture](docs/architecture/diagnostics.md) before changing these boundaries. P4 rules are implemented as a pure engine and are not yet wired to live metric history.

