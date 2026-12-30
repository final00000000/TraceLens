# TraceLens

TraceLens is an open-source Windows system observability and diagnostics application built around real Event Tracing for Windows (ETW) collection. Its planned capabilities include process and system activity correlation, interactive timelines, historical trace storage, and explainable diagnostics.

The repository contains the P0–P4 foundations, P6 system monitoring, P7 advanced event analysis, a partial P8 performance lab, P9 file-system analysis, a partially runtime-validated P10 Network Lab, P11 local diagnostics and WASM extensions, P12 evidence-bounded AI-assisted diagnostics, P14 the collector control plane, P15 system issue localization, P16 sampled profiling, P17 the local knowledge base and report authoring, P18 the signed plugin ecosystem, and P19 the grouped desktop shell. The eframe application connects to the SQLite storage service and provides 17 pages in grouped navigation: Dashboard, System Monitor, Timeline, Event Explorer, Process Explorer, File System, Network Lab, Sessions, Diagnostics, Performance Lab, Advanced Profiler, Advanced Analysis, Plugin Manager, AI Assistant, Knowledge Base, Data Sources, and Settings. It includes a `Ctrl+K` page command palette, a bounded Recent row, and persisted theme/accent/current-page preferences. UI text localization is in progress and is not claimed complete.

The Data Sources page reports configured collector capabilities, observed runtime state, bounded preset settings, and available quality counters. Existing ETW and metric workers retain their grouped lifecycles, and USN remains read-only and on-demand. Provider registration does not prove ETW session rights, per-metric freshness and complete Process/FileIo loss data are not yet exposed, and P13's privileged Windows validation backlog remains open. See [collector management architecture](docs/architecture/collector-management.md) and ADR-0013.

P15 adds an evidence-bounded system-issue analysis view to Diagnostics for saved P11 tasks. On a background worker it re-queries the task's saved time interval from SQLite, with a 10,000-row cap per source, then ranks observed CPU, memory, disk, process, file, and TCP signals with their exact source-row IDs and coverage limits. Process references are attached only when a unique P7 lifecycle instance matches the PID and event time. A startup signal measures process creation to first observed associated file or TCP activity, not application readiness. Scores describe evidence support and do not claim causation. Ambiguous PID/time matches and unavailable P7 relation joins stay unknown. Thread/function attribution, heap-leak proof, and arbitrary historical windows remain unavailable. P17 can render and export saved P15 history snapshots as reports in JSON, Markdown, HTML, or PDF. See [diagnostic evidence and root-cause ranking](docs/architecture/diagnostic-evidence.md).

P11 extends the existing typed analysis engine with versioned event/metric
rules, rule-source validation, explicit insufficient-data results, and a shared
operation budget for an entire replay. SQLite migration 0006 stores immutable
rule versions, tasks, task state, reports, and versioned executions. Seven
templates describe system stall, CPU, memory, disk, startup, network, and file
activity investigations. Live collection requires an explicit confirmation,
runs on background workers, and supports cooperative cancellation, bounded
source replay, and task history. Historical task replay and a transient test
of the edited rule use already persisted observations and do not start
collectors. Plugin packages use the Wasmi-based no-import core-WASM API. Only explicitly
supplied JSON is passed to plugins, and they cannot directly access ETW,
SQLite, or OS APIs. Plugin installation, registration, enablement, rollback,
and execution are performed by a bounded background worker. P18 adds signed
package verification and persisted lifecycle state in the Plugin Manager (see
below). Fuel and guest limits provide no wall-clock deadline, process isolation,
or mid-invocation cancellation. See the [diagnostic rules](docs/architecture/diagnostic-rules.md),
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

P7 derives versioned process instances, parent-child relations, unresolved-exit evidence, and process-start burst clusters from stored process lifecycle events. P8 analyzes bounded persisted CPU utilization and process CPU-time deltas, memory trends, disk counters, and process I/O with metric provenance. P16 adds a real Windows kernel SampledProfile/optional StackWalk collector, persisted run/sample APIs, and an Advanced Profiler page. The current privileged Windows run failed to start with `ERROR_ACCESS_DENIED`, so real sample delivery and stack frame order remain unvalidated. Product call-tree and Flame Graph views are withheld, and automatic PDB resolution is not connected to sampled module mappings. Thread scheduling remains unavailable; stack-based function/module hotspot views are also withheld until frame order is validated, although the pure analysis API is implemented. The disk source has sampled average-response counters but no individual request latencies, so request P50/P95/P99 are unavailable. Monitor runs lack environment, declared sampling-plan, aligned-window, and executable-version metadata, so numeric comparisons and regression claims are withheld. Temperature and power remain unsupported. P4 rules are not wired to production P6 history. Windows 10 and interactive full-page acceptance remain pending. Verified commands and limitations are recorded in the worklog.

P17 adds a local diagnostic knowledge base backed by SQLite migration 0008 and a privacy-reviewable report pipeline with eight templates and JSON, Markdown, HTML, and PDF output. Saved history rows carry versioned P15 snapshots; deleting a history entry that is still linked by a case or export archives it instead of removing it, and source tasks and evidence are never deleted by knowledge operations. Cases keep `RuleFinding` and `AiInference` candidates separate, with distinct candidate-count and evidence-citation truncation flags, and only explicit user confirmation populates a confirmed cause. Comparison remains conservative: current schemas lack host/build, complete capture configuration, and declared metric cadence, so numeric cross-recording deltas are withheld. PDF CJK text-extraction fidelity and full UI localization remain unverified. See [knowledge base](docs/architecture/knowledge-base.md) and [report formats](docs/architecture/report-formats.md).

P18 adds signed plugin packages on top of Core ABI 1.0. Package manifests declare author, minimum TraceLens version, permissions, resource limits, a SHA-256 module digest, and optional Ed25519 key/signature fields. The desktop default policy requires a valid signature from the official trust anchor and rejects untrusted keys; unsigned packages require an explicit development policy. Install, enable/disable, uninstall, upgrade, and rollback metadata persist in a private versioned store's `state.json`; disabled packages remain visible and manageable. The Plugin Manager runs package operations and explicit JSON rule/parser tests on one bounded worker. The plugin repository is passive metadata only, disabled by default, and cannot establish trust: claimed signature status is shown as `claimed (unverified)`. There is no automatic download/update, native process isolation, wall-clock deadline, mid-invocation cancellation, or cross-process package-store lock. The three official example packages are ABI smoke packages that intentionally return empty findings. See [plugin API](docs/architecture/plugin-api.md), [plugin security](docs/architecture/plugin-security.md), and [plugin SDK](docs/architecture/plugin-sdk.md).

P19 reorganizes the 17-page desktop shell into six navigation groups (Overview, Explore, Diagnostics, Automation, Intelligence, and System), adds a `Ctrl+K` command palette and a bounded Recent row, and persists theme/accent/current-page/recent-page preferences through eframe storage. UI text localization is in progress and is not claimed complete; the desktop installs an available local Windows CJK fallback font. See [desktop UI architecture](docs/architecture/desktop-ui.md).

## Project status

See [the roadmap](docs/ROADMAP.md) for milestone scope and [the worklog](docs/WORKLOG.md) for verified changes and checks. Read [the architecture overview](docs/architecture/overview.md) before making structural changes.

### 中文上手

第一次使用请先看[中文使用指南](docs/USER_GUIDE.md)。最重要的是分清两条采集路径：Dashboard 的 ETW 深度追踪记录进程、文件和网络事件，系统监控页面独立采集 CPU、内存、磁盘和网卡指标。采集是否成功要以“数据源”页面显示的实际状态为准，按钮可用并不代表 Provider 已经启动。

## Quick start

The supported build target is Windows 10 or 11 x64 using the MSVC Rust target. Install the pinned Rust toolchain from `rust-toolchain.toml` and the Visual Studio C++ Build Tools with the Windows SDK. Then run:

```text
cargo build --workspace
cargo run -p tracelens-desktop
```

For formatting, tests, and linting, see [DEVELOPMENT.md](DEVELOPMENT.md). The ignored Windows integration tests cover Process ETW, Kernel FileIo, Network ETW, NTFS USN Journal, ETL persistence/replay, the P16 kernel profiler, and the million-event storage workload. They require suitable tracing, profiling, or volume access rights and are not part of the ordinary `cargo test --workspace` gate. Local non-administrator runs of the ETW, FileIo, network, ETL, USN, and profiler tests returned `ERROR_ACCESS_DENIED`, so none of them establishes runtime acceptance. Windows 10 runtime behavior and broader graphics/device compatibility remain unverified.

## Workspace map

- `apps/desktop` — eframe desktop entry point and UI shell.
- `crates/tracelens-*` — isolated library boundaries, including process ETW, metric sampling, storage, analysis rules, diagnostics, assistant, report export, and plugin hosting.
- `docs/architecture` — architecture and responsibility boundaries.
- `docs/adr` — architecture decision records.
- `examples/plugins` — signed official ABI smoke packages and the Rust plugin SDK template.

P2 persists normalized process lifecycle events and session metadata in SQLite. P6 adds separate metric tables and bounded batch ingestion to the same storage worker. The desktop reads through asynchronous service requests, uses bounded time-window queries and virtualized rows, and never inserts demo telemetry into the user's database. Read [storage architecture](docs/architecture/storage.md), [metrics architecture](docs/architecture/metrics.md), [desktop UI architecture](docs/architecture/desktop-ui.md), and [diagnostics architecture](docs/architecture/diagnostics.md) before changing these boundaries. P4 rules are implemented as a pure engine and are not yet wired to live metric history.

