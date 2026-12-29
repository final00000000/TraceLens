# Architecture overview

## Status

This document defines intended boundaries for the staged TraceLens roadmap. P0 created the workspace and app shell. P1 adds the process ETW path described in [ETW collection](etw-collection.md). P2 adds persistence described in [storage architecture](storage.md). P3 adds the eframe application described in [desktop UI architecture](desktop-ui.md). P4 adds the explainable rules in [diagnostics architecture](diagnostics.md). P6 adds real system metric collection and persistence as described in [metrics architecture](metrics.md). P7 adds versioned analysis over persisted process events as described in [event correlation](event-correlation.md) and the [data model](data-model.md). P8 analyzes sampled CPU, memory, and disk metrics within the evidence boundary in [performance analysis](performance-analysis.md). The P4 diagnostic rule API remains caller-supplied and is not connected to P6 history.

P10 network provider fields, connection lifetimes, and conservative temporal
analysis are described in [network diagnostics](network-diagnostics.md).

P11 reuses the versioned diagnostics engine and adds user-confirmed workflows,
bounded replay, and local WASM extensions. See
[diagnostic rules](diagnostic-rules.md) and the
[plugin API](plugin-api.md).

P12 adds a read-only, evidence-bounded assistant with optional local or
explicitly authorized external model requests. Its query and provider boundary
is documented in [AI assistant architecture](ai-assistant.md),
[AI security](ai-security.md), and [AI providers](ai-provider.md).

P14 adds a collector control-plane registry and Data Sources page while
preserving the existing ETW, metric-sampler, storage, and USN runtime boundaries.
See [collector management and data quality](collector-management.md) for the
implemented scope and runtime limitations.

P15 adds a unified, evidence-referenced diagnostic case and deterministic
candidate ranking over saved P11 task intervals plus bounded SQLite source
queries performed in a background worker. The score is an ordinal triage aid,
and temporal overlap remains explicitly non-causal. See
[diagnostic evidence and root-cause ranking](diagnostic-evidence.md) for the
source-identity and coverage boundaries.

P16 adds a separate Windows kernel SampledProfile and optional StackWalk
collector in `tracelens-etw`, pure call-tree/hotspot/module/folded-stack
analysis in `tracelens-analysis::profiler`, a local DbgHelp-backed symbol
resolver in `tracelens-platform-windows`, migration 0007 profiler storage, and
the Advanced Profiler page. The real privileged capture failed at session
start with `ERROR_ACCESS_DENIED`, so stack frame order, stack completeness,
sampling overhead, and real PDB symbol quality remain unvalidated and product
call-tree/Flame Graph views are withheld. See [stackwalk](stackwalk.md),
[symbol resolution](symbol-resolution.md), and [flame graph](flame-graph.md).

P17 adds SQLite migration 0008 for knowledge histories, cases, tags, and
export metadata, the Knowledge Base page, and privacy-reviewable report
templates and formats (JSON, Markdown, HTML, PDF) in `tracelens-export`.
History deletion archives rather than removes an entry still linked by a case
or export, and source diagnostic tasks and evidence are preserved. See
[knowledge base](knowledge-base.md) and [report formats](report-formats.md).

P18 adds signed package verification, an explicit trust policy, and persisted
lifecycle state to `tracelens-profiles`, together with the Plugin Manager page
and a passive repository metadata index disabled by default. The default
desktop policy requires an Ed25519 signature from the official trust anchor;
unsigned packages require an explicit development policy. There is still no
native process isolation, mid-invocation cancellation or wall-clock deadline,
automatic download, or cross-process package-store lock. See
[plugin API](plugin-api.md), [plugin security](plugin-security.md), and
[plugin SDK](plugin-sdk.md).

P19 reorganizes the 17-page desktop shell into grouped navigation and adds a
`Ctrl+K` command palette, a bounded Recent row, and persisted UI preferences for
theme mode, accent color, current page, and recent pages. UI text localization
is in progress; the desktop can install a local Windows CJK fallback font when
an available system font file is found. Complete localization is not claimed.
See [desktop UI](desktop-ui.md).

## Workspace boundaries

P9 file activity and USN evidence boundaries are described in
[file-system activity](filesystem.md).

P10 network event and interface-metric evidence boundaries are described in
[network diagnostics](network-diagnostics.md).

| Crate | Intended responsibility |
| --- | --- |
| `tracelens-core` | Shared low-level types and cross-cutting primitives. |
| `tracelens-model` | Typed domain models for events, processes, and sessions. P1 defines live process lifecycle events. |
| `tracelens-platform-windows` | Encapsulated Windows-specific APIs and platform facts, including ETW loss counters, a local DbgHelp PE/PDB symbol resolver, and read-only NTFS USN access. |
| `tracelens-metrics` | Platform-independent metric types, counter-delta calculations, sampling schedules, and sampler lifecycle. |
| `tracelens-filesystem` | Typed file activity observations, explicit identity namespaces, and safe USN record parsing. |
| `tracelens-network` | Provider-independent network events, provider-key connection generations, conservative process attribution, and explainable network rules. |
| `tracelens-etw` | Ferrisetw provider/session integration and callback worker ownership, including the separate P16 kernel SampledProfile/StackWalk profiler. |
| `tracelens-parser` | Convert kernel process, supported FileIo, and versioned network provider payloads into typed observations. |
| `tracelens-collector` | Coordinate process, file, and network collection with bounded ingestion, explicit loss accounting, and the P14 collector catalog/control-plane state. |
| `tracelens-process` | Process identity and activity correlation. |
| `tracelens-correlation` | Deterministic, cancellable, event-backed analysis of process instances and parent-child relations. |
| `tracelens-storage` | Persist and query process/file/network observations, metrics, profiler runs/samples, diagnostics, and knowledge metadata through a dedicated worker, bounded ingestion queues, SQLite WAL (schema version 8), ETL archive/replay with loss statistics, durable USN cursors, and bounded metric retention. |
| `tracelens-analysis` | Explainable P4/P11 rules, P8 performance statistics, P15 evidence-bounded diagnostic cases and candidate rankings, and P16 profiler call-tree/hotspot/folded-stack analysis. |
| `tracelens-timeline` | Timeline-oriented view models and presentation support. |
| `tracelens-export` | Versioned diagnostic JSON export/reload plus P17 report templates, redaction, and JSON/Markdown/HTML/PDF rendering. |
| `tracelens-profiles` | Core ABI 1.0 WebAssembly plugin host plus P18 signed package verification, persisted package lifecycle state, upgrade, and rollback. |
| `apps/desktop` | eframe application composition and 17 interactive pages in grouped navigation, including System Monitor, Network Lab, Performance Lab, Advanced Analysis, File System, Data Sources, Advanced Profiler, Diagnostics, Knowledge Base, AI Assistant, Plugin Manager, and Settings. |
| `tracelens-assistant` | Fixed natural-language intent planning, evidence references, bounded model payloads, provider contracts, knowledge history/case lookup, and validated report assembly. |

The dependency direction should keep foundational domain and platform interfaces independent of UI presentation. Introduce concrete dependencies with the milestone that needs them and record material boundary changes in an ADR.

## Collection and UI constraints

- The desktop update loop must not invoke blocking ETW operations.
- Event ingestion must use bounded queues with explicit saturation and event-loss reporting.
- Collector, parser, storage, analysis, and UI responsibilities must remain separate.
- Windows API `unsafe` code must be encapsulated in the platform boundary and justified locally.
- Errors crossing subsystem boundaries must retain useful context. Failures must not be silently ignored.
- No collection or upload of user data occurs without explicit consent.
- Metric sampling runs outside the UI thread and uses bounded storage ingress with explicit failed, unavailable, and dropped-sample states.
- Windows hardware values must come from a documented system interface. Unsupported temperature and power sources remain unavailable rather than inferred.
- SQLite, ETW stop, recovery, and ETL replay work stays on storage/background worker threads. The desktop update loop only posts requests and polls responses.
- FileIo ETW observations and USN change records remain separate sources. USN reason bits do not establish per-process read/write audit counts. Journal identity, cursor, and imported rows advance atomically.
- P16 profiler samples retain raw QPC timestamps in their run/session clock domain. They are not wall-clock times and do not acquire process-instance or symbol identity without separate evidence.
- P18 package installation and enablement are explicit. Package-declared permissions and limits never grant host access or raise host limits, and repository metadata is passive and untrusted.
- Knowledge deletion never removes source diagnostic tasks or raw evidence; a history entry still referenced by a case or export is archived instead of deleted.
- Desktop theme, accent, current page, and recent-page preferences are stored locally through eframe storage. No UI preference is uploaded.

## Milestone sequencing

P0 establishes this document and compileable boundaries only. P1 defines and tests process ETW collection. P2 introduces persistence and session lifecycle, documented in [storage architecture](storage.md). P3 builds the desktop pages against established data interfaces, documented in [desktop UI architecture](desktop-ui.md). P4 adds diagnostics. P5 handles release and community work. P6 adds system metrics. P7 adds advanced event analysis over available persisted evidence. P16–P19 add sampled profiling, knowledge and report authoring, signed plugin packaging, and the grouped desktop shell as described in their linked architecture documents. The roadmap is in `docs/ROADMAP.md`.

