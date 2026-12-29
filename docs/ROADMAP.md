# Roadmap

Milestones are sequenced. Work in a later milestone should not be pulled into an earlier one unless an ADR records why the dependency is necessary.

## P0 — Workspace and engineering foundation

Scope: workspace structure, crate boundaries, root and architecture documentation, development workflow, CI, and an honest desktop application shell.

Acceptance criteria:

- All required library crates and `apps/desktop` are workspace members.
- The workspace formats, tests, and passes Clippy with warnings denied.
- The desktop shell builds on Windows x64 and contains no mock trace data.
- Windows CI runs the quality gates.
- Documentation states what is implemented and what remains unverified.

Status: local Windows 11 x64 formatting, workspace test, Clippy, release-build, and native launch checks passed. The workflow is configured but has not run remotely. Windows 10 runtime validation remains pending.

## P1 — ETW collection engine

Scope: own a real-time process provider session, normalize process start and exit events, ingest through a bounded queue, expose ETW and queue loss counters, and stop/release the session and processing worker explicitly.

Implementation status: code, unit coverage, and a real Windows child-process integration test are present. `cargo test --workspace` excludes the elevated integration test. The explicit real-session test returned Win32 error 5 in the current non-administrator local process. P1 remains unaccepted until the real test completes under a Windows token with provider tracing rights. Windows 10 and remote CI results are pending.

## P2 — Persistence and stored-session management

Scope: durable storage for normalized process lifecycle events, bounded ingestion
and backpressure, batched SQLite WAL writes, session lifecycle and interrupted
startup recovery, historical keyset queries, native ETL retention/replay, and
loss accounting without coupling storage work to the UI thread. Live ETW session
start, stop, and resource release remain P1 responsibilities.

Implementation status: storage worker, SQLite migration 0001, session recovery,
bounded queues, ETL archive/replay, historical queries, and tests are present.
The release one-million synthetic-event workload passed locally with zero
storage losses. The privileged real ETW plus ETL integration test is present but
local execution returned Win32 error 5 (`ERROR_ACCESS_DENIED`), so real runtime
acceptance remains pending under a token with tracing rights. P2 does not add UI
visualization or diagnostics.

## P3 — Desktop visualization

Scope: implement Dashboard, Process Explorer, Event Explorer, Timeline, Sessions, and Settings with eframe. Query real SQLite-backed session and event data through asynchronous storage-service requests. Support timestamp windows, PID filters, event details, stable keyset pagination, bounded/virtualized lists, current ETW session state and loss counters, and shared dark/light themes. Keep runtime demo data out of the user's store.

Implementation status: all six pages and their storage-service integration are implemented. Event queries load 200 rows at a time with a 600-row browsing window. Session queries load 100 at a time with a 600-row retention bound. Both use stable keyset cursors and egui row virtualization. Active-session loss counters are refreshed asynchronously through the storage worker. UI tests use explicitly named test fixtures in temporary SQLite databases. Local formatting, workspace tests, Clippy, and release build passed. The release window launched and its Dashboard rendered, but full interactive Windows acceptance remains pending because the desktop was locked and the native UI control pipe was unavailable. Both explicit real ETW tests returned Win32 error 5 (`ERROR_ACCESS_DENIED`) before capture began. Windows 10 and remote CI are still unverified.

## P4 — Diagnostic engine

Scope: implement explainable CPU threshold-run, disk I/O threshold-run,
unexpected process exit status, and fixed-window high-frequency file activity
rules. Every finding includes a versioned rule, parameters, observed value,
time interval, original metric/event references, data completeness, confidence
rationale, and an interpretation limit. Missing source fields are reported as
insufficient data. Time correlation is not presented as causation. Diagnostic
reports can be exported and reloaded as versioned JSON.

Implementation status: the pure analysis engine and JSON export APIs are
implemented and covered by regression tests. The engine requires caller-supplied
typed observations and stable references. Current production ETW/SQLite paths
still collect and persist process lifecycle events only, without exit status.
They do not supply CPU, disk I/O, or file activity, so the four rules are not
yet connected to live or historical production data. The abnormal-exit rule
only reports a recorded status that differs from a configured expected status.
It does not claim that the process crashed or identify a cause. No real-source
P4 integration test has passed because those source adapters do not exist yet.

## P5 — Release and open-source community

Scope to be defined after product capabilities and supported-platform validation are established. Release, licensing, and community decisions belong here.

## P6 — Deep system monitoring

Scope: collect real Windows CPU, memory, disk, network, and supported GPU
metrics outside the UI thread. Normalize measurements and unavailable states,
sample metric groups on independent schedules, persist through bounded batched
SQLite ingestion, support time/type/process queries and retention cleanup, and
provide a System Monitor page with bounded historical views.

Implementation status: a new `tracelens-metrics` crate defines normalized
samples, counter-rate and CPU calculations, scheduling, and explicit sampler
shutdown. `tracelens-platform-windows` uses Win32 APIs and PDH for system and
process CPU, memory, process I/O, physical and logical disk counters, interface
traffic, TCP owner-PID counts, and GPU engine and memory counters. Temperature
and power are explicitly unsupported. SQLite migration 0002 adds monitor runs
and metric samples with run/time, type/time, process/time, and cleanup indexes.
The storage service has a separate bounded metric queue, transactional batches,
historical filters, loss counters, interrupted-run recovery, and configurable
periodic retention. The desktop adds System Monitor with asynchronous start and
stop, time-window and PID filters, a 4,000-row query cap, virtualized details,
and source/status display.

Local Windows 11 x64 formatting, workspace tests, and Clippy passed. The real
Windows metric integration test passed for CPU, physical memory, and the current
process working set. Device source status and explicit unsupported temperature
and power were also observed. Disk, network, and GPU integration assertions
accept an available or unavailable non-failed status, so they do not guarantee
numeric activity on this host. Windows 10 and interactive end-to-end page
acceptance remain pending. Retention is available through the storage API and
is disabled by default. The P4 diagnostic engine is not connected to P6 metric
history. P6 acceptance should include continued validation across Windows 10,
multiple device vendors, and measured long-duration storage growth.

## P7 — Advanced event analysis

Scope: derive versioned process instances and explainable event-backed
relations from persisted events, preserve PID reuse ambiguity, support bounded
historical recomputation and raw-event traceability, and present real results
in Advanced Analysis without moving correlation into the UI thread.

Implementation status: `tracelens-correlation` provides process lifecycle
analysis keyed by `(session_id, start_event_id)`, parent/child resolution,
unmatched exit evidence, and rolling process-start burst detection. PID overlap
without a matching exit is preserved as ambiguous. Storage migration 0003
persists versioned process instances, relations, unmatched exits, and burst
clusters. Historical analysis streams bounded event pages, checks cancellation,
and replaces derived results transactionally while preserving original events.
Advanced Analysis uses paged real SQLite results, bounded retained rows,
process topology and activity views, source-event lookup, relation filters,
process filters, and event-window selections. The correlation crate accepts
ordered incremental events, while the live collector-to-persistence relation
update path is not yet connected. The UI timeline remains scoped to bounded
process lifecycle results and provides a start/exit density band over loaded
instances. It does not provide arbitrary cancelable multi-provider scans.

The current real event model contains only process start and exit records. It
does not provide thread, file identity/operation, TCP connection lifecycle, or
exit-status data. Therefore file, thread, and process-network relations and
related anomaly rules are explicitly unavailable. P6 metric anomalies are not
joined to process events. The burst detector is versioned as
`process-start-burst-v2` with rule version 2. Final local quality-gate results
and Windows runtime limitations are recorded in `docs/WORKLOG.md`.

## P8 — Performance analysis lab

Scope: analyze real persisted P6 CPU, memory, disk, and process I/O samples;
retain metric/event provenance and coverage; provide bounded, cancellable
analysis in a Performance Lab; and assess comparison compatibility before
calling a change a regression. Reuse current Windows sources and storage APIs.

Implementation status: sample-level system/core/process CPU utilization,
instance-scoped process CPU-time deltas, memory trends/peaks, disk
throughput/IOPS and sampled average-response counters are analyzed from
persisted metric IDs. The Performance Lab provides bounded real-sample views,
background cancellation, evidence references and local JSON export. This is a
partial P8 implementation. The desktop can assess recording compatibility, but
its schema lacks host/build, declared cadence, aligned-window, executable
version and missing-interval metadata, so all current pairs are withheld from
numeric comparison. No startup readiness join exists between independent
monitor runs and ETW sessions, and memory growth is reported without an
abnormal-growth threshold. P8 itself does not persist sampled addresses or
stacks. P16 adds a separate live kernel sampling path, pure analysis APIs,
SQLite migration 0007 storage, and the Advanced Profiler page; those results
remain separate from Performance Lab, real privileged capture and stack frame
order are not validated, and product call-tree/Flame Graph views are withheld.
The current disk source has interval-average
response values rather than per-request completion latencies, so request-level
P50/P95/P99 and request-size distributions cannot be reported. See
`docs/architecture/performance-analysis.md` and the P8 worklog entry for exact
implementation and validation results.

## P9 — File system intelligent analysis

Scope: collect real Kernel FileIo observations, read NTFS USN Journal changes
without modifying the journal, persist bounded file activity and durable
incremental cursors, correlate file activity with process instances, and expose
history through a bounded File System page.

Implementation status: `tracelens-filesystem` defines source-separated file
activity and parses USN V2/V3 records. The Windows adapter detects NTFS,
queries journal bounds, and reads bounded batches through read-only FSCTLs.
Kernel FileIo ETW is connected to the storage worker through a bounded queue.
SQLite migration 0004 stores independent ETW/USN observations, source evidence,
file and parent IDs, replay deduplication, indexed keyset queries, rankings,
and per-volume journal cursors. Journal batches and cursor updates commit
atomically. A detected discontinuity remains recorded when refresh or recovery
fails. Process attribution uses session-scoped PID/time lifecycle intervals and
retains unknown or ambiguous ownership. Queries expose a derived USN rename
pair only when volume, journal, and file identity match, rename reasons are
complementary, and no intervening rename reason exists for that identity.
Changed parent IDs are shown as moves between directory IDs. The File System
page provides time/session/PID/path-or-name/operation filters, observed file
rankings, separate source labels, journal status, evidence details, asynchronous
requests, and virtualized activity rows.

P9 remains partially validated. Parser, storage, and desktop tests exercise
synthetic byte layouts and SQLite data. The real FileIo ETW and NTFS journal
integration tests require a privileged Windows token. The journal test reached
the volume open but returned `ERROR_ACCESS_DENIED` under the current token.
Full absolute-path reconstruction, file-ID-to-directory resolution, a complete
directory tree, rename-pair behavior against real journal traffic, and Windows
10 acceptance remain unverified. USN data is historical change evidence and
does not guarantee every read or write or identify the responsible process.
See `docs/architecture/filesystem.md`, `docs/architecture/usn-journal.md`, and
the P9 worklog entry for limits and validation results.

## P10 — Network diagnostics lab

Scope: collect supported Windows TCP/IP ETW evidence without packet payloads,
track provider-scoped connection generations, attribute events to process
instances only when source keys or PID/time lifecycle evidence support it,
persist bounded historical observations and loss statistics, and provide a
Network Lab with interface, connection, process, timeline, and anomaly views.

Implementation status: `tracelens-network` defines normalized source events,
provider-key connection generations, process attribution states, and
evidence-backed rules. The parser selects events by provider GUID, event ID,
version, and named fields from `Microsoft-Windows-Kernel-Network` and
`Microsoft-Windows-TCPIP`. TCPIP TCB keys and Kernel-Network connection keys
remain provider-scoped and are not joined by tuple or timestamp. TCPIP `NewState`
values are retained as raw provider state codes. ProcessStartKey is persisted
as decimal text to preserve the full unsigned range. Otherwise,
ownership requires a unique matching process lifecycle interval. Interface
rates and owner-PID table counts come from P6 Windows counters and remain
separate from provider-reported process/connection byte observations. SQLite
migration 0005 adds network events, connection generations, indexes, and
collection statistics. Storage drains the bounded collector queue and records
ETW, collector, storage-queue, and write failures. Network Lab provides
bounded event and connection queries, process byte rankings, interface charts,
collector status, and evidence-backed connection-burst, process-burst, repeated
failure, timeout, reset, and throughput findings. Metric overlap is labeled as
temporal evidence.

The Windows 11 x64 build `10.0.26200` registered provider metadata was checked
against supported event IDs, versions, and fields. `cargo fmt --all --check`,
`cargo test --workspace`, and `cargo clippy --workspace --all-targets -- -D
warnings` passed locally. The explicit real loopback ETW
integration test was attempted and failed during provider session startup with
Win32 error 5 (`ERROR_ACCESS_DENIED`). Aggregate tests ignore this privileged
test. Therefore real network event collection has not passed runtime
acceptance. The Windows CI job is configured to invoke the test, but remote CI
was not run. Windows 10 schema/runtime compatibility and privileged Windows
session validation remain pending. The normalized evidence does not retain the
provider's original binary payload. TCPIP and Kernel-Network identities may
remain separate records for one underlying connection. The current endpoint
model does not retain IPv6 scope IDs, and address/port export redaction is not
implemented because the Network Lab does not export network reports. See
`docs/architecture/network-diagnostics.md`, ADR-0009, and the P10 worklog entry
for event mapping and limits.

## P11 — Automated diagnostics and extension system

Scope: reuse the P4 analysis engine for versioned event and metric rules,
bounded history replay, source and permission preflight, user-confirmed finite
collection workflows, durable task reports, and a least-authority extension
API.

Implementation status: the rules engine supports event matching, metric
thresholds and trends, time windows, boolean composition, priority, versions,
enablement, independent evaluation, and bounded replay. A shared
10,000,000-unit operation budget, source validation, and cooperative
cancellation make expensive rule sets fail explicitly. SQLite migration 0006
stores immutable rule versions, tasks, reports, and versioned executions. Seven
templates describe system stall, CPU, memory, disk, startup, network, and file
activity investigations. The Diagnostics page runs collection and analysis on
background workers, requests one-time consent, shows source coverage, and
supports cancellation, task history, selected-task replay, and transient tests
of edited rules. History replays the original persisted time window and starts
no collectors. Source queries are bounded to 10,000 records per source.

`tracelens-profiles` uses Wasmi 2.0.6 for an explicitly selected, no-import
core-WASM package API. Rule and parser capabilities use typed JSON and bounded
guest resources. Package registration, toggles, and explicit JSON test calls
run on a bounded desktop worker. P11's in-memory registry API keeps enablement
in memory; P18 adds signed package installation and persisted lifecycle state
in `state.json` (see P18). Plugins cannot access ETW, SQLite, or host
operations, and captured telemetry is not automatically passed to them. There
is still no process isolation, wall-clock deadline, mid-invocation
interruption, or cross-process package-store lock.

P11 is partially validated. Rule, storage, plugin, and desktop regression
suites run on the local Windows host. Real combined ETW workflow acceptance
has not passed under the current non-elevated token. Collection still starts
the shared process, FileIo, and network provider set rather than selecting
providers per scenario. Zero FileIo rows cannot independently distinguish a
quiet interval from every provider startup failure. Windows 10 and remote CI
remain pending. See `docs/architecture/diagnostic-rules.md`,
`docs/architecture/plugin-api.md`, ADR-0010, ADR-0011, and the P11 worklog entry.

## P12 — AI system diagnostics assistant

Scope: answer bounded natural-language questions using only previously stored
TraceLens evidence, produce cited and uncertainty-aware diagnostic reports,
support local and explicitly authorized OpenAI-compatible providers, and keep
all collection and core diagnostics independent of provider availability.

Implementation status: `tracelens-assistant` defines fixed intent goals,
validated read-only query plans, scoped evidence references, bounded payloads,
provider configuration, strict model drafts, and report assembly. The
desktop's built-in local evidence summary is the default and performs no model
request. Local OpenAI-compatible endpoints are limited to literal loopback
addresses. External requests require HTTPS and a per-request data preview and
consent. API keys use Windows Credential Manager. Queries, model requests,
and report exports run outside the UI thread and support cancellation. Reports
separate host-derived observations, cited inferences, and unverified
hypotheses, and reject unknown references. The AI Assistant page, in-memory
history, report copy/export, and evidence-focus navigation are implemented.

P12 remains limited. Natural-language planning is a fixed bilingual keyword
classifier with explicit UI time and ID filters, not arbitrary entity/time
parsing. Conversation history is not persisted. Process metrics preserve the
source PID/creation-time key but are not falsely converted to a session-scoped
process-instance ID. Exact raw event lookup is available for process events.
Other evidence navigation opens the corresponding page and retains the exact
bounded-query record in a focus panel because matching by-ID storage service
methods are not available for every source. External requests can still send
the selected normalized IDs, summaries, metric values, and question to the
configured HTTPS recipient. Verify the recipient and review report exports.
See `docs/architecture/ai-assistant.md`, `ai-security.md`, `ai-provider.md`,
ADR-0012, and the P12 worklog entry. Windows 10 and elevated provider
integration acceptance remain independent outstanding project checks.

## P13 — Engineering stability and real-environment acceptance

Scope: validate and harden P0–P12 without adding new business capabilities.
P13 audits the Git baseline, separates ordinary quality gates from privileged
Windows integration evidence, classifies ETW startup failures, records a
Windows 10/11 compatibility matrix, and documents long-duration stability work.

Implementation status: the working tree audit confirmed an empty HEAD tree with
all 116 project files untracked. No cleanup, staging, reset, commit, or push was
performed. `tracelens-etw` now exposes conservative startup diagnostics for
access denied, session conflicts, invalid configuration, provider absence, and
unknown errors. CI keeps formatting, workspace tests, Clippy, and the release
workspace build in the ordinary job, while ignored ETW, USN, ETL, and
million-event tests run in a separate advisory job. Acceptance reports are in
`docs/audit/`.

On the local Windows 11 Pro 10.0.26200 non-administrator token, explicit
Process ETW, Kernel FileIo, Network ETW, ETL, and NTFS USN tests were executed
and each was blocked by `ERROR_ACCESS_DENIED` before live capture or volume
reads. Thread ETW has no implementation. No one-hour or four-hour live
stability run and no Windows 10 run were performed. The synthetic one-million
SQLite workload passed at 46,885 events/second with zero losses, and the native
release desktop launch/close check passed. P13 therefore does not clear the
project for P14.

## P14 — Unified data collection and data quality center

Scope: expose configured data-source capability and runtime health through a
shared collector control plane, bounded preset configuration, measured
data-quality counters, and a dedicated Data Sources page. Preserve source-
specific collection semantics and do not infer a composite quality score.

Implementation status: `tracelens-collector` now registers the current ETW,
metric, and USN source catalog, validates bounded configuration, tracks
capability/runtime states and conflict domains, and stores optional measured
quality counters. The desktop adds asynchronous Windows capability probing and
a Data Sources page for source status, preset details, storage counters,
network ETW loss/queue/decode statistics, and explicit instrumentation gaps.
Preset timers only request stopping groups started by that preset. Presets
apply distinct CPU/disk/network sampling focus, but the current metric worker
still schedules all five metric groups. Process, FileIo, and Network ETW are
still started through one shared live-session API. USN remains an on-demand,
read-only operation and is not run by preset start. See
`docs/architecture/collector-management.md` and ADR-0013.

P14 is a control-plane increment, not proof that the P13 acceptance backlog is
closed. Provider registration does not prove ETW session rights. Windows 10,
privileged ETW/USN, per-metric freshness/failure, complete Process/FileIo loss
telemetry, automatic recovery, and long-duration stability remain unverified
or unsupported according to the P13 matrix. No composite data-quality score
is reported. Final quality-gate execution is recorded in the P14 worklog entry.

## P15 — System issue localization and root-cause analysis

Scope: provide a unified evidence-backed diagnostic case, timeline, findings,
candidate-cause ranking, explicit data limitations, and navigation to source
records without presenting time correlation as causation.

Implementation status: `tracelens-analysis::root_cause` assembles versioned
P15 cases from saved P11 task reports and a background, time-bounded SQLite
re-query of the task's process, metric, file, and network sources. Each source
query is capped at 10,000 rows. Exact stored row IDs, merged source coverage,
loss and truncation state, findings, candidate signals, timeline entries, and
recommendations are retained. The deterministic ordinal score exposes
evidence strength, severity, source diversity, time-window overlap, source
quality, and explicit counter-evidence. It is not a causal probability.

Available signal detectors cover system/process CPU thresholds and sustained
system CPU at or above 95% or process CPU at or above 90% for at least 30
seconds of samples with no observed gap greater than five seconds. Each
sustained finding keeps exact metric references. They report sustained
utilization, not a scheduler, thread, or function-level cause. Other detectors
cover sampled disk
throughput, sampled read/write IOPS, average response and queue signals,
process I/O rate, total network
throughput and TCP counts, sampled physical-memory pressure, process working-set
and private-memory growth, process-start bursts, TCP failure/reset/reconnect
bursts, and file activity bursts. These are threshold and event-rate signals
with source-row evidence. They do not by themselves establish a system or
application root cause. Historical Network Lab rows are queried from SQLite
without requiring a live collector. Historical network loss metadata is only
session-wide where source-specific counters are unavailable.

For a process with a uniquely resolved lifecycle instance, P15 also reports a
delay of at least five seconds from process creation to the first observed
associated file or TCP activity. This measurement does not represent
application-ready time.

Coverage remains partial. Process instances are attached only when the P7
lifecycle query finds a unique same-session instance matching both PID and
observation time. Ambiguous or missing matches stay unknown. P7 relation IDs
are not joined into cases. PID-only and timestamp-only matches are withheld.
The system-stall case does not yet perform a dedicated before/after baseline
comparison. Startup timing ends at first observed associated file or TCP
activity and does not measure application readiness.
Thread scheduling and call-stack causes, heap-allocation proof for leaks, and
request-level disk latency percentiles remain unavailable. A memory-growth
signal is not described as a leak. A missing match does not establish that no
issue occurred. Real ETW and USN acceptance remains subject to P13 blockers.
Architecture and evidence details are in
`docs/architecture/diagnostics.md`, `diagnostic-rules.md`,
`data-model.md`, and `diagnostic-evidence.md`.

## P16 — Advanced system tracing and call-stack analysis

Scope: collect real Windows sampled-profile and optional StackWalk events in
an owned kernel ETW session, preserve bounded loss and incomplete-stack
information, resolve only evidence-backed local symbols, and expose call-tree
and Flame Graph analysis only after the real stack convention is validated.

Implementation status: `tracelens-etw` has a separate `KernelTrace` profiler
for the Windows `SampledProfile` classic event (opcode 46) and the StackWalk
class (opcode 32). It uses ferrisetw raw QPC callbacks, bounded callback and
output queues, a bounded sample/stack assembler, explicit unmatched and
malformed counts, ETW session loss queries, and explicit stop/drop cleanup.
Light mode collects sampled instruction pointers. Deep mode asks ETW to
capture stacks and applies a consumer-side maximum depth. The sample interval
is the Windows profile source default. TraceLens does not configure or promise
a sampling frequency. Raw QPC timestamps remain in their session clock domain
and are not wall-clock timestamps. Process-instance identity remains unknown
unless separate lifecycle evidence proves it.

`tracelens-analysis::profiler` parses bounded StackWalk payloads and provides
call-tree, sample-count hotspot, module aggregation, and folded-stack analysis
for caller-supplied records. Incomplete stacks and unknown frame order do not
produce a complete call tree or Flame Graph. Counts estimate the distribution
of captured samples, not measured function execution time. The Windows
platform crate has a serialized, local-only DbgHelp resolver for supplied PE
image mappings and adjacent symbols. It does not contact symbol servers and
does not yet receive module load/unload events from the profiler collector.

SQLite migration 0007 and bounded `EventStore`/`StorageService` APIs persist
profiler runs, sample batches, run loss metadata, and keyset sample queries.
The Advanced Profiler page uses a background worker to own the real ETW
collector, batch writes, record storage failures as sample losses, and display
run history and a bounded, virtualized sample-detail view with a PID filter.
Call-tree and Flame Graph views remain unavailable until real StackWalk frame
order and completeness are validated. Thread filtering and automatic
sampled-module symbol association are not connected. The desktop worker flushes
samples in storage-capped chunks, persists retained queued samples and counters
even when ETW stop reports an error, and records failed writes as sample drops;
the main function waits for the profiler worker before storage shutdown.
Profiler-focused storage tests and storage library tests were run during P16;
later review-fix work added further coverage, and current quality-gate results
are recorded in `docs/WORKLOG.md`. A real Windows integration test was
explicitly run, but session startup returned Win32 error 5 (`ERROR_ACCESS_DENIED`)
before sample delivery. This is not a successful sampling or StackWalk
acceptance. The current host is Windows 11 Pro x64, version `10.0.26200`
(build 26200), with a
non-elevated user token that does not list `SeSystemProfilePrivilege` in
`whoami /priv`. This is consistent with denied kernel profiling rights but
does not establish whether elevation alone would be sufficient or whether
another system-logger policy is involved. Windows 10
compatibility, actual frame order, stack completeness, measured sampling
overhead, and symbol resolution against real application/system PDBs remain
unverified. See `docs/architecture/stackwalk.md`,
`symbol-resolution.md`, `flame-graph.md`, and ADR-0014.

## P17 — Intelligent reports and diagnostic knowledge base

Scope: persist local P15 diagnosis history and curated cases, preserve evidence
and cause provenance, support safe historical comparison, expose bounded AI
lookups over saved evidence, and render privacy-reviewable reports using the
existing export crate.

Implementation status: SQLite migration 0008 adds indexed diagnostic history,
versioned P15 snapshots, stable process-instance filters, tags, independent
case archival, and export metadata. Storage searches are parameterized,
bounded, and keyset-paged. Deleting history metadata preserves the diagnostic
task and original source records; when a case or export still links to the
history entry, deletion archives the entry instead of removing it so the link
and full P15 snapshot remain. Case records separate rule-derived candidates,
AI inferences, and an optional cause explicitly confirmed by the user.
Candidate-count truncation and evidence-citation truncation are tracked by
separate flags. The storage API can append AI-inference candidates while
preserving rule candidates, evidence flags, and confirmed causes; the current
desktop case form saves rule-derived candidates and explicit confirmation
rather than automatically persisting model output as case candidates.

The Knowledge Base page provides History, Cases, Compare, and Reports tabs.
History search uses time/scenario/severity/process/tag filters; case search
uses keyword/tag/time/archive filters. Notes and tags, archive/delete, case
capture, historical comparison, and report export are supported. Searches,
storage replies, comparison, and rendering/writes run on background threads.
P12 AI queries reuse the existing read-only evidence boundary, use exact
history/case IDs, omit user-entered notes by default, and retain the
external-provider consent gate.

The report crate supports eight templates and JSON, Markdown, HTML, and PDF.
The preview exposes redacted/retained categories and uses the exact sanitized
snapshot for export. Writes do not overwrite existing files. Export history
stores metadata, not report content or destination path.

Comparison is deliberately conservative. Current schemas omit host/build,
complete collection configuration, and declared metric cadence. Numeric
cross-recording CPU, memory, disk, and network deltas are therefore withheld.
When source IDs, windows, rule versions, and coverage match, the current UI can
compare rule-match counts only. The report data model does not retain a full
set of comparable metric series. PDF visual rendering was inspected with the
available Windows font. Some CJK glyphs produced replacement characters in
text extraction, so searchable/copyable PDF fidelity needs further validation.

P17 validation is recorded in the worklog, with review-fix results in the final
worklog entry; the P17 section contains no P19 scope. Storage and desktop tests cover keyed
pagination, linked-history archive preservation, case provenance and separate
truncation flags, export metadata after successful writes, and report
rendering. Numeric cross-recording comparison, searchable/copyable CJK PDF
fidelity, and full UI localization remain unverified or unsupported.

## P18 — Plugin ecosystem and automated extensions

Scope: package the existing Core-WASM API without replacing it, add signed
package verification and persisted lifecycle state, provide explicit install,
enable, disable, uninstall, upgrade and rollback operations, and expose a
passive repository index through a dedicated Plugin Manager page.

`tracelens-profiles` now validates flat package manifests, SHA-256 module
digests, Ed25519 signatures, ABI/export/import shape, and bounded resource
declarations; the desktop default policy requires a signature from the official
trust anchor, while unsigned packages need an explicit development policy.
`PluginPackageManager` stores versioned packages and atomic lifecycle state.
At host start the desktop worker re-validates persisted packages, registers
disabled packages disabled so they remain visible and manageable, and executes
only explicitly enabled packages; all package and WASM work stays off the UI
thread. The repository index is disabled by default and cannot download or
execute third-party code.

The SDK documentation includes a Rust `wasm32-unknown-unknown` template and
three signed official ABI smoke packages for system stutter, disk anomaly and
network anomaly. These examples return empty findings and do not fabricate
diagnostic evidence. Real findings require an authorized host snapshot
adapter.

P18 validation is recorded in the worklog, with review-fix results in the final
worklog entry. Package, signature,
path-safety, startup reload, lifecycle, and desktop worker tests cover the
package manager and Plugin Manager integration; the official smoke packages
exercise signed install, explicit enable, rule execution with explicit JSON,
and persisted reload while returning empty findings. P18 does not add native
dynamic-library loading, arbitrary host permissions, automatic updates, or
network fetching. Fuel remains an instruction budget and does not provide
process isolation, a hard wall-clock kill switch, or mid-invocation
cancellation. There is no cross-process package-store lock. Disabled packages
remain registered disabled and consume registry capacity at host start, and
package-declared memory limits are rounded down to whole Wasm pages. Repository
metadata cannot establish cryptographic trust and claimed signature status is
displayed as unverified.

## P19 — Product experience and interaction refactor

P19 reorganizes the existing 17-page desktop shell into grouped product
navigation while preserving the underlying collection, storage, analysis,
assistant, knowledge, and plugin capabilities. It adds a persisted UI preference
record for theme mode, accent color, current page, and recent pages. A bounded
Recent row and `Ctrl+K` command palette provide fast page navigation without
blocking the UI or loading historical data.

P19 validation is recorded in the worklog, with review-fix results in the final
worklog entry. Desktop tests cover
preference normalization and bounded recent pages, `Ctrl+K` opening/closing and
focus handling, destination initialization after storage startup, page-scoped
scrolling, and gap-aware refresh merges; they do not replace interactive
Windows window acceptance. UI text localization is in progress and is not
claimed complete; the desktop installs an available local Windows CJK fallback
font.

P19 does not introduce new telemetry, static demo data, or a replacement for the
existing asynchronous query and virtualization paths. Native multi-window
behavior remains deferred in favor of a reliable single-workspace model.

