# Worklog

## 2026-12-29 — P0–P19 cross-swarm review, fixes and Chinese desktop UI

### Baseline and review

- Waited for the P19 session (`orca_session_id:8cd72304-...`) to complete its
  Git baseline and push; remote `master` was at `4233968` (SHA-256 repository),
  local workspace commit `1128b8e`. The baseline was frozen into
  `tracelens-p19-baseline-snapshot` for independent review.
- Codex review worker (read-only, gpt-6.2-sol high, serial fallback because
  FastCtx was unavailable and parallel subagents hit provider limits) reported
  22 findings (10 High, 12 Medium).
- Claude nine-reviewer swarm reported 81 findings (5 critical, 34 high,
  38 medium, 4 low), including carryover verification of the prior P0–P16
  report: 19 of 20 unique prior high findings were still present; external
  consent clearing on history selection was already fixed.
- Cross-check confirmed overlapping P17 export metadata, P18 manifest/path
  traversal, storage ingress/stop paths, P11 rule output caps, parser/ETL/PDH,
  AI proxy/IPv6, CJK font and Knowledge async-state defects, plus unique
  findings from each swarm. Cross-check report:
  `p0-p19-cross-check.md` (in the review scratch directory).
- Fixes were implemented by a file-disjoint ten-agent fix swarm, followed by a
  four-agent follow-up for verifier regressions (rules, correlation/network,
  assistant scope, refresh/cancellation/anomaly banner). Independent fix
  verification (five Claude verifiers plus a Codex worker) reviewed the fixed
  snapshot; remaining findings were patched or documented below.

### Changes by theme

- **P18 plugins**: strict `plugin_id` component validation and path
  containment (rejects dot aliases, traversal, reserved Windows names,
  `state.json` collisions); package install/load accepts full signed package
  manifests and reload verifies stored SHA-256/signature/ABI; default policy
  trusts only the official signing key and requires signatures (explicit
  development policy for unsigned tests); disabled installs remain visible and
  one corrupt package no longer blocks startup; staging/atomic state writes and
  rollback/reinstall cleanup; package memory limits are Wasm-page floored;
  upgrade preserves enabled state; repository index uses strict HTTPS
  validation and marks claimed signatures unverified; Plugin Manager exposes
  explicit Rule/Parse execution JSON input, while the legacy P11 Diagnostics
  plugin worker/UI was removed to avoid duplicate hosts.
- **P17 knowledge and reports**: export metadata uses canonical lowercase
  format/template keys; history/case pagination uses PAGE_SIZE+1 and stale
  generation/cursor checks; case drafts and confirmed causes reset on history
  change; model-assisted knowledge reports are shown and recorded; poll keeps
  follow-up receivers; deep links/filters and process-filter errors are fixed;
  report preview generation moved off the UI loop; AI-inference case
  provenance storage APIs, separate candidate/evidence truncation flags, and
  linked-history archive preservation were added; export writes are atomic and
  create-new; redaction covers legal path punctuation without swallowing
  trailing prose; HTML/Markdown escaping and PDF input caps were hardened;
  assistant question limits count characters and allow safe multiline input;
  assistant rule evidence respects selected session/run scope.
- **Storage and analysis**: `submit_blocking` no longer holds the ingress lock
  across a blocking send; StopLive/stop_live_capture and trailing-batch failure
  paths always stop collectors and finalize terminal state; metric retention
  drains bounded multi-batch passes; network/control drains are bounded;
  USN sync advances from the read-time NextUsn; network time-window queries
  use overlap semantics; anomaly analysis uses persisted generations with
  explicit scan/truncation metadata; ETL replay reports loss stats; metric
  queue accounting is sample-based; CountInWindow/AllWithinWindow/EventMatches/
  MetricCompare/MetricTrend produce deterministic bounded output instead of
  OutputLimit task failures; process-start burst episodes merge overlapping
  windows without duplicate start events; network throughput anomalies
  coalesce episodes with incremental sliding-window sums.
- **ETW/platform/profiler**: ProcessStop ANSI image names decode with the
  Windows code page and never drop lifecycle events; ETL loss-counter queries
  allocate logger and log-file name buffers; PDH_NO_DATA is non-fatal and
  status mapping is corrected; non-Windows symbol exports are cfg-gated;
  profiler callbacks isolate panics, stop errors preserve drained samples/loss
  metadata via `ShutdownWithResult`, and analysis fixes recursive inclusive
  counts and trailing-word truncation status.
- **Desktop UI and P15/P16**: command palette `Ctrl+K` no longer corrupts
  focused text inputs; palette is modal with current-frame matching/focus
  rules; restored pages run initialization; scroll offsets reset per page and
  light-theme painter colors follow visuals; per-core CPU `group,index`
  parsing keeps distinct cores; preset timer ownership/Stop-during-Start and
  File System session filtering are fixed; periodic refresh detects gaps and
  pagination advances correctly; Performance Lab cancellation is sticky and
  evidence navigation resets page state; main waits for detached workers before
  storage shutdown; P15 derives P7 lifecycle rows with cancellation and honest
  coverage/loss; P16 flushes samples in bounded insert chunks, loads
  auto-selected run samples, prevents stale replies, displays failed/storage
  drop details, and preserves stop results.
- **Chinese desktop UI**: five localization agents translated all desktop
  user-facing text (navigation groups and 17 page labels, command palette,
  dashboards, diagnostics, knowledge, plugins, profiler, AI assistant,
  settings, status/errors/empty states; roughly 1,300 strings) to Simplified
  Chinese with a shared glossary while preserving technical acronyms,
  machine keys, SQL/JSON and paths. Added `apps/desktop/src/ui_font.rs` to
  install a local CJK fallback font (Microsoft YaHei first, with other
  Windows CJK candidates) at Lowest priority for Proportional and Monospace,
  wired in `main.rs` before app construction; window title is now Chinese.
  A verification pass fixed four residual mixed strings and confirmed CJK
  glyph resolution with tests. UI design and information-architecture docs
  were rewritten in Chinese; `desktop-ui.md` documents the localized UI.
- **Docs**: README, DEVELOPMENT, ROADMAP, and architecture docs (desktop UI,
  plugins, data model, storage, performance analysis, knowledge base,
  overview) were aligned with the fixed P16–P19 implementation. Historical
  privileged/Windows 10 limitations remain explicitly disclosed.

### Validation

- `cargo fmt --all --check` — passed.
- `cargo test --workspace` — passed, 470 passed, 0 failed, 7 ignored.
  Ignored privileged/load tests remain unexecuted and are not counted as
  passes: real Process/FileIo/Network ETW, NTFS USN, ETL replay,
  sampled-profile/StackWalk, and one-million-event storage workload.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed.
- `cargo build --workspace --release` — passed (7m43s optimized build).
- New regression coverage includes plugin ID traversal/uninstall safety,
  package install/enable/reload/tamper, page-rounded package memory limits,
  export metadata/pagination/case draft/poll receivers/stale generations,
  redaction punctuation and atomic publication, ingress deadlock/backpressure,
  stop/finalization paths, retention budgets, USN advancing cursor, network
  overlap/anomaly/truncation, bounded rule outputs, burst merging, throughput
  coalescing, ANSI decoding, ETL buffer layout, PDH statuses, CJK font
  installation/glyph resolution, command palette keyboard handling, refresh
  gap detection, P15 lifecycle derivation/cancellation, and P16 profiler
  chunked flush/error/state tests.
- Independent fix verification reported the large majority of critical/high
  items fixed; follow-up fixes addressed the reported regressions (rules
  output caps, plugin upgrade enabled state, Wasm page rounding, state-file
  ID collision, redaction trailing prose, atomic desktop export, event scope
  filtering, refresh gaps, P15 cancellation). Known residuals are listed
  below.

### Known residuals

- Real privileged ETW/USN/kernel profiling and Windows 10 acceptance remain
  blocked/unverified on this non-elevated Windows 11 host.
- P18 state locking is process-local; two separate processes can still race on
  `state.json`. Plugin Manager now exposes rule/parser execution, but
  cross-process coordination, automatic downloads, and process isolation
  remain unimplemented by design.
- The AI-inference persistence APIs exist in storage and the model-assisted
  report path is user-visible, but full desktop case-provenance wiring for
  every model candidate remains partial. Some comparison/case views do not
  yet surface all additive coverage fields.
- `EtwCpuProfiler` still uses ferrisetw's untracked `start_and_process` worker
  because the pinned raw builder exposes no joinable processing handle;
  ProcessTrace errors are only logged upstream. StackWalk header-PID/payload-PID
  matching remains plausible-but-unvalidated until privileged sampling works.
- Per-module DbgHelp search-path behavior was disputed by verifiers
  (SYMOPT_NO_IMAGE_SEARCH semantics) and remains unverified against real PDBs;
  symbol mapping is not automatically connected. Folded-stack delimiters and
  ASCII-only search remain documented limitations.
- Fixed-height virtualized rows may under-estimate wrapped Chinese text; live
  analysis of an active recording can report snapshot/zeroed loss; ETL replay
  has no external cancellation; some prior medium/low findings remain
  unfixed or intentionally deferred (see review artifacts).
- Git remote is SHA-256 while the main working copy is SHA-1; commits after
  the baseline are made from the compatible SHA-256 clone and pushed to
  `origin/master`.

## 2026-12-29 — P16 advanced system tracing and call-stack analysis

### Implemented scope and boundaries

- Added a separate ferrisetw kernel `SampledProfile`/StackWalk path in
  `tracelens-etw`. Light mode records instruction-pointer samples. Deep mode
  requests StackWalk records, copies them through bounded queues, assembles
  records on exact same-session raw QPC/PID/TID keys, applies a consumer-side
  frame-depth cap, and exposes separate callback, output, malformed,
  unmatched, and ETW loss counters.
- QPC timestamps remain in the kernel session clock domain. They are not
  wall-clock timestamps. Process-instance IDs remain unknown unless lifecycle
  evidence can prove identity. A sample interval comes from the Windows
  profile source default and is not configurable or guaranteed by TraceLens.
- Added pure `tracelens-analysis::profiler` parsing and aggregation for
  caller-supplied real samples. It keeps incomplete stacks explicit and
  requires known frame order before producing call-tree or folded-stack
  output. Sample counts are a statistical estimate, not measured function
  execution time.
- Added a Windows DbgHelp resolver for explicit PE mappings, RVA, available
  function names, and optional source lines. It serializes DbgHelp access and
  uses local image directories only. No symbol server or network request is
  enabled. Profiler module-load/unload events are not yet connected to it.
- SQLite migration 0007 and bounded `EventStore`/`StorageService` APIs persist
  profiler runs, sample batches, loss metadata, and keyset sample queries. A
  desktop worker now owns the real ETW collector, writes batches of up to 256
  samples on a bounded cadence, flushes on stop, and records storage write
  failures in the run loss total. The Advanced Profiler page provides light
  and deep capture controls, run history, a PID filter, sample quality and
  errors, and a virtualized view capped at 500 queried samples. Call-tree and
  Flame Graph rendering remain withheld because live stack order has not been
  validated. Thread filtering and automatic sampled-module symbol resolution
  are not connected.

### Validation

- `cargo test -p tracelens-analysis profiler::tests` — 9 passed, 0 failed.
  These tests cover pure parsing and analysis behavior only.
- Storage validation — `cargo test -p tracelens-storage profiler_` passed 4
  profiler tests. All 33 `tracelens-storage` library tests passed. One existing
  timing-sensitive metric service test failed once during concurrent build
  activity, then passed when rerun by itself. The later full workspace test
  gate passed all non-ignored tests.
- `cargo fmt --all --check` passed.
- `cargo test --workspace` passed all non-ignored tests. Desktop tests passed
  39/39. Privileged tests remained ignored by the ordinary workspace run.
- `cargo clippy --workspace --all-targets -- -D warnings` passed.
- The ignored real Windows sampled-profile/StackWalk integration test was
  explicitly executed and failed during session creation with Win32 error 5
  (`ERROR_ACCESS_DENIED`), before sample delivery. This is blocked privileged
  Windows validation, not a passed Windows test. No real sampling, stack
  matching, frame order, or loss-counter result is claimed as passed.
  The host is Windows 11 Pro x64, version `10.0.26200` (build 26200). The
  current user token is not elevated and `whoami /priv` did not list
  `SeSystemProfilePrivilege`. This is consistent with denied kernel profiling
  rights but does not establish that elevation alone would be sufficient.

### Known gaps

- Call-tree and Flame Graph output remains intentionally disabled until real
  StackWalk frame order and completeness are validated.
- The selected Windows profile source determines sample frequency. No fixed
  sampling rate or performance overhead measurement is available.
- Module load/unload evidence is not supplied to the symbol resolver, so
  profiler addresses are not automatically associated with loaded images.
- The collected frame model does not distinguish user-mode and kernel-mode
  addresses. No separate user/kernel stack claim is made. The local DbgHelp
  resolver also has no symbol-result cache.
- The Advanced Profiler page has run and sample detail, but no call-tree or
  Flame Graph visualization and no thread filter.
- Real stack payload order and completeness behavior remain unverified.
- The current local Windows test was blocked by access denied. The exact
  system-logger policy or required token right has not been established, and
  Windows 10 compatibility remains untested.

See `docs/architecture/stackwalk.md`,
`docs/architecture/symbol-resolution.md`,
`docs/architecture/flame-graph.md`, and ADR-0014.

## 2026-12-29 — P15 system issue localization and root-cause analysis

### Repository and data-source review

- Rechecked `D:\myProject\TraceLens\TraceLens`, branch `master`, HEAD
  `9e79b20e2e5f67a9904b1c8dacb1eab3d227dc85`. Git still reports 0 tracked
  files and 127 untracked entries. The project tree was preserved. No staging,
  commit, cleanup, reset, or push was performed.
- No repository-root `AGENTS.md` exists. FastCtx tools were not exposed in the
  current tool catalog, so read-only inspection used PowerShell.
- The source confirms separate persisted process-event, metric, file-activity,
  and network-event identities. Metric `run_id` and ETW `session_id` are
  distinct. P7 process-instance IDs are session scoped and protect PID reuse.
- P11's Diagnostics workflow retains bounded, time-scoped rule evidence and
  source-coverage/loss/query-limit information. Its report does not retain
  per-match process-instance IDs or P7 relation IDs. The P4 narrow rule API is
  not a full production query adapter. P13's privileged ETW/USN and Windows 10
  acceptance gaps remain open.

### Changes

- Added `tracelens-analysis::root_cause` with typed P15 diagnostic cases,
  findings, candidate causes, evidence references, timeline, and serialized
  report models.
- Added a deterministic evidence-ranking algorithm with explicit score
  reasons for evidence level, severity, unique source references, independent
  sources, time overlap, source coverage/loss/truncation, and supplied
  counter-evidence. Scores are ordinal support values and never causal
  probabilities. Unknown candidates remain at zero.
- Added a report adapter that accepts a stored P11 report plus host-supplied,
  bounded process/metric/file/network observations. It preserves exact
  session/run/table identities, rejects out-of-window or source-mismatched
  observations, and limits reports to 10,000 findings and 100,000 evidence
  references.
- Wired the Diagnostics background worker to query the saved task interval
  from SQLite, up to 10,000 rows for each source. It merges saved and queried
  coverage, loss, and truncation metadata. Historical network rows are queried
  without depending on current live collector state. Where network-specific
  loss counters are absent, the report explicitly identifies session-wide
  counters.
- Added a bounded P7 process-lifecycle query. A source row receives a stable
  process-instance reference only when exactly one same-session lifecycle
  matches both PID and observation timestamp. Unmatched and ambiguous rows
  remain unassociated, and lifecycle query truncation/failure lowers coverage.
- Added evidence-backed threshold and event-rate detectors for system/process
  CPU, disk throughput/IOPS/latency/queue/process I/O, total network
  throughput/TCP counts, physical-memory pressure, process memory trends,
  process creation, file activity, and TCP connection-failure/reset/reconnect
  bursts. A uniquely resolved process also receives a measured delay to its
  first associated file/TCP event. Memory growth remains an observation and is
  not called a leak, and the startup activity interval is not app readiness.
- Added sustained CPU signals. System CPU at or above 95% and process CPU at
  or above 90% require at least 30 seconds of high samples, a minimum of three
  samples, and no observed inter-sample gap greater than five seconds. A gap
  starts a fresh run. Findings preserve their exact metric row references and
  describe utilization without assigning a scheduler, thread, or function as
  the cause.
- Corrected candidate ownership for multi-process findings. A candidate is
  assigned a process only when its finding resolves exactly one
  `ProcessInstance`; multi-process bursts keep all process references on the
  finding and leave singular candidate ownership unset.
- Added UI display for the merged source coverage produced by the P15 query.
- Added source-specific interval indexes for cross-source overlap checks. PID
  alone does not join findings. Stable process-instance identity is required
  for a strong-correlation label.
- Extended the existing Diagnostics page with background root-cause report
  construction, candidate explanations, data limitations, follow-up guidance,
  and evidence navigation through the existing app routes.
- Added `docs/architecture/diagnostic-evidence.md` and updated the diagnostic,
  rules, data-model, roadmap, and worklog documentation.

### Validation so far

- `cargo test -p tracelens-analysis root_cause::tests -- --nocapture` — 24
  passed, 0 failed after adding sustained system/process CPU, sample-gap,
  short-run, and multi-process candidate-ownership regression cases. The first
  process test run exposed a missing session scope for process attribution. The
  fixture was corrected and the focused suite then passed.
- Final `cargo fmt --all --check` — passed.
- Final `cargo test --workspace` — passed. `tracelens-analysis` ran 71 tests
  and the desktop application ran 39. Six privileged or workload tests were
  ignored by the aggregate command, including real Process/FileIo/Network ETW,
  NTFS USN, ETL persistence, and the one-million-event storage workload. They
  are not counted as passed.
- Final `cargo clippy --workspace --all-targets -- -D warnings` — passed after
  replacing the nested PID interval tuple in the P15 lifecycle adapter with a
  named local data structure.
- No live ETW, USN, Windows 10, or long-duration system test is claimed by P15.

### P15 limits

- P15 queries only the interval and session/run identifiers of a saved P11
  task. It does not support arbitrary historical ranges. Each source query is
  capped at 10,000 rows and carries explicit truncation/coverage metadata.
- The saved P11 report lacks per-match process attribution, so P15 uses a
  unique same-session P7 lifecycle match on PID and timestamp. Ambiguous and
  absent matches stay unknown. P7 relation IDs are not joined into cases.
  Process startup readiness, scheduler/call-stack causes, heap-allocation leak
  proof, and request-level disk latency percentiles remain unavailable.
- The candidate model supports explicit counter-evidence, but the current P11
  report does not preserve enough time-scoped evidence to automatically
  produce counter-evidence from non-matching rules.
- The system-stall task has no independent stall-window detector or pre/post
  baseline comparison. Startup analysis currently measures only process
  creation to first associated file/TCP activity, without comparing multiple
  launches or covering complete CPU, disk, and child-process phases. Event
  burst analysis currently selects the densest qualifying 60-second window per
  event category rather than reporting every separate burst.
- P15 reports are derived in memory. A dedicated durable P15 table and report
  export action are not implemented.
- Historical network-specific loss counters are not retained independently in
  the query path, so some network coverage uses session-wide loss counts.

## 2026-12-29 — P14 unified collection and data quality center

### Baseline and scope

- Rechecked the worktree before implementation. Branch `master`, HEAD
  `9e79b20e2e5f67a9904b1c8dacb1eab3d227dc85`, and the Git index still has no
  tracked project files. All existing untracked project files were preserved.
- P13 remains incomplete. On this Windows 11 Pro x64 host (build 26200), the
  current non-administrator token previously blocked privileged ETW and USN
  integration tests. Windows 10, four-hour collection, and remote CI remain
  unverified. P14 does not close or override those gates.
- Existing event collection shares one Process/FileIo/Network live-session
  entry point. Metric collection uses one run with five metric groups. USN is
  a read-only on-demand workflow. P14 keeps these native boundaries and adds a
  control-plane registry and observability UI rather than claiming a uniform
  runtime dispatcher.

### Changes

- Added collector catalog, capability/runtime states, conflict-domain checks,
  bounded configuration validation, preset profiles, optional quality
  counters, and a bounded event-rate window in `tracelens-collector`.
- Added Windows version/native-architecture and read-only ETW provider catalog
  queries in `tracelens-platform-windows`.
- Added background capability probing and a Data Sources page with source
  details, preset configuration, storage counters, combined Process/FileIo
  session loss counters, network ETW loss/queue/decode counters, recovery
  status, and explicit gaps for uninstrumented quality dimensions.
- Connected preset collector queue capacity, metric schedules, retention, and
  duration stop requests to existing StorageService paths. Timer expiry only
  asks to stop the ETW/metric group that the preset requested to start while
  that group was not already active.
- Corrected capability wording so ETW catalog registration does not imply
  session rights, one-shot metric probes do not imply sustained capability,
  and USN access denial does not claim that administrator membership is the
  only possible requirement.
- Added configuration bounds (queue maximum 262,144 and sampling minimum
  50 ms), descriptor/capability identity validation, and out-of-order rate
  point rejection.
- Documented source/runtime grouping and limitations in
  `docs/architecture/collector-management.md`, ADR-0013, and the P14 roadmap
  entry.

### Validation so far

- `cargo test -p tracelens-collector -p tracelens-desktop -p
  tracelens-platform-windows` — passed on local Windows 11 x64 after the
  P14 changes. Collector: 12 unit tests passed, 3 privileged ETW tests
  ignored. Desktop: 37 tests passed. Platform: 7 tests passed and the real
  metric integration test passed; the real USN integration test was ignored.
- The command was preceded by `cargo fmt --all --check`, which reported one
  formatting difference in the collector test import. It was corrected with
  `cargo fmt --all` before the final gates below.
- No privileged ETW session or USN Journal integration was run for P14. No
  Windows 10, long-duration, or remote CI test is claimed as passed.

### Final quality gates

- `cargo fmt --all --check` — passed on Windows 11 x64.
- `cargo test --workspace --quiet` — passed with 249 tests passed, 0 failed,
  and 6 ignored. The ignored tests include privileged real Process/FileIo/
  Network ETW and USN integration and the explicit million-event workload.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed.
- `cargo build --workspace --release` — passed.
- No dedicated P14 throughput, memory, or UI refresh benchmark was run. The
  implementation bounds its registry size (fixed catalog), queue configuration,
  and network-rate observation window, but there is no measured performance
  result to report.
- The Windows platform test suite passed, including the current-host Windows
  environment query, provider catalog query, credential test, and real metric
  sampling smoke test. The USN real-volume integration stayed ignored. The
  desktop UI was compiled and its tests passed, but no new interactive native
  Data Sources page acceptance was performed in this run.
- These gates validate compilation and ordinary tests only. They do not clear
  P13's access-denied ETW/USN, Windows 10, remote CI, or long-duration risks.

## 2026-12-29 — P13 engineering stability and real-environment acceptance

### Safety audit

- Confirmed repository root `D:\\myProject\\TraceLens\\TraceLens`, branch
  `master`, HEAD `9e79b20e2e5f67a9904b1c8dacb1eab3d227dc85`, and an empty HEAD
  tree. Git initially reported 0 tracked files and 116 non-ignored untracked
  project files. After adding the five P13 audit reports, a final read-only
  count was 0 tracked and 121 non-ignored untracked files.
- Preserved the worktree. No `git reset --hard`, `git clean -fd`, `git add`,
  commit, push, or deletion was performed. Existing `target/` logs and the
  SQLite artifact under `target/p3-native-acceptance/` remain untouched.
- Added `.gitignore` patterns for SQLite/database and log artifacts. The
  source-tree scan found no such data files outside ignored `target/` and no
  credential/key/certificate files.
- The baseline recovery plan and inventory are recorded in
  `docs/audit/GIT_BASELINE_REPORT.md`.

### Environment and real tests

- Windows 11 Pro x64, version `10.0.26200`, build `26200`. The current process
  is not in the local Administrators role. `whoami /groups` showed the
  Administrators SID as deny-only and no Performance Log Users SID.
- Read-only `logman query -ets` returned no visible active ETW sessions. This
  lowers the likelihood of an existing named-session conflict but cannot rule
  out inaccessible/transient conflicts.
- Explicitly executed Process ETW, Kernel FileIo, Network ETW, ETL persistence
  and replay, and NTFS USN tests with `--ignored --nocapture`. All five were
  blocked at session or volume startup with Win32 error 5 (`ERROR_ACCESS_DENIED`).
  No event parsing, stop/join, loss-counter, ETL reload, rename, or journal
  increment assertions were reached. ferrisetw reports the failed builder
  start but does not expose whether the failing native operation was session
  creation or provider enablement.
- Thread ETW was reviewed and is not implemented. It is recorded as
  `NOT_TESTED`, not as a passing capability.
- No Windows 10 host and no one-hour or four-hour stability run were available.

### Stability and CI changes

- Added `tracelens-etw` startup error classification with raw OS error,
  privilege/conflict hints, and conservative recommendations. It never
  elevates, stops unrelated sessions, or retries destructively.
- Added `docs/audit/P13_ACCEPTANCE_REPORT.md`,
  `ETW_PRIVILEGE_ANALYSIS.md`, `WINDOWS_COMPATIBILITY.md`,
  `STABILITY_TEST_REPORT.md`, and `GIT_BASELINE_REPORT.md`.
- Updated CI so ordinary quality gates do not count ignored tests. Privileged
  Process, FileIo, Network, USN, ETL, and million-event tests now run in a
  separate advisory job. The ordinary job builds the entire workspace in
  release mode and records the Windows build.

### P13 status

- `cargo fmt --all --check` — passed.
- `cargo test --workspace` — passed with 237 passed, 0 failed, and 6 ignored.
  The ignored cases are process, FileIo, and network ETW; real USN; ETW/ETL
  integration; and the million-event workload. The real metrics integration
  test passed on this Windows 11 host.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed.
- `cargo build --workspace --release` — passed. The first optimized workspace
  build after source changes took 8 minutes 10 seconds, and the final
  incremental release rerun after the last source edit passed in 49.25 seconds.
- Explicit release million-event test — passed. 1,000,000 synthetic process
  events were persisted and queried in 21.329 seconds (46,885 events/second),
  with zero losses and an 86.7 MiB database plus WAL. Hardware, OS, measured
  process CPU and working set are recorded in `docs/audit/`.
- Native release desktop launch and graceful close — passed with exit code 0.
- P13 is `PARTIAL`. Real ETW/USN acceptance is `BLOCKED`, Windows 10 is
  `NOT_TESTED`, remote CI is `NOT_TESTED`, and long-duration stability is
  `NOT_TESTED`.
- P14 entry is not recommended until privileged Windows 11 evidence, a Windows
  10 compatibility run, and documented long-duration stability evidence exist.

## 2026-12-29 — P12 AI system diagnostics assistant

### Baseline and review

- Confirmed branch `master` at HEAD
  `9e79b20e2e5f67a9904b1c8dacb1eab3d227dc85`. The repository appears
  untracked as a whole, so Git cannot distinguish the prior local baseline
  from the current files. No cleanup, reset, or commit was performed.
- No repository-root `AGENTS.md` exists. The user-provided local instructions
  requested FastCtx first. FastCtx tools were unavailable, so inspection used
  PowerShell and the built-in shell.
- Read README, roadmap, worklog, architecture overview and relevant storage,
  metrics, process-correlation, file, network, diagnostic, plugin, and desktop
  code. P6–P11 have code and tests, with the partial/unverified boundaries
  stated in their roadmap entries. In particular, privileged real ETW tests
  for P1/P2/P9/P10 are not accepted from the non-elevated local runs; P8
  function-stack analysis and multiple comparison fields remain unavailable;
  P11 scenario-specific provider selection is not implemented.
- Environment is Windows 11 Pro x64, build `10.0.26200`, Rust/Cargo 1.100.1.

### Changes

- Added `tracelens-assistant` for fixed bilingual intent classification,
  validated typed query plans, scoped evidence identifiers, payload
  redaction/limits, OpenAI-compatible provider contracts, cancellation, and
  strict evidence-linked report assembly. Models receive neither SQL nor
  storage access nor tool schemas.
- Added background desktop query and provider workers, the AI Assistant page,
  local evidence summary default, provider controls, one-time external payload
  preview and consent, Windows secure-key controls, a 20-entry memory-only
  conversation history, copy/JSON export, and evidence-focus navigation.
- Added Windows Credential Manager API-key storage in the Windows platform
  crate. The API key is not placed in SQLite, ordinary settings, exports, or
  logs.
- Added AI assistant, security, provider, and user-guide documents, ADR-0012,
  and P12 roadmap notes.
- The intent planner is a bounded keyword classifier rather than a general
  semantic parser. Process metric PID/creation-time keys are kept separate
  from session-scoped process-instance IDs. Exact event lookup is available
  for process events. Other evidence pages display the exact record carried by
  the query context because storage does not yet expose by-ID methods for every
  evidence type.

### Validation

- `cargo fmt --all --check` — passed after final source and UI changes.
- `cargo test --workspace` — passed on this Windows 11 x64 host. The run
  included 15 assistant tests, 36 desktop tests, five Windows platform unit
  tests, and the real Windows metrics integration test. All non-ignored
  workspace tests and doc tests passed.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed. Clippy
  initially caught a single-iteration provider loop and UI enum/style issues.
  These were corrected, then the complete Clippy command passed.
- Windows Credential Manager round-trip unit test passed using a unique
  temporary provider target and cleanup guard.
- Provider cancellation and timeout tests used a local loopback HTTP fixture.
  No external model API was contacted and no TraceLens system data was sent.
- Workspace test output ignored the existing privileged process, file, and
  network ETW tests, the real USN test, ETL integration, and million-event
  workload. These were not counted as P12 or Windows ETW acceptance.

### Remaining risks and boundaries

- Windows 10 runtime acceptance and elevated ETW integration remain pending.
- No interactive external-model session was performed. Provider behavior was
  validated with local request fixtures only.
- Cited IDs establish that evidence was returned, but they cannot prove that a
  model's prose is logically entailed by those rows. Treat inferences and
  suggestions as review material.
- Provider configuration and conversation history are not persisted. API-key
  security follows the current Windows account and device boundary, and the
  secret remains transiently present in process memory while a request is
  active.

## 2026-12-29 — P11 automated diagnostics and extensions

### Baseline and review

- Confirmed branch `master` at HEAD
  `9e79b20e2e5f67a9904b1c8dacb1eab3d227dc85`. The project directory is
  reported as untracked as a whole. A file-level diff cannot distinguish the
  prior local baseline from the current changes, so the tree was preserved and
  no clean, reset, or commit was performed.
- No repository-root `AGENTS.md` exists. Followed the user-provided
  PowerShell and FastCtx guidance. FastCtx tools were unavailable in this
  session, so repository inspection used PowerShell and the built-in shell.
- Environment observed on this run: Windows 11 Pro x64, `10.0.26200`
  (build `26200`), Rust/Cargo `1.100.1`.
- Read the README, development guide, roadmap, worklog, relevant architecture
  documents, and existing ADRs. Inspected the rules engine, scenario catalog,
  workflow state machine, SQLite migration 0006 and service/store interfaces,
  desktop Diagnostics UI, and Wasmi plugin boundary. P0–P10 implementations
  and their prior Windows validation limits are recorded above. Existing P1,
  P2, P9, and P10 privileged-source tests were not treated as previously
  accepted when their log entries show access denial.

### Changes

- Kept P11 on the existing `tracelens-analysis` engine. Added recursive typed
  event/metric/window conditions, source declarations, priorities, immutable
  positive rule versions, enablement, explicit insufficient-data outcomes,
  and runtime matches that cite observations. Static author
  `evidence_references` are optional metadata with an empty serde default for
  older rule JSON. They never become runtime finding evidence.
- Added a shared 10,000,000-unit budget for the full rules replay, rather than
  resetting work per rule. Validation, source scans, sorting, and condition
  combination consume budget. Cancellation is checked across the same work.
  A budget exhaustion or cancellation fails explicitly. Existing limits bound
  rule count, records, condition depth/node count, time windows, matches, and
  evidence output.
- Tightened metric completeness. A missing named metric or unresolved required
  process instance is insufficient input, not an evaluated zero or a merged
  unknown-process trend.
- Added storage mutation rules so an existing `(rule_id, version)` definition
  cannot be edited in place. Enable/disable is mutable, a definition update
  requires a new version, and the unique-enabled constraint and transaction
  protect version switching. Added exact async `get_session` and
  `get_monitor_run` service queries for source-linked replay.
- Reused migration 0006 for immutable rules, diagnostic tasks, reports, and
  versioned execution history. Added exact selected-task history replay over
  its persisted interval and source IDs, with no collector start. Added a
  transient edited-rule replay action that tests the currently entered JSON
  without persisting a rule definition. Replay source queries are time-bounded
  and capped at 10,000 records each.
- Added a preflight/confirmation step before live collection. Windows checks
  current-token elevation as an advisory signal. ETW still decides per-session
  whether a provider can start. Metric collection now starts only when the
  chosen scenario/rules declare system metrics. The UI displays source
  coverage, startup errors, limits, evidence references, history, and a stop
  action. Storage/replay work stays off the egui update loop.
- Added a bounded plugin-host worker for user-selected package registration,
  enablement, and explicit JSON rule/parser tests. Plugin errors are returned
  per operation and do not terminate the worker. Plugins receive no automatic
  diagnostic capture input. Registry state remains process-local.
- Wasmi 2.0.6 is pinned in the existing profiles crate with no host imports,
  ABI checks, fresh per-invocation Store, fuel, guest memory/table/stack/
  recursion bounds, input/output and package limits, and strict compile
  structure checks. The docs explicitly avoid claims of wall-clock deadlines,
  process isolation, or cancellation during a single guest call.
- Added `docs/architecture/diagnostic-rules.md`,
  `docs/architecture/plugin-api.md`, ADR-0010 and ADR-0011. Updated the README,
  development guide, roadmap, architecture overview, and desktop UI guide.

### Validation

- `cargo fmt --all --check` — passed on the final P11 workspace state.
- `cargo test --workspace` — passed on Windows 11 x64 with 214 passed, zero
  failed, and 6 ignored. Ignored tests include privileged ETW/USN integration
  tests and the million-event storage workload.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed on the final
  P11 workspace state.
- P11 rule-engine tests and Clippy were run by the task agent after the rules
  changes: 47 passed, zero failed; all-target Clippy passed.
- P11 storage tests and Clippy were run after the storage changes: 42 passed,
  2 intentionally ignored (privileged ETW and million-event workload);
  all-target Clippy passed.
- P11 desktop tests before the final historical integration addition: 32
  passed, zero failed. The new SQLite-backed historical replay test was run
  separately and passed. The final workspace run above includes both.
- Plugin crate tests and Clippy were run after sandbox boundary additions: 20
  passed, zero ignored; all-target Clippy passed.
- Explicit real process ETW integration command
  `cargo test -p tracelens-collector --test process_etw_windows -- --ignored
  --nocapture` — attempted on this Windows host. Provider session startup
  failed with Win32 error 5 (`ERROR_ACCESS_DENIED`) before collection. This is
  a failed real-source acceptance attempt, not a passing test. The P11
  orchestration itself was not accepted against live ETW under this token.
- Windows 10 and remote CI were not available for verification.

### Remaining limits

- P11 uses the current collector's combined process, FileIo, and network ETW
  provider startup. Scenario-specific provider activation is unavailable.
- Windows elevation is advisory, and per-provider access is determined only
  when the real session starts. FileIo startup status is not independently
  persisted. Zero FileIo observations cannot distinguish a quiet interval
  from every possible provider-start failure.
- History loads at most 10,000 records per requested source. Reached limits
  are marked partial, and asynchronous storage waits cannot be interrupted
  mid-request. Cooperative cancellation cannot guarantee an immediate stop.
- Plugin results are not automatically integrated into collected diagnostic
  sessions. Plugin state is not persisted. WASM fuel is not a wall-clock bound
  and does not provide process isolation or hard termination.
- A diagnostic worker panic does not yet have a dedicated panic-to-cleanup
  guard. Ordinary error and cancellation paths clean up, and unfinished task
  records are recovered as interrupted when storage reopens.
- Full interactive desktop acceptance was not performed on Windows. The
  automated UI tests passed, while the live workflow remains subject to the
  ETW permission limitation described above.
- Live ETW scenario acceptance remains blocked by Win32 error 5
  (`ERROR_ACCESS_DENIED`) under the current token. This does not change the
  passing non-privileged workspace results above. The worktree remains
  untracked and was not committed.

## 2026-12-29 — P10 network diagnostics lab

### Review and baseline

- Confirmed branch `master` at HEAD
  `9e79b20e2e5f67a9904b1c8dacb1eab3d227dc85`. Git reports the project tree as
  untracked, so it cannot distinguish this task's files from a prior local
  baseline. Preserved the tree and did not clean or commit it.
- No root `AGENTS.md` file exists. Followed the instructions supplied in the
  user message. FastCtx tools were unavailable, so local inspection used the
  available PowerShell tool.
- Read README, roadmap, worklog, network architecture, ADR-0009, workspace
  manifests, and reviewed the ETW parser, collector, process lifecycle,
  storage, and Network Lab paths. P0–P9 implementation and validation limits
  remain as recorded in the earlier worklog entries.
- Checked registered provider metadata on Windows 11 x64 build `10.0.26200`.
  `Microsoft-Windows-Kernel-Network` is registered with GUID
  `7dd42a49-5329-4832-8dfd-43d979153a88`; `Microsoft-Windows-TCPIP` is
  registered with GUID `2f07e2ee-15db-40f1-90ef-9d7ba282188a`. The supported
  event IDs, versions, and named fields were independently checked against
  these installed templates. This validates the local manifest mapping only.

### Implementation

- Added `tracelens-network` with normalized provider events, source-key
  connection generations, lifecycle states, source-backed anomaly findings,
  and explicit unknown/ambiguous process attribution. A four-tuple is not used
  as identity. Provider keys remain scoped to the trace session and provider
  GUID.
- Added schema-selected parser support for Kernel-Network v0 and TCPIP event
  versions. Kernel-Network byte events contribute direction and byte counts
  only where the schema provides them. Protocol-copy events 18 and 34 remain
  `Other`. TCPIP 1183 remains a failed connect due to received RST and 1184 is
  an established connection terminated by RST. TCPIP reset/retransmit records
  without PID retain unknown ownership. `NewState` is retained as an optional
  raw provider state code and is not translated into application-level state.
- Added real-time sessions for the two providers, a bounded collector queue,
  and separate ETW, callback/decode, collector-queue, storage-queue, and write
  failure statistics. Storage drains queued observations after collector stop
  and persists final collection statistics. A network provider startup failure
  is surfaced in live status without preventing the existing process and file
  collectors from starting.
- Added SQLite migration 0005 for source events, connection generations,
  indexes, and collection statistics. Provider `ProcessStartKey` is stored as
  decimal text so the entire `u64` range round-trips. PID-only attribution uses
  a unique process lifecycle interval at the timestamp where that event first
  reports the PID. Missing or ambiguous matches remain visible as such.
- Added Network Lab with separate P6 interface traffic and ETW observations,
  per-interface views, owner-PID TCP table counts, ETW process byte rankings,
  bounded connection and event queries, lifecycle evidence, provider status,
  persisted loss counters, and rules for connection bursts, process bursts,
  repeated failures, timeouts, resets, and observed throughput. Overlapping P6
  metric evidence is labeled temporal and non-causal. Packet payload capture is
  not enabled.
- Added the real network ETW loopback test to the Windows CI job. Remote CI was
  not run during this task.
- Updated README, roadmap, network architecture, and ADR-0009. The architecture
  event list now includes protocol-copy IDs 18 and 34 and states the local
  provider-schema validation boundary.

### Validation

- Host: Windows 11 x64, OS version `10.0.26200`. Toolchain: Rust/Cargo 1.100.1.
- `cargo fmt --all --check` — passed after the final source and documentation
  updates.
- `cargo test --workspace` — passed. All non-ignored unit and integration
  targets passed. Privileged real ETW, FileIo/USN, and the storage workload
  targets remain ignored in this aggregate command by design.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed.
- `cargo test -p tracelens-collector --test network_etw_windows -- --ignored
  --nocapture` — attempted with the real loopback test. Provider session startup
  failed with Win32 error 5 (`ERROR_ACCESS_DENIED`) before event capture. No
  live network ETW collection result is claimed.
- Windows CI now explicitly invokes the real network ETW integration test.
  Remote CI was not run during this task.
- Windows 10 runtime/schema validation was unavailable. Installed Windows 11
  provider metadata and parser fixtures do not substitute for a successful
  privileged real-session test.

### Remaining limits

- Provider binary payloads are not retained. Stored evidence preserves
  normalized fields and provider/event/version identifiers.
- The same underlying connection can remain represented by separate
  Kernel-Network and TCPIP source-key generations. Four-tuples can be reused
  and are not used to merge provider records.
- The endpoint model does not retain IPv6 scope IDs. Network-report export and
  address/port redaction are not implemented because P10 does not export
  network reports.
- TCP/IP transport observations do not establish application-level behavior.
  Temporal overlap with CPU, disk, or memory samples does not establish
  causation.
- Real network ETW collection and Windows 10 compatibility remain unverified
  until provider sessions can be tested with suitable tracing rights.

## 2026-12-29 — P9 file-system intelligent analysis

### Review and baseline

- Confirmed branch `master` at HEAD
  `9e79b20e2e5f67a9904b1c8dacb1eab3d227dc85`. Git reports the project files
  as untracked, so it cannot distinguish an earlier local baseline from this
  task's files. Preserved the worktree and did not clean or commit anything.
- No root `AGENTS.md` file exists. Followed the user-provided local-file and
  shell instructions. FastCtx was not available in this session, so inspection
  used the available PowerShell tool.
- Read README, roadmap, worklog, architecture documents, ADRs, and reviewed the
  existing process/file event boundaries, FileIo ETW path, process lifecycle
  model, SQLite storage worker, and desktop UI. P0–P8 code and historical
  validation boundaries are documented. Earlier privileged ETW tests remain
  unaccepted when the local token cannot start the provider.
- Confirmed that file observations are stored outside the process `events`
  table and therefore do not have an `events.event_id` raw-event lookup. The
  system can preserve normalized evidence and raw USN fields, but not the
  original ETW binary payload.

### Implementation

- Added `tracelens-filesystem` with typed FileIo and USN observation semantics,
  distinct ETW object and NTFS volume file identity namespaces, reason-mask
  handling, V2/V3 USN record parsing, UTF-16 name retention, and bounded input
  validation. Records with several recognized reason categories are labeled
  `MultipleChangeReasons`, while the full mask remains available. Data-change
  reasons are not translated into read/write audit counts.
- Added real Kernel FileIo ETW parsing, a bounded collector queue, observable
  event-loss/queue/decode counters, and storage-worker draining. Process
  attribution is resolved only by a unique PID/time interval in the same ETW
  session. Unmatched or ambiguous values remain so.
- Added read-only Windows NTFS detection, journal query, and bounded incremental
  read APIs. The implementation does not create, reset, or delete journals.
  SQLite migration 0004 stores source-separated file activity, file and parent
  IDs, raw USN fields, query indexes, dedupe keys, and per-volume journal state.
  File rows and next cursor commit atomically. Journal replacement and expired
  cursors record a gap. If refresh or retry fails after a gap is detected, the
  last confirmed cursor and gap explanation are persisted. A failed initial
  journal query updates a matching saved volume-root state to unavailable or
  unsupported.
- File activity queries now expose paired rename-old/new evidence only when
  volume, journal, and file identity match, reason bits are complementary, and
  no intervening rename record for that file identity exists in USN order.
  Different parent IDs are labeled as a move between directory IDs. Both
  original records remain unchanged and no absolute path is inferred. Added
  tests for a pair across query pages and refusal to pair across an intervening
  rename record.
- Added the File System page with session/time/PID/path-or-name/operation
  filters, separate source labels, bounded rankings, paginated and virtualized
  activity rows, selected evidence/process details, journal state, and an
  asynchronous one-batch Journal read control. Added a UI test for derived
  move filtering.
- Updated README, roadmap, filesystem, USN Journal, data-model, storage, desktop
  UI architecture documentation, and ADR-0008.

### Validation

- Host: Windows 11 Pro x64, version `10.0.26200`, build `26200`.
- Toolchain: Rust `1.100.1-x86_64-pc-windows-msvc`.
- `cargo fmt --all --check` — passed after formatting the final UI changes.
- `cargo test --workspace` — passed after the final source changes, with 114
  tests passed and 5 ignored integration or workload tests. The ignored tests
  include real process/FileIo ETW, real USN,
  native ETL integration, and the separate one-million event workload.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed.
- Explicit real NTFS test
  `cargo test -p tracelens-platform-windows --test usn_journal_windows --
  --ignored --nocapture` — attempted on Windows. It reached volume open for
  `C:\` and failed with Win32 `0x80070005` (`Access denied`) before querying or
  reading the journal. The test did not modify the journal.
- Explicit real FileIo ETW test
  `cargo test -p tracelens-collector --test file_activity_etw_windows --
  --ignored --nocapture` — attempted on Windows. Kernel session startup failed
  with OS error 5 (`Access denied`), before test file activity was collected.
  No real FileIo event capture is claimed from this run.

### Remaining limits

- Real Kernel FileIo capture and real NTFS Journal query/read need to be
  repeated with sufficient Windows tracing and volume-access rights. Windows
  10 runtime acceptance is also pending.
- USN records do not guarantee every read/write and do not identify the actor.
  Process attribution is available only for real-time FileIo events with a
  uniquely matched process interval.
- File-ID-to-directory lookup, complete absolute-path reconstruction, and a
  full directory tree are not implemented. Hard links can retain multiple
  names for one file ID. Rename pairs are a presentation-level relation over
  recorded USN evidence and cannot bridge missing journal records reliably.
- Several recognized reason categories on one USN record are summarized as
  `MultipleChangeReasons`. Their exact individual flags remain in the raw
  reason mask, rather than becoming separate deduplicated rows.
- File activity rows retain normalized fields and raw USN fields but do not
  preserve raw ETW payload bytes or link to `events.event_id`.
- No P10 work was started. No files were committed.

## 2026-12-29 — P8 performance analysis lab

### Baseline and feasibility review

- Confirmed branch `master`, HEAD
  `9e79b20e2e5f67a9904b1c8dacb1eab3d227dc85`, and that Git reports the
  repository files as untracked. Preserved the worktree and did not clean or
  commit files. No root `AGENTS.md` file exists. The user-provided instructions
  were followed. FastCtx local-file tools were not available in this session,
  so repository inspection used the available shell tool.
- Read `README.md`, `docs/ROADMAP.md`, the prior worklog, all architecture
  documents and ADRs, the workspace manifest, and the ETW, metric, storage,
  analysis, and desktop sources. P0–P7 code paths are present with their
  previously recorded validation limits. P1/P2 privileged ETW runtime remains
  unverified under the local token.
- Confirmed that the current ETW schema persists only process creation and
  exit events. No thread scheduling, sampled instruction addresses, call
  stacks, module mappings, or PDB/system-symbol loader exists. This rules out
  evidence-based thread scheduling analysis, function/module hotspots, call
  trees, and Flame Graphs.
- P6 supplies real sampled CPU utilization and cumulative process CPU time,
  process working set/private memory, disk throughput/IOPS/queue and
  interval-average response counters, and process I/O rates. Its PDH response
  values are sampling-interval averages, not individual request latencies.
  P6 monitor runs remain separate from P7 ETW sessions. Stored runs lack host,
  Windows-build, declared cadence, aligned-window, executable-version, and
  missing-interval metadata.

### Implementation

- Extended `tracelens-analysis::performance` with process-instance-scoped
  cumulative CPU-time summaries. They calculate first-to-last deltas by PID
  and creation FILETIME, retain metric IDs/source/interval/sample counts,
  reject counter rollback, and do not treat a single cumulative observation as
  consumed time. Existing CPU utilization, memory, disk, cancellation, and
  exact-offset comparison helpers remain pure analysis functions.
- Added CPU-time summaries to the Performance Lab's background results. The
  page already reads real persisted samples through the storage worker, caps
  its selected query window at 4,000 rows, offers run/time/PID selection,
  rejects stale analysis replies, supports cooperative cancellation, and
  exports local versioned JSON. Process I/O rows are sorted by combined mean
  read/write throughput. CPU frequency and system context-switch rate are
  also visible when those P6 sources return samples. Memory evidence wording
  now identifies metric IDs.
- Kept unsupported data visible. Thread CPU and scheduler wait analysis,
  sampled stacks/PDB/flame graphs, request-level disk percentiles, validated
  application-ready startup duration, numeric cross-run deltas, and abnormal
  memory-growth classification are not claimed.
- Updated README, roadmap, desktop UI, metric, and performance-analysis
  architecture documentation, and ADR-0007. ADR-0007 now records the P8
  decision date as 2026-12-29.

### Validation

- Host: Windows 11 Pro x64, version `10.0.26200`, build `26200`; Intel Core
  i5-1155G7, 8 logical processors, 15.79 GiB visible memory.
- Toolchain: Rust `1.100.1-x86_64-pc-windows-msvc`.
- `cargo fmt --all --check` — passed.
- `cargo test --workspace` — passed, 94 tests passed and 3 remained ignored.
  The ignored tests require privileged ETW tracing or run the separate
  one-million-event storage workload. The real P6 metric integration test ran
  as part of the workspace suite and passed.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed.
- `cargo test -p tracelens-platform-windows --test real_metrics -- --nocapture`
  — passed separately on this Windows 11 host, 1 real system/current-process
  metric integration test.
- The synthetic 100,000-value analysis test completed in 80.748 ms on this
  host. This measures scalar distribution calculation only. It does not
  establish collector throughput, full-run query performance, memory usage,
  or UI responsiveness on a large persisted recording.
- Windows 10, privileged process ETW, stack/symbol collection, and interactive
  native Performance Lab acceptance were not validated.

### Remaining limitations

- The UI can select a baseline and display a compatibility assessment, but it
  does not load baseline samples or show numeric comparison results. Current
  schema metadata is absent, so all existing run pairs fail the comparability
  gate. The pure helper can compare exact-offset values supplied by a caller,
  but this is not an end-to-end comparison workflow.
- Process creation and metric samples are in independent run namespaces with
  no reliable join. Launch-to-first-activity, validated startup duration, and
  startup resource attribution remain unavailable.
- Memory trends and growth rates are reported, but no configured threshold or
  validated baseline exists to classify abnormal growth.
- No raw disk request completion data is stored. P50/P95/P99 of individual
  requests and request-size distributions remain unavailable.
- Analysis uses a bounded 4,000-sample selected window. A capped query is
  clearly marked and users must narrow the window for a complete view. No
  full-run multi-page Performance Lab analysis is wired yet.
- P1/P2 privileged ETW acceptance, Windows 10 validation, and manual native UI
  acceptance remain pending from earlier milestones.

### Next milestone recommendation

- P8 is partially implemented. Before calling it complete or starting another
  milestone, add trustworthy run environment/cadence/integrity metadata and a
  baseline-sample comparison path, define and expose an explainable memory
  growth threshold, and establish an ETW-to-monitor-run identity if startup
  analysis is still required. Continue to report stack and request-latency
  features as unsupported until real source data and Windows validation exist.

## 2026-12-28 — P7 advanced event analysis

### Baseline and architecture review

- Confirmed branch `master`, HEAD
  `9e79b20e2e5f67a9904b1c8dacb1eab3d227dc85`, and an all-untracked Git
  worktree. Because this baseline cannot distinguish prior local files from
  current task files, all files were preserved and no cleanup or commit was
  performed.
- Read the supplied repository instructions, README, roadmap, complete
  worklog, architecture documents, ADRs, Cargo workspace, ETW and model
  boundaries, SQLite storage, and desktop UI.
- P0–P4 and P6 source paths are present as documented with prior acceptance
  limits. P1/P2 privileged ETW execution remains unverified under this token.
- The persisted normalized event model contains only process start and exit.
  SQLite assigns a session-scoped event ID and supports lookup by
  `(session_id, event_id)`. No persisted thread ID, file identity/operation,
  TCP connection identity/lifecycle, or process exit status exists. P6
  interface-level counters cannot prove per-process ownership.

### Architecture and changes

- Added `tracelens-correlation` as a UI- and SQLite-independent process
  lifecycle and burst-analysis module. Process instances use
  `(session_id, start_event_id)`. PID overlap without a uniquely observed exit
  is retained as ambiguity, and unresolved exits retain candidate instance
  identities.
- The lifecycle algorithm is `process-lifecycle-v2`. Process-start bursts use
  rolling windows, merge overlapping qualifying windows, retain exact source
  events, peak count and qualifying-window count, and use
  `process-start-burst-v2` with rule version 2. Confidence and completeness
  descriptions do not imply causation or collection completeness.
- Added SQLite migration 0003 for versioned process instances, relations,
  unmatched exits, and burst results. Analysis reads bounded keyset event pages,
  validates source event references, and transactionally replaces derived
  results while leaving raw events unchanged. Cancellation rolls back writes.
- Explicit storage shutdown now cancels and joins historical analysis before
  the SQLite worker checkpoints and closes. `Drop` requests cooperative
  cancellation without joining on the egui close path.
- Added the Advanced Analysis page over asynchronous storage requests. It
  provides bounded pages and retained rows, process topology and start/exit
  timeline views with a loaded-row start/exit density band, relation/type and
  process filters, burst evidence, unresolved exit candidates, and source-event
  lookup. File, thread, process-network,
  metric correlation, and unsupported anomaly categories are labeled
  unavailable rather than populated with fabricated results.
- Updated README, roadmap, desktop/event-correlation/data-model architecture
  documents, and ADR-0006 to reflect actual event coverage and algorithm
  versions.

### Validation

- `cargo fmt --all --check` — passed.
- `cargo test --workspace` — passed. The real privileged process ETW and ETW
  storage integrations and the million-event performance workload are ignored
  by the aggregate test command. P7 correlation and storage tests exercise PID
  reuse ambiguity, lifecycle and parent-child records, rolling burst evidence,
  cancellation, reanalysis stability, source-event preservation, unmatched
  exits, multi-page analysis, time overlap, and bounded paging. The correlation
  crate passed 16 tests, storage process-analysis integration passed 6 tests,
  and the desktop crate passed 10 tests, including a regression test for
  start/exit density bins.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed after the
  final storage, correlation, and UI changes.
- Windows-specific P7 event ingestion was not exercised as a new privileged
  integration test. Existing ETW tests require provider tracing rights and
  previously failed at startup with `ERROR_ACCESS_DENIED`. No new Windows 10
  run or manual interactive full-page acceptance was performed.
- The 100,000-event streaming correlation test checks correctness and bounded
  input handling, not wall-clock throughput or memory consumption. No P7
  performance benchmark is claimed.

### Remaining limitations

- File identity/path history, file I/O, thread lifecycle, TCP lifecycle,
  process network attribution, abnormal exit status, CPU/disk/network anomaly
  correlation, and cross-session metric correlation need real source schemas
  and are not implemented in P7.
- The correlation crate exposes ordered incremental `push` analysis, but the
  production collector does not yet persist live incremental relation updates.
  The UI timeline uses bounded stored process instances and selected time
  windows. It is not a full multi-provider event-density timeline with
  cancelable arbitrary historical scans. Those limits are kept explicit.
- P1/P2 privileged ETW acceptance, Windows 10 execution, and manual native UI
  acceptance remain pending from earlier milestones.

### Next milestone recommendation

- Stop at P7. Before planning a later milestone, validate privileged ETW
  collection and the Advanced Analysis page on supported Windows hosts, then
  scope real file and network event identities as separate source work.

## 2026-12-28 — P6 deep system monitoring

### Baseline and architecture review

- Confirmed branch `master` at HEAD
  `9e79b20e2e5f67a9904b1c8dacb1eab3d227dc85`. The repository is presented by
  Git as entirely untracked, so Git cannot separate pre-existing files from
  P6 edits. No cleanup or commit was performed.
- Read the README, roadmap, complete worklog, architecture documents, ADRs,
  workspace manifests, ETW/storage/model boundaries, and desktop UI.
- The documented P1/P2 code paths exist, while their privileged real ETW
  integration tests still require a token with provider tracing rights. P3 has
  six storage-backed pages and bounded event/session views, but manual native
  interaction acceptance is pending. P4 contains a pure explainable engine
  without production source wiring. These limits remain unchanged by P6.
- Reused `tracelens-platform-windows`, `tracelens-storage`, and the existing
  desktop service boundary. Added `tracelens-metrics` because platform-neutral
  metric semantics and sampler lifecycle did not belong in the event model or
  Windows adapter. Added SQLite migration 0002 rather than altering migration
  0001. This keeps P6 separate from P7+.

### Technical approach

- Use `GetSystemTimes`, `GetPerformanceInfo`, process APIs, interface counters,
  TCP owner tables, and persistent PDH queries. Preserve counter scope, source,
  unit, process-instance identity, collection status, and errors.
- Run one sampler thread per monitor run with independent group intervals and
  a bounded, non-blocking metric queue. Create thread-affine PDH source handles
  inside the sampler worker. Stop by signaling and joining from the storage
  worker, outside egui.
- Persist monitor runs and samples in SQLite WAL using transactional batches
  and indexes for run/time, metric type/time, process identity/time, and
  retention scans. Keep historical requests bounded and asynchronous.
- Show unsupported hardware sources as unavailable. Do not infer temperature,
  power, or process network byte rates.

### Changes

- Added `tracelens-metrics` with the normalized metric/status model, process
  instance identity, CPU and cumulative-counter calculations, memory-unit
  conversion, independent sampling schedules, bounded sampler submissions,
  error accounting, and stop/join lifecycle.
- Added Windows metric adapters for system and process CPU, CPU time, processor
  frequency, context switches, physical/commit/process memory, physical and
  logical disk counters, process I/O counters, per-interface and aggregate
  network rates, TCP connection counts, and GPU engine and memory counters.
  Temperature and power produce explicit unsupported samples.
- Added migration `0002_metrics.sql`, monitor-run recovery, batch persistence,
  time/type/process history queries, metric queue saturation and write-loss
  accounting, and bounded optional retention cleanup.
- Added System Monitor with explicit asynchronous start/stop, monitor-run and
  time selection, PID filtering, bounded 4,000-row metric reads, charts, core
  and disk activity views, process-memory ranking, GPU display, virtualized
  detail rows, and source/status/error reporting. Sampling remains active when
  navigating away from the page.
- Follow-up review removed the PDH `_Total` pseudo-instance from the per-core
  list, added explicit coverage samples when process CPU snapshots are
  inaccessible or race with process exit, and kept physical disk and GPU
  adapter scope visible in summary values. Added UI regression coverage for
  disk/GPU scope selection.
- Added `docs/architecture/metrics.md` and ADR-0005. Updated the roadmap,
  architecture overview, README, and development guide.

### Validation

- Host: Windows 11 Pro x64, version `10.0.26200`, build `26200`.
- Toolchain: Rust `1.100.1`, host `x86_64-pc-windows-msvc`.
- `cargo fmt --all --check` — passed.
- `cargo build --workspace` — passed on this Windows 11 x64 host.
- `cargo test --workspace` — passed, 52 tests passed and three existing
  privileged/performance tests remained ignored. The P6 Windows real-metrics
  integration test ran and passed. It observed system CPU, physical memory,
  and the test process working set, plus non-failed disk/network/GPU counter
  statuses and explicit unsupported temperature/power.
- `cargo test -p tracelens-platform-windows --test real_metrics -- --nocapture`
  — passed separately, 1 real Windows integration test.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed.
- The P6 integration test does not require positive numeric disk, network, or
  GPU activity. It therefore verifies real API/counter status paths without
  claiming a non-zero device workload. No Windows 10 run or interactive native
  page acceptance was performed.

### Risks and open items

- PDH counter sets and GPU counters depend on Windows configuration and driver.
- Network totals may overlap across virtual or bridged interfaces. Process I/O
  is not physical-disk-specific, and TCP owner-PID counts do not provide
  process network byte rates.
- Retention cleanup is configurable through the service and disabled by
  default. Extended high-frequency runs can grow the database until a policy
  is configured. Cleanup removes raw samples without roll-up.
- Per-process enumeration can create high sample volume and access failures on
  protected processes. Windows 10 and vendor-diverse GPU behavior remain
  unverified.
- The P4 rule engine is still not connected to persisted P6 observations.

### Next milestone recommendation

- Do not begin another feature area until P6 has Windows 10 validation, manual
  System Monitor interaction coverage, and a documented multi-hour storage
  growth/CPU workload. After those checks, connect P4 analysis to stored metric
  history only through a separate scoped task.

## 2026-12-28 — P4 explainable diagnostic engine

### Baseline and interfaces

- Read the architecture overview, ETW, storage, and desktop UI architecture
  documents, roadmap, ADR template, P1/P2 ADRs, and complete existing worklog.
- Confirmed that the production event model, ETW collector, and SQLite schema
  currently cover process lifecycle events only. Stored process exits contain no
  status. Current production paths have no CPU, disk I/O, or file activity
  observations.
- Chose a pure analysis boundary in `tracelens-analysis` with caller-supplied
  typed inputs and stable event/metric references. Missing inputs and unknown
  completeness are explicit. This P4 increment does not add ETW providers,
  storage migration, UI wiring, or unverified source behavior.

### Changes

- Implemented configurable CPU utilization and disk I/O threshold-run rules,
  a configured expected-exit-status deviation rule, and fixed-window file
  operation frequency rules.
- Added versioned findings with exact rule IDs and parameters, interval,
  observed value/unit, original source references, bounded evidence snapshots,
  explicit evidence truncation, source completeness/losses, confidence
  rationale, and interpretation limits. Findings avoid causal language.
- Added per-rule `Evaluated` or `InsufficientData` assessments. Missing exit
  status is not treated as abnormal. A nonmatching expected status is reported
  as a status deviation and does not claim a crash.
- Implemented deterministic versioned JSON serialize, reload, and path export
  APIs in `tracelens-export`.
- Added 13 analysis regression tests and five export tests for threshold
  boundaries, sustained samples, gaps, missing input/status, file-window counts,
  evidence identity/truncation, session consistency, loss-degraded confidence,
  JSON round-trip, schema rejection, deterministic output, and file export.
- Added `docs/architecture/diagnostics.md` and ADR-0004. Updated architecture
  overview, README, and roadmap with the production-data boundary and pending
  source adapter work.

### Validation

- `cargo fmt --all --check` — passed.
- `cargo build --workspace` — passed on the local Windows development host.
- `cargo test --workspace` — passed after the final code changes. 35 tests
  passed. Three pre-existing privileged/performance tests were ignored by the
  aggregate command, including the real ETW tests and one-million storage
  workload.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed.
- No P4 real-source integration test was run. CPU, disk I/O, file activity, and
  process exit status are not yet produced by the current production adapters.
  P4 regression fixtures test rule semantics and are not represented as Windows
  collection evidence.

### Open items and risks

- Implement and validate real Windows source adapters for CPU, disk I/O, file
  activity, and process exit status. Provider schema, event loss, timestamp,
  process/device correlation, and file path lifecycle must be verified against
  real Windows traces before the rules can be connected to stored sessions.
- Add the required storage migration/query integration and background service
  boundary for those observations, then expose findings through the desktop
  without blocking egui.
- The expected-exit-status rule is an explicit heuristic. A mismatched status
  does not by itself establish a crash or root cause.
- Source adapters must provide honest completeness metadata. Zero loss counters
  alone do not guarantee that a source was enabled or that the full interval was
  observed.

## 2026-12-28 — P3 desktop visualization

### Baseline and interfaces

- Read the P0/P1/P2 architecture documents, roadmap, ADR template, worklog,
  storage service and current desktop implementation before changing code.
- The UI uses `StorageService` request/reply methods. It does not call the
  synchronous `EventStore`, perform blocking event submission, or replace real
  business data with runtime demo rows.
- Added `SessionCursor` and `StorageService::list_sessions_page` for bounded
  session history. The existing `list_sessions(limit)` remains available as a
  first-page convenience call.

### Changes

- Implemented Dashboard, Process Explorer, Event Explorer, Timeline, Sessions,
  and Settings using eframe/egui. Added shared dark and light theme visuals.
- Wired asynchronous startup, session/event queries, live ETW start/stop, loss
  statistics, time-window and PID filters, event details, and historical
  session metadata to the P2 storage service.
- Session refreshes sample the active collector's ETW, queue, decode, and
  callback counters on the storage worker and overlay them into the current
  session snapshot without blocking the UI thread.
- Added 200-row event pages, 100-row session pages, stable keyset cursors,
  600-row browsing bounds, and egui virtualized list rows. Older event pages
  slide the bounded window toward older records, while refresh returns to the
  newest edge.
- Kept test fixture records in temporary SQLite databases. Fixture session
  names are explicitly marked `P3 TEST FIXTURE`.
- Clarified that Process Explorer reports the most recent lifecycle record
  inside the current bounded browsing window. Loading older pages slides that
  window toward older history, so a row does not guarantee a process's current
  system state.
- Moved storage shutdown to after the eframe loop returns. The main function
  joins storage startup and waits for ETW/storage worker shutdown before exit.
- Added `docs/architecture/desktop-ui.md` and ADR-0003. Updated the overview,
  roadmap, README, and development guide.

### Validation

- `cargo fmt --all --check` — passed.
- `cargo test --workspace` — passed. Five desktop tests, seven storage unit
  tests, and two storage backpressure integration tests passed. The two
  privileged real ETW integration tests and the one-million synthetic-event
  workload are ignored by the aggregate command.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed.
- `cargo build --package tracelens-desktop --release` — passed on Windows 11
  x64 (`10.0.26200`).
- Launched the release app with an isolated `LOCALAPPDATA` and captured its
  native TraceLens window. Dashboard rendered with the storage worker ready.
  The interactive desktop was locked and the Computer Use native pipe was
  unavailable, so page navigation, light-theme interaction, and filter/paging
  controls could not be accepted manually. A real UI start-capture attempt
  reached ETW and returned access denied, which the app recorded as a failed
  session. No successful ETW collection is claimed.
- Explicitly ran both `process_etw_windows` and
  `process_etl_storage_windows` with `--ignored --nocapture`. Each failed at
  real provider startup with Win32 error 5 (`ERROR_ACCESS_DENIED`) under the
  current token. These failures are not counted as passing tests.

### Open items

- Repeat interactive acceptance when the Windows desktop is unlocked and the
  native UI control channel is available. Check all six pages, both themes,
  session and event pagination, filters, details, and real live-session state.
- Run the live ETW tests under a token with process-provider tracing rights.
- Windows 10 x64 and remote Windows CI remain unverified.
- Isolated native-acceptance artifacts remain under
  `target/p3-native-acceptance` (screenshots and a temporary SQLite database).
  The cleanup request was rejected by automatic safety review. These files
  were created for this check and are outside the normal per-user data path.

## 2026-12-28 — P2 event persistence

### Baseline and interfaces

- Read the P0/P1 architecture overview, ETW collection architecture, roadmap,
  ADR template, ADR-0001, and the complete worklog before changing code.
- P0 quality gates and P1 workspace checks were already recorded as passed.
  P1's privileged real ETW test remains pending because the current local token
  receives Win32 error 5 (`ERROR_ACCESS_DENIED`).
- P2 keeps the public event model and P1 collector boundaries. New interfaces
  are `EventStore`, `StorageService`, `StorageServiceOptions`, `EventQuery`,
  `EventCursor`, `StoredSession`, `StoredEvent`, `SessionState`, and
  `SessionStatistics` in `tracelens-storage`.

### Changes

- Added exact `rusqlite 0.44.0` with bundled SQLite to the workspace.
- Added migration `crates/tracelens-storage/migrations/0001_initial.sql` for
  sessions, normalized process events, loss counters, foreign keys, and
  session/time and session/PID indexes. SQLite uses WAL, `synchronous=FULL`, a
  busy timeout, and explicit WAL checkpoints.
- Implemented `EventStore` with migration/version checks, batched `BEGIN
  IMMEDIATE` inserts, bounded keyset event queries, reverse chronological
  session listing, session state enforcement, and startup recovery that marks
  leftover recording sessions interrupted.
- Added an adjacent OS lock file so one process owns a database at a time and
  cannot incorrectly recover another process's active recording.
- Implemented `StorageService` with a dedicated worker, bounded ingestion queue,
  non-blocking and blocking submission APIs, asynchronous control replies,
  queue/write/backpressure counters, terminal ingress gating, finish/stop drain
  barriers, and observable background write failures.
- Wired live P1 collection to native ETL capture and implemented bounded
  ferrisetw `FileTrace` replay into new completed sessions. ETL replay is
  rejected while live capture is active so live collector draining is not
  starved.
- Added tests for terminal insert rejection, exclusive database ownership,
  accepted-event finish draining, deterministic queue pressure and blocking
  backpressure, abrupt-process recovery, one-million synthetic persistence,
  and the privileged real ETW plus ETL integration path.
- Added `docs/architecture/storage.md` and ADR-0002, updated README,
  DEVELOPMENT.md, roadmap, and Windows CI commands.

### Validation

- `cargo fmt --all` — passed after implementation changes.
- `cargo test -p tracelens-storage` — passed. Five storage unit tests and two
  backpressure tests passed. The one real ETW integration test and one-million
  workload are ignored in the aggregate crate command by design.
- `cargo test --release -p tracelens-storage --test storage_million -- --ignored
  --nocapture` — passed on Windows 11 Pro `10.0.26200`.
  Workload was 1,000,000 synthetic process events. Observed elapsed time was
  12.462 seconds during submission and flush, about 80,244 events/s, database
  plus WAL size 86.6 MiB, apparent storage throughput 6.9 MiB/s, and zero
  dropped events. Hardware was an 11th Gen Intel Core i5-1155G7 at 2.50 GHz,
  8 logical processors, 16,952,647,680 bytes physical memory. The process
  reported 9.406 CPU seconds and a 12,886,016-byte working set. This is a local
  diagnostic measurement, not a release performance guarantee.
- `cargo test -p tracelens-storage --test process_etl_storage_windows --
  --ignored --nocapture` — attempted with the real Windows provider and no
  mock. It failed at provider startup with ferrisetw/Win32 error 5,
  `ERROR_ACCESS_DENIED`, because this process is not elevated. No real ETW or
  ETL persistence acceptance is claimed from this run.
- Final quality gates after all P2 changes: `cargo fmt --all --check` passed,
  `cargo test --workspace` passed with all non-privileged tests green and the
  real ETW tests explicitly ignored, `cargo clippy --workspace --all-targets
  -- -D warnings` passed, and `cargo build --package tracelens-desktop --release`
  passed.

### Open items and risks

- Run the real collector and storage ETW/ETL tests under a token with required
  kernel process-provider tracing rights and on Windows 10 x64. The CI jobs are
  configured to invoke both tests, but remote execution has not occurred here.
- Run the complete workspace quality gates below after the final documentation
  and code changes. A local release benchmark is recorded, while CPU and memory
  values are process-level Windows observations.
- The desktop shell still has no P2 session browser or timeline. That belongs to
  P3.

## 2026-12-28 — P1 ETW process collection

### Baseline and interfaces

- Read `docs/architecture/overview.md`, `docs/ROADMAP.md`, `docs/WORKLOG.md`,
  and the ADR template before changing code. P0 local Windows 11 x64 gates had
  previously passed. Windows 10 and remote CI remained unverified.
- Environment: Windows 11 x64 build `10.0.26200`, Rust/Cargo `1.100.1`.
- P1 interfaces are `TraceEvent`/`ProcessEvent` in `tracelens-model`,
  `parse_process_event` in `tracelens-parser`, `EtwProcessSession` in
  `tracelens-etw`, `ProcessCollector` in `tracelens-collector`, and
  `query_etw_loss_counters` in `tracelens-platform-windows`.

### Changes

- Added ferrisetw `1.2.1` and `windows-rs 0.61` dependencies.
- Added a real-time `Microsoft-Windows-Kernel-Process` provider session with a
  separately tracked `ProcessTrace` worker and explicit close/join cleanup.
- Added normalized process start/exit events and ETW loss, queue saturation,
  disconnected-consumer, decode-error, and callback-failure counters.
- Added a real Windows integration test that starts a child process while ETW
  is active and checks the child PID's start and exit records. Windows CI
  invokes this privileged test explicitly.
- Added `docs/architecture/etw-collection.md` and ADR-0001. No P2 storage or
  persistence behavior was introduced.

### Validation

- `cargo check --workspace` — passed after adapting to the actual windows-rs
  `ControlTraceW` return type (`WIN32_ERROR`).
- `cargo test --workspace` — passed on Windows 11. Four tests passed and the
  elevated real ETW integration test was ignored by this aggregate command.
- `cargo fmt --all --check` — passed.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed.
- Explicit real ETW integration attempts — failed to start the provider session
  with Win32 error 5 (`ERROR_ACCESS_DENIED`). The current process token is not
  an administrator and has Medium Integrity. The integration test is not
  accepted as passed and is not replaced with mock data.
- Local Windows provider metadata inspection confirmed the registered provider
  GUID and process event IDs 1/2. Its inspected payload fields include
  `ProcessID`, `ParentProcessID`, and `ImageName`. This metadata check does not
  substitute for the pending real event test.
- The explicit ETW integration test remains the only blocked quality gate on
  this local token. This log does not claim end-to-end collection acceptance.
- Revalidation on 2026-12-28 repeated `cargo fmt --all --check`,
  `cargo test --workspace`, and `cargo clippy --workspace --all-targets -- -D
  warnings`; all passed. The explicit integration command was also rerun and
  again failed at session startup with Win32 error 5 (`ERROR_ACCESS_DENIED`).
- `cargo build --package tracelens-desktop --release` — passed again during
  P1 review, confirming the P0 desktop shell still builds with the P1 workspace.

### Open items

- Run `cargo test --package tracelens-collector --test process_etw_windows --
  --ignored --nocapture` with sufficient Windows process-provider tracing
  rights. Verify event schemas and session loss queries on real events.
- Observe the explicit integration test on Windows CI and on Windows 10 x64.
- Windows-specific runtime behavior has not been claimed as working based on
  compilation alone.

## 2026-12-28 — P0 foundation

### Baseline

- Repository was a clean initial commit with no tracked project files.
- Environment: Windows 11 x64, Rust `1.100.1-x86_64-pc-windows-msvc`, Cargo 1.100.1.
- The MSVC linker and C++ compiler were not discoverable on `PATH` during inspection.
- Rust's installed MSVC target successfully compiled and ran the workspace test harnesses and linked the desktop release executable without a separate C/C++ build step.

### Changes

- Added a virtual Cargo workspace with the twelve planned library crates and the desktop application.
- Added an eframe shell that makes no collection or trace-data claims.
- Added root, development, architecture, roadmap, worklog, and ADR-template documentation.
- Added a Windows CI workflow for formatting, workspace tests, Clippy, and a release desktop build.
- Pinned the repository toolchain to Rust 1.100.1 and declared Rust 1.95 as the workspace minimum required by eframe 0.38.1.

### Validation

- `cargo fmt --all --check` — passed.
- `cargo test --workspace` — passed on Windows 11 x64, including one desktop UI render smoke test. The remaining boundary crates have no tests because they contain no product behavior in P0.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed.
- `cargo build --package tracelens-desktop --release` — passed.
- Native launch smoke check — `target/release/tracelens-desktop.exe` opened a window titled `TraceLens`, remained running during observation, and exited with code 0 after a normal close request.
- The computer-use screenshot helper was unavailable, so this launch check confirmed process and window-title state without visual screenshot inspection.
- GitHub Actions workflow — configured, not remotely executed in this session.
- Windows 10 x64 — not available for validation in this environment.

### Open items

- `cl.exe` and `link.exe` were not discoverable on `PATH`. These checks passed because the P0 dependency graph did not need a separate C/C++ compilation step. Confirm Visual Studio C++ Build Tools are available before adding dependencies that compile native C/C++ code.
- Recheck the UI visually once the computer-use helper is available.
- Exercise launch and close behavior on Windows 10 x64.
- Add Windows integration tests with P1 collection interfaces. No ETW provider/session code is included in P0.

## 2026-12-29 — P17 intelligent reports and diagnostic knowledge base

### Implemented scope and boundaries

- Added SQLite migration `0008_knowledge_base.sql` and storage APIs for bounded, keyset-paged diagnostic history, tags, notes, archive/delete, case capture, independent case archival, and export metadata. Removing a history index preserves the originating diagnostic task and raw evidence.
- Preserved provenance boundaries. Rule findings and AI inferences remain separate from an optional user-confirmed cause. Saving an inferred candidate never promotes it to a confirmed fact.
- Added the Knowledge Base page with background history/case search, time, scenario, severity, process, tag, and keyword filters, notes/tags, archive/delete, case capture and restore, bounded comparison, report preview, and asynchronous export.
- Extended the assistant with bounded historical history/case lookup using exact IDs and read-only evidence access. User notes and solutions are excluded from model context by default. Existing external-provider consent controls remain in force.
- Added versioned report templates and privacy-reviewed export support for JSON, Markdown, HTML, and PDF. Preview and export use the same immutable redacted snapshot, process filtering is explicit, and file writes use create-new semantics. Export history stores metadata only.
- Updated `docs/ROADMAP.md`, `docs/architecture/knowledge-base.md`, `docs/architecture/report-formats.md`, and `docs/architecture/knowledge-privacy.md`. No P18 scope was added.

### Validation

- `cargo fmt --all --check` — passed.
- `cargo test --workspace` — passed on the current Windows environment. Existing privileged or long-running tests remain ignored and were not counted as passed, including real Process ETW, FileIo ETW, Network ETW, USN Journal, ETL replay, sampled-profile, and one-million-event workload tests.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed after the final P17 changes.
- Windows interactive UI acceptance was not executed for P17. The previously inspected PDF rendering used the available Windows font, but some CJK glyphs still produced replacement characters during text extraction. Searchable/copyable PDF fidelity remains an open validation item.

### Open items

- Run the ignored privileged integration tests on an authorized Windows token and record results separately.
- Complete Windows 10 validation and longer real-environment stability testing.
- Extend the persisted comparison schema with host/build, complete capture configuration, and metric cadence before enabling cross-recording numeric CPU, memory, disk, or network deltas.
- Improve PDF font coverage and text-extraction fidelity for CJK content.
## 2026-12-29 — P18 plugin ecosystem and automated extensions

### Review and implementation

- Reused the existing `tracelens-profiles` Core ABI 1.0 and Wasmi sandbox. No native dynamic-library loading, WASI, host imports, ETW handles, SQLite connections, commands, files, or network access were added.
- Added `PluginPackageManifest`, package resource declarations, permission declarations, SHA-256 verification, optional Ed25519 signatures, trusted-key policy, package-size checks, ABI validation, and module import/export validation.
- Added `PluginPackageManager` with a versioned private store and atomically persisted `state.json`. It supports discovery, explicit directory installation, enable/disable, failed state, uninstall, upgrade-by-install, rollback, and loading persisted enabled packages into the worker registry.
- Upgraded the desktop Plugin Manager page. Package installation, lifecycle operations, and WASM invocation run on the bounded background worker. The UI exposes capabilities, package status, permissions/resource boundaries, errors, installation controls, uninstall and rollback controls.
- Added a passive local plugin repository index. It is disabled by default, validates HTTPS metadata, SHA-256, API compatibility, and signature status, and never downloads or executes packages automatically.
- Added the Rust/WASM SDK documentation, a plugin security model, and three signed official Core ABI smoke packages for system stutter, disk anomaly, and network anomaly. The examples return empty findings and explicitly do not fabricate diagnostic evidence. A host evidence adapter is required for real findings.
- Updated `docs/ROADMAP.md`, `docs/architecture/plugin-api.md`, `docs/architecture/plugin-security.md`, and `docs/architecture/plugin-sdk.md`. No P19 scope was added.

### Validation

- `cargo fmt --all --check` — passed.
- `cargo test --workspace` — passed on the current Windows environment. The `tracelens-profiles` suite passed 23 tests, and the desktop suite passed 52 tests. Existing privileged or long-running tests remain ignored and were not counted as passed.
- Official example package validation — passed with a temporary host-side installer check. All three signed packages passed manifest, signature, SHA-256, and real WASM ABI validation. The temporary validation helper was removed afterward.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed.
- Interactive Windows UI acceptance, Windows 10 validation, hostile third-party package testing, and long-duration plugin stability testing were not executed in this session.

### Remaining risks

- WASM fuel is an instruction budget, not a wall-clock deadline or hard termination mechanism. The host still lacks native-process isolation.
- Repository refresh and package download are intentionally not implemented. The local index is metadata-only and disabled by default.
- Official smoke plugins do not perform real diagnosis. They are signed ABI/package references with empty findings until a host-authorized evidence adapter supplies real snapshots.
- Current Git baseline remains entirely untracked. No files were staged, committed, cleaned, or pushed.

## 2026-12-29 — P19 product experience and interaction refactor

### Implemented scope

- Reorganized the existing desktop navigation into Overview, Explore,
  Diagnostics, Automation, Intelligence, and System groups.
- Added one page transition path that maintains a bounded five-page Recent list
  and preserves the existing page-specific asynchronous refresh behavior.
- Added a `Ctrl+K` searchable command palette for page navigation.
- Added persisted UI preferences for theme mode, accent color, current page, and
  recent pages using eframe persistence. Settings now exposes four restrained
  accent presets in addition to Dark and Light themes.
- Added `UI_DESIGN_SYSTEM.md` and `UI_INFORMATION_ARCHITECTURE.md`.

### Boundaries

P19 changes the desktop interaction layer only. Existing SQLite, ETW, metric,
file, network, profiler, diagnostic, assistant, knowledge, and plugin services
remain the data sources. No static trace data was added. Large result views stay
bounded and asynchronous.

### Validation

P19 validation passed on Windows 11 x64 with Rust 1.100.1 and Cargo 1.100.1.
`cargo fmt --all --check`, `cargo test --workspace`, and
`cargo clippy --workspace --all-targets -- -D warnings` passed after the final
navigation tests were added. `cargo build --workspace --release` also passed.
The desktop suite passed 57 tests. Existing ignored tests remained ignored and
were not counted as passed. Windows interactive visual acceptance, Windows 10
validation, and privileged ETW integration acceptance were not performed here.


## 2026-12-30 — Desktop UI redesign (Night-Watch Instrument)

### Implemented scope

- Replaced the previous desktop visual layer with the "夜航仪表 / Night-Watch
  Instrument" design system. The redesign used Claude Code `frontend-design`
  and `taste` guidance and a staged swarm: design foundation first, then one
  coordinated page-restyle pass, then visual QA and polish.
- Added `egui_animation = "=0.15.0"` for restrained motion. Motion is limited to
  page-enter fade/slide, hover and selection easing, live-signal pulse, animated
  counters and meter tweens; reduced motion snaps all transitions and stops
  continuous animation. Reduced motion is controlled by the persisted Settings
  toggle or `TRACELENS_REDUCE_MOTION`.
- Added `theme.rs` Night-Watch dark/light palettes (canvas `#0A0F15`, panel
  `#111A24`, ion-cyan default accent `#5BC8D6`, semantic signal/status colours,
  12/8/6 px radii, telemetry grid and panel tokens). The Settings accent
  presets are ion cyan, signal amber, tidal blue and turquoise; no purple
  preset remains. Legacy default blue `#52A4FF` preferences migrate to ion
  cyan, and the saved theme is applied before the first frame so native window
  chrome matches.
- Added `ui_font.rs` role font installation (Bahnschrift display, Segoe UI
  body, Cascadia Mono data, Microsoft YaHei / Noto Sans SC CJK fallbacks) with
  graceful fallback when files are missing.
- Added `ui_icons.rs` (46 Painter-drawn vector icons with Chinese labels,
  replacing font-glyph navigation icons and emoji) and `ui_kit.rs` component
  library (cards, headers, sections, stat tiles, badges, buttons, search,
  live indicators, meters, states, banners, navigation items, collapsible
  sections, motion helpers and telemetry backdrop).
- Restyled the shell and all 17 pages: top bar with page context, live status,
  search and primary capture action; grouped sidebar with all pages visible at
  the default window size and independent scrolling on shorter windows; stacked
  live-signal/source footer; dashboard signal hero and readable recent
  sessions; card/badge/state layouts across monitoring, exploration,
  diagnostics, knowledge, assistant, plugin, data-source and settings pages.
- Visual QA fixes: fixed virtualized list rows expanding to the viewport height
  in `row_surface`; compacted navigation so all 17 entries fit without clipping;
  formatted timestamps as `YYYY-MM-DD HH:MM:SS UTC` and converted legacy
  Unix-timestamp session names for display; initialized restored System Monitor
  pages on storage readiness; added human-readable ETW startup guidance.
- Updated `UI_DESIGN_SYSTEM.md`, `UI_INFORMATION_ARCHITECTURE.md`,
  `docs/architecture/desktop-ui.md` and added `docs/design/UI_REDESIGN.md`.

### Validation

- `cargo fmt --all --check` — passed.
- `cargo test --workspace` — 504 passed, 0 failed, 7 ignored.
- `cargo test -p tracelens-desktop` — 146 passed (including all-page dark/light
  render coverage, reduced-motion tests, font fallback tests, icon coverage and
  UI-kit component tests).
- `TRACELENS_REDUCE_MOTION=1 cargo test -p tracelens-desktop ui_` — 17 passed.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed.
- `cargo build --workspace --release` — passed.
- Manual Orca-driven screenshots on Windows 11 x64 reviewed dark Dashboard,
  Event Explorer, System Monitor, Performance Lab, Network Lab, Knowledge Base,
  Plugin Manager, AI Assistant, Settings and light-theme Dashboard. Privileged
  ETW capture and Windows 10 acceptance were not part of this UI pass.

## 2026-12-30 — Theme migration and first-use guidance

- Added a UI preference schema version. Existing unversioned preferences
  migrate to the requested light theme once, while later explicit theme
  choices remain persisted.
- Added a Dashboard quick-start card with direct links for ETW event capture,
  event browsing, metric monitoring, data-source checks and Diagnostics. The
  card explains that event and metric collection are separate and that an
  enabled action does not prove each provider started successfully.
- Added the Chinese [user guide](USER_GUIDE.md) and linked it from README. It
  documents the 17-page navigation, real collection workflows, source-status
  checks and current data limitations.
- Validation on this Windows checkout: `cargo fmt --all --check` passed;
  `cargo test -p tracelens-desktop` passed with 146 tests on rerun; targeted
  desktop Clippy passed. A restored-page test now seeds a completed monitor
  run so a fast empty query cannot be mistaken for a query that never started.
  Full workspace re-check before commit: `cargo test --workspace` passed 509
  tests with 8 ignored, `cargo clippy --workspace --all-targets -- -D warnings`
  and `cargo build --workspace --release` passed. No manual interactive
  screenshot review was performed for this fix.
