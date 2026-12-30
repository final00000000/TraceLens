# Desktop UI architecture

## Scope

P3 added the initial eframe desktop shell for persisted process lifecycle
events and live ETW session status. Later milestones extended it with P6 System
Monitor, P7 Advanced Analysis, P8 Performance Lab, P9 File System, P10 Network
Lab, P11/P15 Diagnostics, P12 AI Assistant, P14 Data Sources, P16 Advanced
Profiler, P17 Knowledge Base, P18 Plugin Manager, and P19 navigation and
preferences. The current application exposes 17 pages in six navigation groups
(Overview, Explore, Diagnostics, Automation, Intelligence, and System). This
document uses conceptual page names; visible UI text may be localized while
the UI localization pass is in progress. Page behavior and service boundaries
below are unchanged by that localization work.

## Page responsibilities

The sidebar groups the 17 pages as follows. The P19 shell adds a bounded Recent
row (up to five pages), a `Ctrl+K` command palette that searches page labels
and internal page names, and persisted UI preferences. Destination pages
initialize their data queries when navigated to and also when a restored page
becomes usable after storage startup.

- **Dashboard** shows the current collection state, loaded session count,
  current-run storage counters, loss counters, recent sessions, and links into
  event browsing.
- **System Monitor** starts and stops a persisted metric run through the
  asynchronous storage service. It shows real Windows CPU, memory, disk,
  network, and available GPU measurements with source and collection status.
  Time-window and PID queries are capped, and long detail lists are virtualized.
- **Timeline** plots process lifecycle records from the same bounded query and
  provides the event list and page controls below the plot.
- **Event Explorer** queries a selected session by PID and time window. It
  virtualizes rows and shows normalized fields for the selected event.
- **Process Explorer** summarizes the most recent lifecycle event per PID in
  the currently loaded event window. Loading older pages slides the bounded
  window toward older history, so a displayed status may be older than the
  latest event in the session or the process's current system state. The page
  identifies this scope and can open Event Explorer with that PID filter.
- **File System** queries bounded file activity observations and file rankings
  through the storage worker. Live Kernel FileIo ETW and historical USN changes
  have separate source labels. The page supports time, path/name (including
  extension text), PID, and operation filters, and displays journal state and
  continuity gaps. Missing paths and process associations stay unknown. A
  file-activity row ID is not an `events.event_id` raw-process-event reference.
  The original ETW binary payload is not retained. USN records are not
  interpreted as complete read/write auditing. Matching USN rename-old/new
  records can be displayed as a rename pair or move between parent directory
  IDs. Absolute paths and a complete directory tree remain unavailable without
  file-ID resolution.
- **Network Lab** queries bounded network events, provider-key connection
  generations, process byte rankings, interface metric charts, and anomaly
  findings for a selected session. P6 interface counters remain separate from
  provider-reported process and connection byte observations, and metric
  overlap is labeled as temporal evidence only. No packet payloads are
  collected. TCPIP and Kernel-Network identities remain separate records, and
  Windows 10 provider compatibility and real privileged network capture remain
  unvalidated. See [`network-diagnostics.md`](network-diagnostics.md).
- **Sessions** lists persisted ETW, ETL replay, and interrupted session
  metadata, including event/loss counts and ETL paths. Session rows can open
  their event history.
- **Diagnostics** manages versioned rules, seven local collection templates,
  consent, bounded task history, historical rule replay, and the P15
  evidence-bounded root-cause view. Collection, replay, and analysis run off
  the egui thread. Rule tests can run a transient edited rule against a
  selected persisted task. The P11 WASM plugin controls were removed from this
  page; package management and explicit plugin execution now live in **Plugin
  Manager**. See [`diagnostic-rules.md`](diagnostic-rules.md),
  [`diagnostics.md`](diagnostics.md), and [`plugin-api.md`](plugin-api.md).
- **Performance Lab** analyzes a bounded persisted P6 sample window through an
  asynchronous storage request and a cancellable analysis worker. It retains
  sample IDs, source, scope, process identity, status, and loss notices. CPU
  utilization uses sampled-value distributions, and process CPU time is a
  cumulative-counter delta scoped by PID and creation time. Memory shows
  process-instance trends and peaks. Disk percentiles from PDH
  interval-average counters are not described as request-level latency
  percentiles. Process startup readiness, stack-based hotspots, PDB symbols,
  and Flame Graphs remain unavailable in Performance Lab because it analyzes
  P6/P7 data and does not join the separate P16 profiler records. The UI
  assesses recording compatibility but does not yet query and compare baseline
  samples. Current recording metadata is incomplete, so numeric comparisons
  and regression classification are withheld.
- **Advanced Profiler** controls P16 light or deep Windows kernel
  SampledProfile/optional StackWalk collection on a background worker, shows
  real collector and storage loss counters, lists persisted runs, and displays
  a bounded, virtualized sample-detail query with a PID filter. Raw QPC
  timestamps remain in the run's session clock domain. Call-tree and Flame
  Graph views are withheld until real StackWalk frame order and completeness
  are validated on a privileged host; automatic sampled-module symbol mapping
  and end-to-end DbgHelp resolution are not connected. See
  [`stackwalk.md`](stackwalk.md), [`symbol-resolution.md`](symbol-resolution.md),
  and [`flame-graph.md`](flame-graph.md).
- **Advanced Analysis** runs versioned process lifecycle and process-start
  burst analysis over a selected persisted trace session. It pages process
  instances, parent-child/lifecycle relations, burst results, and unresolved
  exits through the storage service. The bounded process topology and activity
  timeline use only loaded real analysis rows. Its start/exit density band
  summarizes at most the retained 600 loaded instances, while per-process rows
  are capped at 24. Relation, burst, and unresolved exit evidence can open its
  original raw event. File, thread, and process
  network relations remain explicitly unavailable because the current ETW
  schema does not collect those identities or event families.
- **Plugin Manager** is the P18 package and host surface. It starts or stops
  the bounded plugin worker, validates and installs an explicitly selected
  package directory, and lists installed packages including disabled and failed
  records. Install, enable, disable, uninstall, rollback, and explicit JSON
  rule/parser execution are posted to the single plugin worker; the UI never
  reads package files or executes WebAssembly. The repository index is local
  metadata only and disabled by default; it cannot download or execute a
  package. No package is auto-installed or auto-enabled.
- **AI Assistant** provides the default local evidence-only summary through
  typed read-only queries and optional model requests that require a visible
  payload preview and explicit authorization. Model responses cannot run SQL or
  tools and must cite returned evidence. Conversation history is in memory.
  Model-assisted historical analysis of saved knowledge is displayed and
  recorded as a diagnostic history snapshot; it does not populate a confirmed
  cause. See [`ai-assistant.md`](ai-assistant.md).
- **Knowledge Base** provides History, Cases, Compare, and Reports tabs over
  SQLite migration 0008. History and case searches use 50-row keyset pages and
  background replies. Histories and cases can be archived independently.
  Deleting a history entry that is still linked by a case or export archives
  the entry instead of removing it, so the link and full P15 snapshot remain;
  only an unlinked history row is deleted, and the source diagnostic task and
  raw evidence are never deleted. Case capture preserves rule-derived
  candidates and an optional explicit user-confirmed cause. Report preview and
  export use the same sanitized snapshot; export history records metadata only.
  Numeric cross-recording comparison remains withheld; matched-rule counts can
  be compared only when source IDs, intervals, rule versions, and coverage
  match. See [`knowledge-base.md`](knowledge-base.md).
- **Data Sources** exposes the P14 collector catalog, capabilities, runtime
  state, bounded preset configuration, measured quality counters, and the
  selected preset's metric history retention policy. It does not compute a
  composite quality score.
  Preset timers only stop groups started by that preset, while the current
  metric worker still schedules all five metric groups. Process, FileIo, and
  Network ETW are started through one shared live-session API; USN remains
  read-only and on-demand. See
  [`collector-management.md`](collector-management.md).
- **Settings** switches the shared dark/light theme and accent color and
  displays local storage paths, ingestion health, current-run counters, and
  the configured event query bounds. Theme mode, accent color, current page,
  and recent pages are persisted through eframe storage (`tracelens.ui`) and
  restored on the next launch. Test fixtures remain confined to temporary
  databases created by tests.

## Service and thread boundary

`StorageService` remains responsible for SQLite, ETW orchestration, and metric
run lifecycle. The metric source and sampler execute on a worker owned by the
storage service. The UI starts it on a named startup worker and talks to it
through asynchronous request methods and receiver polling. The update loop does
not open SQLite, call the synchronous
`EventStore`, call `submit_blocking`, or wait for ETW stop. After the eframe
loop returns, the main function joins startup if needed, waits up to a bounded
timeout for background holders of the storage handle (including a profiler
worker that must stop ETW and finalize its run) to release it, and then calls
the draining storage shutdown path so ETW and SQLite resources are released
before process exit.

Session refreshes use a queued follow-up flag when another session request is
in flight. That lets a start or stop operation request a fresh snapshot without
applying an older snapshot as the final state. The currently selected session
identity is preserved while the refresh is pending. Periodic two-second
session refreshes request the newest page and merge updated session metadata
into the bounded display cache. File System and Network Lab periodic refreshes
use a newest-page merge that detects when the fetched page does not reach the
retained head: the stale older window is dropped and the cursor is rebuilt so
rows written between ticks are not silently skipped. Capped caches preserve the
selected observation where applicable.

## Query and memory bounds

Event pages contain at most 200 records and use a timestamp/event-ID keyset
cursor in newest-first order. The current view retains at most 600 records.
Loading older pages slides that bounded window toward older history. `Refresh
latest` starts a new query from the newest edge. Changing session, time window,
or PID resets the cursor and discards the previous reply receiver so stale
results cannot replace the new view.

Session pages contain at most 100 records and use a start-time/session-ID
keyset cursor. The UI retains at most 600 loaded sessions while refreshing
current status metadata. While recording, session refreshes also sample the
active collector's ETW and callback counters on the storage worker and overlay
them on the asynchronous session-list snapshot. The update loop only polls the
reply. Both session and event rows use egui `ScrollArea::show_rows`
virtualization. A page query never materializes the full event history.

Metric history is queried by run and time window with optional metric type and
process-instance filters. The current System Monitor view requests at most
4,000 newest samples and warns when that limit is reached. Source observations
are sampled independently by metric group and serialized by one sampler thread
per run. No UI page creates a sampler when selected. The explicit Start action
creates one run, which continues across navigation until Stop or application
shutdown.

Invalid PID text is reported and does not become an unfiltered query. Timeline
points and process summaries only represent the events currently retained in
the selected session's browsing window. The UI does not claim that this set is
the complete set of currently running Windows processes.

File System and Network Lab use the same bounded pattern: 100-row file
activity pages with a 600-row display cap, 300 ms debounce for text/process
filter edits, a two-second refresh, 200-row network event and connection pages
with a 600-row display cap, and two-second metric/network refresh while those
pages are visible. Advanced Analysis pages are 100 rows with a 600-row cap.
Diagnostics task history is limited to its 50-row query, Knowledge Base history
and case pages request up to 50 rows plus a look-ahead row to detect more, and
Advanced Profiler sample detail requests at most 500 samples per bounded query.
Advanced Profiler status polls are bounded and run history refreshes are
explicit; no page loads an unbounded history or blocks the update loop.

## Runtime data and themes

The app opens the configured per-user SQLite database and ETL directory. It
does not add sample records on startup. Test fixtures are created in temporary
databases by tests with explicit fixture names. Storage counters
are labeled as current-run values because they are process-lifetime counters,
not database-wide totals.

The desktop shell uses the Night-Watch Instrument design system (`theme.rs`,
`ui_font.rs`, `ui_icons.rs`, `ui_kit.rs`). One `ThemeMode` value and accent
color apply shared egui dark or light visuals across all 17 pages, with the
default ion-cyan accent and four curated presets; legacy `#52A4FF` preferences
migrate to ion cyan on load. The preference record (`tracelens.ui`) persists
theme mode, accent color, current page, up to five recent pages, and the
reduced-motion preference through eframe's storage backend. `TRACELENS_REDUCE_MOTION`
also forces reduced motion. Motion is implemented with `egui_animation`
(page-enter fade/slide, hover/selection easing, live pulse, animated counters);
reduced motion snaps states without changing layout or information. All icons
are painted as vectors, and fonts are installed at startup from local Windows
candidates (Bahnschrift, Segoe UI, Cascadia Mono, Microsoft YaHei / Noto Sans
SC fallbacks); absent candidates are skipped without failing startup.
Unsupported temperature and power readings remain explicitly unsupported.
Interface-level network data is not attributed to processes. Visible UI text is
Simplified Chinese; this document describes behavior and page roles.

## Validation boundaries

Desktop unit tests render page bodies in both themes and check that
Process Explorer chooses the newest event within the current window. Storage-
backed desktop tests use temporary SQLite databases to exercise PID/time-window
event pages, event cursor continuation, session cursor continuation, bounded
pagination and refresh-gap handling, preference normalization/restoration, and
command-palette navigation. They also check bounded metric view state,
unavailable-value display, process identity-aware memory ranking,
device-scope selection, profiler status/detail handling, and knowledge/plugin
background-reply flows. These tests do not substitute for a privileged real
ETW/profiler run or manual Windows window acceptance. A provider-start failure
due to access rights must remain visible in the UI and in validation reports.
