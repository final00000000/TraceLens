# Desktop UI architecture

## Scope

P3 added a six-page eframe desktop UI for persisted process lifecycle events
and live ETW session status. P6 adds System Monitor, P7 adds Advanced Analysis,
P8 adds Performance Lab, and P9 adds File System. This document describes the current pages and
their service boundaries.

## Page responsibilities

- **Dashboard** shows the current collection state, loaded session count,
  current-run storage counters, loss counters, recent sessions, and links into
  event browsing.
- **Process Explorer** summarizes the most recent lifecycle event per PID in
  the currently loaded event window. Loading older pages slides the bounded
  window toward older history, so a displayed status may be older than the
  latest event in the session or the process's current system state. The page
  identifies this scope and can open Event Explorer with that PID filter.
- **Event Explorer** queries a selected session by PID and time window. It
  virtualizes rows and shows normalized fields for the selected event.
- **Timeline** plots process lifecycle records from the same bounded query and
  provides the event list and page controls below the plot.
- **Sessions** lists persisted ETW, ETL replay, and interrupted session
  metadata, including event/loss counts and ETL paths. Session rows can open
  their event history.
- **System Monitor** starts and stops a persisted metric run through the
  asynchronous storage service. It shows real Windows CPU, memory, disk,
  network, and available GPU measurements with source and collection status.
  Time-window and PID queries are capped, and long detail lists are virtualized.
- **Performance Lab** analyzes a bounded persisted P6 sample window through an
  asynchronous storage request and a cancellable analysis worker. It retains
  sample IDs, source, scope, process identity, status, and loss notices. CPU
  utilization uses sampled-value distributions, and process CPU time is a
  cumulative-counter delta scoped by PID and creation time. Memory shows
  process-instance trends and peaks. Disk percentiles from PDH
  interval-average counters are not described as request-level latency
  percentiles. Process startup readiness, stack-based hotspots, PDB symbols,
  and Flame Graphs remain unavailable without their source records. The UI
  assesses recording compatibility but does not yet query and compare baseline
  samples. Current recording metadata is incomplete, so numeric comparisons
  and regression classification are withheld.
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
- **File System** queries bounded file activity observations and file rankings
  through the storage worker. Live Kernel FileIo ETW and historical USN changes
  have separate source labels. The page supports time, path/name (including
  extension text), PID, and operation filters, and displays journal state and
  continuity gaps. Missing paths and process associations stay unknown. A
  file-activity row ID is not
  an `events.event_id` raw-process-event reference. The original ETW binary
  payload is not retained. USN records are not interpreted as complete
  read/write auditing. Matching USN rename-old/new records can be displayed as
  a rename pair or move between parent directory IDs. Absolute paths and a
  complete directory tree remain unavailable without file-ID resolution.
- **Settings** switches the shared dark/light theme and displays local storage
  paths, queue health, current-run counters, and the configured query bounds.

## Service and thread boundary

`StorageService` remains responsible for SQLite, ETW orchestration, and metric
run lifecycle. The metric source and sampler execute on a worker owned by the
storage service. The UI starts it on a named startup worker and talks to it
through asynchronous request methods and receiver polling. The update loop does
not open SQLite, call the synchronous
`EventStore`, call `submit_blocking`, or wait for ETW stop. After the eframe
loop returns, the main function joins startup if needed and calls the draining
storage shutdown path so ETW and SQLite resources are released before process
exit.

Session refreshes use a queued follow-up flag when another session request is
in flight. That lets a start or stop operation request a fresh snapshot without
applying an older snapshot as the final state. The currently selected session
identity is preserved while the refresh is pending.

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

## Runtime data and themes

The app opens the configured per-user SQLite database and ETL directory. It
does not add sample records on startup. Test fixtures are created in temporary
databases by tests and use names containing `P3 TEST FIXTURE`. Storage counters
are labeled as current-run values because they are process-lifetime counters,
not database-wide totals.

One `ThemeMode` value applies shared egui dark or light visuals across all twelve
pages. Theme selection currently lasts for the app process and is not persisted
as a user preference. Unsupported temperature and power readings remain
explicitly unsupported. Interface-level network data is not attributed to
processes.
- **Diagnostics** manages versioned rules, seven local collection templates,
  consent, bounded task history and historical rule replay. Collection and
  storage work run off the egui thread. Rule tests can run a transient edited
  rule against a selected persisted task. The WASM registry uses a bounded
  worker for package registration, enablement, and explicit JSON tests. Plugin
  state is local to the current app process and is not automatically given
  captured records. See [`diagnostic-rules.md`](diagnostic-rules.md) and
  [`plugin-api.md`](plugin-api.md).

## Validation boundaries

Desktop unit tests render page bodies in both themes and check that
Process Explorer chooses the newest event within the current window. Storage-
backed desktop tests use temporary SQLite databases to exercise PID/time-window
event pages, event cursor continuation, and session cursor continuation. These
tests also check bounded metric view state, unavailable-value display, process
identity-aware memory ranking, and device-scope selection. They do not
substitute for a privileged real ETW run or manual Windows window acceptance.
A provider-start failure due to access rights must remain visible in the UI
and in validation reports.
