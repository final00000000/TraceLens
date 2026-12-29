# ADR-0003: Storage-backed eframe desktop with bounded cursor pages

- Status: Implemented, local Windows visual acceptance pending
- Date: 2026-12-28
- Decision makers: TraceLens maintainers

## Context

P3 must expose live state and historical traces without doing SQLite or ETW
work in the eframe update loop. The event history can grow beyond memory-safe
UI list sizes, and session history must remain navigable after its first query
page. Closing the window must not abandon ETW stop or storage drain work.

## Decision

Keep `StorageService` as the only desktop persistence/collection boundary. Start
it on a named worker, issue asynchronous session and event requests from the
UI, and poll their receivers. When eframe returns, join startup and perform
`StorageService::shutdown` before the process exits.

Add `SessionCursor` and `StorageService::list_sessions_page` so session history
uses stable start-time/session-ID keyset paging. Keep the existing
`list_sessions(limit)` convenience method as the first-page API. Event history
uses the existing timestamp/event-ID cursor and newest-first ordering.

Bound event pages at 200 rows, session pages at 100, and each UI browsing
window at 600 records. Virtualize row rendering. Loading older records moves
the bounded window toward older history; a refresh starts from the newest
edge. Mark current-run counters as such and keep sample fixtures inside
temporary-database tests.

## Consequences

- UI requests remain asynchronous and live ETW stop/SQLite drain occurs after
  the UI loop has ended.
- Historical event and session queries stay bounded and can advance through
  arbitrarily long stored history without loading it all at once.
- Session keyset continuation is stable when multiple sessions share a start
  timestamp.
- Process Explorer summarizes only its loaded event window and does not claim
  to enumerate every running process. Since older-page loads slide this bounded
  window toward older history, the displayed record per PID can be older than
  the session's newest event. The UI calls out this limitation.
- Session refreshes sample live collector counters on the storage worker and
  overlay them on the asynchronous session-list snapshot while recording.
- Theme preference is in-memory for the current app process. Persistent user
  preferences are not part of P3.
- P3 covers the persisted process event model. New event kinds and diagnostics
  remain later work.

## Validation

- Desktop tests render all six pages in dark and light themes.
- Temporary SQLite-backed desktop tests exercise PID/time-window event
  filtering, event cursor continuation, and 105-session pagination.
- Storage tests exercise stable session cursor ordering when start timestamps
  tie.
- Full workspace gates and local Windows UI interaction are recorded in the P3
  worklog section. Privileged ETW acceptance remains separately reported.
