# ADR-0001: Ferrisetw process provider session

- Status: Implemented, Windows runtime validation pending
- Date: 2026-12-28
- Decision makers: TraceLens maintainers

## Context

P1 needs real Windows ETW session ownership, provider callbacks, schema-aware
process event decoding, and explicit shutdown. The collector must keep blocking
`ProcessTrace` work outside the UI and report both ETW buffer loss and bounded
queue saturation. Ferrisetw `1.2.1` exposes owned user traces, provider setup,
event schema parsing, explicit close, and a caller-visible `ProcessTrace`
worker path. Its public API does not expose session loss counters.

## Decision

Use ferrisetw `1.2.1` with the `Microsoft-Windows-Kernel-Process` provider in a
uniquely named real-time `UserTrace`. Keep the controller in
`tracelens-etw`, run `UserTrace::process_from_handle` on a tracked worker, and
explicitly close the trace and join that worker at stop. Normalize provider
event IDs 1 and 2 into typed process start and exit events.

Use `windows-rs` only in `tracelens-platform-windows` to query
`ControlTraceW(EVENT_TRACE_CONTROL_QUERY)`. Keep ETW event loss, lost log
buffers, lost real-time buffers, callback decode errors, and queue drops as
distinct counters.

## Consequences

- The desktop remains independent of blocking session operations.
- Callback ingestion is bounded and non-blocking. Queue drops are visible in
  collector statistics.
- P1 adds no persistence or historical session behavior.
- Starting or enabling the system process provider requires appropriate Windows
  tracing privileges. The local environment lacks an elevated token, so a
  successful real provider session has not yet been observed here.
- Provider schema and lifecycle behavior still need the elevated Windows
  integration run before the milestone is accepted.

## Validation

- Ferrisetw source and public API reviewed locally at version `1.2.1`.
- Local Windows 11 compilation, formatting, unit tests, and Clippy are recorded
  in `docs/WORKLOG.md`.
- The real process start/exit ETW test is present and wired into Windows CI.
- Local attempts to run that test returned Win32 error 5 because the process
  token is Medium Integrity and not an administrator. No successful ETW runtime
  result is claimed.
