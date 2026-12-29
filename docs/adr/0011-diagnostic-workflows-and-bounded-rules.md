# ADR-0011 Versioned diagnostic workflows and bounded rule replay

- Status: Accepted
- Date: 2026-12-29
- Decision makers: TraceLens maintainers

## Context

P11 needs reusable event and metric rules, built-in collection scenarios,
explicit consent, cancellation, task history, and a small extension surface.
P4 already defines explainable analysis over typed evidence. P6/P9/P10 provide
real persisted metric, file, and network observations with different source
availability boundaries. A second analysis engine or fabricated observations
would lose evidence provenance.

## Decision

1. Extend the existing pure `tracelens-analysis` engine with versioned typed
   conditions and explicit data-source declarations. Persist immutable rule
   versions and a single enabled version per rule in SQLite migration 0006.
2. Budget the complete rule replay, cap inputs, nesting, windows, matches and
   evidence output, and propagate cooperative cancellation. Static author
   evidence references are metadata and never become runtime evidence. A
   finding only cites observation references supplied by the host.
3. Represent each built-in scenario as a template. Require a preflight and
   one-time user confirmation before live data collection. Run orchestration,
   storage requests and evaluation on background threads. Persist finite task
   deadlines and recover nonterminal tasks as interrupted on database open.
4. Reuse current real process, FileIo, network, and Windows metric adapters.
   Keep source coverage separate and label missing sources honestly. Live ETW
   currently starts the combined existing provider set because the collector
   does not expose scenario-selective provider startup.
5. Support historical replay over a selected persisted task's exact interval,
   writing a new diagnostic task and rule-execution versions without modifying
   original events or the source report. Support a transient edited-rule test
   against the selected history.
6. Use the existing `tracelens-profiles` crate and Wasmi-based, no-import core
   WebAssembly ABI for a minimal plugin boundary. Only explicitly selected
   packages and explicitly supplied JSON are passed to plugins. Keep extension
   failures isolated and plugin execution off the UI thread.

## Consequences

Rule results remain traceable to source record IDs and retain the version used.
A missed condition due to unavailable data is not reported as a match or as a
verified absence. Replays are bounded and report when source query limits are
reached. Provider selection and FileIo startup coverage are not yet fully
scenario-specific, so relevant reports can remain partial or uncertain.

WASM plugins cannot access host imports, ETW handles, storage, or system
commands. Registration, enablement, and explicit JSON testing are local to the
current desktop process. The runtime enforces guest fuel and resource limits,
but it has no wall-clock deadline, process isolation, or mid-invocation hard
cancellation. Package publisher signatures and automatic data disclosure to
extensions are not implemented.

## Validation

The implementation and exact executed quality gates are recorded in
`docs/WORKLOG.md`. Privileged real Windows ETW collection is reported
separately from portable rule, storage, and plugin tests.
