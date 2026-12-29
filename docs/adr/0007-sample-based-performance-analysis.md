# ADR-0007: Sample-based performance analysis

- Status: Accepted
- Date: 2026-12-29
- Decision makers: TraceLens maintainers

## Context

P8 needs CPU, memory, disk, startup, and cross-run performance analysis. The
current real data sources are P6 sampled Windows metrics and P7 process
lifecycle events. They do not include thread scheduling, instruction-pointer
samples, stacks, module maps, per-request disk latency, or an association
between a monitor run and an ETW trace session. Monitor runs also lack persisted
system, sampling-plan, and executable-version metadata.

## Decision

Reuse the existing metric and process evidence through a pure analysis module
and the asynchronous storage service. Preserve each input sample's storage ID,
time, type, unit, source, scope, process identity, and status. Keep CPU time,
utilization, working set, private bytes, disk interval-average response, and
process I/O as distinct measurements. Perform historical analysis in bounded
pages with cancellation and expose only a bounded result window in egui.

Do not generate function-level hotspots, call trees, or Flame Graphs without
real stacks and address data. Do not calculate request-level disk latency
percentiles from interval-average PDH counters. Mark startup phase and
readiness analysis unavailable when only process creation and independent
metric runs are available. Compare recordings only when the required source,
cadence, process identity, completeness, loss, and environment checks support
the comparison. Missing metadata remains an explicit limitation.

## Consequences

P8 can provide useful, traceable sampled-metric summaries without changing raw
event storage or adding an unverified ETW provider. Several requested views
remain visibly unavailable, especially thread scheduling, call stacks, symbols,
request-level latency, and application-ready startup duration. A later source
milestone may add those capabilities after provider and schema validation.
Metric data may be partial due to sampling status, queue loss, retention, or the
existing bounded view. Export and UI text must preserve those qualifications.

## Validation

Validation results and the actual implemented subset are recorded in
`docs/WORKLOG.md`. P8 code is checked with the workspace format, test, and
Clippy gates. Windows-only behavior is claimed only when exercised on the
Windows host; synthetic unit inputs validate calculations but not collectors.
