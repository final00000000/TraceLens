# ADR-0013: Collector control plane and source health

- Status: Accepted for P14 implementation
- Date: 2026-12-29
- Decision makers: TraceLens maintainers

## Context

ETW, metric sampling, persistence, and USN queries already have different
runtime ownership and lifecycle semantics. A single implementation pretending
to start every source identically would hide the shared ETW and metric-task
boundaries and could misstate whether USN runs continuously. Capability probes
also cannot establish live ETW rights without attempting a real session.

P13 still has blocked privileged ETW/USN checks and untested Windows 10 and
long-duration stability conditions. P14 work therefore needs to expose known
capabilities and measured quality without representing those gates as passed.

## Decision

Add `CollectorManager` as a typed control-plane registry in
`tracelens-collector`. It stores source descriptors, capability snapshots,
configuration, lifecycle observations, and optional health counters. Retain
existing concrete workers and use the desktop/storage service paths as runtime
owners. Represent uninstrumented data-quality fields as `None`, and do not
derive a composite score.

Run Windows capability probes asynchronously. Provider catalog registration,
single-sample metric checks, NTFS detection, and USN journal queries are
reported with their evidence boundaries. USN remains read-only and on-demand.

Use bounded preset settings with explicit source IDs and sampling cadence. The
UI must describe shared ETW and metric runtime groupings, disclose that USN is
not executed by starting a preset, and stop only source groups initiated by
that preset.

## Consequences

The application gains one place to inspect configured source capability,
runtime state, selected settings, supported counters, and known gaps. Existing
collector interfaces remain stable. P14 does not add a plugin-style dynamic
collector trait, a global runtime dispatcher, automatic recovery, per-metric
group start/stop, or independent ETW provider start/stop. Future work may split
those source groups after their concrete storage/runtime contracts support it.

Provider registration can still be followed by an access-denied session
startup. A metric sample can succeed once and fail later. Process and FileIo
loss detail is incomplete until their session statistics are finalized.

## Validation

- Collector registry, lifecycle, conflict, independence, preset, bounds, and
  rate-window tests run as part of the workspace suite.
- Desktop tests cover preset-duration stop ownership and page rendering.
- Windows platform tests cover the actual Windows environment query, provider
  catalog query, and local metric sampling where available.
- P13 privileged ETW and USN tests remain ignored or blocked under the local
  non-administrator token. P14 does not mark them passed.
