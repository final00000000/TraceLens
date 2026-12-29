# ADR-0004: Explainable diagnostic input and report contract

- Status: Implemented, production source adapters pending
- Date: 2026-12-28
- Decision makers: TraceLens maintainers

## Context

P4 asks for CPU, disk I/O, process exit, and file activity findings with
original evidence references, time ranges, completeness, confidence, and
non-causal interpretation. At this point the real ETW and SQLite implementations
only expose process lifecycle events, and process exits do not include a status.
Producing findings without those inputs would make unsupported claims.

## Decision

Implement `tracelens-analysis` as a pure deterministic engine over typed
caller-supplied observations. Give each source record a stable reference and
require source adapters to submit explicit completeness state, scoped time
coverage, loss counters, gaps, and notes. Represent unavailable rule inputs as
an `InsufficientData` assessment.

Use versioned, configurable threshold rules for CPU, disk throughput, exit
status deviation, and fixed-window file activity. Describe exit-status mismatch
without claiming a process crash. Include rule ID/version, parameters, time
range, observed value, evidence, completeness, confidence rationale, and an
interpretation limit in each finding.

Export diagnostic reports through `tracelens-export` as deterministic
versioned JSON. Keep collection, storage schema changes, UI integration, and
Windows source-provider validation outside this P4 increment because those
sources and adapters have not yet been implemented or verified.

## Consequences

- The rules can be regression-tested without replacing real product data or
  claiming that fixtures were collected from Windows.
- Current stored sessions do not yet feed the CPU, disk, file, or exit-status
  rules. A later source-adapter increment must add the actual collection and
  persistence paths before these findings appear in the desktop application.
- Adapter-provided source IDs and completeness are part of the correctness
  boundary. Missing metadata lowers confidence.
- File labels may contain sensitive paths. The source adapter controls the
  label and should apply a documented redaction policy where appropriate.

## Validation

- `tracelens-analysis` tests exercise threshold boundaries, missing sources,
  sustained samples, gaps, status mismatch, fixed-window counts, evidence
  references, session boundaries, explicit truncation, and loss-degraded
  confidence.
- `tracelens-export` tests exercise deterministic JSON, round-trip preservation,
  unsupported schema rejection, and file writing.
- Windows ETW provider integration for CPU, disk, file, and exit status is not
  part of this increment and has not been validated.
