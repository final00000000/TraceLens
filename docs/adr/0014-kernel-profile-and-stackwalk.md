# ADR-0014: Separate kernel sampled-profile and StackWalk path

- Status: Accepted for the P16 implementation boundary
- Date: 2026-12-29
- Decision makers: TraceLens maintainers

## Context

P8 persisted metrics contain no instruction pointers or call stacks. A real
function-level profile needs sampled-profile records and a matching stack
source. Existing process, FileIo, and network collectors do not provide this
data. Kernel tracing may be permission-sensitive or conflict with an existing
system logger. StackWalk records have a raw timestamp domain and PID cannot
alone establish a process instance.

## Decision

Implement sampling as a separate owned ferrisetw `KernelTrace` using raw QPC
events. Enable the profile provider and process classic opcode 46. Deep mode
also registers the StackWalk event class, processes opcode 32, and requests
stacks for sampled-profile events. Never stop an existing session to make this
collector start. Use bounded nonblocking callback queues and a separate
assembler. Expose ETW and application queue losses independently.

Keep QPC timestamps in their same-session domain. Pair samples and StackWalk
records by exact timestamp, PID, and TID. Preserve unknown process-instance
identity unless independent lifecycle evidence proves it. Treat missing,
malformed, unmatched, and depth-capped stacks as incomplete.

Keep PDB lookup in a separate serialized local DbgHelp resolver. Do not enable
network symbol servers by default. Keep analysis pure over supplied samples
and require validated frame order before producing a call tree or folded
Flame Graph. Sample counts remain distinct from measured function execution
time.

## Consequences

Collector and analysis primitives can be implemented without changing existing
event or scalar-metric semantics. Profiler run/sample schema and bounded
storage APIs are connected to a desktop worker and Advanced Profiler page for
capture, run history, and bounded sample inspection. Module-load integration
and validated frame order remain unavailable. Function and Flame Graph views
therefore remain withheld in the product. Windows'
selected profile source controls sample frequency. TraceLens does not promise
a fixed rate or measured overhead without a runtime benchmark.

The explicit Windows ETW test attempt failed during session startup with
Win32 error 5. This establishes an environment or privilege blocker only. It
does not validate event delivery, stack matching, frame order, symbol loading,
or overhead. Windows 10 compatibility is unverified.

## Validation

Implementation and test outcomes are recorded in `docs/WORKLOG.md`. Pure
parser and aggregation tests are distinct from the ignored privileged Windows
integration test. No ignored test is counted as a passing live-session test.
