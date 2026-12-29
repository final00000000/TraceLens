# Sampled-profile and StackWalk architecture

## Scope and status

P16 adds a separate live Windows kernel-trace path in `tracelens-etw`. It uses
ferrisetw 1.2.1 `KernelTrace::new_raw()` so sampled-profile and StackWalk
records share a raw QPC clock domain. The privileged integration test was
executed on the current Windows host and failed during session startup with
Win32 error 5 (`ERROR_ACCESS_DENIED`). No real sample or stack was accepted in
that run. Windows 10 and elevated runtime acceptance remain open.

The collector, pure analysis APIs, SQLite migration 0007, and bounded
`EventStore`/`StorageService` APIs are implemented. A desktop worker owns the
collector, persists bounded sample batches, and finalizes run loss metadata.
The Advanced Profiler page controls light/deep collection, browses run history,
and displays a bounded sample-detail query. Call-tree and Flame Graph product
views remain disabled until real stack-frame order and completeness are
validated. Thread filtering and automatic sampled-module symbol association
are not connected. Failed sample batches are included in the persisted run
drop total, separately described in run statistics.

## Event sources

The collector owns a new `KernelTrace` session and does not request ferrisetw
to stop an existing session. It enables the standard kernel profile provider
and processes classic opcode 46 (`SampledProfile`). Deep mode registers the
StackWalk event class `def2fe46-7bd6-4b80-bd94-f57fe20d0ce3`, processes opcode
32, and requests a stack for the sampled-profile event. Light mode requests no
stacks.

Sample records contain the raw QPC timestamp, header PID when present, payload
TID, and instruction pointer. A StackWalk payload is parsed as QPC timestamp,
PID, TID, and pointer-width frame addresses. Pointer width comes from the ETW
event header. Malformed headers, unsupported pointer sizes, empty stacks, and
consumer depth truncation remain explicit states or counters.

QPC timestamps are meaningful only within the same trace session. They are not
UTC. Process-instance ID remains unknown because PID alone cannot distinguish
PID reuse. Any later lifecycle join must use same-session evidence and event
time.

## Bounded callback and assembly flow

ETW callbacks copy compact sample or stack records into a bounded raw-record
channel. They use nonblocking sends, and queue saturation is counted. A
separate assembler matches the sample and StackWalk on exact same-session
timestamp, PID, and TID. Pending maps and match wait are bounded. Unmatched
samples are emitted with a missing-stack status. Unmatched stack records are
counted. The output queue is bounded and output drops are counted separately.

Emitted samples retain raw addresses and carry a stable sample ID, QPC
timestamp, optional PID and process instance, TID, instruction pointer,
optional stack ID, stack status, frames, symbol status, and source label. They
do not invent module or function names.

## Frequency, depth, and costs

The Windows profile source determines the sample interval. The current
implementation does not query, select, or change the interval. A fixed
sampling frequency must not be claimed. Deep mode requests stacks and may
increase ETW traffic, callback work, memory use, and queue pressure. The
consumer-side frame cap bounds emitted frame storage, not the kernel sampling
interval. No benchmark yet measures overhead, event throughput, queue
saturation under load, or database growth.

## Session ownership and diagnostics

The profiler uses a distinct session name and `stop_if_exist(false)`. It never
replaces a conflicting session. Explicit stop queries ETW loss counters, stops
the owned trace, and joins the assembler. Drop performs best-effort stop and
join. ETW loss is distinct from callback queue loss, output queue loss,
malformed payloads, and unmatched records.

Starting a kernel logger and enabling sampled profiling may require tracing
rights and `SeSystemProfilePrivilege` in the process token. Administrator
membership is not treated as a universal precondition. A denied start is a
startup failure, not an empty profile. Session conflicts, provider availability
and Windows-version behavior must be distinguished from that failure.

## Frame order and completeness

The parser retains frames in payload order and marks consumer depth truncation.
The current real Windows run did not reach event delivery, so it does not
validate whether stack addresses arrive root-to-leaf or leaf-to-root, nor
whether non-empty stacks are complete. `tracelens-analysis::profiler` requires
a caller-supplied validated `StackFrameOrder`. `Unknown` preserves records but
does not generate a call tree or folded Flame Graph paths.

The normalized frame model does not classify addresses as user-mode or
kernel-mode. The collector therefore does not claim separate user and kernel
call stacks, or completeness across the user/kernel boundary. That distinction
requires verified event metadata and a real privileged capture.

## Validation

Pure tests cover 32-bit and 64-bit address decoding, malformed payloads,
truncation, bounded configuration, and synthetic analysis inputs. The ignored
real ETW test requests SampledProfile and StackWalk collection, but the current
explicit run failed at session start with Win32 error 5. Pure tests do not
establish Windows event delivery or frame order. No privileged runtime result
is counted as passed.

## References

- Microsoft Learn, [EVENT_TRACE_PROPERTIES](https://learn.microsoft.com/windows/win32/api/evntrace/ns-evntrace-event_trace_properties)
- ferrisetw 1.2.1 `trace.rs`, `raw.rs`, and ignored `raw_kernel_timestamps` integration test
- `docs/architecture/symbol-resolution.md`
