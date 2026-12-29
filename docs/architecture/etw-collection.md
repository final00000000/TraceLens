# ETW collection architecture

## P1 scope

P1 owns a real-time ETW process provider session and normalizes process start
and exit events. The implementation uses ferrisetw `1.2.1` for session,
provider, callback, and event-schema handling. `tracelens-platform-windows`
uses `windows-rs` for `ControlTraceW(EVENT_TRACE_CONTROL_QUERY)` because
ferrisetw does not expose the ETW session loss fields.

The enabled provider is `Microsoft-Windows-Kernel-Process`, GUID
`22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716`. The current implementation normalizes
provider event IDs 1 and 2 as process start and process stop, and configures an
event-ID filter for those two records. The parser also
recognizes the classic kernel process event class for payload compatibility.
The current Windows 11 provider metadata identifies the subject as `ProcessID`,
the parent as `ParentProcessID`, and the image as `ImageName`. These names are
decoded from the provider payload. The event header's process ID is not used as
the subject process ID. Command line remains optional because this provider
schema does not include it in the inspected process start/stop templates.

## Ownership and flow

1. `tracelens-collector` allocates a bounded `std::sync::mpsc::sync_channel`.
2. `tracelens-etw` starts a uniquely named real-time `UserTrace` with
   system-time clock configuration and enables the process provider.
3. A named worker thread calls ferrisetw `UserTrace::process_from_handle`.
   The session owner retains the controller object and can close it explicitly.
4. The provider callback parses the record and uses `try_send`, so ETW callback
   work never waits for the consumer queue.
5. Queue-full, disconnected-consumer, decode-error, callback-panic, ETW lost
   event, and ETW lost-buffer counters are exposed separately.
6. Stop samples ETW counters, closes the owned trace, joins the worker, and
   returns the final available statistics. The collector retains the receiver
   so the caller can drain events already accepted by the queue.

Dropping a live session performs best-effort stop and join cleanup. If that
cleanup fails, the error is written to stderr because `Drop` cannot return a
result. Callers should use explicit `stop` and handle its error.

## Event and loss semantics

`TraceEvent` carries a `SystemTime` timestamp and a typed `ProcessEvent` with
action, PID, optional parent PID, optional image name, and optional command
line. The session uses ETW system time so raw event timestamps can be converted
to wall-clock time without a QPC calibration record.

ETW's `EventsLost`, `LogBuffersLost`, and `RealTimeBuffersLost` values remain
separate from callback queue drops. `queue_saturated_events` reports events
discarded because the bounded queue was full. `consumer_disconnected_drops`
reports callbacks that arrived after the receiver was gone. Decode failures
are counted and retain the latest diagnostic string. No ETW loss count is
combined with an application queue count.

P1 does not persist events, replay sessions, or change the desktop UI. Those
remain P2 and P3 work.

## Windows integration validation

`crates/tracelens-collector/tests/process_etw_windows.rs` launches a real child
process after starting the provider session and expects ETW start and exit
events for that PID, followed by successful stop and join. It uses no mock
provider or synthetic callback records. It requires a Windows token with the
rights needed to start and enable the kernel process provider. The test is
ignored by the normal workspace test command and invoked explicitly by Windows
CI with `--ignored`.

The current local process is at Medium Integrity and is not an administrator.
Real test attempts returned Win32 error 5 (`ERROR_ACCESS_DENIED`), so the test
has not yet completed successfully on this machine. A test run with sufficient
Windows rights is required before P1 can be marked accepted. Windows 10 and
remote CI results are also still pending.
