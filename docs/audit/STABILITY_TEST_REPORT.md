# P13 stability test report

## Scope

No one-hour or four-hour real collection was executed in this environment.
The existing repository contains bounded queue, shutdown, recovery,
backpressure, cancellation, and million-event synthetic tests, but it does not
contain a long-duration monitor for memory, CPU, thread count, handles, queue
depth, database growth, or ETW loss over time.

## Evidence available

- Workspace unit and integration tests cover bounded storage, cancellation,
  interrupted-run recovery, queue backpressure, and worker shutdown.
- The million-event workload was explicitly run in release mode. It persisted
  and queried 1,000,000 synthetic process events in 21.329 seconds at 46,885
  events/second with zero losses. SQLite plus WAL occupied 86.7 MiB. The
  recorded host was an Intel Core i5-1155G7 with 8 logical processors,
  16,952,647,680 bytes physical memory, and Windows 11 Pro 10.0.26200. The
  test reported 14.500 process CPU seconds, 8.5% normalized CPU, and a
  15,220,736-byte working set after the workload. The machine name was
  unavailable. This synthetic result does not establish real ETW throughput.
- Real ETW and USN tests were executed explicitly and blocked at startup by
  `ERROR_ACCESS_DENIED`, so long-running live-capture stability is `NOT_TESTED`.

## Stability scenario matrix

| Scenario | P13 result | Reason |
|---|---|---|
| One-hour live collection | NOT_TESTED | Privileged ETW startup blocked |
| Four-hour live collection | NOT_TESTED | Privileged ETW startup blocked |
| Long SQLite write workload | PARTIAL | One-million synthetic workload passed; no multi-hour run |
| High event throughput | PARTIAL | Synthetic rate measured; real ETW rate unavailable |
| High-frequency UI refresh | NOT_TESTED | No measured long-run UI harness |
| Page switching during collection | NOT_TESTED | Live collection could not start |
| Stop task during collection | NOT_TESTED | Live collection could not start |
| Abnormal application exit | NOT_TESTED | No P13 crash/recovery run |
| Database write failure during capture | NOT_TESTED | No injected live capture failure run |
| ETW session failure during capture | NOT_TESTED | No active session could be started |

The planned measurements are process memory growth, CPU, thread and handle
counts, database size, queue backlog/saturation, ETW loss, and time to release
all resources after stop or failure.

## Required follow-up runbook

On an approved Windows 10 and Windows 11 test host, record the OS build, token
integrity, CPU, memory, disk, and provider configuration. Run one-hour and
four-hour captures with periodic samples for process memory, CPU, thread and
handle counts, SQLite size, queue saturation, ETW loss, and shutdown latency.
Repeat with page switching, cancellation, simulated database write failure, and
an intentional process termination. Preserve the report and ETL/SQLite test
artifacts outside the source baseline and do not delete user data.
