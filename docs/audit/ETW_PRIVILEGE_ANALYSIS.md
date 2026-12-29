# P13 ETW privilege analysis

## Current environment

- Windows 11 Pro x64
- Version `10.0.26200`, build `26200`
- Current process is not in the local Administrators role
- `whoami /groups` showed Administrators as deny-only and did not show the
  Performance Log Users group in the effective token
- Read-only `logman query -ets` showed no currently visible ETW sessions during
  this audit. This makes an existing TraceLens session-name collision less
  likely, but it cannot prove that no inaccessible or transient system session
  conflict existed at each failed test start.
- The observed token state and error 5 explain why the tested starts were
  denied, but they do not prove every TraceLens provider always requires a
  fully elevated administrator token

## Observed failures

The following explicit `--ignored --nocapture` tests were actually run on
2026-12-29. Each failed during session or volume startup with Win32 error 5
(`ERROR_ACCESS_DENIED`). No event-receive, parse, stop, or loss-counter
assertion was reached.
The adapter currently receives ferrisetw's builder `.start()` error. It does
not expose whether the denied native operation was `StartTrace` or provider
enablement, so the exact native sub-call remains unclassified.

| Test | Result | Failure point |
|---|---|---|
| Process ETW | BLOCKED | ferrisetw `UserTrace::start` |
| Kernel FileIo | BLOCKED | ferrisetw `KernelTrace::start` |
| Kernel-Network/TCPIP | BLOCKED | ferrisetw `UserTrace::start` |
| NTFS USN | BLOCKED | read-only volume open |
| ETW + SQLite + ETL | BLOCKED | shared collection startup, Kernel FileIo first |

## Classification added in P13

`tracelens-etw` now classifies the first Windows error in the ferrisetw error
chain as `AccessDenied`, `SessionNameConflict`, `InvalidConfiguration`,
`ProviderUnavailable`, or `Other`. It exposes the raw OS error, whether an
elevated token or another trace-session right is likely relevant, whether a
session-name conflict is likely, and a conservative recommendation.

The diagnostic is advisory. TraceLens does not elevate itself, stop unrelated
sessions, or retry with a different policy. An access-denied result does not
prove that every ETW provider always requires Administrator rights. Provider,
session type, OS build, policy, ETL destination ACL, and token rights must be
evaluated together. Microsoft documents that ordinary trace sessions can be
controlled by administrators, Performance Log Users, and certain service
accounts. The NT Kernel Logger is more restricted, and only one such session
can exist at a time. TraceLens starts FileIo through ferrisetw `KernelTrace`,
while process and network use named `UserTrace` sessions. The FileIo test may
therefore have stricter rights and kernel-logger conflict behavior than the
other providers. Session enumeration is permission-filtered, so the empty
`logman query -ets` result means no visible sessions, not proof there was no
inaccessible session. See the Microsoft documentation for [trace-session
control permissions](https://learn.microsoft.com/en-us/windows/desktop/ETW/controlling-event-tracing-sessions),
[ControlTrace permissions and error meanings](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-controltracew),
[NT Kernel Logger configuration](https://learn.microsoft.com/en-us/windows/win32/etw/configuring-and-starting-the-nt-kernel-logger-session),
and [NT Kernel Logger constants](https://learn.microsoft.com/en-us/windows/win32/etw/nt-kernel-logger-constants).

For version differences, Windows 10 SDK build 20348 and later documents
separate System Provider configuration. `StartTraceW` also documents system
logger clock-type limits before Windows 10 version 1703. TraceLens uses
system-time clocks, so the supported Windows 10 build and clock interaction
should be explicitly exercised on the Windows 10 matrix rather than inferred
from Windows 11. See [SystemTraceProvider session configuration](https://learn.microsoft.com/en-us/windows/win32/etw/configuring-and-starting-a-systemtraceprovider-session),
[StartTraceW](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-starttracew),
and [system logger timestamp limitations](https://learn.microsoft.com/en-us/windows/desktop/ETW/wnode-header).

## Provider coverage

- Process provider: implemented for process start/exit records.
- Kernel FileIo: implemented, including bounded callback counters.
- Kernel-Network and TCPIP: implemented with provider-specific parsing.
- Thread ETW: no implementation or integration test exists and is therefore
  `NOT_TESTED`, not supported.

## Session cleanup

The owned sessions close their controller and join the ProcessTrace worker on
explicit stop. Drop performs best-effort cleanup. Because all starts failed
before a live session was available, real cleanup under an active privileged
capture remains unverified in this environment.
