# P13 Windows compatibility matrix

Status values are `PASS`, `FAIL`, `BLOCKED`, `NOT_TESTED`, or `PARTIAL`.

| Area | Windows 11 Pro 10.0.26200, non-admin local token | Windows 10 x64 | Notes |
|---|---|---|---|
| Rust workspace build and tests | PASS, 237 passed and 6 ignored | NOT_TESTED | Local quality gates run on Windows 11 |
| Clippy and formatting | PASS | NOT_TESTED |  |
| Release build | PASS | NOT_TESTED | Full workspace release build passed locally |
| Process ETW | BLOCKED | NOT_TESTED | Error 5 at session startup |
| Thread ETW | NOT_TESTED | NOT_TESTED | No implementation exists |
| Kernel FileIo | BLOCKED | NOT_TESTED | Error 5 at kernel session startup |
| Kernel Network/TCPIP | BLOCKED | NOT_TESTED | Error 5 at provider session startup |
| CPU and memory metrics | PASS for existing real metrics test | NOT_TESTED | Disk/network/GPU values remain device-dependent |
| Disk and network metrics | PARTIAL | NOT_TESTED | Source may report unavailable on a host |
| USN Journal | BLOCKED | NOT_TESTED | Volume open returned error 5 |
| SQLite/WAL and recovery | PASS for non-privileged tests | NOT_TESTED | Real ETW-to-ETL path blocked |
| Desktop build and UI tests | PASS for automated tests | NOT_TESTED | Full interactive acceptance remains separate |
| Windows Credential Manager | PASS for local round-trip unit test | NOT_TESTED | Current-user credential boundary |
| WASM plugin sandbox | PASS for automated tests | NOT_TESTED | Host/runtime compatibility still needs Win10 run |
| Application launch/exit | PASS | NOT_TESTED | P13 release binary opened and exited normally |

GitHub Actions currently uses `windows-latest`, which does not by itself prove
a Windows 10 or Windows 11 build, nor does it guarantee the ETW rights required
by privileged tests. A privileged integration job is now separate and advisory.
The updated workflow has not yet been run remotely.

ETW compatibility cannot be inferred only from the provider GUID. Windows 10
build and token rights matter. In particular, the kernel logger has distinct
session constraints, and older system-logger clock combinations may differ.
The current `SystemTime` choice still needs an explicit Windows 10 validation.
See `ETW_PRIVILEGE_ANALYSIS.md` for the reviewed Microsoft API references.
