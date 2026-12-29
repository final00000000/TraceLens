# P13 acceptance report

Date: 2026-12-29

## Summary

P13 improved diagnostics and CI separation, then ran the available local
verification. The non-privileged Rust quality gates are suitable for rerun.
Real ETW, ETL, and USN acceptance is **BLOCKED** on this host because the
current Windows token is not an Administrator token and session or volume
startup returned `ERROR_ACCESS_DENIED`. No result is marked PASS when the
underlying test was ignored or not reached.

## Acceptance matrix

| Function | Test type | Environment | Executed | Result | Admin needed | Remaining issue |
|---|---|---|---:|---|---|---|
| Workspace formatting | command | Win11 build 26200 | yes | PASS | no | none |
| Workspace tests | command | Win11 build 26200 | yes | PASS for non-ignored tests | no | ignored privileged tests separate |
| Clippy | command | Win11 build 26200 | yes | PASS | no | none |
| Release build | command | Win11 build 26200 | yes | PASS | no | full workspace optimized build completed |
| Process ETW | real integration | Win11, non-admin | yes | BLOCKED | likely | error 5 at start |
| Kernel FileIo | real integration | Win11, non-admin | yes | BLOCKED | likely | error 5 at start |
| Network ETW | real integration | Win11, non-admin | yes | BLOCKED | likely | error 5 at start |
| ETL capture/reload | real integration | Win11, non-admin | yes | BLOCKED | likely | capture did not start |
| USN Journal | real NTFS | Win11, non-admin | yes | BLOCKED | volume access | error 5 opening volume |
| Thread ETW | implementation review | Win11 | yes | NOT_TESTED | unknown | no implementation |
| Million-event SQLite workload | release integration | Win11 build 26200 | yes | PASS | no | 1,000,000 events, zero losses |
| Long-duration stability | 1h/4h run | Win11 | no | NOT_TESTED | depends on sources | harness absent |
| Windows 10 matrix | compatibility run | Win10 | no | NOT_TESTED | depends on sources | no Win10 host |
| Desktop startup and graceful exit | native smoke | Win11 build 26200 | yes | PASS | no | release app exited normally with code 0 |

### ETW and ETL sub-checks

| Check | Environment | Executed | Result | Evidence |
|---|---|---:|---|---|
| Process session creation | Win11, non-admin | yes | BLOCKED | error 5 from `UserTrace::start` |
| Process provider registration | Win11, non-admin | yes | BLOCKED | ferrisetw `.start()` failed; exact native sub-call is not exposed |
| Process event receive and parse | Win11, non-admin | no | NOT_TESTED | no callback assertion reached |
| Process stop and worker join | Win11, non-admin | no | NOT_TESTED | no live session available |
| Process ETW loss query | Win11, non-admin | no | NOT_TESTED | no live session available |
| FileIo kernel session creation | Win11, non-admin | yes | BLOCKED | error 5 from `KernelTrace::start` |
| FileIo receive, parse, stop, loss query | Win11, non-admin | no | NOT_TESTED | startup failed first |
| Network provider session creation/registration | Win11, non-admin | yes | BLOCKED | error 5 from `UserTrace::start`; exact native sub-call is not exposed |
| Kernel-Network and TCPIP receive/parse | Win11, non-admin | no | NOT_TESTED | no callback assertion reached |
| Network stop, worker join, loss query | Win11, non-admin | no | NOT_TESTED | no live session available |
| ETL file creation and close | Win11, non-admin | no | NOT_TESTED | shared collector startup failed at FileIo |
| ETL reload, parse, SQLite and UI query | Win11, non-admin | no | NOT_TESTED | upstream ETL capture did not complete |
| ETL abnormal interruption recovery | Win11 | no | NOT_TESTED | no dedicated real interruption test |
| ETL duplicate import behavior | Win11 | no | NOT_TESTED | no real duplicate-import assertion in integration test |

### USN Journal sub-checks

| Check | Environment | Executed | Result | Evidence |
|---|---|---:|---|---|
| NTFS detection and journal query | Win11 C: volume, non-admin | yes | BLOCKED | read-only volume open returned error 5 |
| USN read and incremental cursor | same | no | NOT_TESTED | query failed before read |
| Rename and delete observations | same | no | NOT_TESTED | no journal rows read |
| Journal ID change/rebuild detection | same | no | NOT_TESTED | no real journal transition exercised |
| Restart position and duplicate handling | same | no | NOT_TESTED | no real journal cursor exercised |
| Journal mutation | all | no | NOT_TESTED | intentionally prohibited and not attempted |

## Final local quality gates

- `cargo fmt --all --check` — PASS
- `cargo test --workspace` — PASS, 237 passed, 0 failed, 6 ignored
- `cargo clippy --workspace --all-targets -- -D warnings` — PASS
- `cargo build --workspace --release` — PASS, first optimized build completed
  in 8 minutes 10 seconds; final incremental rerun after the last source edit
  completed in 49.25 seconds
- `cargo test --release -p tracelens-storage --test storage_million -- --ignored --nocapture`
  — PASS. The one-million-event workload persisted and queried 1,000,000
  synthetic process events in 21.329 seconds at 46,885 events/second, with 0
  losses and an 86.7 MiB database plus WAL. Host: Intel Core i5-1155G7,
  8 logical processors, 16,952,647,680 bytes physical memory, Windows 11 Pro
  10.0.26200. The benchmark reported 14.500 process CPU seconds, 8.5%
  normalized CPU, and 15,220,736 bytes process working set after the run.
  Machine name was unavailable. This is a synthetic workload, not an ETW rate.
- Native release desktop startup and graceful close — PASS, exit code 0
- Remote GitHub Actions — NOT_TESTED; workflow changes are local only

## P14 entry decision

P13 does **not** establish a clean P14 entry. The repository quality gates are
healthy locally, but P14 should wait for at least one privileged Windows 11
real-session run, one Windows 10 compatibility run, and documented one-hour
stability evidence. P13 also requires an explicit user decision before any Git
baseline staging or initial commit.
