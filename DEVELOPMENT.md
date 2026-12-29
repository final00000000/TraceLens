# Development guide

## Prerequisites

- Windows 10 or Windows 11, x64.
- Rust toolchain pinned by `rust-toolchain.toml` with the MSVC target, rustfmt, and Clippy.
- Visual Studio C++ Build Tools and a Windows SDK so native Windows crates can link.
- Git.

Use the repository-pinned toolchain rather than selecting a different compiler locally. Cargo will install it through rustup when needed.

## Build and run

```text
cargo build --workspace
cargo run -p tracelens-desktop
```

The desktop application is a 17-page eframe shell (P3–P19) with grouped navigation, a `Ctrl+K` page command palette, a bounded Recent row, and persisted UI preferences (theme mode, accent color, current page, recent pages) stored through eframe's storage backend. It queries sessions, process/file/network evidence, diagnostics, knowledge, plugin packages, profiler runs, and system metrics through service workers and exposes live collection controls. Destination pages initialize their queries on navigation and when a restored page becomes usable after storage startup. No runtime sample event stream is injected. Starting system providers requires a Windows token with suitable tracing rights. The Diagnostics page shows an advisory token preflight and asks for one-time consent before a finite live task. Rule editing creates new versions. Historical replay and edited-rule testing read an existing task interval without starting collectors. System Monitor hardware collection is Windows-specific. Temperature and power are shown as unsupported when no reliable source is available. The AI Assistant defaults to local evidence summaries and requires explicit per-request authorization before sending a payload to an external model. See [the AI Assistant guide](docs/AI_ASSISTANT.md) before testing provider connectivity.

The Diagnostics page persists rules, task state, reports, and versioned
executions and hosts the P15 evidence-bounded root-cause view. Rule replay uses
bounded host observations and a shared operation budget. Unsupported or missing
sources remain explicit in coverage. The installed network source combines the
current process, file, and network ETW collectors, so scenario-selective
provider activation is not available. See
[diagnostic rules](docs/architecture/diagnostic-rules.md) and
[plugin API](docs/architecture/plugin-api.md) before modifying these APIs.

WASM plugins are managed from the Plugin Manager page on their own
bounded-command worker with no host imports. Installation, enable/disable,
uninstall, rollback, and explicit JSON rule/parser tests run on that worker.
Packages are validated for manifest fields, minimum TraceLens version, SHA-256
digest, Core ABI, and limits; the default desktop policy also requires an
Ed25519 signature from the official trust anchor, and unsigned packages require
an explicit development policy. Package files and lifecycle state
(`state.json`) persist in a local versioned store, and disabled packages remain
visible across restarts. The runtime has fuel and guest resource limits but no
hard wall-clock deadline, process isolation, mid-invocation cancellation, or
cross-process package-store lock. The repository index is passive metadata
only, disabled by default, and cannot download or execute packages.

## Quality gates

Run these commands from the repository root before submitting changes:

```text
cargo fmt --all --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

The GitHub Actions workflow runs these gates on a Windows runner and also builds the desktop executable in release mode. Record actual local results and relevant environment details in `docs/WORKLOG.md`. A successful build does not establish runtime compatibility on Windows versions that were not exercised.

The Windows ETW integration test exercises real process start and exit events. It is excluded from `cargo test --workspace` because it requires elevated Windows tracing rights. Run it explicitly from an elevated Windows terminal:

```text
cargo test --package tracelens-collector --test process_etw_windows -- --ignored --nocapture
```

Windows CI also invokes this test explicitly. A skipped or access-denied test does not count as P1 ETW runtime acceptance.

The P2 integration test starts real ETW with native ETL capture, verifies process events persisted to SQLite, and reloads the resulting ETL through ferrisetw. It is also privileged and must run explicitly:

```text
cargo test --package tracelens-storage --test process_etl_storage_windows -- --ignored --nocapture
```

The Kernel FileIo, network ETW, NTFS USN Journal, and P16 kernel profiler
integration tests are also ignored by default and require matching privileges
or volume access. Run them explicitly when the environment has the required
rights:

```text
cargo test --package tracelens-collector --test file_activity_etw_windows -- --ignored --nocapture
cargo test --package tracelens-collector --test network_etw_windows -- --ignored --nocapture
cargo test --package tracelens-platform-windows --test usn_journal_windows -- --ignored --nocapture
cargo test --package tracelens-etw --lib real_kernel_sampled_profile_and_stackwalk_are_received_and_stopped -- --ignored --nocapture
```

Local non-administrator runs of the Process ETW, FileIo, network ETW, USN,
ETL, and profiler tests returned `ERROR_ACCESS_DENIED`; those results do not
establish runtime acceptance. The P16 profiler test also requires
`SeSystemProfilePrivilege` and a suitable Windows profile source. The advisory
Windows CI job covers Process ETW, Kernel FileIo, Network ETW, NTFS USN, ETL
replay, and the million-event workload; the P16 kernel profiler test is not in
that advisory list and must be run explicitly. A skipped or access-denied test
must not be reported as a pass.

The Windows metrics integration test starts the real metric sampler and checks system CPU, physical memory, the current process working set, device counter status, and explicit temperature and power capability status. It runs as part of `cargo test --workspace` on Windows:

```text
cargo test --package tracelens-platform-windows --test real_metrics -- --nocapture
```

The metric source uses Win32 cumulative counters and PDH queries. Its sampling groups have independent intervals, while one sampler thread serializes calls to a source instance. The System Monitor view requests at most 4,000 newest samples for its chosen time window and refreshes asynchronously. Metric retention cleanup is available through the storage service API and is disabled until configured.

The million-event synthetic persistence workload is a separate release-mode check. It reports Windows version, CPU, logical processors, memory, process CPU and working set, workload, throughput, storage size/rate, and loss count:

```text
cargo test --release --package tracelens-storage --test storage_million -- --ignored --nocapture
```

`StorageService::start` runs on the startup worker. `StorageService::shutdown` runs only after the eframe update loop has returned and waits for the storage worker to stop. Event submission through `try_submit`, query requests, session requests, and ETL reload requests return without doing database work on the caller. `submit_blocking` applies backpressure and must stay off the UI thread. The synchronous `EventStore` is for storage-worker use.

The desktop event explorer requests 200 events per keyset page and retains at most 600 rows in its current browsing window. Loading older pages advances that window, while `Refresh latest` returns to the newest page. Session pages request 100 records using a timestamp and session-ID cursor, also retaining at most 600 rows. Both lists use egui row virtualization. Settings reports counters for the current storage-worker run, and test fixtures are only created in temporary databases by tests.

The other storage-backed pages keep the same bounded pattern. File System requests 100-row pages with a 600-row display cap, debounces text/process filter edits by 300 ms, and refreshes every two seconds. Network Lab requests 200-row event and connection pages with 600-row display caps and refreshes visible network and metric data every two seconds. Advanced Analysis requests 100-row analysis pages and retains at most 600 rows per result list. Diagnostics task history queries at most 50 tasks. Knowledge Base history and case pages request 50 rows plus one look-ahead row to detect more results. Advanced Profiler sample detail is capped at 500 samples per query and the run selector at 100 runs. Periodic refresh requests only the newest page and merges it into the retained window; if that page does not overlap the retained rows (more writes arrived than a page between ticks), stale older rows are dropped and the cursor is rebuilt so a gap is not silently skipped. A display-cache cap preserves the selected observation where applicable and marks that more rows exist.

Desktop unit tests render page bodies in both themes and exercise bounded view state, pagination merges, palette/preference helpers, and temporary-database storage flows. They do not replace interactive Windows window acceptance or privileged ETW/runtime tests.

When the window closes, the eframe loop returns before the main thread joins storage startup, waits up to 15 seconds for background holders of the storage handle (such as a profiler worker completing final ETW stop and run finalization) to release it, and then requests worker shutdown. The UI update loop does not wait on ETW stop, SQLite drain, or checkpoint operations.

## Change workflow

1. Read `docs/architecture/overview.md` and relevant architecture decisions.
2. Inspect the affected crate boundaries and existing tests.
3. State interfaces and acceptance criteria in the change description.
4. Make the smallest complete change, with tests at the affected boundary.
5. Run the quality gates and update `docs/WORKLOG.md`.
6. Add an ADR under `docs/adr` when a decision affects architecture or public interfaces.

Do not begin ETW collection work as part of P0. UI code must remain independent of blocking collection work. Future ingestion must account for queue saturation and observable event loss rather than silently dropping records.

