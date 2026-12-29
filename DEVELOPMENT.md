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

The desktop application includes the P3–P12 storage-backed pages. It queries sessions, process/file/network evidence, diagnostics, and system metrics through service workers and exposes live collection controls. No runtime sample event stream is injected. Starting system providers requires a Windows token with suitable tracing rights. The Diagnostics page shows an advisory token preflight and asks for one-time consent before a finite live task. Rule editing creates new versions. Historical replay and edited-rule testing read an existing task interval without starting collectors. System Monitor hardware collection is Windows-specific. Temperature and power are shown as unsupported when no reliable source is available. The AI Assistant defaults to local evidence summaries and requires explicit per-request authorization before sending a payload to an external model. See [the AI Assistant guide](docs/AI_ASSISTANT.md) before testing provider connectivity.

The Diagnostics and Extensions page persists rules, task state, reports, and
versioned executions. Rule replay uses bounded host observations and a shared
operation budget. Unsupported or missing sources remain explicit in coverage.
The installed network source combines the current process, file, and network
ETW collectors, so scenario-selective provider activation is not available.
See [diagnostic rules](docs/architecture/diagnostic-rules.md) and
[plugin API](docs/architecture/plugin-api.md) before modifying these APIs.
WASM plugins run on their own bounded-command worker with no host imports. The
runtime has fuel and guest resource limits but has no hard wall-clock deadline,
process isolation, or cancellation during one invocation. Plugin packages and
enabled state are not persisted between app launches.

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

When the window closes, the eframe loop returns before the main thread joins storage startup and requests worker shutdown. The UI update loop does not wait on ETW stop, SQLite drain, or checkpoint operations.

## Change workflow

1. Read `docs/architecture/overview.md` and relevant architecture decisions.
2. Inspect the affected crate boundaries and existing tests.
3. State interfaces and acceptance criteria in the change description.
4. Make the smallest complete change, with tests at the affected boundary.
5. Run the quality gates and update `docs/WORKLOG.md`.
6. Add an ADR under `docs/adr` when a decision affects architecture or public interfaces.

Do not begin ETW collection work as part of P0. UI code must remain independent of blocking collection work. Future ingestion must account for queue saturation and observable event loss rather than silently dropping records.

