# Plugin security model

## Default boundary

TraceLens executes Core ABI 1.0 WebAssembly modules in Wasmi. Modules have no
imports and no WASI. They receive only a bounded JSON snapshot explicitly
constructed by the host. They cannot access ETW, SQLite, Windows files,
PowerShell, CMD, or the network. Plugin output is untrusted and must retain
the evidence references supplied by the host before it can be shown as a
diagnostic result.

## Package verification

An installable package is a directory containing `manifest.json` and
`plugin.wasm`. Installation validates manifest size, field limits, Core ABI,
module imports and exports, initial memory, SHA-256, and optional Ed25519
signatures. The desktop policy requires signatures and accepts a package only
after digest and signature verification. Trusted signing keys can be limited
to an allow-list. Unsigned packages are available only through an explicit
development policy and are never auto-installed.

## Lifecycle safety

Packages are copied into a private versioned store. State is atomically written
to `state.json`. New installs are disabled, enablement is explicit, and a
failed plugin is marked independently. Uninstall and rollback operate on the
persisted package record. A package repository is metadata only, disabled by
default, and cannot download or execute a package without a separate user
action.

## Resource limits and failure isolation

The host bounds module size, input/output JSON, guest memory, tables, stack,
recursion, and fuel. Each invocation gets a fresh store. A trap, invalid output,
or fuel exhaustion returns an error for that plugin and does not stop other
plugins or collectors. Fuel does not provide a wall-clock deadline, hard
termination, or native process isolation. This limitation is displayed in the
plugin documentation and remains a release risk for hostile workloads.

## Permissions and data minimization

Manifest permissions are declarations only. The current ABI grants no host
capabilities, so a plugin requesting event, metric, process, file, or network
data still receives nothing until the host supplies an authorized snapshot.
Snapshots must be bounded, read-only, and include only the evidence required by
the selected operation. Third-party packages are never automatically given
historical recordings or live telemetry.
