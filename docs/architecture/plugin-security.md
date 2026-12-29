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
`plugin.wasm`. Installation validates bounded manifest and module sizes, flat
field limits, minimum TraceLens version, Core ABI, module imports and exports,
initial memory, resource-limit declarations, SHA-256, and Ed25519 signatures.
The default desktop policy requires a valid signature and trusts only
`OFFICIAL_SIGNING_KEY`; a private deployment may supply its own allow-list. A
cryptographically valid signature from an untrusted key is rejected. Unsigned
packages are accepted only through an explicit development policy that disables
the signature requirement, and they are never auto-installed. The exact
validated bytes are copied into a private versioned store and re-verified when
discovered or loaded, so tampering or invalid stored packages are surfaced
instead of executed.

## Lifecycle safety

Packages are copied into a private versioned store. State is atomically written
by temporary-file sync and rename to `state.json`. New installs are disabled,
enablement is explicit, disabled packages remain visible and registered
disabled, and a failed plugin is marked independently without blocking later
packages. Uninstall moves files to a private trash directory and restores them
if persistence fails. Rollback selects only the immediate previous validated
version, re-verifies it, persists state, and removes the superseded version
directory. The store lock is process-local only: there is no cross-process
state lock, so concurrent app instances or external writers can race on the
same store.

A package repository is local metadata only, disabled by default, and cannot
download or execute a package. Repository metadata cannot establish
cryptographic trust; a claimed signature status is shown as
`claimed (unverified)` and never treated as verified or trusted. Remote index
refresh and automatic package download are not implemented.

## Resource limits and failure isolation

The host bounds module size, input/output JSON, guest memory, tables, stack,
recursion, and fuel. Package-declared resource limits are validated upper
bounds and are clamped to the host runtime limits; they can lower but never
raise host limits. Each invocation gets a fresh store. A trap, invalid output,
or fuel exhaustion returns an error for that plugin and does not stop other
plugins or collectors. Fuel does not provide a wall-clock deadline, hard
termination, mid-invocation cancellation, or native process isolation, and
native allocation during compilation is not capped by fuel. This limitation is
displayed in the plugin documentation and remains a release risk for hostile
workloads.

## Permissions and data minimization

Manifest permissions are declarations only. The current ABI grants no host
capabilities, so a plugin requesting event, metric, process, file, or network
data still receives nothing until the host supplies an authorized snapshot.
Snapshots must be bounded, read-only, and include only the evidence required by
the selected operation. Third-party packages are never automatically given
historical recordings or live telemetry. The signed official example packages
are ABI smoke packages that intentionally return empty findings; they do not
establish diagnostic behavior or host data access.
