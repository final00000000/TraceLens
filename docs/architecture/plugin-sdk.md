# TraceLens plugin SDK

## Scope

The P18 SDK targets the existing Core ABI 1.0 in `tracelens-profiles`. A
plugin is a WebAssembly core module with no imports. The host sends a bounded,
read-only JSON snapshot and validates the typed JSON response. Plugins do not
open ETW sessions, access SQLite, read files, run commands, or make network
requests.

## Package layout

An installable package is a directory containing exactly these files.

```text
manifest.json
plugin.wasm
```

`manifest.json` contains the plugin ID, display metadata, author, semantic
version, minimum TraceLens version, Core ABI version, declared capability,
requested permissions, resource limits, the SHA-256 digest of `plugin.wasm`,
and optional `signing_key`/`signature` fields. The host rejects unknown fields,
path traversal, digest mismatches, minimum TraceLens versions newer than the
host, invalid limit declarations, imports, and ABI mismatches. Package-declared
resource limits are upper bounds clamped to the host runtime limits. A package
is disabled after installation until the user explicitly enables it, and
disabled packages remain listed across restarts.

## Signing and trust policy

The desktop installer uses the default policy: a valid Ed25519 signature is
required and the trusted key allow-list contains only `OFFICIAL_SIGNING_KEY`,
which matches the official example packages under `examples/plugins/official`.
A signed package using any other key is rejected as untrusted. Unsigned
packages are accepted only when a caller deliberately configures an explicit
development policy with signature verification disabled; installation never
selects that policy implicitly.

The signature is over the unsigned manifest bytes produced by removing the
`signature` field from `manifest.json`; that unsigned manifest pins
`wasm_sha256`, and the installer verifies the module digest separately. No
private signing key is included in this repository. Private deployments can
configure their own trusted key set, and local development of unsigned packages
requires an explicit development policy.

## Host-authorized input

Rule and parser inputs are JSON values selected by the host. The SDK does not
provide a general query API. An application integration should construct a
small snapshot containing only the evidence needed by the rule and include
stable evidence IDs when a result is expected to be actionable.

Example host snapshot

```json
{
  "window": { "start": 1710000000, "end": 1710000005 },
  "metrics": [{ "metric_id": "metric:42", "name": "system.cpu", "value": 97.2 }],
  "events": [{ "event_id": "event:18", "kind": "disk.write", "process_instance_id": "proc:7" }]
}
```

The example is an input contract only. It does not create observations. A
plugin must never claim an event or metric that is absent from the supplied
snapshot.

## Rust template

The recommended guest is a `no_std` Rust crate compiled for
`wasm32-unknown-unknown`. The guest exports `memory`,
`tracelens_abi_version`, and one capability entry point. Keep the transfer
region supplied by the host free of static data and guest allocations. The
host owns the input and output buffers for each invocation.

```rust,ignore
#![no_std]

#[no_mangle]
pub extern "C" fn tracelens_abi_version() -> i32 { 65_536 }

#[no_mangle]
pub extern "C" fn tracelens_run_rule(
    _input_ptr: i32,
    _input_len: i32,
    output_ptr: i32,
    output_capacity: i32,
) -> i32 {
    // Parse only host-authorized bytes and write a bounded RuleExtensionOutput.
    // Return a negative value when the snapshot is insufficient.
    let output = br#"{"findings":[]}"#;
    if output_capacity < output.len() as i32 { return -1; }
    unsafe { core::ptr::copy_nonoverlapping(output.as_ptr(), output_ptr as *mut u8, output.len()); }
    output.len() as i32
}
```

Production plugins should use a checked JSON parser suitable for the selected
WASM target. They must preserve evidence references from the host snapshot and
must describe missing data as insufficient evidence. Temporal overlap alone is
not a causal explanation.

## Build and package checks

```text
rustup target add wasm32-unknown-unknown
cargo build --target wasm32-unknown-unknown --release
```

Copy the resulting module to `plugin.wasm`, calculate its SHA-256 digest, and
write the manifest. For signed installation, sign the unsigned manifest bytes
with a key trusted by the installer policy and record `signing_key` and
`signature`; the default desktop policy trusts only the official example key.
Installation performs the same digest, signature-policy, limit, and ABI
checks, so the package must not be modified after the digest is recorded.

The repository includes three official ABI smoke packages under
`examples/plugins/official`, each with a generated `plugin.wasm`, matching
SHA-256 value, and signature from the default official trust anchor. They
intentionally return an empty finding list. They are executable ABI and
packaging references. Real diagnostic claims must come from a host snapshot
adapter that supplies actual TraceLens evidence.

## Debugging

Use the desktop Plugin Manager to start the plugin host, install a package
from an explicit directory, and enable it. New installs remain disabled until
explicitly enabled; disabled state persists across host restarts, while enabled
packages reload enabled. Disabled and failed records stay visible for
manageability. The Execute Plugin
section runs a rule or parser with explicitly entered JSON input and shows the
resulting output or error. Package files are read on the host worker only.
Inspect the status and last error fields after an invocation. A failed plugin
call is isolated to that plugin and does not stop other collectors or plugins.
Fuel, memory, stack, table, input, and output limits are applied by the host.
Rollback selects only the immediate previous persisted version; there is no
automatic download, update, process isolation, wall-clock deadline, or
mid-invocation cancellation, and package-store state is not locked across
processes. The Plugin Manager repository index is passive local metadata only,
disabled by default; it cannot download or execute a package, and any claimed
signature status is displayed as `claimed (unverified)`.
