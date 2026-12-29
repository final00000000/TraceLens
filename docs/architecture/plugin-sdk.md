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

`manifest.json` contains the plugin ID, display metadata, semantic version,
minimum TraceLens version, Core ABI version, declared capability, requested
permissions, resource limits, and the SHA-256 digest of `plugin.wasm`. The
host rejects unknown fields, path traversal, digest mismatches, imports, and
ABI mismatches. A package is disabled after installation until the user
explicitly enables it.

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
write the manifest. Installation performs the same digest and ABI checks, so
the package must not be modified after the digest is recorded.

The repository includes three official ABI smoke packages under
`examples/plugins/official`, each with a generated `plugin.wasm` and matching
SHA-256 value. They intentionally return an empty finding list. They are
executable ABI and packaging references. Real diagnostic claims must come from
a host snapshot adapter that supplies actual TraceLens evidence.

## Debugging

Use the desktop Plugin Manager to install a package into the user-selected
plugin directory. The package remains disabled until enabled explicitly.
Inspect the status and last error fields after a test invocation. A failed
plugin call is isolated to that plugin and does not stop other collectors or
plugins. Fuel, memory, stack, table, input, and output limits are applied by
the host.
