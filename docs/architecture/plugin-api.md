# WebAssembly plugin API

## Scope and host boundary

`tracelens-profiles` implements the P11 extension host. It accepts explicit
caller-selected manifest and WebAssembly module files. It does not scan plugin
directories, load native dynamic libraries, enable WASI, or register host
imports. A plugin receives one host-supplied JSON value and returns typed JSON.
It has no direct access to ETW, metrics collectors, storage connections,
filesystem operations, networking, or system commands.

The desktop submits registration, enable/disable, rule-test, and parser-test
commands to a background worker. Both worker channels have capacity one. A
full command queue returns a visible error. Plugin registration and invocation
do not run on the UI thread. The desktop currently supplies
only JSON entered explicitly for a plugin test. Diagnostic recordings are not
automatically disclosed to plugins.

Parser extensions transform host-supplied data. For example, an explicitly
supplied `payload_hex` field is ordinary JSON. A parser does not own an ETW
session, intercept collector callbacks, or replace native provider decoding.
Parser output is not automatically inserted into core event tables.

## Package and manifest

The caller supplies separate paths to a JSON manifest and a binary `.wasm`
module. Production registration does not accept WAT source. The manifest uses
the following structure.

```json
{
  "plugin_id": "example.empty-rule",
  "name": "Empty example rule",
  "description": "Demonstrates ABI 1.0 without emitting findings",
  "version": { "major": 1, "minor": 0, "patch": 0 },
  "abi_version": { "major": 1, "minor": 0 },
  "capabilities": ["rule_extension"]
}
```

`plugin_id` is 1–128 bytes of lowercase ASCII letters, digits, `.`, `_`, or
`-`. The nonblank name is at most 256 bytes. The description is at most 4,096
bytes. Version components are unsigned 16-bit integers. Capabilities are a
nonempty list without duplicates, selected from `rule_extension` and
`data_parser`. Unknown manifest fields are rejected.

The loader checks file size before allocation and limits the subsequent read
to the configured maximum plus one byte, detecting concurrent file growth.
This validates package structure and compatibility. There is no package
signature, trust-store, or publisher-authentication implementation.

## Core module ABI 1.0

Every accepted module exports the following items.

| Export | WebAssembly type | Meaning |
| --- | --- | --- |
| `memory` | One exported 32-bit linear memory | Input and output transfer area |
| `tracelens_abi_version` | `() -> i32` | Encoded ABI version |
| `tracelens_run_rule` | `(i32, i32, i32, i32) -> i32` | Required for `rule_extension` |
| `tracelens_parse_data` | `(i32, i32, i32, i32) -> i32` | Required for `data_parser` |

A module declaring both capabilities exports both entry points. All imported
functions, globals, tables, and memories are rejected, including WASI imports.

The version encoding is `(major << 16) | minor`. ABI 1.0 returns `65536`.
The four entry-point parameters are `input_ptr`, `input_len`, `output_ptr`,
and `output_capacity`, measured in bytes. The host writes UTF-8 JSON at
`input_ptr = 0`, sets `output_ptr = input_len`, and reserves the configured
output capacity immediately after the input. The output pointer has no
alignment guarantee. The host grows memory in WebAssembly pages when needed
within the memory budget.

An entry point writes UTF-8 JSON into the output area and returns its byte
length. A negative return value is an extension-defined rejection code.
A nonnegative length above the output capacity is rejected before output is
read. Output must match the declared capability's JSON type.

The transfer region begins at zero and is owned by the host for the call.
Module authors must keep static data, the guest stack, and heap allocations
out of that region. An ordinary Rust or C linker layout can place data in this
region and requires explicit adaptation. ABI 1.0 has no guest allocator or
buffer-negotiation export. The WAT example below uses no static data and
requires no guest allocator.

## Typed input and output

Input is a host-authorized `serde_json::Value`. The registry validates nesting,
structure, and serialized size before copying it into guest memory. This API
does not grant authority to follow paths, query an event ID, or fetch a URL
mentioned in the JSON.

Rules return `RuleExtensionOutput`.

```json
{
  "findings": [
    {
      "rule_id": "example.cpu-threshold",
      "summary": "The supplied CPU sample exceeds the configured threshold",
      "severity": "warning",
      "evidence_references": ["metric:42"]
    }
  ]
}
```

Severity is `info`, `warning`, `error`, or `critical`. A result has at most
4,096 findings. A finding has a nonblank rule ID of at most 256 bytes, a
nonblank summary of at most 4,096 bytes, and at most 256 evidence-reference
strings. Each reference is nonempty and at most 512 bytes. Unknown output
fields are rejected. The host validates reference format limits but does not
resolve these strings against raw evidence automatically. Plugin-produced
claims remain untrusted until their supplied references are checked against
authorized source records. Temporal overlap cannot establish causation.

Data parsers return `DataParserOutput`.

```json
{
  "records": [
    {
      "record_type": "example.counter",
      "fields": { "counter": 7 },
      "evidence_references": ["event:18"]
    }
  ]
}
```

A parser result has at most 4,096 records. Each record has a nonblank
`record_type` of at most 256 bytes and at most 256 named fields. Each field
name is nonblank and at most 256 bytes. Field values use JSON types. Evidence
references follow the same limits as rule findings and default to an empty
list when omitted. Unknown fields in the typed record wrapper are rejected.

Successful invocations return the plugin ID, checked ABI version, typed
output, and remaining fuel. The rule and parser APIs have separate success
types and batch methods select only enabled plugins with the requested
capability.

## Minimal rule module

This module returns the 15-byte JSON value `{"findings":[]}`. It checks the
output capacity and writes bytes at the pointer supplied by the host. A WAT
compiler is required to produce the binary module used in a package.

```wat
(module
  (memory (export "memory") 1 256)
  (func (export "tracelens_abi_version") (result i32)
    i32.const 65536)
  (func (export "tracelens_run_rule")
    (param $input i32) (param $input_len i32)
    (param $out i32) (param $capacity i32) (result i32)
    local.get $capacity
    i32.const 15
    i32.lt_u
    if
      i32.const -1
      return
    end
    (i32.store8 (local.get $out) (i32.const 123))
    (i32.store8 offset=1 (local.get $out) (i32.const 34))
    (i32.store8 offset=2 (local.get $out) (i32.const 102))
    (i32.store8 offset=3 (local.get $out) (i32.const 105))
    (i32.store8 offset=4 (local.get $out) (i32.const 110))
    (i32.store8 offset=5 (local.get $out) (i32.const 100))
    (i32.store8 offset=6 (local.get $out) (i32.const 105))
    (i32.store8 offset=7 (local.get $out) (i32.const 110))
    (i32.store8 offset=8 (local.get $out) (i32.const 103))
    (i32.store8 offset=9 (local.get $out) (i32.const 115))
    (i32.store8 offset=10 (local.get $out) (i32.const 34))
    (i32.store8 offset=11 (local.get $out) (i32.const 58))
    (i32.store8 offset=12 (local.get $out) (i32.const 91))
    (i32.store8 offset=13 (local.get $out) (i32.const 93))
    (i32.store8 offset=14 (local.get $out) (i32.const 125))
    i32.const 15))
```

The example deliberately emits no diagnostic claims or synthetic monitoring
events. A parser follows the same calling convention, exports
`tracelens_parse_data`, and returns a `records` object.

## Default resource limits

`PluginRuntimeConfig` can override these limits after validation.

| Resource | Default |
| --- | --- |
| Registered modules | 128 |
| Manifest file | 64 KiB |
| Binary module | 8 MiB |
| Serialized input per invocation | 1 MiB |
| Output per invocation | 1 MiB |
| Linear memory per invocation | 16 MiB |
| Tables per invocation | 1 |
| Total elements in the permitted table | 1,024 |
| Instances per invocation | 1 |
| Linear memories per invocation | 1 |
| Fuel per invocation | 5,000,000 |
| Wasmi value-stack maximum | 1 MiB |
| Wasmi recursion maximum | 128 |
| Host input JSON nesting | 64 levels |

All configurable limits must be positive. The manifest limit is at most
1 MiB and the module limit is at most 64 MiB. The sum of the input and output
limits must fit the configured memory budget and the signed 32-bit ABI.
The minimum memory budget is one 64-KiB WebAssembly page. Memory growth failures
trap. Compilation uses Wasmi's strict structural limits, eager translation,
and ignored custom sections. Multi-memory support is disabled.

Fuel meters guest execution, including the module start function and ABI
function. Registration and compilation have no invocation fuel budget.
Byte and structural limits constrain registration input. They do not provide
a wall-clock deadline or cap total native allocation during compilation.
Eager compilation keeps first-use translation work out of invocation fuel.

Guest memory, stack, and table limits do not bound total process RSS. The
registered module count bounds registry entries but is not a byte-accurate
cache limit. Each invocation receives a fresh Store and cannot retain guest
memory between calls.

## P18 package lifecycle and failure handling

1. Construct a registry after validating its configuration.
2. Validate and install a directory package containing `manifest.json` and
   `plugin.wasm`. Installation checks the flat manifest, Core ABI, SHA-256
   digest, declared limits, and the configured Ed25519 trust policy. It copies
   the files into a versioned private store and persists lifecycle state in
   `state.json`. Installation never enables or executes the package.
3. Explicitly enable the plugin. Enabled state is persisted and enabled
   packages are loaded into the in-process registry when the host starts.
4. Invoke one declared capability on an authorized JSON snapshot. At invocation,
   check the module-exported ABI against the manifest and host ABI.
5. Disable the plugin to reject future invocations. Dropping the registry releases
   its modules. Dropping an invocation releases its fresh Store.

Duplicate plugin IDs are rejected without replacing the existing module.
Failed registration does not consume registry capacity. Package installation,
enable/disable, uninstall, failed state, and rollback metadata are persisted.
Upgrade installs a new version beside the previous version and rollback
selects the previous validated version. The current worker reloads the
selected version on restart. There is no hot replacement while a module is
registered, no guest-owned background task, and no guest state migration.

Manifest ABI compatibility requires the same major version as the host and a
minor version no newer than the host. The exported ABI must exactly match the
manifest. Plugin semantic version is metadata and does not override ABI checks.
Any incompatible entry-point or transfer-layout change requires a new major
ABI. Additional negotiated capability semantics require documented versioning
before use.

`PluginError` distinguishes invalid configuration or manifest, incompatible
ABI, registry capacity or duplicate ID, file-read or package-size failures,
malformed modules, denied imports, invalid exports, initial memory limits,
unknown or disabled plugins, missing capability, invalid or oversized JSON,
negative guest rejection, fuel exhaustion, resource failures, and execution
traps. Batch execution returns one result per selected plugin, so an ordinary
trap or invalid result does not suppress later plugins. A Wasmi engine defect,
host panic, or process-wide allocation failure is outside this error-isolation
guarantee.

The registry provides no mid-invocation cancellation and no wall-clock
deadline. The desktop worker processes one command at a time and shutdown
waits for its active command to return. Native-process isolation and hard
termination are not implemented. Fuel is an instruction budget, not a
wall-clock guarantee. Callers must account for this limitation when setting
budgets or accepting untrusted packages.

## Package manifest and trust policy

The P18 package manifest flattens the Core ABI metadata and adds `author`,
`minimum_tracelens_version`, `permissions`, `resource_limits`, and
`wasm_sha256`. `signing_key` and `signature` are optional in the schema, but
the desktop installer requires a valid Ed25519 signature by default. A caller
may explicitly choose a development policy that accepts unsigned packages.
Declared permissions are descriptive until a future host capability is added.
They never grant access by themselves. The current host continues to expose no
imports, WASI, ETW handles, SQLite connections, commands, files, or network.

The package store is local and versioned. Discovery and repository metadata are
passive. The desktop repository index is disabled by default and has no
automatic download, update, or execution path.

## Validation and references

Targeted Windows-host validation executed 20 tests with no failures or ignored
tests, followed by warning-free Clippy for all targets in this crate. Coverage
includes successful rule/parser execution, manifest and ABI rejection,
disabled plugins, all host import kinds, bounded input and nesting, malformed
and oversized modules, registry capacity, preserved state after failed loads,
initial memory and growth limits, fuel exhaustion, output bounds, and
per-plugin failure isolation. Workspace quality gates and the desktop worker
tests are reported separately in `docs/WORKLOG.md`.

Wasmi is pinned to `2.0.6` with production features `std` and `validate`.
The test-only WAT dependency is not enabled for production registration.
The installed crate declares Rust 1.86 as its minimum supported Rust version.
Its registry metadata identifies upstream source commit
`73043945031ca07ab283bcad9d0d45c0c01cb4c7`.

- [Wasmi 2.0.6 Config API](https://docs.rs/wasmi/2.0.6/wasmi/struct.Config.html)
- [Wasmi 2.0.6 Store API](https://docs.rs/wasmi/2.0.6/wasmi/struct.Store.html)
- [Wasmi 2.0.6 StoreLimitsBuilder API](https://docs.rs/wasmi/2.0.6/wasmi/struct.StoreLimitsBuilder.html)
- [Wasmi 2.0.6 EnforcedLimits API](https://docs.rs/wasmi/2.0.6/wasmi/struct.EnforcedLimits.html)
- [Pinned upstream Wasmi source](https://github.com/wasmi-labs/wasmi/tree/73043945031ca07ab283bcad9d0d45c0c01cb4c7/crates/wasmi)
