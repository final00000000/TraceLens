# WebAssembly plugin API

## Scope and host boundary

`tracelens-profiles` implements the P11 Core ABI 1.0 extension host and the P18
signed package manager. A plugin is a WebAssembly core module with no imports
and no WASI. The host accepts caller-selected manifest and module files or
packages installed from a validated directory; it does not load native dynamic
libraries, enable WASI, or register host imports. A plugin receives one
host-supplied JSON value and returns typed JSON. It has no direct access to
ETW, metrics collectors, storage connections, filesystem operations,
networking, or system commands.

The desktop owns one plugin host worker (P18 Plugin Manager) with capacity-one
command and reply channels; a full command queue returns a visible error.
Package installation (including registry loading), enable/disable,
uninstall/rollback, rule tests, and parser tests run on that worker, never on
the UI thread. The legacy P11 plugin
controls were removed from the Diagnostics page and are not a second package
owner. The desktop supplies only JSON entered explicitly for an invocation;
diagnostic recordings are not automatically disclosed to plugins. Disabled and
failed package records remain listed in Plugin Manager, but only enabled
packages can run.

Parser extensions transform host-supplied data. For example, an explicitly
supplied `payload_hex` field is ordinary JSON. A parser does not own an ETW
session, intercept collector callbacks, or replace native provider decoding.
Parser output is not automatically inserted into core event tables.

## Package and manifest

Two manifest shapes exist. Direct in-memory registry registration and legacy
explicit file registration accept the flat Core `PluginManifest` below plus a
binary `.wasm` module. P18 packages use `PluginPackageManifest`, which flattens
the same Core fields and adds package metadata, limits, digest, and optional
signature fields. Production package installation accepts only a directory
containing `manifest.json` and `plugin.wasm`; it does not accept WAT source.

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
`-`. It is also validated as a safe single Windows-compatible path component:
dot aliases, path separators, trailing dots, reserved device names, and the
`state.json` name are rejected. The nonblank name is at most 256 bytes. The
description is at most 4,096 bytes. Version components are unsigned 16-bit
integers. Capabilities are a nonempty list without duplicates, selected from
`rule_extension` and `data_parser`. Unknown manifest fields are rejected.

P18 package manifests add:

- `author` (nonblank, at most 256 bytes);
- `minimum_tracelens_version` (also accepts the legacy key
  `min_tracelens_version`; must parse as `major.minor.patch` and must not be
  newer than the host package version);
- `permissions` (at most 32 distinct declarations from `read_events`,
  `read_metrics`, `read_processes`, `read_files`, and `read_network`;
  descriptive only);
- `resource_limits` (`max_memory_bytes`, `fuel_per_invocation`,
  `max_input_bytes`, `max_output_bytes`; all nonzero; effective limits are the
  smaller of declared values and host runtime configuration);
- `wasm_sha256` (lower-case 64-character SHA-256 digest of `plugin.wasm`);
- optional `signing_key` and `signature` (lower-case hexadecimal Ed25519
  public key and signature; both must be present together).

Package validation checks the manifest, host minimum version, declared limits,
module digest, signature policy, Core ABI, exports, imports, initial memory,
and size bounds before writing the exact validated bytes into a private
versioned store. It never implicitly enables or executes a package. P18
implements signature, trust-policy, and package-persistence behavior with the
limits documented below.

The direct file loader checks file size before allocation and limits the
subsequent read to the configured maximum plus one byte, detecting concurrent
file growth. Package directory reads use bounded reads for `manifest.json` and
`plugin.wasm`.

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
1 MiB and the module limit is at most 64 MiB. Package installation reads a
package manifest up to 256 KiB and a module up to 64 MiB for validation, then
registers the package through the runtime, where the default module limit of
8 MiB and all other runtime limits still apply. Package-declared
`resource_limits` can only lower the effective invocation limits, never raise
them, and declared memory is rounded down to whole Wasm pages. The sum of the input and output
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

1. Open the package manager with a store root and an explicit
   `PluginInstallPolicy`, and construct a registry after validating its
   configuration. The package manager serializes its own operations with a
   process-local lock only; there is no cross-process lock on the store.
2. Validate and install a package directory containing `manifest.json` and
   `plugin.wasm`. Installation checks the flat package manifest fields, host
   minimum version, declared permissions and limits, SHA-256 digest, Ed25519
   signature policy, Core ABI, module import/export shape, and initial memory.
   It copies the exact validated bytes into a private versioned store
   (`root/<plugin_id>/<version>/`) and persists lifecycle state atomically to
   `root/state.json` (temporary file, sync, rename). Installation never enables
   or executes the package.
3. New package installs are disabled until explicitly enabled. At host start,
   persisted packages are re-validated for digest, signature, policy, and ABI
   before registration. Disabled packages remain visible and manageable across
   restarts and are registered disabled so they can be enabled later without
   reinstall; a package that fails verification is marked `Failed` with its
   error and does not prevent later packages from loading.
4. Explicit enablement updates persisted state and the registry together; if
   applying registry state fails, the persisted change is reverted. Disabling
   persists and rejects future invocations without uninstalling the package.
5. Invoke one declared capability on an authorized JSON snapshot. At invocation
   the module-exported ABI is checked against the manifest and host ABI.
6. Upgrade installs a new version beside the previous version and records the
   previous version for rollback. Rollback selects only the immediate previous
   validated version, re-verifies it, persists state, reloads it into the
   registry, and removes the superseded version directory after the state
   commit. An enabled package remains enabled across rollback; a disabled or
   failed package becomes disabled. Installing the already-active version or a
   version kept for rollback is rejected. A plain package install leaves the
   new version disabled; the desktop install-and-register path preserves the
   previous enabled state on upgrade.
7. Uninstall removes the package record and private files. Files are moved to a
   private trash directory first and restored if state persistence fails;
   symlink removal is refused.

Duplicate plugin IDs are rejected without replacing the existing module.
Failed registration does not consume registry capacity, although successfully
registered disabled packages do count toward the registry limit and are
compiled at host start. Package installation, enable/disable, uninstall, failed
state, and rollback metadata persist in `state.json`. There is no hot
replacement while a module is executing, no guest-owned background task, and no
guest state migration. A plugin ID registered directly outside the package
store cannot be upgraded through the package manager until the plugin host is
restarted.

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
traps. `PluginPackageError` additionally distinguishes invalid package
manifests, digest mismatches, invalid/untrusted signatures, unsafe IDs or
paths, invalid persisted state, and store I/O failures. Batch execution returns
one result per selected plugin, so an ordinary trap or invalid result does not
suppress later plugins. A Wasmi engine defect, host panic, or process-wide
allocation failure is outside this error-isolation guarantee.

The registry provides no mid-invocation cancellation and no wall-clock
deadline. The desktop worker processes one command at a time and shutdown waits
for its active command to return. Native-process isolation and hard termination
are not implemented. Fuel is an instruction budget, not a wall-clock guarantee.
Package state files are atomically replaced per operation, but concurrent
processes or external writers are not coordinated; callers must account for
these limitations when setting budgets or accepting untrusted packages.

## Package manifest and trust policy

The P18 package manifest flattens the Core ABI metadata and adds `author`,
`minimum_tracelens_version`, `permissions`, `resource_limits`, and
`wasm_sha256`. `signing_key` and `signature` are optional in the schema, but
the desktop installer uses `PluginInstallPolicy::default()`: Ed25519 signature
verification is required and the trusted key allow-list contains only
`OFFICIAL_SIGNING_KEY`, the public key for the official example packages under
`examples/plugins/official`. A signed package using a key outside the
allow-list is rejected as untrusted even when its signature is cryptographically
valid. An explicit development policy may set `require_signature = false`
(typically with an empty allow-list) to accept unsigned packages for local
development; that policy is never selected implicitly.

The signature covers the unsigned manifest bytes produced by
`PluginPackageManifest::signing_payload()` (the `signature` field is removed),
which in turn pins `wasm_sha256`; the installer verifies the module digest
separately. Changing the module requires updating the digest and re-signing the
manifest. No private signing key is stored in this repository. Private
deployments can supply their own trusted key set, while unsigned packages
require an explicit development policy.

Declared permissions are descriptive until a future host capability is added.
They never grant access by themselves. The current host continues to expose no
imports, WASI, ETW handles, SQLite connections, commands, files, or network.

The package store is local and versioned. Discovery is passive and validates
stored package directories with the same digest, signature, policy, and ABI
checks on read. The desktop repository index is local metadata only, disabled
by default, and has no automatic download, update, or execution path.
Repository entries cannot establish cryptographic trust: any signature status
claimed by metadata is displayed as `claimed (unverified)` and is never treated
as verified or trusted. Remote index refresh and package download are not
implemented. Disabling the repository hides its search results but does not
affect installed packages.

## Validation and references

Crate tests cover successful rule/parser execution, manifest and ABI
rejection, disabled plugins, host import kinds, bounded input and nesting,
malformed and oversized modules, registry capacity, preserved state after
failed loads, initial memory and growth limits, fuel exhaustion, output bounds,
per-plugin failure isolation, package digest and Ed25519 trust-policy checks,
safe plugin IDs and store paths, persisted install/disable/enable state across
manager restarts, upgrade and rollback, tampered stored packages, uninstall
failure restoration, and the official smoke packages (which intentionally
return empty findings rather than fabricated evidence). For current workspace
quality-gate results and desktop plugin-worker tests, see `docs/WORKLOG.md`;
this document does not repeat an earlier test count.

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
