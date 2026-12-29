# ADR-0010 Sandboxed WebAssembly extensions

- Status Accepted
- Date 2026-12-29
- Decision makers TraceLens maintainers

## Context

P11 needs a small extension surface for independently supplied diagnostic
rules and data parsers. TraceLens is a local Windows observability tool with
access to sensitive event and process metadata. An extension must not inherit
collector permissions or direct access to the core database. The extension
interface should preserve current collectors, storage ownership, and analysis
boundaries.

The evaluation considered Wasmi and Wasmtime at the documented API and
integration level. Wasmi offers an interpreter, fuel accounting, configurable
guest-resource limits, and structural compilation limits. Wasmtime documents
WebAssembly isolation and interruption using fuel and epochs. Both require the
host to control imports and input disclosure. Neither choice alone grants
safe access to arbitrary host APIs.

The installed Wasmi `2.0.6` source was inspected for fuel behavior, Store
resource limits, strict compilation limits, eager translation, and stack-limit
configuration. Its crate declares Rust 1.86 as its minimum supported version,
which fits the workspace requirement. No comparative throughput, startup,
binary-size, or adversarial-security benchmark was performed against Wasmtime.

## Decision

1. Use Wasmi `=2.0.6` in the existing `tracelens-profiles` crate. Production
   features are limited to `std` and `validate`. Keep WAT compilation in test
   dependencies. Runtime selection can be reconsidered if measured workloads
   need a different execution model.
2. Accept core WebAssembly binary modules and versioned JSON manifests only
   through explicitly selected package files. New plugins start disabled.
   Reject every module import. Register no WASI, filesystem, network, command,
   collector, or database host functions.
3. Define ABI 1.0 around one bounded JSON input and one bounded typed JSON
   output. Rule and data-parser capabilities use separate exports. The ABI
   accepts a matching major and a host-supported minor version, and compares
   the module-exported ABI with its manifest before processing input.
4. Create a fresh Store per invocation with fuel, linear memory, table,
   instance, stack, and recursion limits. Bound input, output, manifest,
   module bytes, and registry entry count. Use strict structural compilation
   limits and eager translation.
5. Return validation failures, traps, fuel exhaustion, and invalid output as
   per-plugin errors. Continue evaluating other selected plugins after an
   ordinary guest failure. Execute desktop registration and tests on a
   bounded background worker with a visible queue-full error.
6. Limit the desktop MVP to explicitly supplied JSON tests. Do not silently
   pass diagnostic recordings to a plugin. A parser can interpret supplied
   data but cannot open ETW sessions or take over native decoding. Parser
   records do not automatically become stored core events.
7. Keep plugin packages and enabled state in memory. Document current upgrade
   and lifecycle limits. Do not implement native DLL loading or reorganize
   unrelated project modules around plugins.

The complete manifest schema, export signatures, JSON types, defaults,
versioning policy, WAT example, and error categories are documented in
`docs/architecture/plugin-api.md`.

## Consequences

Extensions can be registered, explicitly enabled or disabled, and invoked
without changing ETW, persistence, or diagnostic event ownership. Their guest
memory is isolated by the WebAssembly runtime, and no host import grants
ambient operating-system permissions. Evidence-reference strings remain
plugin assertions and require host-side resolution before being treated as
verified evidence. A valid package is not proof of a trusted publisher.

The current host does not provide process isolation, a hard wall-clock
deadline, or mid-invocation cancellation. Fuel limits guest instructions.
Compilation is governed by input bytes and structural limits, without an
invocation fuel budget. Guest limits do not cap total native allocation or
process RSS. Ordinary guest failures are isolated at the result boundary.
Runtime defects, host panics, and process-wide allocation failures are outside
that guarantee. Desktop shutdown can wait for an active worker command.

ABI 1.0 reserves transfer memory beginning at offset zero. Plugins generated
with general-purpose language toolchains need a compatible memory layout.
The ABI provides no guest allocator negotiation. The first implementation
does not support package signatures, state migration, automatic updates,
hot replacement, persistent enablement, or direct plugin participation in
automated diagnostic capture.

Wasmtime remains a documented alternative if future measured extension
workloads or interruption needs justify its integration costs. This decision
does not assert that Wasmi is faster, smaller in the released application,
or more secure. An upgrade requires compatibility tests against the pinned
ABI, revalidation of engine limits, and deliberate review of newly enabled
features or host imports.

## Validation

On the current Windows development host, `cargo test -p tracelens-profiles`
passed 20 tests with zero failures and zero ignored tests.
`cargo clippy -p tracelens-profiles --all-targets -- -D warnings` passed.
The crate source was formatted with Rustfmt. Tests cover manifest/module
validation, ABI failures, import denial, disabled state, package-size and
registry limits, bounded JSON, memory growth, fuel exhaustion, output limits,
separate capability execution, and failure isolation.

These are API and runtime integration checks using clearly identified test
modules. They do not establish a formal sandbox proof or substitute for
whole-application validation. Workspace quality gates and actual diagnostic
collection acceptance are recorded separately in `docs/WORKLOG.md`.

## Primary references

- [Wasmi 2.0.6 configuration](https://docs.rs/wasmi/2.0.6/wasmi/struct.Config.html)
- [Wasmi 2.0.6 structural compilation limits](https://docs.rs/wasmi/2.0.6/wasmi/struct.EnforcedLimits.html)
- [Wasmi 2.0.6 Store resource limits](https://docs.rs/wasmi/2.0.6/wasmi/struct.StoreLimitsBuilder.html)
- [Wasmi source at the installed crate commit](https://github.com/wasmi-labs/wasmi/tree/73043945031ca07ab283bcad9d0d45c0c01cb4c7/crates/wasmi)
- [Wasmtime security model](https://docs.wasmtime.dev/security.html)
- [Wasmtime interruption overview](https://docs.wasmtime.dev/examples-interrupting-wasm.html)
