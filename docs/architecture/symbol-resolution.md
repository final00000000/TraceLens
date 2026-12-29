# Local symbol resolution

## Scope and status

`tracelens-platform-windows` provides a local-only DbgHelp-backed
`SymbolResolver`. It accepts an explicit PE image path, runtime base address,
and image size. It maps addresses to an RVA, asks DbgHelp for a function name,
and optionally returns source file and line information when loaded debug
information contains it. Missing symbols and unmapped addresses stay explicit.

The resolver is not connected to the profiler's module load/unload stream.
Live samples therefore retain raw addresses without automatically acquiring
module identity. The desktop displays each sample's symbol status, but has no
symbol-loading controls or end-to-end resolver integration. No claim is made
that Windows or application PDBs were resolved in a real profile. The current
resolver does not cache address-to-symbol results.

## Threading and lifecycle

DbgHelp is treated as non-thread-safe. `SymbolResolver::new()` holds a
process-wide serialization lock for its lifetime. Callers should own it on a
dedicated symbol worker and perform module loading, address resolution,
unloading, and destruction there. Drop calls `SymCleanup`. DbgHelp work does
not belong in ETW callbacks, the UI thread, or the SQLite worker.

Module ranges use checked half-open intervals. An address must satisfy
`base <= address < base + image_size`. Overflow, zero-size ranges, and a
mismatched loaded base are errors. Unload removes the mapping so later
resolution does not rely on stale module data. The resolver does not infer a
module from nearby addresses.

## Local-only search policy

The resolver initializes DbgHelp with an empty search path, then uses the
explicit image's directory as its symbol search path. It does not configure a
symbol server and makes no network request. A future opt-in symbol-server
feature would require explicit user network consent and separate review.

## Result states

- `Resolved` means DbgHelp returned a function symbol. Source file and line
  remain optional.
- `SymbolsMissing` means the address mapped into a loaded PE image but DbgHelp
  returned no function symbol.
- `ModuleUnmapped` means no supplied loaded image range contained the address.

Image-load and DbgHelp initialization failures are returned as errors. No
function name is fabricated from an address. Until module mappings are
connected to real profile samples, collected frames remain unsymbolized.

## Validation

Unit tests cover half-open address ranges, overflow and zero-size rejection,
explicit unmapped status, and missing image failure. They do not test a real
PDB, Windows system symbols, source-line resolution, an unloaded live module,
or integration with the profiler stream. The non-Windows build exposes a
matching unsupported API that returns `Unsupported` rather than pretending to
resolve symbols.

## References

- Microsoft Learn, [SymInitialize](https://learn.microsoft.com/windows/win32/api/dbghelp/nf-dbghelp-syminitialize)
- Microsoft Learn, [SymFromAddr](https://learn.microsoft.com/windows/win32/api/dbghelp/nf-dbghelp-symfromaddr)
- Microsoft Learn, [DbgHelp functions are single-threaded](https://learn.microsoft.com/windows/win32/debug/dbghelp-functions)
