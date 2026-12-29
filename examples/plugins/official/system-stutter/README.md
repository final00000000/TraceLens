# Official system stutter rule

This package is an ABI and package-layout smoke plugin. It accepts a bounded
host snapshot and emits an empty `findings` result. It deliberately makes no
diagnostic claim until a future host adapter supplies real CPU, memory, disk,
and scheduling evidence. It contains no imports and requests no permissions.

`plugin.wasm` is generated from `plugin.wat` and its SHA-256 is recorded in the
manifest. Rebuild it after changing the WAT and update the digest before
installation.
