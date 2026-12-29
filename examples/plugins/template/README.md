# TraceLens Rust plugin template

This is a minimal Core ABI 1.0 rule extension. It has no imports and returns
an empty finding list until its author adds parsing of host-authorized JSON.
It intentionally contains no collection, storage, filesystem, process, or
network code.

Build it with

```text
rustup target add wasm32-unknown-unknown
cargo build --manifest-path examples/plugins/template/Cargo.toml --target wasm32-unknown-unknown --release
```

The resulting `target/wasm32-unknown-unknown/release/tracelens_plugin_template.wasm`
must be copied to a package directory as `plugin.wasm`. Add a validated
manifest and replace its SHA-256 digest before installation.
