# Official network anomaly rule

This package is an ABI and package-layout smoke plugin. It emits no findings
and does not invent TCP events or throughput. A host integration must provide
real, evidence-linked network observations before a production rule can report
an anomaly.

`plugin.wasm` is generated from `plugin.wat` and its SHA-256 is recorded in the
manifest. Rebuild it after changing the WAT and update the digest before
installation.
