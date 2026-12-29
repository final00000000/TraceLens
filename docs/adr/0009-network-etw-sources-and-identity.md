# ADR-0009: Separate network provider evidence and connection identities

- Status: Accepted
- Date: 2026-12-29
- Decision makers: TraceLens maintainers

## Context

P10 needs process-associated TCP/UDP byte observations, TCP lifecycle and
failure evidence, reset/retransmission observations, and interface-level
throughput. The Windows provider manifests registered on the development
Windows 11 host expose different fields. Kernel-Network byte records contain
PID, size, endpoint fields, and a provider connection ID, while some failure
records omit PID and endpoints. TCPIP connection records expose a TCB identity
and socket addresses, and versioned event templates may provide
`ProcessStartKey`. TCPIP reset and retransmit records omit PID, and selected
templates expose `NewState` and `RexmitCount`. Kernel-Network protocol-copy
events 18 and 34 do not establish byte direction. The identifiers belong to
separate provider namespaces.

The local metadata inspection is specific to Windows 11 build `10.0.26200`.
It does not prove the provider can start under the current security token or
that Windows 10 templates are identical.

## Decision

1. Add a provider-independent `tracelens-network` crate for normalized events,
   provider-key connection generations, process attribution states, and
   source-evidence-backed rules.
2. Parse supported events by provider GUID, event ID, version, and named fields.
   Preserve absent data as unknown. Retain `NewState` as a raw provider code
   without translating it into application-level state. Keep protocol-copy
   events out of directional byte totals. Never infer fields from provider
   name or event text.
3. Keep connection identity scoped by trace session, provider GUID, provider
   key, and generation. Do not join Kernel-Network `connid` and TCPIP `Tcb`
   by tuple or timestamp alone.
4. Keep interface counters separate from TCP/UDP provider byte records. Only
   explicitly reported PID-associated ETW bytes can feed process network
   throughput.
5. Persist network event evidence separately from process lifecycle rows,
   with bounded ingestion, batch transactions, indexed historical queries,
   independent network loss counts, and source event references.
6. Do not enable packet-content capture. Any cross-source metric overlap is
   labeled temporal and non-causal.

## Consequences

The UI can show interface throughput separately from process/connection ETW
observations and can preserve unknown ownership when an event lacks a PID or
when process lifecycle evidence is ambiguous. Provider keys may be reused, so
generation is part of connection identity. The same real connection may
appear as separate source-specific records when two providers do not expose a
shared stable key. No process ownership is invented to merge those records.

Normalized evidence rows retain provider identity and supported fields, but
do not preserve the original binary ETW payload. Windows 10, privileged live
collection, and provider-specific field compatibility remain validation
obligations.

## Validation

Record exact `cargo fmt --all --check`, workspace test, Clippy, and explicit
Windows ETW integration-test outcomes in `docs/WORKLOG.md`. Provider metadata
review and parser fixtures do not count as successful real-time collection.
