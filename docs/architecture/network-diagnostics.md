# Network diagnostics architecture

## Scope and evidence

P10 stores normalized events from the registered Windows network ETW
providers. It does not capture packet payloads. The source event ID and
provider identity, event ID, and version are retained for every stored record.
That ID refers to TraceLens' normalized network-event row. The provider's
original binary payload is not retained.

The implementation was designed against the provider templates registered on
Windows 11 x64 build `10.0.26200` on 2026-12-29. The registered
`Microsoft-Windows-Kernel-Network` provider exposes version-0 TCP IPv4 events
10–18, TCP IPv6 events 26–34, UDP IPv4 events 42/43/49, and UDP IPv6 events
58/59. Its send/receive templates include PID, byte size, endpoint addresses
and ports, and a 32-bit connection key. TCP event 17 and UDP event 49 expose
only protocol and failure code. TCP protocol-copy events 18 and 34 are
retained as `Other` and excluded from directional byte totals. Kernel-Network
event 13 and IPv6 counterpart 29 describe a connection as closed, so they are
normalized as `Closed`. The descriptions only identify two endpoints as
“between” values and do not prove which endpoint is local. Their normalized
tuple therefore remains absent.

The registered `Microsoft-Windows-TCPIP` provider exposes connect completion
1033, connect failure 1034, disconnect completion 1043, timeout events
1045–1048, reset events 1183/1184, and retransmit events 1186/1187. The
connection event templates contain a TCB key and socket addresses. Versions
with process start keys add `ProcessStartKey`; reset and retransmit templates
do not report a PID. When present, the raw `NewState` value is retained as a
provider state code without translating it into an application-level state.
`RexmitCount` is likewise retained without assuming its cumulative or
incremental meaning. Event 1477 contains TCP connection summary counters but
does not report a PID. Event 1045 is a connect-request timeout. Events 1046,
1047, and 1048 are retransmission, keep-alive, and disconnect timeouts. Their
distinct timeout kinds are retained with the source event. Parser behavior is
selected by provider GUID, event ID, version, and available named fields.
Missing fields stay absent. Event 1045 is normalized as a failed connection
attempt and retains `ConnectRequest` as its timeout subtype. Events 1046–1048
use the `Timeout` event kind and participate in the timeout-burst rule.

TCPIP socket addresses are decoded only after validating the sockaddr family
and minimum buffer length. The current endpoint model stores `IpAddr` and port
but has no IPv6 scope-ID field, so the scope ID bytes are not represented in
normalized endpoints. The original binary payload is not persisted.

Provider registration metadata on the development host, Windows 11 x64 build
`10.0.26200`, was checked against the parser's event IDs, versions, and named
fields. This confirms the installed schema mapping on that host. It does not
prove successful live collection or establish Windows 10 schema compatibility.
Windows 10 version-specific and privileged real-session validation remain
separate acceptance checks.

## Collection and normalization

`tracelens-etw` owns the real-time `UserTrace` session and provider callbacks.
`tracelens-parser` decodes only event templates supported by the provider,
event ID, and version. `tracelens-collector` moves normalized observations
through a bounded queue. ETW loss, callback/decode errors, and collector queue
drops are tracked separately from SQLite queue/write losses.

Kernel-Network byte events are the source for PID-associated TCP/UDP transfer
sizes. TCPIP events provide TCP completion, failure, closure, timeout, reset,
and retransmission evidence. Provider connection keys are scoped by provider
GUID and trace session. Kernel-Network `connid` and TCPIP `Tcb` values are
never equated. The local/remote four-tuple is descriptive and is not a stable
primary key because it can be reused.

Interface throughput remains sourced from P6 Windows interface counters. It
is shown separately from ETW-observed TCP/UDP transfer sizes. Interface-level
counters are never assigned to a process. Kernel-Network event sizes can
support process- and connection-scoped byte totals only when the source PID,
timestamp, and provider connection key are present.

## Connection and process identity

A connection instance is identified by trace session, provider GUID, provider
connection key, and a generation number. A later use of the same provider key
creates a new generation. Events without a provider key remain queryable but
do not receive a fabricated connection identity. Different providers remain
separate even when their four-tuples and timestamps appear to match.

Process attribution uses a provider ProcessStartKey only when a comparable
key is available in the stored process instance. Otherwise, a unique
same-session PID and lifecycle interval may resolve ownership. No match remains
unknown and multiple matches remain ambiguous. PID alone is never a stable
process identity. An interface counter or a TCPIP event without PID is never
assigned to a process merely from temporal proximity.

## Persistence and queries

Network event and connection records use dedicated SQLite tables rather than
the process-only `events` table. A versioned migration adds session/time,
provider/time, process/time, and connection-generation indexes. Event batches
are committed transactionally through a bounded storage ingress. Network
collection loss and storage drops are queryable independently from process and
metric counters.

Desktop requests use asynchronous `StorageService` replies and bounded
time-window pages. The Network Lab does not load the full event history.
Connection rows are derived from provider-key generations and retain source
event IDs. Process rankings use provider-reported network bytes, not interface
metrics. Where an anomaly analysis uses a bounded event window, incomplete
window coverage is reported rather than presented as a complete session.

## Analysis and interpretation

The versioned rules detect connection-attempt bursts, per-process bursts for
resolved process instances, repeated connection failures, TCP reset bursts,
timeout bursts, and provider-reported transfer rates. The transfer-rate rule
uses bytes from TCP/UDP transmit and receive observations and divides the
observed byte total by the span from the first to last event timestamp in the
rolling interval, whose maximum width is the configured analysis window. A
zero-width timestamp span cannot establish a rate and produces no finding.
This is an event-derived connection-observation rate, not an interface
counter, and missing or dropped provider events can make it incomplete. Each
result retains the rule, event time range, source event IDs, connection
identities, process attribution, observed bytes per second, threshold, and an
interpretation limit. These patterns do not establish application intent or
causation.

Metric observations from a separately selected P6 run may be attached only as
overlapping temporal evidence. The displayed language explicitly says that
temporal overlap does not establish causation. If sources cannot be queried
with an aligned interval or their evidence IDs are unavailable, no association
is asserted.

## Security and limits

No packet-content provider is enabled. Address, port, and process metadata
remain local. Any future report export must support redaction of address,
port, and process fields. TCP events describe transport-layer observations
and do not establish application behavior.

Provider schemas and privileges vary across Windows versions and policy
configurations. The current local metadata review does not replace real
Windows 10/11 collection tests. See the P10 entry in `docs/WORKLOG.md` for the
actual runtime and quality-gate outcomes.
