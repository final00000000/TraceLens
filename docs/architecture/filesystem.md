# File system activity architecture

## Scope and evidence boundaries

P9 adds two distinct local Windows evidence sources. Live kernel FileIo ETW
reports operation observations such as create, read, write, rename, and delete.
These records do not necessarily establish operation success or a file's final
content. NTFS USN Journal records are historical change notifications keyed by
volume file IDs. They report change reasons and names, not a complete operation
audit stream. In particular, USN records do not establish read counts, exact
write counts, process ownership, or file-content differences.

The normalized `FileActivityEvent` keeps its source, semantic, outcome,
timestamp availability, process/thread IDs, identity namespace, path, size,
and optional raw USN change fields. ETW `KernelFileObject` keys are scoped to a
single ETW session and never equated with NTFS volume file IDs. USN data-change
reason bits map to content-change observations, never to `Read` or `Written`.
When one USN record carries multiple recognized reason categories, its summary
operation is `MultipleChangeReasons` and the exact mask remains available.

## Live ETW flow

`FileActivityCollector` owns a bounded callback queue and a real
`Microsoft-Windows-Kernel-File` system-provider session. The callback parses
only supported FileIo records, attaches the event-header PID and TID, and uses
nonblocking queue submission. ETW lost buffers/events, callback decode errors,
panics, and queue drops remain observable. Storage drains this queue from its
worker and batches normalized observations in SQLite. UI code only submits
bounded queries and polls replies.

Process ownership is resolved from the stored process lifecycle intervals for
the same recording and PID/time. A unique containing interval is resolved to a
process instance. Multiple matches are marked ambiguous. Missing intervals or
timestamps remain unknown. PID alone never establishes ownership across PID
reuse.

## USN Journal flow and continuity

`tracelens-platform-windows` enumerates local drive-letter volumes, checks the
filesystem, queries journal identity/bounds, and reads one bounded batch using
`FSCTL_READ_USN_JOURNAL`. It never invokes journal creation, deletion, or
reset. V2 and V3 records preserve raw file and parent file IDs, raw reason bits,
USN, FILETIME, and UTF-16 name units.

The storage worker persists a per-volume journal ID and cursor. A USN batch's
records and next cursor are committed in one transaction. The unique
`(volume_id, journal_id, usn)` key makes replay after a crash idempotent. On a
journal ID change or an expired cursor, storage records a continuity gap and
starts a new readable interval at the current `FirstUsn`; it does not claim
continuity across that boundary. If recovery's refresh or retry fails, the
known gap is persisted alongside the last confirmed cursor. The UI shows the
gap and distinguishes historical USN changes from real-time ETW activity. A
failed journal query updates an existing checkpoint for the same volume root
to an explicit unavailable or unsupported status.

USN is not a full audit log. Its records can be coalesced, can age out of the
journal, and do not guarantee that each read or write is represented. A missing
journal, unsupported filesystem, permissions failure, parse error, or expired
cursor remains an explicit status with diagnostic context.

## SQLite and UI bounds

Migration 0004 stores file observations separately from process lifecycle rows.
Indexes cover session/time, file identity/time, path/time, PID/time, and
source/time. USN deduplication is enforced by a partial unique index. Journal
state is keyed by stable volume GUID path and includes journal ID, last USN,
observed bounds, continuity status, and the most recent gap explanation.

Historical queries use time filters and keyset pagination with a configured
maximum page size. File rankings count recorded observations and distinct
observed PIDs. They do not infer successful I/O or content changes. Full path
resolution is not guaranteed when only a parent file ID and a name survive,
including after deletion or rename. Hard links can yield multiple names for
one file ID. The storage query pairs a rename-old and rename-new record only
when they share volume, journal, and file identity and no other rename record
for that identity intervenes in USN order. A changed parent ID is labeled as a
move between directory IDs. The pairing retains both original evidence rows
and does not reconstruct absolute paths. Directory ID lookup and a full
directory tree are not implemented.

The File System page consumes asynchronous storage-service replies and
virtualizes rows. It can filter by time, path text, PID, source, and stable file
identity when available. It displays unknown process ownership and unresolved
path information without guessing. The page does not start duplicate
collectors during navigation.

## Validation boundary

Parser and storage tests use constructed byte buffers and explicitly named
fixtures for deterministic edge cases. Windows integration tests are separate
and ignored by the workspace suite because they need real kernel ETW tracing
rights or real NTFS volume access. A passing compile or parser test does not
establish that a privileged provider can start on a target Windows host.
