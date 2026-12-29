# NTFS USN Journal design

## Purpose and limits

TraceLens reads the Windows NTFS Update Sequence Number Journal as a source of
historical file-system change records. The journal is not a full file-operation
audit log. A record can report file creation/deletion, rename names, metadata
or data-change reasons, but it does not identify the process actor and does not
guarantee one record for every read or write. Data-change reasons cannot be
used to compute exact I/O counts or file-content diffs.

Real-time FileIo ETW and USN are stored and displayed as different sources.
FileIo reports operation observations with event-header PID/TID and a
session-scoped kernel object key when available. USN reports a volume-scoped
file ID, parent ID, reason mask, USN, timestamp, and name. Neither source is
silently rewritten into the other's semantics.

## Read-only Windows interface

`tracelens-platform-windows` enumerates mounted drive-letter roots and checks
the filesystem. Current API entry points accept a local root such as `C:\`.
The implementation resolves a volume GUID path, opens the volume with read
access, and uses `FSCTL_QUERY_USN_JOURNAL` and `FSCTL_READ_USN_JOURNAL`.
It does not call `FSCTL_CREATE_USN_JOURNAL`, `FSCTL_DELETE_USN_JOURNAL`, or
reset operations. Unsupported/non-NTFS filesystems, absent journals, access
denials, expired cursors, changed journal IDs, I/O errors, and parser failures
are reported with typed error categories.

Each read allocates a bounded output buffer capped at 8 MiB and disables
wait-for-more-records behavior. The returned buffer cursor is parsed before
the result is exposed. V2 and V3 records preserve file and parent ID bytes,
reason bits, USN, FILETIME, and UTF-16 name units. Malformed bounds and
unsupported record versions fail explicitly.

## Durable incremental checkpoint

SQLite stores one checkpoint per stable volume identity. It includes the drive
root, current journal ID, last-read USN, observed oldest and next USN bounds,
continuity status, a gap message, and update time. The initial read starts at
the current retained `FirstUsn`. Follow-up reads start from the persisted
cursor. Rows are deduplicated by `(volume ID, journal ID, USN)`.

One call reads a bounded batch. Its normalized records and advanced cursor are
committed together in one SQLite transaction. If the process stops before the
commit, the older cursor is retried. If a commit succeeds, the unique key
makes any replay idempotent. Storage worker requests provide an async caller
interface, so the desktop can issue one sync step and return to other work.

If the journal ID changes, or the saved cursor precedes the currently retained
`FirstUsn`, continuity is marked as a gap. The next batch starts at the current
retained boundary. This records the earliest currently readable range and
does not claim coverage across unavailable records. A read failure preserves
the last successful cursor and stores the current unavailable/unsupported
diagnostic where a previous checkpoint exists. An initial volume/journal query
failure also updates the matching saved root status when one exists.

## Rename and directory interpretation

Rename-old and rename-new reasons are independent journal records. Storage
keeps both original rows and exposes a derived pair only when the records have
the same volume, journal ID, and file ID, have complementary old/new reason
bits, and no other rename reason for that file ID lies between them in USN
order. Pairing uses journal order and stable identity, never timestamp
proximity. Different parent file IDs are labeled as a move between directory
IDs. This does not resolve either ID to an absolute path.

The pair is a presentation-level relation. Each original USN record remains
available with its own sequence number, parent ID, UTF-16 name, and reason
mask. Unmatched or ambiguous old/new records stay unpaired. Hard links can
produce multiple directory entries for one file ID, and a recorded journal
gap can limit interpretation. A parent-file-ID/name pair can be shown as a
directory relation without asserting a complete path. Path resolution is not
guaranteed, especially after deletion, rename, hard-link changes, or when a
parent directory record is unavailable.

## Validation

Pure parser tests cover V2/V3 layouts, reason flags, malformed buffers, and
unknown versions. Storage tests cover migration, nullable timestamps, stable
pagination, duplicate replay, and transaction rollback. The ignored Windows
integration test queries and reads a real NTFS journal without modifying it.
It must be run separately with access to a real NTFS volume. Its source and
privilege errors count as failures and are not replaced by fixture results.
