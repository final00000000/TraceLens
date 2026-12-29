# ADR-0008: Separate live FileIo observations from USN changes

- Status: Accepted
- Date: 2026-12-29
- Decision makers: TraceLens maintainers

## Context

P9 needs real-time file operation observations and historical NTFS change
records. The sources carry different evidence. Kernel FileIo ETW records can
include PID, TID, operation, and session-scoped file-object keys. USN records
carry volume-scoped file IDs, parent IDs, names, change reasons, and sequence
numbers, while omitting the actor and per-operation read/write audit details.
The system journal may be unavailable, rotated, rebuilt, or inaccessible.

## Decision

Represent both sources with a common typed observation envelope while retaining
the source and observation semantic. Keep ETW kernel-object keys separate from
NTFS volume file IDs. Persist raw USN reason bits and names, and map data-change
reasons only to content-change observations. Do not derive read/write counts
from USN.

Access USN journals through query and read controls only. Never create, delete,
or reset a system journal. Persist a per-volume journal ID and cursor. Commit
each batch and its next cursor atomically, and deduplicate on volume, journal
ID, and USN. Record a data gap when journal identity changes or the saved cursor
is no longer retained, including when a recovery retry fails before a new
checkpoint can commit. Pair rename-old and rename-new records only when their
volume, journal, and file identity match and no other rename reason for the
same file ID intervenes in USN order. Preserve both source rows. A parent-ID
change may be labeled as a move between directory IDs, without claiming an
absolute path.

Resolve a FileIo PID to a process instance only when exactly one lifecycle
interval in the same trace session contains the event timestamp. Keep missing
or multiple matches as unknown or ambiguous. The asynchronous storage worker
owns SQLite, ETW orchestration, bounded file-event ingestion, and journal
sync. Desktop queries remain bounded and asynchronous.

## Consequences

The product can show real-time FileIo observations and historical NTFS changes
without conflating them. USN rankings do not represent exact I/O counts, and
path reconstruction can be incomplete after deletion, rename, or hard-link
changes. Kernel FileIo capture requires appropriate Windows tracing rights and
may be unavailable if a conflicting kernel logger is active. Journal read
permissions and availability vary by volume and system policy.

## Validation

Record exact local format, workspace test, and Clippy results in
`docs/WORKLOG.md`. The Windows-only real FileIo and NTFS Journal integration
tests must be attempted separately with actual Windows interfaces. Synthetic
record parser tests do not count as real-source integration acceptance.
