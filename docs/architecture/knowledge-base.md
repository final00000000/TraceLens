# Local diagnostic knowledge base

## Ownership and provenance

`tracelens-storage` owns durable knowledge metadata through SQLite migration
0008. The desktop Knowledge Base page submits searches, edits, snapshots,
archives, and deletes through `StorageService` background replies. Raw ETW
events, metric samples, sessions, and diagnostic tasks remain owned by their
existing tables. Deleting a history index does not delete the source task or
source evidence.

A saved history row stores its task ID, time interval, scenario, severity,
tags, archive state, root-analysis algorithm version, and a versioned P15
report snapshot. Process filters use `(session_id, process_instance_id, pid)`
and are indexed separately. Search uses bound parameters, validated limits,
and keyset cursors. The UI requests pages of 50 records and supports older
pages without loading the full history.

## Cases and confirmation

A knowledge case stores a user-authored title, problem description, observed
symptoms, diagnostic process, solution, tags, evidence references, and the
P15 candidate causes observed when the case was saved. The candidate origin
remains `RuleFinding` or `AiInference`. The optional `confirmation` field
is populated only when the user enables the explicit confirmation control and
enters a cause. Saving an inferred candidate does not promote it to confirmed
cause.

A case can be archived independently. Removing its linked history clears only
the nullable history relationship. The originating diagnostic task remains
available. Case evidence is bounded and indicates when the indexed citation
list was truncated. The saved history report remains the source for the full
evidence list.

## Historical comparison boundary

Comparison fetches the selected task records asynchronously. It checks exact
analysis intervals, source recording IDs, scenario and rule versions, and
source completeness, including reported losses and query-limit status. If
these checks fail, the UI explains the reasons and withholds anomaly-count
comparison. It never invents metric deltas.

The persisted metric workflow does not currently retain the host build,
complete capture configuration, or declared metric cadence required for
cross-recording performance comparison. The UI therefore discloses this gap.
Even when P15 rule output can be compared, it is a matched-rule observation
count, not a CPU, memory, disk, or network metric delta.

## AI access

The assistant reuses its bounded read-only knowledge query path. It can search
saved histories and cases and cite `history_id` and `case_id` references.
User notes and solutions are excluded from model context by default. Explicitly
including them does not bypass the existing external-provider consent gate.
Historical observations, rule findings, AI inferences, and user-confirmed
causes retain separate provenance labels. Model responses cannot update
confirmed causes or write directly to SQLite.

## UI and resource limits

Search, storage reads, comparison, report rendering, and file writes execute
off the egui update loop. History and case pages use 50-row keyset pages. A
comparison is capped at eight records. Background knowledge requests are
capped at sixteen outstanding UI tasks. The report preview is cached by
history, template, and privacy options, and its rendered excerpt is limited to
12,000 characters. Full export rendering runs in the background.

