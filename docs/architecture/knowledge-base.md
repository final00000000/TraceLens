# Local diagnostic knowledge base

## Ownership and provenance

`tracelens-storage` owns durable knowledge metadata through SQLite migration
0008. The desktop Knowledge Base page submits searches, edits, snapshots,
archives, and deletes through `StorageService` background replies. Raw ETW
events, metric samples, sessions, and diagnostic tasks remain owned by their
existing tables. Knowledge deletion never deletes the source diagnostic task or
source evidence. If a history entry is still referenced by a knowledge case or
a recorded export, the delete request archives the entry instead of removing
it, so the link and the full P15 report snapshot remain consistent; only an
unreferenced history row is deleted. Archived entries are hidden by default and
remain queryable when archived records are included.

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

A case can be archived independently. Its `history_id` is nullable, but a
history entry linked by a case is archived rather than deleted as above, so the
relationship and snapshot are preserved while links exist; the originating
diagnostic task remains available either way. Case evidence and candidates are
bounded, and the two truncation flags are separate. `evidence_truncated`
indicates that the indexed top-level citation list (capped at 256 references)
or a candidate's citation list (capped at 32 references) lost entries.
`candidates_truncated` indicates that rule-derived candidates (capped at 32) or
AI inferences (capped at 32; 64 candidates combined) lost entries. Storage keeps
the two flags independent so candidate-count loss is not conflated with
evidence-citation loss; the saved history report remains the source for the
full evidence list. The current case view shows the evidence-truncation warning,
and candidate truncation is persisted separately for callers to surface. Candidate origin stays `RuleFinding` or
`AiInference`, and model or rule candidates never become user-confirmed causes
without explicit confirmation. The storage API can append AI-inference
candidates without changing existing rule candidates, truncation flags, or the
confirmed cause; the current desktop case form saves rule-derived candidates
and explicit confirmation rather than automatically persisting model output as
case candidates.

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
off the egui update loop. History and case pages use 50-row keyset pages with a
look-ahead row to detect more results. Scenario, severity, and process filters
apply to diagnostic history; case search uses keyword, tag, time, and archive
filters. A comparison is capped at eight records. Background knowledge requests
are capped at sixteen outstanding UI tasks. The report preview is cached by
history, template, and privacy options, and its rendered excerpt is limited to
12,000 characters. Full export rendering and file writes run in the background;
export history stores metadata only after a successful write. Linked-history
delete requests may therefore archive rather than remove the entry; UI wording
should be interpreted against that reference-aware storage behavior.

