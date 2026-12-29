# Knowledge base and report privacy

## Local data

Knowledge entries, snapshots, cases, and export metadata are stored in local
SQLite. No knowledge record or report is uploaded automatically. The AI
assistant's historical lookup is read-only and follows the P12 provider and
external-request consent controls. User-authored notes, solutions, and
confirmed-cause text are excluded from model context by default. Sensitive
text opt-in does not imply external transmission consent.

## Facts and inference

A rule result is retained as a rule-derived candidate or finding. An AI output
is retained as an AI inference. A cause is classified as user-confirmed only
after the explicit confirmation control is checked and text is entered. The
assistant cannot modify that value. A knowledge case preserves exact evidence
references and source origin labels.

## Export review

The default report preview enables username, path, address, and command-line
redaction. Process detail inclusion and an allow-list of process-instance IDs
can further restrict included process rows. The preview lists detected
redacted and retained categories before export. A warning explains that
free-text detection is best effort and evidence identifiers can themselves
contain sensitive text. Users must review the preview because unlabeled
sensitive values can evade automated detection.

The exact immutable preview snapshot is used by the renderer. Export writes a
new file only and never silently replaces an existing path. Export metadata
contains no destination path or report body. The local-only status describes
the app's export path and does not make an exported file safe to share.

