# AI Assistant guide

## Local-first behavior

Open **AI Assistant** and ask a question about an existing trace or monitor
recording. The built-in local evidence summary is selected by default. It
does not contact a model or upload telemetry. Choose a bounded time range and,
optionally, enter a session ID, monitor-run ID, or PID filter before reading
evidence.

The current intent planner supports system stalls, disk activity, process
exits, startup activity, network activity, memory growth, recent anomalies, and
general time-window summaries. It uses a fixed bilingual keyword classifier.
For a new question form it may select the general summary goal, so check the
query preview and source-coverage states before creating a report.

## Local and external models

For a local model, select **Local OpenAI-compatible model**, set a loopback
endpoint and model name, and test the connection. A local request is sent only
when you select Analyze. Sensitive details stay omitted unless you select the
separate checkbox.

For an external provider, select **External OpenAI-compatible API**, configure
an HTTPS endpoint and model, and save the key in Windows Credential Manager.
Before sending a diagnostic request, review the displayed recipient, time
window, sources, evidence IDs, timestamps, summaries, metric values, and record
count. Sensitive process names, command lines, file paths, and network
addresses are excluded by default. Enabling them clears the prior consent, so
you must confirm again. A connection test requires its own confirmation and
does not send TraceLens telemetry.

No query or model request runs without an explicit click. Cancel ends the
bounded database polling or model request cooperatively. Disabling the
assistant cancels its active jobs and does not disable collection, storage, or
the deterministic Diagnostics page.

## Results and evidence

Reports separate confirmed observations, evidence-based inferences, and
unverified hypotheses. Each model-written summary or inference cites evidence
from the query result. Click a reference to open the related TraceLens page.
The exact observation is retained in an evidence-focus panel. Process-event
references open an exact raw stored event. Metrics open System Monitor, while
file, network, relation, and rule references open their relevant page with the
matching returned evidence visible.

Evidence strength and source coverage describe the available recording, not
certainty about cause. Time overlap alone does not show causation. Process
creation is not an application-ready timestamp, so startup questions cannot
measure internal application startup phases with current data.

Copy a report or export a local JSON report from the result card. Conversation
history is held in memory for up to 20 reports and is cleared when TraceLens
closes. Review any report before sharing it.
