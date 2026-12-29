# Diagnostic report formats

## Report document

`tracelens-export` owns the versioned `ReportDocument` and renderer. Each document
contains a selected template, generation time, diagnostic interval,
environment disclosure, data-source coverage, findings, uncertainties, and
evidence references. Evidence IDs retain their source namespace. The P17
desktop adapter maps saved P15 rule findings to factual statements about what
the rule recorded and maps candidate causes to inferences. It does not render
candidate causes as confirmed facts.

The available templates are system overview, system stutter, CPU performance,
memory analysis, disk diagnosis, network diagnosis, file activity, and custom.
The available encodings are JSON, Markdown, HTML, and PDF. Category-focused
templates include only matching P15 case types. The schema does not supply all
fields every template name might suggest, so unavailable details are listed as
uncertainty rather than inferred.

## Privacy preview and write behavior

`ReportPreview` creates one immutable sanitized snapshot. The export UI
presents an inventory of detected redacted and retained categories and a
12,000-character Markdown excerpt. The exact same snapshot is rendered to the
chosen format, preventing a preview/export mismatch. Process inclusion and
allowed process-instance IDs are separate controls.

Exports use create-new semantics and do not overwrite an existing path. Export
rendering, filesystem writes, and SQLite export-history writes run on a
background worker. SQLite stores the report template, format, whether any
field was redacted, time, and optional history ID. It does not store report
content or the destination path.

PDF rendering needs a supported local font. The renderer does not retrieve
fonts or contact a network. If an appropriate font is unavailable, the export
returns an actionable error. Visual output was checked with the available
Windows CJK font, while PDF text extraction showed replacement characters for
some glyphs in that font.

