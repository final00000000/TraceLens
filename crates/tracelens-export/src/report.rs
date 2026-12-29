//! The report renderer only receives the accepted, local preview snapshot.

mod pdf;
mod redaction;

use std::{
    ffi::{OsStr, OsString},
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{ErrorKind, Write as _},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::SystemTime,
};

use serde::Serialize;

pub use redaction::{RedactionOptions, ReportPrivacy};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportTemplate {
    #[default]
    SystemOverview,
    Stutter,
    Cpu,
    Memory,
    Disk,
    Network,
    FileActivity,
    Custom,
}

impl ReportTemplate {
    pub const ALL: [Self; 8] = [
        Self::SystemOverview,
        Self::Stutter,
        Self::Cpu,
        Self::Memory,
        Self::Disk,
        Self::Network,
        Self::FileActivity,
        Self::Custom,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::SystemOverview => "System overview",
            Self::Stutter => "System stutter diagnosis",
            Self::Cpu => "CPU performance",
            Self::Memory => "Memory analysis",
            Self::Disk => "Disk diagnosis",
            Self::Network => "Network diagnosis",
            Self::FileActivity => "File activity",
            Self::Custom => "Custom report",
        }
    }

    const fn focus(self) -> &'static str {
        match self {
            Self::SystemOverview => "System findings across available sources",
            Self::Stutter => "Stutter window, symptoms, and candidate explanations",
            Self::Cpu => "CPU usage, sampled activity, and scheduling findings",
            Self::Memory => "Memory usage, trends, and recorded peaks",
            Self::Disk => "Disk throughput, latency, and I/O findings",
            Self::Network => "Network throughput, connection activity, and transport findings",
            Self::FileActivity => "File activity and provenance findings",
            Self::Custom => "Analysis results",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ReportFormat {
    #[default]
    Json,
    Markdown,
    Html,
    Pdf,
}

impl ReportFormat {
    pub const ALL: [Self; 4] = [Self::Json, Self::Markdown, Self::Html, Self::Pdf];

    /// Stable lowercase identifier used by storage and export metadata.
    pub const fn key(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Markdown => "markdown",
            Self::Html => "html",
            Self::Pdf => "pdf",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Json => "JSON",
            Self::Markdown => "Markdown",
            Self::Html => "HTML",
            Self::Pdf => "PDF",
        }
    }

    pub const fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Markdown => "md",
            Self::Html => "html",
            Self::Pdf => "pdf",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportConfidence {
    Fact,
    Inference,
    Hypothesis,
}

impl ReportConfidence {
    const fn label(self) -> &'static str {
        match self {
            Self::Fact => "Confirmed fact",
            Self::Inference => "Evidence-based inference",
            Self::Hypothesis => "Unverified hypothesis",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ReportEvidence {
    pub source: String,
    pub reference_id: String,
    pub summary: String,
    pub timestamp: Option<SystemTime>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ReportProcess {
    pub instance_id: String,
    pub name: String,
    pub command_line: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ReportFinding {
    pub text: String,
    pub confidence: ReportConfidence,
    pub process: Option<ReportProcess>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ReportDocument {
    schema_version: u32,
    template: ReportTemplate,
    generated_at: SystemTime,
    range_start: SystemTime,
    range_end: SystemTime,
    pub title: String,
    pub environment: Vec<String>,
    pub data_sources: Vec<String>,
    pub findings: Vec<ReportFinding>,
    pub uncertainties: Vec<String>,
    pub evidence: Vec<ReportEvidence>,
}

impl ReportDocument {
    pub fn new(
        template: ReportTemplate,
        generated_at: SystemTime,
        range_start: SystemTime,
        range_end: SystemTime,
    ) -> Result<Self, ReportError> {
        if range_start > range_end {
            return Err(ReportError::InvalidTimeRange);
        }
        Ok(Self {
            schema_version: 1,
            template,
            generated_at,
            range_start,
            range_end,
            title: template.label().to_owned(),
            environment: Vec::new(),
            data_sources: Vec::new(),
            findings: Vec::new(),
            uncertainties: Vec::new(),
            evidence: Vec::new(),
        })
    }
}

/// Sanitized report content and a privacy inventory captured together.
#[derive(Clone, Debug)]
pub struct ReportPreview {
    document: ReportDocument,
    privacy: ReportPrivacy,
}

impl ReportPreview {
    pub fn new(document: &ReportDocument, options: &RedactionOptions) -> Self {
        let (document, privacy) = redaction::sanitize(document, options);
        Self { document, privacy }
    }

    pub fn privacy(&self) -> &ReportPrivacy {
        &self.privacy
    }

    pub fn plain_text(&self) -> String {
        let mut output = String::new();
        for (heading, rows) in self.sections() {
            let _ = writeln!(output, "{heading}\n{}\n", rows.join("\n"));
        }
        output
    }

    pub fn markdown(&self) -> String {
        let mut output = String::new();
        for (index, (heading, rows)) in self.sections().into_iter().enumerate() {
            let prefix = if index == 0 { "#" } else { "##" };
            let _ = writeln!(output, "{prefix} {}\n", md_escape(&heading));
            for row in rows {
                let _ = writeln!(output, "- {}", md_escape(&row));
            }
            output.push('\n');
        }
        output
    }

    pub fn render(&self, format: ReportFormat) -> Result<Vec<u8>, ReportError> {
        match format {
            ReportFormat::Json => {
                serde_json::to_vec_pretty(&self.document).map_err(ReportError::Json)
            }
            ReportFormat::Markdown => Ok(self.markdown().into_bytes()),
            ReportFormat::Html => Ok(self.html().into_bytes()),
            ReportFormat::Pdf => pdf::render(&self.sections()),
        }
    }

    /// Write a new report file without overwriting an existing path.
    ///
    /// The report bytes are fully written and synced to a unique sibling file
    /// before being published atomically with create-new semantics. On write,
    /// sync, or publication failure the temporary file is removed so retries
    /// are not blocked by a partial destination file.
    pub fn write(&self, path: impl AsRef<Path>, format: ReportFormat) -> Result<(), ReportError> {
        let path = path.as_ref();
        let bytes = self.render(format)?;
        write_new_file(path, &bytes)
    }

    fn sections(&self) -> Vec<(String, Vec<String>)> {
        let doc = &self.document;
        let evidence = doc
            .evidence
            .iter()
            .map(|item| {
                let time = item
                    .timestamp
                    .map_or_else(|| "time unavailable".to_owned(), time_text);
                format!(
                    "{} / {} ({time}) — {}",
                    item.source, item.reference_id, item.summary
                )
            })
            .collect();
        let findings = doc
            .findings
            .iter()
            .map(|finding| {
                let mut result = format!("{}: {}", finding.confidence.label(), finding.text);
                if let Some(process) = &finding.process {
                    let _ = write!(
                        result,
                        " — Process: {} [{}]",
                        process.name, process.instance_id
                    );
                    if let Some(command) = &process.command_line {
                        let _ = write!(result, " — Command line: {command}");
                    }
                }
                result
            })
            .collect();
        let uncertainties = if doc.uncertainties.is_empty() {
            vec![
                "No explicit limitations supplied. This does not establish data completeness."
                    .to_owned(),
            ]
        } else {
            doc.uncertainties.clone()
        };
        vec![
            (
                doc.title.clone(),
                vec![
                    format!("Template: {}", doc.template.label()),
                    format!("Generated: {}", time_text(doc.generated_at)),
                ],
            ),
            (
                "Diagnostic scope".to_owned(),
                vec![format!(
                    "{} to {}",
                    time_text(doc.range_start),
                    time_text(doc.range_end)
                )],
            ),
            (
                "Collection environment".to_owned(),
                or_missing(doc.environment.clone()),
            ),
            (
                "Data source status".to_owned(),
                or_missing(doc.data_sources.clone()),
            ),
            (doc.template.focus().to_owned(), or_missing(findings)),
            ("Evidence references".to_owned(), or_missing(evidence)),
            ("Uncertainty and limitations".to_owned(), uncertainties),
        ]
    }

    fn html(&self) -> String {
        let title = html_escape(&self.document.title);
        let mut output = format!(
            r#"<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{title}</title><style>body{{font:16px/1.55 system-ui,sans-serif;max-width:54rem;margin:2rem auto;padding:0 1rem;color:#172739}}h1,h2{{line-height:1.2}}section{{border-top:1px solid #d6e2eb;margin-top:1.5rem}}li{{white-space:pre-wrap;overflow-wrap:anywhere}}h1{{overflow-wrap:anywhere}}@media print{{body{{max-width:none;margin:0;color:#000}}h2{{break-after:avoid}}}}</style><body><main>
"#
        );
        for (index, (heading, rows)) in self.sections().into_iter().enumerate() {
            let heading = html_escape(&heading);
            if index == 0 {
                let _ = writeln!(output, "<header><h1>{heading}</h1>");
            } else {
                let _ = writeln!(output, "<section><h2>{heading}</h2>");
            }
            output.push_str("<ul>\n");
            for row in rows {
                let _ = writeln!(output, "<li>{}</li>", html_escape(&row));
            }
            output.push_str(if index == 0 {
                "</ul></header>\n"
            } else {
                "</ul></section>\n"
            });
        }
        output.push_str("</main></body></html>\n");
        output
    }
}

static TEMP_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), ReportError> {
    let io = |source| ReportError::Io {
        path: path.to_path_buf(),
        source,
    };
    let file_name = path.file_name().ok_or_else(|| {
        io(std::io::Error::new(
            ErrorKind::InvalidInput,
            "report path must name a file",
        ))
    })?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let (mut file, temp_path) = create_temp_file(parent, file_name).map_err(io)?;
    let mut guard = RemoveOnDrop::new(temp_path.clone());
    if let Err(source) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        return Err(io(source));
    }
    drop(file);
    match fs::hard_link(&temp_path, path) {
        Ok(()) => {
            if fs::remove_file(&temp_path).is_ok() {
                guard.disarm();
            }
            Ok(())
        }
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Err(io(error)),
        Err(_) => {
            drop(guard);
            write_new_file_direct(path, bytes)
        }
    }
}

fn create_temp_file(
    parent: Option<&Path>,
    file_name: &OsStr,
) -> std::io::Result<(fs::File, PathBuf)> {
    for _ in 0..16 {
        let sequence = TEMP_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let mut name = OsString::from(".");
        name.push(file_name);
        name.push(format!(".tracelens-{}-{sequence}.tmp", std::process::id()));
        let candidate =
            parent.map_or_else(|| PathBuf::from(name.clone()), |parent| parent.join(&name));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((file, candidate)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::new(
        ErrorKind::AlreadyExists,
        "could not allocate a temporary report file",
    ))
}

fn write_new_file_direct(path: &Path, bytes: &[u8]) -> Result<(), ReportError> {
    let io = |source| ReportError::Io {
        path: path.to_path_buf(),
        source,
    };
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(io)?;
    let mut guard = RemoveOnDrop::new(path.to_path_buf());
    let result = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    result.map_err(io)?;
    guard.disarm();
    Ok(())
}

struct RemoveOnDrop {
    path: Option<PathBuf>,
}

impl RemoveOnDrop {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

fn or_missing(rows: Vec<String>) -> Vec<String> {
    if rows.is_empty() {
        vec!["No recorded data supplied.".to_owned()]
    } else {
        rows
    }
}

fn html_escape(text: &str) -> String {
    text.chars().fold(String::new(), |mut output, c| {
        match c {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\'' => output.push_str("&#39;"),
            _ => output.push(c),
        }
        output
    })
}

fn md_escape(text: &str) -> String {
    text.chars().fold(String::new(), |mut output, c| {
        match c {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '\\' | '*' | '_' | '[' | ']' | '#' => {
                output.push('\\');
                output.push(c);
            }
            c if c == char::from(96) => {
                output.push('\\');
                output.push(c);
            }
            c if c.is_control() => output.push(' '),
            _ => output.push(c),
        }
        output
    })
}

fn time_text(time: SystemTime) -> String {
    let millis = match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(duration) => duration.as_millis().min(i128::MAX as u128) as i128,
        Err(error) => -(error.duration().as_millis().min(i128::MAX as u128) as i128),
    };
    let days = millis.div_euclid(86_400_000);
    let day_millis = millis.rem_euclid(86_400_000);
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    let hour = day_millis / 3_600_000;
    let minute = day_millis % 3_600_000 / 60_000;
    let second = day_millis % 60_000 / 1_000;
    let fraction = day_millis % 1_000;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{fraction:03}Z")
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicU64, Ordering},
        time::{Duration, UNIX_EPOCH},
    };

    use super::{
        RedactionOptions, ReportConfidence, ReportDocument, ReportEvidence, ReportFinding,
        ReportFormat, ReportPreview, ReportProcess, ReportTemplate,
    };

    fn document() -> ReportDocument {
        let mut document = ReportDocument::new(
            ReportTemplate::Cpu,
            UNIX_EPOCH + Duration::from_millis(1_234),
            UNIX_EPOCH,
            UNIX_EPOCH + Duration::from_secs(1),
        )
        .unwrap();
        document.title = "CPU <report> 卡顿".to_owned();
        document.environment.push(
            r"User: alice; Path: C:\Users\alice\TraceLens\data.db; peer 203.0.113.7".to_owned(),
        );
        document
            .data_sources
            .push("Process ETW: available".to_owned());
        document.findings.push(ReportFinding {
            text: "CPU changed during the observed period".to_owned(),
            confidence: ReportConfidence::Inference,
            process: Some(ReportProcess {
                instance_id: "proc-instance-01".to_owned(),
                name: "trace-worker".to_owned(),
                command_line: Some(
                    r#"C:\Program Files\trace-worker.exe --token=hidden"#.to_owned(),
                ),
            }),
        });
        document.evidence.push(ReportEvidence {
            source: "cpu".to_owned(),
            reference_id: "metric-1".to_owned(),
            summary: "Observed sample".to_owned(),
            timestamp: Some(UNIX_EPOCH + Duration::from_secs(1)),
        });
        document
            .uncertainties
            .push("Sampling was periodic.".to_owned());
        document
    }

    #[test]
    fn preview_redacts_detected_sensitive_fields() {
        let preview = ReportPreview::new(&document(), &RedactionOptions::default());
        let json = String::from_utf8(preview.render(ReportFormat::Json).unwrap()).unwrap();
        assert!(!json.contains("alice"));
        assert!(!json.contains("C:\\\\Users"));
        assert!(!json.contains("203.0.113.7"));
        assert!(!json.contains("--token=hidden"));
        assert!(json.contains("[command line hidden]"));
        assert!(preview.privacy().redacted.contains(&"Usernames"));
        assert!(preview.privacy().redacted.contains(&"File paths"));
        assert!(preview.privacy().redacted.contains(&"IP addresses"));
        assert!(preview.privacy().redacted.contains(&"Command lines"));
        assert!(json.contains("metric-1"));
    }

    #[test]
    fn process_filter_removes_findings_and_scrubs_other_mentions() {
        let mut document = document();
        document
            .uncertainties
            .push("Also inspect trace-worker before next run".to_owned());
        let options = RedactionOptions {
            allowed_process_ids: Some(vec!["other".to_owned()]),
            ..Default::default()
        };
        let preview = ReportPreview::new(&document, &options);
        let output = String::from_utf8(preview.render(ReportFormat::Json).unwrap()).unwrap();
        assert!(!output.contains("trace-worker"));
        assert!(!output.contains("proc-instance-01"));
        assert!(output.contains("[process hidden]"));
        assert!(
            preview
                .privacy()
                .redacted
                .contains(&"Process identifiers and names")
        );
    }

    #[test]
    fn opting_in_to_sensitive_values_is_visible_in_privacy_inventory() {
        let options = RedactionOptions {
            redact_addresses: false,
            redact_command_lines: false,
            redact_paths: false,
            redact_usernames: false,
            ..Default::default()
        };
        let preview = ReportPreview::new(&document(), &options);
        let output = String::from_utf8(preview.render(ReportFormat::Json).unwrap()).unwrap();
        assert!(output.contains("203.0.113.7"));
        assert!(output.contains("--token=hidden"));
        assert!(output.contains("C:\\\\Users\\\\alice"));
        assert!(preview.privacy().retained.contains(&"IP addresses"));
        assert!(preview.privacy().retained.contains(&"Command lines"));
        assert!(preview.privacy().retained.contains(&"File paths"));
        assert!(preview.privacy().retained.contains(&"Usernames"));
    }

    #[test]
    fn text_and_html_exports_escape_untrusted_content_and_share_snapshot() {
        let mut document = document();
        document.findings[0].text = "<script>alert('x')</script>".to_owned();
        let preview = ReportPreview::new(&document, &RedactionOptions::default());
        let html = String::from_utf8(preview.render(ReportFormat::Html).unwrap()).unwrap();
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<script>alert"));
        assert!(html.contains("Content-Security-Policy"));
        let markdown = String::from_utf8(preview.render(ReportFormat::Markdown).unwrap()).unwrap();
        assert!(markdown.contains("&lt;script&gt;"));
        assert_eq!(preview.markdown(), markdown);
        assert!(preview.plain_text().contains("Evidence references"));
        assert!(html.contains("metric-1"));
    }

    #[test]
    fn pdf_is_a_valid_pdf_or_returns_an_actionable_font_error() {
        let preview = ReportPreview::new(&document(), &RedactionOptions::default());
        match preview.render(ReportFormat::Pdf) {
            Ok(pdf) => {
                assert!(pdf.starts_with(b"%PDF-"));
                assert!(pdf.ends_with(b"%%EOF\n") || pdf.ends_with(b"%%EOF"));
                assert!(pdf.len() > 1_000);
                if let Some(path) = std::env::var_os("TRACELENS_EXPORT_PDF_TEST_OUT") {
                    std::fs::write(path, pdf).unwrap();
                }
            }
            Err(super::ReportError::Pdf(message)) => {
                assert!(message.contains("local font"));
            }
            Err(error) => panic!("unexpected PDF rendering error: {error}"),
        }
    }

    #[test]
    fn report_range_must_be_chronological_and_times_are_utc() {
        assert!(
            ReportDocument::new(
                ReportTemplate::Custom,
                UNIX_EPOCH,
                UNIX_EPOCH + Duration::from_secs(2),
                UNIX_EPOCH + Duration::from_secs(1),
            )
            .is_err()
        );
        let preview = ReportPreview::new(&document(), &RedactionOptions::default());
        assert!(preview.markdown().contains("1970-01-01T00:00:01.234Z"));
    }

    fn temp_file(tag: &str, extension: &str) -> std::path::PathBuf {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "tracelens-report-preview-{tag}-{}-{sequence}.{extension}",
            std::process::id()
        ))
    }

    fn temp_file_leftover(path: &std::path::Path) -> bool {
        let Some(parent) = path.parent() else {
            return false;
        };
        let file_name = path
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        let prefix = format!(".{file_name}.tracelens-");
        let Ok(entries) = std::fs::read_dir(parent) else {
            return false;
        };
        entries
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
    }

    fn redaction_document(text: &str) -> ReportDocument {
        let mut document =
            ReportDocument::new(ReportTemplate::Custom, UNIX_EPOCH, UNIX_EPOCH, UNIX_EPOCH)
                .unwrap();
        document.title = "Redaction test".to_owned();
        document.environment.push(text.to_owned());
        document
    }

    #[test]
    fn writing_a_preview_creates_a_new_file_without_overwriting_existing_data() {
        let preview = ReportPreview::new(&document(), &RedactionOptions::default());
        let path = temp_file("create-new", "json");
        preview.write(&path, ReportFormat::Json).unwrap();
        let first = std::fs::read(&path).unwrap();
        assert!(first.starts_with(b"{"));
        assert!(!temp_file_leftover(&path));
        assert!(preview.write(&path, ReportFormat::Json).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), first);
        assert!(!temp_file_leftover(&path));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn successful_write_cleans_up_and_handles_unicode_file_names() {
        let preview = ReportPreview::new(&document(), &RedactionOptions::default());
        let path = temp_file("write-cleanup-中文", "md");
        preview.write(&path, ReportFormat::Markdown).unwrap();
        assert!(path.is_file());
        assert!(!temp_file_leftover(&path));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn failed_report_publication_cleans_up_temporary_files() {
        let preview = ReportPreview::new(&document(), &RedactionOptions::default());
        let directory = temp_file("existing-dir", "d");
        std::fs::create_dir(&directory).unwrap();
        let error = preview.write(&directory, ReportFormat::Json).unwrap_err();
        assert!(matches!(error, super::ReportError::Io { .. }));
        assert!(directory.is_dir());
        assert!(!temp_file_leftover(&directory));
        std::fs::remove_dir(&directory).unwrap();

        let missing_parent = temp_file("missing-parent", "dir");
        let missing = missing_parent.join("report.json");
        assert!(preview.write(&missing, ReportFormat::Json).is_err());
        assert!(!missing.exists());
        assert!(!temp_file_leftover(&missing));
    }

    #[test]
    fn direct_fallback_write_keeps_create_new_semantics() {
        let path = temp_file("direct", "json");
        super::write_new_file_direct(&path, b"{}").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"{}");
        assert!(super::write_new_file_direct(&path, b"{\"second\":true}").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"{}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn redaction_hides_full_windows_paths_with_legal_punctuation_and_spaces() {
        let cases: [(&str, &[&str]); 15] = [
            (
                r"Path: C:\Users\O'Brien\TraceLens\data.db",
                &["O'Brien", "Brien", "TraceLens", "data.db"],
            ),
            (
                r"Path: C:\data\Bob's Files\secret.txt",
                &["Bob's", "Files", "secret.txt"],
            ),
            (
                r"Path: C:\data\a,2024\secret.txt",
                &["a,2024", "secret.txt"],
            ),
            (
                r"Path: C:\data\a;2024\secret.txt",
                &["a;2024", "secret.txt"],
            ),
            (
                r"Path: C:\data\a, 2024\secret.txt",
                &["a, 2024", "secret.txt"],
            ),
            (r"Path: C:\data\a; b\secret.txt", &["a; b", "secret.txt"]),
            (
                r"Path: C:\Users\John Smith\Documents\secret.txt",
                &["John Smith", "Documents", "secret.txt"],
            ),
            (
                r"Path: C:\data\My Secret File.txt",
                &["My Secret", "File.txt"],
            ),
            (
                r"Path: \\server\O'Brien Files\secret.txt",
                &["O'Brien", "Brien", "secret.txt"],
            ),
            (
                r"Path: /home/O'Brien/My Files/secret.txt",
                &["O'Brien", "Brien", "secret.txt"],
            ),
            (
                r#"Path: "C:\data\Bob's Files, a;b\secret.txt""#,
                &["Bob's", "Brien", "secret.txt"],
            ),
            (
                r"Path: 'C:\Users\O'Brien\My Files\secret.txt'",
                &["O'Brien", "Brien", "secret.txt"],
            ),
            (r"Path: C:\Program Files", &["Program", "Files"]),
            (
                r"Path: C:\Program Files\Common Files",
                &["Program", "Common", "Files"],
            ),
            (r"Path: C:\data\My Dir; note", &["My Dir", "Dir"]),
        ];
        for (text, needles) in cases {
            let preview =
                ReportPreview::new(&redaction_document(text), &RedactionOptions::default());
            assert!(
                preview.privacy().redacted.contains(&"File paths"),
                "path category was not detected for {text}"
            );
            if text.contains("Users") || text.contains("\\Users\\") || text.contains("/home/") {
                assert!(
                    preview.privacy().redacted.contains(&"Usernames"),
                    "username category was not detected for {text}"
                );
            }
            for format in [
                ReportFormat::Json,
                ReportFormat::Markdown,
                ReportFormat::Html,
            ] {
                let rendered = String::from_utf8(preview.render(format).unwrap()).unwrap();
                let placeholder = if format == ReportFormat::Markdown {
                    r"\[path hidden\]"
                } else {
                    "[path hidden]"
                };
                assert!(rendered.contains(placeholder), "{text} -> {rendered}");
                for needle in needles {
                    assert!(!rendered.contains(needle), "{text} leaked {needle}");
                    let html_needle = needle.replace('\'', "&#39;");
                    if html_needle != *needle {
                        assert!(
                            !rendered.contains(&html_needle),
                            "{text} leaked escaped {needle}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn redaction_handles_username_apostrophes_and_preserves_following_context() {
        let text = r"User: O'Brien; Path: C:\Users\O'Brien\TraceLens\data.db; peer 203.0.113.7";
        let preview = ReportPreview::new(&redaction_document(text), &RedactionOptions::default());
        for format in [
            ReportFormat::Json,
            ReportFormat::Markdown,
            ReportFormat::Html,
        ] {
            let rendered = String::from_utf8(preview.render(format).unwrap()).unwrap();
            assert!(!rendered.contains("O'Brien"));
            assert!(!rendered.contains("O&#39;Brien"));
            assert!(!rendered.contains("203.0.113.7"));
            let (user_placeholder, path_placeholder, ip_placeholder) =
                if format == ReportFormat::Markdown {
                    (r"\[user hidden\]", r"\[path hidden\]", r"\[IP hidden\]")
                } else {
                    ("[user hidden]", "[path hidden]", "[IP hidden]")
                };
            assert!(rendered.contains(user_placeholder), "{rendered}");
            assert!(rendered.contains(path_placeholder), "{rendered}");
            assert!(rendered.contains(ip_placeholder), "{rendered}");
            assert!(rendered.contains("peer"));
        }
        let redacted = &preview.privacy().redacted;
        assert!(redacted.contains(&"Usernames"));
        assert!(redacted.contains(&"File paths"));
        assert!(redacted.contains(&"IP addresses"));
    }

    #[test]
    fn single_quoted_usernames_with_apostrophes_and_spaces_are_hidden() {
        for text in [
            r"User: 'O'Brien'; note",
            r"Username: 'O'Brien, Jr'; note",
            r"User: 'John Smith'",
            r"Account = O'Brien",
        ] {
            let preview =
                ReportPreview::new(&redaction_document(text), &RedactionOptions::default());
            let output = String::from_utf8(preview.render(ReportFormat::Json).unwrap()).unwrap();
            assert!(!output.contains("O'Brien"), "{text} -> {output}");
            assert!(!output.contains("Brien"), "{text} -> {output}");
            assert!(!output.contains("John Smith"), "{text} -> {output}");
            assert!(output.contains("[user hidden]"), "{text} -> {output}");
            if text.contains("note") {
                assert!(output.contains("note"), "{text} -> {output}");
            }
            assert!(
                preview.privacy().redacted.contains(&"Usernames"),
                "username category was not detected for {text}"
            );
        }
    }

    #[test]
    fn redaction_stops_before_following_prose_after_a_space_component() {
        let text = r"Path: C:\Users\O'Brien\My Files\data.db was modified";
        let preview = ReportPreview::new(&redaction_document(text), &RedactionOptions::default());
        let output = String::from_utf8(preview.render(ReportFormat::Json).unwrap()).unwrap();
        assert!(!output.contains("O'Brien"));
        assert!(!output.contains("My Files"));
        assert!(!output.contains("data.db"));
        assert!(output.contains("[path hidden]"));
        assert!(output.contains("was modified"));

        let text = r"Path: C:\data\My Dir; note";
        let preview = ReportPreview::new(&redaction_document(text), &RedactionOptions::default());
        let output = String::from_utf8(preview.render(ReportFormat::Json).unwrap()).unwrap();
        assert!(!output.contains("My Dir"));
        assert!(output.contains("[path hidden]; note"), "{output}");
    }

    #[test]
    fn every_user_controlled_field_is_escaped_in_html_and_markdown() {
        let mut document = document();
        document.title = "Title 卡顿 </title><script>alert('t')</script> \"q\"".to_owned();
        document.environment = vec!["Env <img src=x onerror=alert('e')>".to_owned()];
        document.data_sources = vec!["Source & <b>bold</b>".to_owned()];
        document.findings[0].text =
            "[link](javascript:alert(1)) `code` | <svg onload=alert(1)>".to_owned();
        if let Some(process) = document.findings[0].process.as_mut() {
            process.name = "proc</li><script>x</script>".to_owned();
            process.instance_id = "id\" onmouseover=\"alert(1)".to_owned();
            process.command_line = Some("cmd && <script>alert('c')</script>".to_owned());
        }
        document.uncertainties = vec!["Uncertain </section><script>x</script>".to_owned()];
        document.evidence[0].source = "src&".to_owned();
        document.evidence[0].reference_id = "ref<tag>".to_owned();
        document.evidence[0].summary = "Evidence </li><img src=x onerror=alert(1)>".to_owned();
        let preview = ReportPreview::new(
            &document,
            &RedactionOptions {
                redact_command_lines: false,
                ..Default::default()
            },
        );

        let html = String::from_utf8(preview.render(ReportFormat::Html).unwrap()).unwrap();
        assert!(html.contains("charset=\"utf-8\""));
        assert!(html.contains("卡顿"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("&lt;img"));
        for raw in [
            "<script",
            "<svg",
            "<img",
            "</li><",
            "onmouseover=\"alert",
            "</title><script",
        ] {
            assert!(!html.contains(raw), "unescaped {raw} in HTML output");
        }

        let markdown = String::from_utf8(preview.render(ReportFormat::Markdown).unwrap()).unwrap();
        assert!(markdown.contains("卡顿"));
        assert!(markdown.contains("&lt;script&gt;"));
        assert!(markdown.contains("\\[link\\](javascript:alert(1))"));
        for raw in ["<script", "<svg", "<img", "[link]("] {
            assert!(
                !markdown.contains(raw),
                "unescaped {raw} in Markdown output"
            );
        }

        let json_bytes = preview.render(ReportFormat::Json).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&json_bytes).unwrap();
        assert_eq!(json["title"], document.title);
        assert_eq!(json["findings"][0]["text"], document.findings[0].text);
        assert_eq!(json["evidence"][0]["reference_id"], "ref<tag>");
        let json_text = String::from_utf8(json_bytes).unwrap();
        assert!(json_text.contains("卡顿"));
    }

    #[test]
    fn format_keys_match_storage_identifiers_and_serialized_template_slugs() {
        assert_eq!(ReportFormat::Json.key(), "json");
        assert_eq!(ReportFormat::Markdown.key(), "markdown");
        assert_eq!(ReportFormat::Html.key(), "html");
        assert_eq!(ReportFormat::Pdf.key(), "pdf");
        assert_eq!(
            serde_json::to_value(ReportTemplate::SystemOverview).unwrap(),
            serde_json::Value::String("system_overview".to_owned())
        );
        assert_eq!(
            serde_json::to_value(ReportTemplate::FileActivity).unwrap(),
            serde_json::Value::String("file_activity".to_owned())
        );
    }
}

#[derive(Debug)]
pub enum ReportError {
    InvalidTimeRange,
    Json(serde_json::Error),
    Pdf(String),
    Io {
        path: std::path::PathBuf,
        source: std::io::Error,
    },
}

impl std::fmt::Display for ReportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTimeRange => f.write_str("report range ends before it starts"),
            Self::Json(error) => write!(f, "report JSON error: {error}"),
            Self::Pdf(error) => write!(f, "report PDF error: {error}"),
            Self::Io { path, source } => write!(f, "write report {}: {source}", path.display()),
        }
    }
}

impl std::error::Error for ReportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            Self::Io { source, .. } => Some(source),
            Self::InvalidTimeRange | Self::Pdf(_) => None,
        }
    }
}
