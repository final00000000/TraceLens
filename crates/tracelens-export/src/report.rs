//! The report renderer only receives the accepted, local preview snapshot.

mod pdf;
mod redaction;

use std::{fmt::Write as _, fs::OpenOptions, io::Write as _, path::Path, time::SystemTime};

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

    pub fn write(&self, path: impl AsRef<Path>, format: ReportFormat) -> Result<(), ReportError> {
        let path = path.as_ref();
        let bytes = self.render(format)?;
        let io = |source| ReportError::Io {
            path: path.to_path_buf(),
            source,
        };
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(io)?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(io)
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
    use std::time::{Duration, UNIX_EPOCH};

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

    #[test]
    fn writing_a_preview_creates_a_new_file_without_overwriting_existing_data() {
        let preview = ReportPreview::new(&document(), &RedactionOptions::default());
        let path = std::env::temp_dir().join(format!(
            "tracelens-report-preview-{}-{}.json",
            std::process::id(),
            UNIX_EPOCH.elapsed().unwrap_or_default().as_nanos()
        ));
        preview.write(&path, ReportFormat::Json).unwrap();
        let first = std::fs::read(&path).unwrap();
        assert!(first.starts_with(b"{"));
        assert!(preview.write(&path, ReportFormat::Json).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), first);
        std::fs::remove_file(path).unwrap();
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
