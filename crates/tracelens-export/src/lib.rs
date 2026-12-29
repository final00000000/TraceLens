//! Versioned exports for explainable diagnostic reports.

mod report;

pub use report::{
    RedactionOptions, ReportConfidence, ReportDocument, ReportError, ReportEvidence, ReportFinding,
    ReportFormat, ReportPreview, ReportPrivacy, ReportProcess, ReportTemplate,
};

use std::path::Path;

use tracelens_analysis::DiagnosticReport;

/// Serialize a diagnostic report as stable, pretty-printed UTF-8 JSON.
pub fn diagnostics_to_json(report: &DiagnosticReport) -> Result<String, ExportError> {
    serde_json::to_string_pretty(report).map_err(ExportError::Json)
}

/// Parse a previously exported diagnostic report.
pub fn diagnostics_from_json(json: &str) -> Result<DiagnosticReport, ExportError> {
    let report: DiagnosticReport = serde_json::from_str(json).map_err(ExportError::Json)?;
    if report.schema_version != tracelens_analysis::DIAGNOSTIC_SCHEMA_VERSION {
        return Err(ExportError::UnsupportedSchema(report.schema_version));
    }
    if let Some(finding) = report
        .findings
        .iter()
        .find(|finding| finding.schema_version != tracelens_analysis::DIAGNOSTIC_SCHEMA_VERSION)
    {
        return Err(ExportError::UnsupportedSchema(finding.schema_version));
    }
    Ok(report)
}

/// Write a JSON report to the caller-selected path.
pub fn write_diagnostics_json(
    path: impl AsRef<Path>,
    report: &DiagnosticReport,
) -> Result<(), ExportError> {
    let path = path.as_ref();
    let json = diagnostics_to_json(report)?;
    std::fs::write(path, json).map_err(|source| ExportError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[derive(Debug)]
pub enum ExportError {
    Json(serde_json::Error),
    Io {
        path: std::path::PathBuf,
        source: std::io::Error,
    },
    UnsupportedSchema(u32),
}

impl std::fmt::Display for ExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json(error) => write!(f, "diagnostic JSON error: {error}"),
            Self::Io { path, source } => {
                write!(f, "write diagnostic export {}: {source}", path.display())
            }
            Self::UnsupportedSchema(version) => {
                write!(f, "unsupported diagnostic schema version {version}")
            }
        }
    }
}

impl std::error::Error for ExportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            Self::Io { source, .. } => Some(source),
            Self::UnsupportedSchema(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use tracelens_analysis::{
        AnalysisConfig, AnalysisInput, CompletenessState, DataCompleteness, DataSource,
        EvidenceReference, MetricKind, MetricSample, TimeRange, analyze,
    };

    use super::{diagnostics_from_json, diagnostics_to_json, write_diagnostics_json};

    fn report() -> tracelens_analysis::DiagnosticReport {
        let start = UNIX_EPOCH;
        let end = start + Duration::from_secs(120);
        let complete = DataCompleteness {
            source: DataSource::CpuMetrics,
            interval: TimeRange::new(start, end).unwrap(),
            state: CompletenessState::Complete,
            observed_records: 2,
            expected_records: Some(2),
            losses: Default::default(),
            missing_intervals: Vec::new(),
            notes: Vec::new(),
        };
        let input = AnalysisInput {
            session_id: Some(9),
            interval: TimeRange::new(start, end).unwrap(),
            metric_samples: vec![
                MetricSample {
                    sample_id: "cpu-a".to_owned(),
                    source: "counter-fixture".to_owned(),
                    interval: TimeRange::new(
                        start + Duration::from_secs(1),
                        start + Duration::from_secs(2),
                    )
                    .unwrap(),
                    metric: MetricKind::CpuUtilizationPercent,
                    process_id: Some(2),
                    device: None,
                    value: 91.0,
                },
                MetricSample {
                    sample_id: "cpu-b".to_owned(),
                    source: "counter-fixture".to_owned(),
                    interval: TimeRange::new(
                        start + Duration::from_secs(2),
                        start + Duration::from_secs(3),
                    )
                    .unwrap(),
                    metric: MetricKind::CpuUtilizationPercent,
                    process_id: Some(2),
                    device: None,
                    value: 94.0,
                },
            ],
            file_activity: Vec::new(),
            process_exits: Vec::new(),
            completeness: vec![complete],
        };
        let result = analyze(&input, &AnalysisConfig::default()).unwrap();
        assert_eq!(
            result.findings[0].evidence[0].reference,
            EvidenceReference::MetricSample {
                source: "counter-fixture".to_owned(),
                sample_id: "cpu-a".to_owned()
            }
        );
        result
    }

    #[test]
    fn json_round_trip_preserves_rules_evidence_confidence_and_coverage() {
        let original = report();
        let json = diagnostics_to_json(&original).unwrap();
        let restored = diagnostics_from_json(&json).unwrap();
        assert_eq!(restored, original);
        assert!(json.contains("tracelens.cpu.threshold-run"));
        assert!(json.contains("metric_sample"));
        assert!(json.contains("complete"));
    }

    #[test]
    fn json_serialization_is_deterministic() {
        let original = report();
        assert_eq!(
            diagnostics_to_json(&original).unwrap(),
            diagnostics_to_json(&original).unwrap()
        );
    }

    #[test]
    fn unsupported_schema_version_is_rejected() {
        let json = diagnostics_to_json(&report())
            .unwrap()
            .replace("\"schema_version\": 1", "\"schema_version\": 2");
        assert!(matches!(
            diagnostics_from_json(&json),
            Err(super::ExportError::UnsupportedSchema(2))
        ));
    }

    #[test]
    fn unsupported_finding_schema_version_is_rejected() {
        let json = diagnostics_to_json(&report()).unwrap();
        let (prefix, findings) = json.split_once("\"findings\": [").unwrap();
        let findings = findings.replacen("\"schema_version\": 1", "\"schema_version\": 2", 1);
        let json = format!("{prefix}\"findings\": [{findings}");
        assert!(matches!(
            diagnostics_from_json(&json),
            Err(super::ExportError::UnsupportedSchema(2))
        ));
    }

    #[test]
    fn file_export_writes_the_report() {
        let path = std::env::temp_dir().join(format!(
            "tracelens-diagnostics-export-{}-{}.json",
            std::process::id(),
            UNIX_EPOCH.elapsed().unwrap_or_default().as_nanos()
        ));
        write_diagnostics_json(&path, &report()).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let restored = diagnostics_from_json(&text).unwrap();
        assert_eq!(restored, report());
        std::fs::remove_file(path).unwrap();
    }
}
