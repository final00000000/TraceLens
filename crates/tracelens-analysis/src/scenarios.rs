//! Built-in automation scenarios describe their source needs and measurement
//! boundaries. They never claim data exists until the collector reports it.

use std::time::Duration;

use crate::Severity;
use crate::rules::{
    ComparisonOperator, EventPredicate, RULE_DEFINITION_SCHEMA_VERSION, RuleCondition,
    RuleDataSource, RuleDefinition,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticScenarioTemplate {
    pub scenario_id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub recommended_duration: Duration,
    pub required_providers: &'static [&'static str],
    pub required_metrics: &'static [&'static str],
    pub rule_ids: &'static [&'static str],
    pub output_sections: &'static [&'static str],
    pub measurement_limitations: &'static [&'static str],
}

pub const BUILTIN_SCENARIOS: &[DiagnosticScenarioTemplate] = &[
    DiagnosticScenarioTemplate {
        scenario_id: "system-stall",
        name: "System stall investigation",
        description: "Collects a short local trace of process, file, network, and system resource activity for a user-requested review.",
        recommended_duration: Duration::from_secs(30),
        required_providers: &[
            "NT Kernel Process",
            "NT Kernel FileIo",
            "Microsoft-Windows-Kernel-Network",
            "Microsoft-Windows-TCPIP",
        ],
        required_metrics: &[
            "system_cpu_utilization_percent",
            "disk_read_bytes_per_second",
            "disk_write_bytes_per_second",
            "physical_memory_used_bytes",
        ],
        rule_ids: &[
            "tracelens.p11.system-stall-signal",
            "tracelens.p11.cpu-high",
            "tracelens.p11.disk-io-spike",
        ],
        output_sections: &[
            "collection coverage",
            "CPU and disk threshold observations",
            "event evidence",
            "source loss and errors",
        ],
        measurement_limitations: &[
            "Concurrent CPU and disk activity is temporal evidence and does not establish a cause.",
        ],
    },
    DiagnosticScenarioTemplate {
        scenario_id: "cpu-anomaly",
        name: "CPU utilization anomaly",
        description: "Reviews real system and process CPU samples alongside process lifecycle evidence.",
        recommended_duration: Duration::from_secs(20),
        required_providers: &["NT Kernel Process"],
        required_metrics: &[
            "system_cpu_utilization_percent",
            "cpu_core_utilization_percent",
            "process_cpu_utilization_percent",
            "process_cpu_time_nanoseconds",
        ],
        rule_ids: &["tracelens.p11.cpu-high"],
        output_sections: &[
            "CPU samples",
            "process identity",
            "threshold findings",
            "collection coverage",
        ],
        measurement_limitations: &["CPU observations do not identify why a process used CPU."],
    },
    DiagnosticScenarioTemplate {
        scenario_id: "memory-growth",
        name: "Sustained process memory growth",
        description: "Looks for process-private-byte increases across real metric samples.",
        recommended_duration: Duration::from_secs(60),
        required_providers: &["NT Kernel Process"],
        required_metrics: &["process_private_bytes", "process_working_set_bytes"],
        rule_ids: &["tracelens.p11.memory-growth"],
        output_sections: &[
            "process-instance memory trend",
            "peak and sample evidence",
            "collection coverage",
        ],
        measurement_limitations: &["A measured increase is not proof of a memory leak."],
    },
    DiagnosticScenarioTemplate {
        scenario_id: "disk-io-anomaly",
        name: "Disk I/O anomaly",
        description: "Reviews sampled disk throughput, operation rates, and process I/O counters.",
        recommended_duration: Duration::from_secs(30),
        required_providers: &["NT Kernel Process", "NT Kernel FileIo"],
        required_metrics: &[
            "disk_read_bytes_per_second",
            "disk_write_bytes_per_second",
            "disk_read_operations_per_second",
            "disk_write_operations_per_second",
            "process_io_read_bytes_per_second",
            "process_io_write_bytes_per_second",
        ],
        rule_ids: &["tracelens.p11.disk-io-spike"],
        output_sections: &[
            "disk rate samples",
            "process I/O observations",
            "threshold findings",
            "collection coverage",
        ],
        measurement_limitations: &[
            "Process I/O counters are process-level totals and do not identify a physical disk request.",
        ],
    },
    DiagnosticScenarioTemplate {
        scenario_id: "slow-application-start",
        name: "Application startup review",
        description: "Records process creation and first observed activity for a selected application.",
        recommended_duration: Duration::from_secs(20),
        required_providers: &["NT Kernel Process"],
        required_metrics: &[
            "process_cpu_utilization_percent",
            "process_private_bytes",
            "process_working_set_bytes",
        ],
        rule_ids: &[],
        output_sections: &[
            "process creation time",
            "first observed activity",
            "resource samples",
            "measurement boundary",
        ],
        measurement_limitations: &[
            "TraceLens does not observe application-internal readiness, so end-to-end startup duration is unavailable.",
        ],
    },
    DiagnosticScenarioTemplate {
        scenario_id: "network-anomaly",
        name: "Network connection anomaly",
        description: "Reviews provider-reported TCP connection attempts and interface metrics without packet payload collection.",
        recommended_duration: Duration::from_secs(30),
        required_providers: &[
            "Microsoft-Windows-Kernel-Network",
            "Microsoft-Windows-TCPIP",
        ],
        required_metrics: &[
            "network_download_bytes_per_second",
            "network_upload_bytes_per_second",
            "tcp_connection_count",
        ],
        rule_ids: &["tracelens.p11.network-connection-burst"],
        output_sections: &[
            "connection events",
            "interface metrics",
            "process attribution",
            "source coverage",
        ],
        measurement_limitations: &[
            "Interface-level throughput is not attributed to a process. TCP evidence does not establish application-layer behavior.",
        ],
    },
    DiagnosticScenarioTemplate {
        scenario_id: "frequent-file-access",
        name: "Frequent file activity",
        description: "Reviews actual Kernel FileIo observations and their supported process attribution.",
        recommended_duration: Duration::from_secs(30),
        required_providers: &["NT Kernel Process", "NT Kernel FileIo"],
        required_metrics: &[],
        rule_ids: &["tracelens.p11.file-activity-burst"],
        output_sections: &[
            "file activity counts",
            "process attribution",
            "original event references",
            "source coverage",
        ],
        measurement_limitations: &[
            "Kernel FileIo observations do not establish file content changes and may be incomplete when collection reports loss.",
        ],
    },
];

pub fn builtin_rule_definitions() -> Vec<RuleDefinition> {
    vec![
        rule(
            "tracelens.p11.cpu-high",
            "High CPU utilization",
            100,
            Severity::Warning,
            RuleDataSource::SystemMetrics,
            RuleCondition::MetricCompare {
                metric_type: "system_cpu_utilization_percent".to_owned(),
                operator: ComparisonOperator::GreaterThanOrEqual,
                threshold: 90.0,
            },
            "System CPU utilization reached or exceeded 90 percent in a recorded sample.",
        ),
        rule(
            "tracelens.p11.memory-growth",
            "Process private memory growth",
            90,
            Severity::Warning,
            RuleDataSource::SystemMetrics,
            RuleCondition::MetricTrend {
                metric_type: "process_private_bytes".to_owned(),
                minimum_samples: 3,
                minimum_increase: 134_217_728.0,
                window: Duration::from_secs(60),
                process_instance_id: None,
            },
            "Process private bytes increased by at least 128 MiB across three or more samples in 60 seconds. This observation alone does not establish a memory leak.",
        ),
        rule(
            "tracelens.p11.disk-io-spike",
            "High disk throughput",
            80,
            Severity::Warning,
            RuleDataSource::SystemMetrics,
            RuleCondition::Any {
                conditions: vec![
                    RuleCondition::MetricCompare {
                        metric_type: "disk_read_bytes_per_second".to_owned(),
                        operator: ComparisonOperator::GreaterThanOrEqual,
                        threshold: 100_000_000.0,
                    },
                    RuleCondition::MetricCompare {
                        metric_type: "disk_write_bytes_per_second".to_owned(),
                        operator: ComparisonOperator::GreaterThanOrEqual,
                        threshold: 100_000_000.0,
                    },
                ],
            },
            "A disk read or write throughput sample reached 100 MB/s.",
        ),
        rule(
            "tracelens.p11.network-connection-burst",
            "Frequent network connection attempts",
            70,
            Severity::Informational,
            RuleDataSource::NetworkEvents,
            RuleCondition::CountInWindow {
                event: EventPredicate {
                    event_type: Some("network.attempt".to_owned()),
                    provider: None,
                    process_id: None,
                },
                window: Duration::from_secs(10),
                minimum_count: 50,
            },
            "At least 50 provider-reported connection attempts occurred within ten seconds.",
        ),
        rule(
            "tracelens.p11.file-activity-burst",
            "Frequent file activity",
            60,
            Severity::Informational,
            RuleDataSource::FileEvents,
            RuleCondition::CountInWindow {
                event: EventPredicate {
                    event_type: None,
                    provider: Some("NT Kernel FileIo".to_owned()),
                    process_id: None,
                },
                window: Duration::from_secs(10),
                minimum_count: 100,
            },
            "At least 100 observed Kernel FileIo events occurred within ten seconds.",
        ),
        rule(
            "tracelens.p11.system-stall-signal",
            "Elevated CPU and disk activity in one recording",
            50,
            Severity::Informational,
            RuleDataSource::SystemMetrics,
            RuleCondition::AllWithinWindow {
                conditions: vec![
                    RuleCondition::MetricCompare {
                        metric_type: "system_cpu_utilization_percent".to_owned(),
                        operator: ComparisonOperator::GreaterThanOrEqual,
                        threshold: 85.0,
                    },
                    RuleCondition::MetricCompare {
                        metric_type: "disk_read_bytes_per_second".to_owned(),
                        operator: ComparisonOperator::GreaterThanOrEqual,
                        threshold: 50_000_000.0,
                    },
                ],
                window: Duration::from_secs(10),
            },
            "CPU and disk activity exceeded configured thresholds within the same ten-second window. Their temporal overlap does not establish causation.",
        ),
    ]
}

fn rule(
    id: &str,
    name: &str,
    priority: i32,
    severity: Severity,
    source: RuleDataSource,
    conditions: RuleCondition,
    result_description: &str,
) -> RuleDefinition {
    RuleDefinition {
        schema_version: RULE_DEFINITION_SCHEMA_VERSION,
        rule_id: id.to_owned(),
        name: name.to_owned(),
        description: result_description.to_owned(),
        version: 1,
        priority,
        enabled: true,
        conditions,
        data_sources: vec![source],
        severity,
        result_description: result_description.to_owned(),
        evidence_references: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::atomic::AtomicBool;
    use std::time::SystemTime;

    use super::*;
    use crate::root_cause::analyze_rule_report;
    use crate::rules::{
        DIAGNOSTIC_RUN_REPORT_SCHEMA_VERSION, DiagnosticRunReport, DiagnosticSourceCoverage,
        DiagnosticSourceState, MAX_EVIDENCE_REFERENCES_PER_MATCH, MAX_EVIDENCE_REFERENCES_PER_RULE,
        MAX_RULE_MATCHES, ObservationKind, RuleExecutionState, RuleObservation, evaluate_rules,
        validate_rule_set,
    };
    use crate::{EvidenceReference, TimeRange};

    #[test]
    fn all_seven_requested_scenarios_have_explicit_sources_and_limits() {
        assert_eq!(BUILTIN_SCENARIOS.len(), 7);
        for scenario in BUILTIN_SCENARIOS {
            assert!(!scenario.required_providers.is_empty());
            assert!(!scenario.output_sections.is_empty());
            assert!(!scenario.measurement_limitations.is_empty());
        }
        let startup = BUILTIN_SCENARIOS
            .iter()
            .find(|item| item.scenario_id == "slow-application-start")
            .unwrap();
        assert!(startup.rule_ids.is_empty());
        assert!(startup.measurement_limitations[0].contains("internal readiness"));
    }

    #[test]
    fn built_in_rules_are_valid_and_unambiguous() {
        let rules = builtin_rule_definitions();
        validate_rule_set(&rules).unwrap();
        assert_eq!(rules.len(), 6);
        let rule_ids = rules
            .iter()
            .map(|rule| rule.rule_id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        for scenario in BUILTIN_SCENARIOS {
            for rule_id in scenario.rule_ids {
                assert!(
                    rule_ids.contains(rule_id),
                    "scenario {} references missing rule {}",
                    scenario.scenario_id,
                    rule_id
                );
            }
        }
    }

    fn file_event(millis: u64, id: i64) -> RuleObservation {
        RuleObservation {
            timestamp: SystemTime::UNIX_EPOCH + Duration::from_millis(millis),
            source: RuleDataSource::FileEvents,
            evidence: EvidenceReference::StoredFileActivity {
                activity_id: id,
                session_id: Some(7),
            },
            kind: ObservationKind::Event {
                event_type: "file.write".to_owned(),
                provider: Some("NT Kernel FileIo".to_owned()),
                process_id: Some(42),
                process_instance_id: None,
            },
        }
    }

    fn network_event(millis: u64, id: i64) -> RuleObservation {
        RuleObservation {
            timestamp: SystemTime::UNIX_EPOCH + Duration::from_millis(millis),
            source: RuleDataSource::NetworkEvents,
            evidence: EvidenceReference::StoredNetworkEvent {
                network_event_id: id,
                session_id: 7,
            },
            kind: ObservationKind::Event {
                event_type: "network.attempt".to_owned(),
                provider: Some("Microsoft-Windows-TCPIP".to_owned()),
                process_id: Some(42),
                process_instance_id: None,
            },
        }
    }

    fn metric_event(second: u64, metric_type: &str, value: f64, sample_id: i64) -> RuleObservation {
        RuleObservation {
            timestamp: SystemTime::UNIX_EPOCH + Duration::from_secs(second),
            source: RuleDataSource::SystemMetrics,
            evidence: EvidenceReference::MetricSample {
                source: "windows-pdh".to_owned(),
                sample_id: sample_id.to_string(),
            },
            kind: ObservationKind::Metric {
                metric_type: metric_type.to_owned(),
                value,
                process_id: None,
                process_instance_id: None,
            },
        }
    }

    fn available_coverage(
        source: RuleDataSource,
        observed_records: u64,
    ) -> DiagnosticSourceCoverage {
        DiagnosticSourceCoverage {
            source,
            observed_records,
            query_limit_reached: false,
            losses_reported: 0,
            state: DiagnosticSourceState::Available,
            explanation: "synthetic regression fixture".to_owned(),
        }
    }

    #[test]
    fn builtin_burst_rules_produce_bounded_report_for_dense_file_and_network_events() {
        let rules = builtin_rule_definitions();
        let mut observations = Vec::new();
        // 162 FileIo events inside one 10 second span followed by sustained
        // moderate activity over the 30 second observation interval.
        for index in 0..162u64 {
            observations.push(file_event(index * 60, index as i64 + 1));
        }
        for index in 0..120u64 {
            observations.push(file_event(10_000 + index * 160, 163 + index as i64));
        }
        for index in 0..250u64 {
            observations.push(network_event(index * 40, index as i64 + 1));
        }
        let executions = evaluate_rules(&rules, &observations, &AtomicBool::new(false)).unwrap();
        let file_rule = executions
            .iter()
            .find(|execution| execution.rule_id == "tracelens.p11.file-activity-burst")
            .unwrap();
        assert_eq!(file_rule.state, RuleExecutionState::Matched);
        assert!(file_rule.matches.len() <= MAX_RULE_MATCHES);
        assert!(
            !file_rule
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        );
        let file_references = file_rule
            .matches
            .iter()
            .flat_map(|matched| matched.evidence_references.iter().cloned())
            .collect::<BTreeSet<_>>();
        assert!(file_references.len() <= MAX_EVIDENCE_REFERENCES_PER_RULE);
        assert!(
            file_rule
                .matches
                .iter()
                .all(|matched| matched.evidence_references.len()
                    <= MAX_EVIDENCE_REFERENCES_PER_MATCH)
        );
        assert!(file_rule.matches.iter().all(|matched| {
            matched
                .time_range
                .end
                .duration_since(matched.time_range.start)
                .unwrap()
                <= Duration::from_secs(10)
        }));

        let network_rule = executions
            .iter()
            .find(|execution| execution.rule_id == "tracelens.p11.network-connection-burst")
            .unwrap();
        assert_eq!(network_rule.state, RuleExecutionState::Matched);
        assert_eq!(network_rule.matches.len(), 1);
        assert_eq!(network_rule.matches[0].evidence_count, 250);
        assert!(
            !network_rule
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        );

        let report = DiagnosticRunReport {
            schema_version: DIAGNOSTIC_RUN_REPORT_SCHEMA_VERSION,
            task_id: 1,
            scenario_id: "frequent-file-access".to_owned(),
            interval: TimeRange {
                start: SystemTime::UNIX_EPOCH,
                end: SystemTime::UNIX_EPOCH + Duration::from_secs(30),
            },
            source_coverage: vec![
                available_coverage(RuleDataSource::FileEvents, 282),
                available_coverage(RuleDataSource::NetworkEvents, 250),
            ],
            executions: executions.clone(),
            notes: Vec::new(),
        };
        let analysis = analyze_rule_report(&report, Some(7), None).unwrap();
        assert!(!analysis.cases.is_empty());

        let mut replayed = observations.clone();
        replayed.reverse();
        assert_eq!(
            evaluate_rules(&rules, &observations, &AtomicBool::new(false)).unwrap(),
            evaluate_rules(&rules, &replayed, &AtomicBool::new(false)).unwrap()
        );
    }

    #[test]
    fn builtin_system_stall_rule_reports_thirty_second_sustained_load() {
        let rules = builtin_rule_definitions();
        let mut observations = Vec::new();
        let mut sample_id = 1i64;
        for second in 0..30u64 {
            observations.push(metric_event(
                second,
                "system_cpu_utilization_percent",
                92.0,
                sample_id,
            ));
            sample_id += 1;
            // Physical, logical, and total disk rows are all emitted by the
            // metrics collector for a single busy disk.
            for _ in 0..3 {
                observations.push(metric_event(
                    second,
                    "disk_read_bytes_per_second",
                    80_000_000.0,
                    sample_id,
                ));
                sample_id += 1;
            }
        }
        let executions = evaluate_rules(&rules, &observations, &AtomicBool::new(false)).unwrap();
        let stall = executions
            .iter()
            .find(|execution| execution.rule_id == "tracelens.p11.system-stall-signal")
            .unwrap();
        assert_eq!(stall.state, RuleExecutionState::Matched);
        assert!(!stall.explanation.to_ascii_lowercase().contains("truncated"));
        assert!(stall.matches.len() <= 4);
        assert!(stall.matches.iter().all(|matched| {
            matched
                .time_range
                .end
                .duration_since(matched.time_range.start)
                .unwrap()
                <= Duration::from_secs(10)
        }));
        let covered = stall
            .matches
            .iter()
            .flat_map(|matched| matched.evidence_references.iter().cloned())
            .collect::<BTreeSet<_>>();
        assert_eq!(covered.len(), 120);

        let report = DiagnosticRunReport {
            schema_version: DIAGNOSTIC_RUN_REPORT_SCHEMA_VERSION,
            task_id: 2,
            scenario_id: "system-stall".to_owned(),
            interval: TimeRange {
                start: SystemTime::UNIX_EPOCH,
                end: SystemTime::UNIX_EPOCH + Duration::from_secs(30),
            },
            source_coverage: vec![available_coverage(
                RuleDataSource::SystemMetrics,
                observations.len() as u64,
            )],
            executions: executions.clone(),
            notes: Vec::new(),
        };
        let analysis = analyze_rule_report(&report, Some(7), Some(1)).unwrap();
        assert!(!analysis.cases.is_empty());

        let mut replayed = observations.clone();
        replayed.reverse();
        let replayed_executions =
            evaluate_rules(&rules, &replayed, &AtomicBool::new(false)).unwrap();
        let replayed_stall = replayed_executions
            .iter()
            .find(|execution| execution.rule_id == "tracelens.p11.system-stall-signal")
            .unwrap();
        assert_eq!(stall, replayed_stall);
    }

    #[test]
    fn builtin_file_burst_truncates_extreme_window_and_still_produces_report() {
        let rules = builtin_rule_definitions();
        let observations = (0..9_000u64)
            .map(|index| file_event(index, index as i64 + 1))
            .collect::<Vec<_>>();
        let executions = evaluate_rules(&rules, &observations, &AtomicBool::new(false)).unwrap();
        let file_rule = executions
            .iter()
            .find(|execution| execution.rule_id == "tracelens.p11.file-activity-burst")
            .unwrap();
        assert_eq!(file_rule.state, RuleExecutionState::Matched);
        assert!(file_rule.matches.len() <= MAX_RULE_MATCHES);
        let total = file_rule
            .matches
            .iter()
            .map(|matched| matched.evidence_references.len())
            .sum::<usize>();
        assert_eq!(total, MAX_EVIDENCE_REFERENCES_PER_RULE);
        assert!(
            file_rule
                .matches
                .iter()
                .all(|matched| matched.evidence_references.len()
                    <= MAX_EVIDENCE_REFERENCES_PER_MATCH)
        );
        assert!(
            file_rule
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        );
        assert!(file_rule.matches.iter().any(|matched| {
            matched
                .explanation
                .to_ascii_lowercase()
                .contains("truncated")
        }));

        let report = DiagnosticRunReport {
            schema_version: DIAGNOSTIC_RUN_REPORT_SCHEMA_VERSION,
            task_id: 3,
            scenario_id: "frequent-file-access".to_owned(),
            interval: TimeRange {
                start: SystemTime::UNIX_EPOCH,
                end: SystemTime::UNIX_EPOCH + Duration::from_secs(30),
            },
            source_coverage: vec![available_coverage(RuleDataSource::FileEvents, 9_000)],
            executions,
            notes: Vec::new(),
        };
        let analysis = analyze_rule_report(&report, Some(7), None).unwrap();
        assert!(!analysis.cases.is_empty());
    }

    #[test]
    fn builtin_metric_compare_rules_bound_dense_long_interval_without_failing() {
        let rules = builtin_rule_definitions();
        let mut observations = Vec::new();
        let mut sample_id = 1i64;
        // A 150 second diagnostic interval at one sample per second exceeds
        // the 128-match rule cap for both the CPU and disk built-in rules.
        for second in 0..150u64 {
            observations.push(metric_event(
                second,
                "system_cpu_utilization_percent",
                95.0,
                sample_id,
            ));
            sample_id += 1;
            observations.push(metric_event(
                second,
                "disk_read_bytes_per_second",
                120_000_000.0,
                sample_id,
            ));
            sample_id += 1;
        }
        let executions = evaluate_rules(&rules, &observations, &AtomicBool::new(false)).unwrap();
        for rule_id in ["tracelens.p11.cpu-high", "tracelens.p11.disk-io-spike"] {
            let execution = executions
                .iter()
                .find(|execution| execution.rule_id == rule_id)
                .unwrap();
            assert_eq!(execution.state, RuleExecutionState::Matched);
            assert_eq!(execution.matches.len(), MAX_RULE_MATCHES);
            assert!(
                execution
                    .explanation
                    .to_ascii_lowercase()
                    .contains("truncated")
            );
            assert!(execution.matches.iter().any(|matched| {
                matched
                    .explanation
                    .to_ascii_lowercase()
                    .contains("truncated")
            }));
            assert!(execution.matches.iter().all(|matched| {
                matched.evidence_references.len() <= MAX_EVIDENCE_REFERENCES_PER_MATCH
            }));
            let total = execution
                .matches
                .iter()
                .map(|matched| matched.evidence_references.len())
                .sum::<usize>();
            assert!(total <= MAX_EVIDENCE_REFERENCES_PER_RULE);
        }
    }
}
