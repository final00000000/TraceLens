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
    use super::*;
    use crate::rules::validate_rule_set;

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
}
