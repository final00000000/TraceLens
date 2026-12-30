#![cfg(windows)]

use std::sync::mpsc;
use std::time::{Duration, Instant};

use tracelens_metrics::{
    CollectionStatus, MetricCollector, MetricSample, MetricSource, MetricSubmitError, MetricType,
    SamplingSchedule,
};
use tracelens_platform_windows::WindowsMetricSource;

#[test]
fn sampler_factory_collects_real_current_process_and_system_metrics() {
    let (sample_sender, sample_receiver) = mpsc::channel::<Vec<MetricSample>>();
    let process_id = std::process::id();
    let schedule = SamplingSchedule {
        cpu: Duration::from_millis(200),
        memory: Duration::from_millis(200),
        disk: Duration::from_millis(400),
        network: Duration::from_millis(400),
        gpu: Duration::from_secs(1),
    };
    let mut collector = MetricCollector::start_with_factory(
        1,
        || Ok(Box::new(WindowsMetricSource::new()) as Box<dyn MetricSource>),
        schedule,
        move |_, samples| {
            sample_sender
                .send(samples.to_vec())
                .map_err(|error| MetricSubmitError::Fatal(error.to_string()))
        },
    )
    .expect("Windows metric source should initialize on the sampler thread");

    let deadline = Instant::now() + Duration::from_secs(8);
    let mut has_physical_memory = false;
    let mut has_system_cpu = false;
    let mut has_current_process_working_set = false;
    let mut has_disk_counter_status = false;
    let mut has_network_counter_status = false;
    let mut has_gpu_capability_status = false;
    let mut has_explicit_temperature_power_status = false;
    while Instant::now() < deadline {
        let Ok(batch) = sample_receiver.recv_timeout(Duration::from_millis(500)) else {
            continue;
        };
        for sample in batch {
            match sample.metric_type {
                MetricType::PhysicalMemoryTotalBytes
                    if sample.collection_status == CollectionStatus::Available
                        && sample.metric_value.is_some_and(|value| value > 0.0) =>
                {
                    has_physical_memory = true;
                }
                MetricType::SystemCpuUtilizationPercent
                    if sample.collection_status == CollectionStatus::Available
                        && sample
                            .metric_value
                            .is_some_and(|value| (0.0..=100.0).contains(&value)) =>
                {
                    has_system_cpu = true;
                }
                MetricType::ProcessWorkingSetBytes
                    if sample.collection_status == CollectionStatus::Available
                        && sample
                            .process_instance_id
                            .is_some_and(|identity| identity.process_id == process_id)
                        && sample.metric_value.is_some_and(|value| value > 0.0) =>
                {
                    has_current_process_working_set = true;
                }
                MetricType::DiskReadBytesPerSecond
                | MetricType::DiskWriteBytesPerSecond
                | MetricType::DiskReadOperationsPerSecond
                | MetricType::DiskWriteOperationsPerSecond
                    if sample.collection_status != CollectionStatus::Failed =>
                {
                    has_disk_counter_status = true;
                }
                MetricType::NetworkTotalDownloadBytesPerSecond
                | MetricType::NetworkTotalUploadBytesPerSecond
                    if sample.collection_status != CollectionStatus::Failed =>
                {
                    has_network_counter_status = true;
                }
                MetricType::GpuEngineUtilizationPercent
                | MetricType::GpuDedicatedMemoryBytes
                | MetricType::GpuSharedMemoryBytes
                    if sample.collection_status != CollectionStatus::Failed =>
                {
                    has_gpu_capability_status = true;
                }
                MetricType::TemperatureCelsius | MetricType::PowerWatts
                    if sample.collection_status == CollectionStatus::Unsupported
                        && sample.metric_value.is_none() =>
                {
                    has_explicit_temperature_power_status = true;
                }
                _ => {}
            }
        }

        if has_physical_memory
            && has_system_cpu
            && has_current_process_working_set
            && has_disk_counter_status
            && has_network_counter_status
            && has_gpu_capability_status
            && has_explicit_temperature_power_status
        {
            break;
        }
    }

    collector.request_stop();
    let stats = collector.join().expect("sampler resources should release");
    assert!(stats.samples_submitted > 0);
    assert!(
        has_physical_memory,
        "real physical memory sample was not observed"
    );
    assert!(has_system_cpu, "real system CPU sample was not observed");
    assert!(
        has_current_process_working_set,
        "real working-set sample for the test process was not observed"
    );
    assert!(
        has_disk_counter_status,
        "disk counters returned neither real values nor an explicit non-failed status"
    );
    assert!(
        has_network_counter_status,
        "network counters returned neither real values nor an explicit non-failed status"
    );
    assert!(
        has_gpu_capability_status,
        "GPU counters returned neither real values nor an explicit non-failed status"
    );
    assert!(
        has_explicit_temperature_power_status,
        "unsupported temperature and power sources were not reported explicitly"
    );
}
