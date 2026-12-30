use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::Connection;
#[cfg(windows)]
use tracelens_metrics::CollectionStatus;
use tracelens_metrics::{
    MetricGroup, MetricSample, MetricSource, MetricType, ProcessInstanceId, SamplingSchedule,
};
#[cfg(windows)]
use tracelens_platform_windows::WindowsMetricSource;
use tracelens_storage::{
    MetricOrder, MetricQuery, MonitorRunState, StorageService, StorageServiceOptions,
};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempDirectory(PathBuf);

impl TempDirectory {
    fn new() -> Self {
        let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "tracelens-metric-service-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct CpuSource {
    value: f64,
}

impl MetricSource for CpuSource {
    fn sample(&mut self, group: MetricGroup, timestamp: SystemTime) -> Vec<MetricSample> {
        if group != MetricGroup::Cpu {
            return Vec::new();
        }
        self.value += 1.0;
        vec![MetricSample::available(
            timestamp,
            MetricType::SystemCpuUtilizationPercent,
            self.value,
            "metric-service-test-source",
            Some("system".to_owned()),
            None,
        )]
    }
}

#[test]
fn process_filter_and_bounded_retention_purge_are_persisted() {
    let directory = TempDirectory::new();
    let service = StorageService::start(options(&directory)).unwrap();
    let run = service
        .create_monitor_run("metric process and retention")
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    let identity = ProcessInstanceId {
        process_id: 41,
        creation_time_100ns: 100_000,
    };
    service
        .try_submit_metrics(
            run.run_id,
            vec![
                MetricSample::available(
                    UNIX_EPOCH + Duration::from_secs(1),
                    MetricType::ProcessWorkingSetBytes,
                    1024.0,
                    "storage-test",
                    None,
                    Some(identity),
                ),
                MetricSample::available(
                    UNIX_EPOCH + Duration::from_secs(10),
                    MetricType::ProcessWorkingSetBytes,
                    2048.0,
                    "storage-test",
                    None,
                    Some(identity),
                ),
                MetricSample::available(
                    UNIX_EPOCH + Duration::from_secs(10),
                    MetricType::PhysicalMemoryUsedBytes,
                    4096.0,
                    "storage-test",
                    Some("system".to_owned()),
                    None,
                ),
            ],
        )
        .unwrap();
    service
        .finish_monitor_run(run.run_id, MonitorRunState::Completed, None)
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();

    let process_page = service
        .query_metrics(MetricQuery {
            run_id: run.run_id,
            after: None,
            from: None,
            through: None,
            metric_type: Some(MetricType::ProcessWorkingSetBytes),
            process_id: Some(41),
            process_creation_time_100ns: Some(100_000),
            limit: 10,
            order: MetricOrder::NewestFirst,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(process_page.len(), 2);
    assert_eq!(process_page[0].sample.metric_value, Some(2048.0));

    let purged = service
        .purge_metrics_before(UNIX_EPOCH + Duration::from_secs(5), 1)
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(purged, 1, "purge honors the configured batch limit");
    let remaining = service
        .query_metrics(MetricQuery {
            run_id: run.run_id,
            after: None,
            from: None,
            through: None,
            metric_type: None,
            process_id: None,
            process_creation_time_100ns: None,
            limit: 10,
            order: MetricOrder::NewestFirst,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(remaining.len(), 2);
    service.shutdown().unwrap();
}

#[test]
fn bounded_metric_queue_reports_saturation_without_faking_persistence() {
    let directory = TempDirectory::new();
    let service = StorageService::start(options(&directory)).unwrap();
    let run = service
        .create_monitor_run("metric queue backpressure")
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    let lock = Connection::open(directory.0.join("metrics.sqlite3")).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE;").unwrap();
    let timestamp = SystemTime::now();
    let sample = || {
        MetricSample::available(
            timestamp,
            MetricType::SystemCpuUtilizationPercent,
            12.5,
            "storage-test",
            Some("system".to_owned()),
            None,
        )
    };
    service
        .try_submit_metrics(run.run_id, vec![sample()])
        .unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let mut rejected = None;
    for _ in 0..20_000 {
        if let Err(error) = service.try_submit_metrics(run.run_id, vec![sample()]) {
            rejected = Some(error);
            break;
        }
    }
    let rejected = rejected.expect("bounded metric queue must report saturation");
    assert!(rejected.to_string().contains("queue is full"));
    assert!(service.metric_stats().queue_saturated_samples >= 1);
    lock.execute_batch("ROLLBACK;").unwrap();

    let stopped = service
        .stop_metric_run(run.run_id)
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert!(stopped.dropped_samples >= 1);
    assert!(service.metric_stats().persisted_samples > 0);
    service.shutdown().unwrap();
}

fn options(path: &TempDirectory) -> StorageServiceOptions {
    StorageServiceOptions::new(path.0.join("metrics.sqlite3"), path.0.join("etl"))
}

#[test]
fn monitor_run_batches_queries_and_stops_sampler() {
    let directory = TempDirectory::new();
    let service = StorageService::start(options(&directory)).unwrap();
    let started = service
        .start_metric_run(
            "metric service integration",
            || Ok(Box::new(CpuSource { value: 0.0 })),
            SamplingSchedule {
                cpu: Duration::from_millis(10),
                memory: Duration::from_secs(1),
                disk: Duration::from_secs(1),
                network: Duration::from_secs(1),
                gpu: Duration::from_secs(1),
            },
        )
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    std::thread::sleep(Duration::from_millis(35));
    let stopped = service
        .stop_metric_run(started.run_id)
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(stopped.state, MonitorRunState::Completed);
    assert!(
        stopped.sample_count >= 2,
        "samples={}",
        stopped.sample_count
    );
    assert_eq!(stopped.dropped_samples, 0);

    let page = service
        .query_metrics(MetricQuery {
            run_id: started.run_id,
            after: None,
            from: None,
            through: None,
            metric_type: Some(MetricType::SystemCpuUtilizationPercent),
            process_id: None,
            process_creation_time_100ns: None,
            limit: 10,
            order: MetricOrder::NewestFirst,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert!(page.len() >= 2);
    assert!(page[0].sample.timestamp >= page[1].sample.timestamp);
    assert_eq!(page[0].sample.source, "metric-service-test-source");

    let runs = service
        .list_monitor_runs(10)
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].run_id, started.run_id);
    assert_eq!(
        service.metric_stats().persisted_samples,
        stopped.sample_count
    );

    service
        .set_metric_retention(Some(Duration::from_secs(60)))
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    service
        .set_metric_retention(None)
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    service.shutdown().unwrap();
}

#[cfg(windows)]
#[test]
fn real_windows_metric_run_persists_system_samples_to_sqlite() {
    let directory = TempDirectory::new();
    let service = StorageService::start(options(&directory)).unwrap();
    let started = service
        .start_metric_run(
            "real Windows metric integration",
            || Ok(Box::new(WindowsMetricSource::new()) as Box<dyn MetricSource>),
            SamplingSchedule::default(),
        )
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    std::thread::sleep(Duration::from_millis(750));
    let stopped = service
        .stop_metric_run(started.run_id)
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();

    assert_eq!(stopped.state, MonitorRunState::Completed);
    assert!(stopped.sample_count > 0);
    let physical_memory = service
        .query_metrics(MetricQuery {
            run_id: started.run_id,
            after: None,
            from: None,
            through: None,
            metric_type: Some(MetricType::PhysicalMemoryTotalBytes),
            process_id: None,
            process_creation_time_100ns: None,
            limit: 10,
            order: MetricOrder::NewestFirst,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert!(
        physical_memory.iter().any(|record| {
            record.sample.collection_status == CollectionStatus::Available
                && record.sample.metric_value.is_some_and(|value| value > 0.0)
        }),
        "the real Windows memory API should persist a non-zero system total"
    );
    service.shutdown().unwrap();
}

#[test]
fn shutdown_marks_active_metric_run_interrupted_and_releases_sampler() {
    let directory = TempDirectory::new();
    let service = StorageService::start(options(&directory)).unwrap();
    let started = service
        .start_metric_run(
            "interrupted metric service integration",
            || Ok(Box::new(CpuSource { value: 0.0 })),
            SamplingSchedule::default(),
        )
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    service.shutdown().unwrap();

    let reopened = StorageService::start(options(&directory)).unwrap();
    let runs = reopened
        .list_monitor_runs(10)
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    let recovered = runs
        .iter()
        .find(|run| run.run_id == started.run_id)
        .unwrap();
    assert_eq!(recovered.state, MonitorRunState::Interrupted);
    reopened.shutdown().unwrap();
}
