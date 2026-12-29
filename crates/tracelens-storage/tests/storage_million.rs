use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

use tracelens_model::{ProcessAction, ProcessEvent, TraceEvent, TraceEventKind};
use tracelens_storage::{
    EventOrder, EventQuery, SessionState, SessionStatistics, StorageService, StorageServiceOptions,
};

const EVENT_COUNT: u32 = 1_000_000;
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempDirectory(PathBuf);

impl TempDirectory {
    fn new() -> Self {
        let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "tracelens-million-storage-{}-{sequence}",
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

fn event(index: u32) -> TraceEvent {
    TraceEvent {
        timestamp: UNIX_EPOCH + Duration::from_nanos(u64::from(index)),
        kind: TraceEventKind::Process(ProcessEvent {
            action: if index.is_multiple_of(2) {
                ProcessAction::Started
            } else {
                ProcessAction::Exited
            },
            process_id: 10_000 + (index % 50_000),
            parent_process_id: Some(4),
            image_name: Some("synthetic-process.exe".to_owned()),
            command_line: None,
        }),
    }
}

#[derive(Debug)]
struct BenchmarkSnapshot {
    cpu_name: String,
    logical_processors: u32,
    physical_memory_bytes: u64,
    windows_caption: String,
    windows_version: String,
    process_cpu_seconds: f64,
    process_working_set_bytes: u64,
}

fn benchmark_snapshot() -> Option<BenchmarkSnapshot> {
    let pid = std::process::id();
    let script = format!(
        "$ErrorActionPreference='Stop'; $os=Get-CimInstance Win32_OperatingSystem; $cs=Get-CimInstance Win32_ComputerSystem; $cpus=@(Get-CimInstance Win32_Processor); $p=Get-Process -Id {pid}; $cpu=($cpus | Select-Object -First 1 -ExpandProperty Name); $logical=($cpus | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum; [Console]::WriteLine(('{{0}}|{{1}}|{{2}}|{{3}}|{{4}}|{{5}}|{{6}}' -f $cpu,$logical,$cs.TotalPhysicalMemory,$os.Caption,$os.Version,$p.CPU,$p.WorkingSet64))"
    );
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let output = String::from_utf8(output.stdout).ok()?;
    let fields = output.trim().split('|').collect::<Vec<_>>();
    if fields.len() != 7 {
        return None;
    }
    Some(BenchmarkSnapshot {
        cpu_name: fields[0].to_owned(),
        logical_processors: fields[1].parse().ok()?,
        physical_memory_bytes: fields[2].parse().ok()?,
        windows_caption: fields[3].to_owned(),
        windows_version: fields[4].to_owned(),
        process_cpu_seconds: fields[5].parse().ok()?,
        process_working_set_bytes: fields[6].parse().ok()?,
    })
}

fn trace_storage_bytes(database_path: &std::path::Path) -> u64 {
    [
        database_path.to_path_buf(),
        PathBuf::from(format!("{}-wal", database_path.display())),
        PathBuf::from(format!("{}-shm", database_path.display())),
    ]
    .into_iter()
    .filter_map(|path| fs::metadata(path).ok().map(|metadata| metadata.len()))
    .sum()
}

#[test]
#[ignore = "one-million-event throughput and durability workload"]
fn persists_and_queries_one_million_synthetic_events() {
    let directory = TempDirectory::new();
    let database_path = directory.0.join("million.sqlite3");
    let options = StorageServiceOptions {
        database_path: database_path.clone(),
        etl_directory: directory.0.join("etl"),
        ingest_queue_capacity: 4096,
        collector_queue_capacity: 64,
        batch_size: 512,
        flush_interval: Duration::from_millis(40),
    };
    let service = StorageService::start(options).expect("start isolated SQLite worker");
    let session = service
        .create_session("one million synthetic events")
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();

    let machine_before = benchmark_snapshot();
    let started = Instant::now();
    for index in 0..EVENT_COUNT {
        service
            .submit_blocking(session.session_id, event(index))
            .unwrap_or_else(|error| panic!("submit event {index}: {error}"));
    }
    let flush = service.flush().unwrap().recv().unwrap().unwrap();
    let elapsed = started.elapsed();
    let machine_after = benchmark_snapshot();

    assert_eq!(flush.persisted_events, u64::from(EVENT_COUNT));
    assert_eq!(flush.dropped_events, 0);
    assert_eq!(flush.write_failed_events, 0);
    assert_eq!(flush.queue_saturated_events, 0);

    let stored_session = service
        .finish_session(
            session.session_id,
            SessionState::Completed,
            SessionStatistics::default(),
        )
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert_eq!(stored_session.event_count, u64::from(EVENT_COUNT));

    let last_page = service
        .query_events(EventQuery {
            session_id: session.session_id,
            after: None,
            from: None,
            through: None,
            process_id: Some(10_000 + (EVENT_COUNT - 1) % 50_000),
            order: EventOrder::OldestFirst,
            limit: 10_000,
        })
        .unwrap()
        .recv()
        .unwrap()
        .unwrap();
    assert!(!last_page.is_empty());

    let storage_bytes = trace_storage_bytes(&database_path);
    let mib_per_second = storage_bytes as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64();
    let machine_details = match (machine_before, machine_after) {
        (Some(before), Some(after)) => {
            let cpu_seconds = (after.process_cpu_seconds - before.process_cpu_seconds).max(0.0);
            let logical_processors = after.logical_processors.max(1);
            format!(
                "hardware_cpu={:?} | logical_processors={} | physical_memory_bytes={} | windows={:?} {} | process_cpu_seconds={:.3} | normalized_cpu_percent={:.1} | process_working_set_bytes={}",
                after.cpu_name,
                logical_processors,
                after.physical_memory_bytes,
                after.windows_caption,
                after.windows_version,
                cpu_seconds,
                cpu_seconds / elapsed.as_secs_f64() / f64::from(logical_processors) * 100.0,
                after.process_working_set_bytes,
            )
        }
        _ => "hardware_cpu=unavailable | logical_processors=unavailable | physical_memory_bytes=unavailable | windows=unavailable | process_cpu_and_memory=unavailable".to_owned(),
    };
    eprintln!(
        "TraceLens million-event storage benchmark | workload={EVENT_COUNT} synthetic process events | elapsed={:.3}s | throughput={:.0} events/s | db_plus_wal={:.1} MiB | storage_throughput={mib_per_second:.1} MiB/s | losses={} | {machine_details} | target_arch={} | computer={}",
        elapsed.as_secs_f64(),
        f64::from(EVENT_COUNT) / elapsed.as_secs_f64(),
        storage_bytes as f64 / (1024.0 * 1024.0),
        flush.dropped_events,
        std::env::consts::ARCH,
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".to_owned()),
    );

    service.shutdown().unwrap();
}
