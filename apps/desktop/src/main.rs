mod app;
mod assistant;
mod data_sources;
mod diagnostic_plugins;
mod diagnostics;
mod knowledge;
mod knowledge_comparison;
#[allow(dead_code)]
mod plugin_repository;
mod profiler;
mod theme;
mod ui_font;
mod ui_icons;
mod ui_kit;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use app::{SharedStorage, StartupWorker, TraceLensApp};

/// Give detached profiler/query workers time to stop ETW, flush final samples,
/// and finalize their runs while StorageService is still reachable.
const WORKER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(15);

/// `TraceLensApp` and its centers own clones of the shared storage handle. The
/// profiler worker is the long-lived detached worker that keeps a clone while
/// stopping ETW and finalizing its run; once every other clone is dropped and
/// only main's handle remains, it is safe to shut StorageService down.
fn wait_for_background_workers(service: &SharedStorage, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if Arc::strong_count(service) <= 1 {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn main() -> eframe::Result {
    let service: SharedStorage = Arc::new(Mutex::new(None));
    let startup_worker: StartupWorker = Arc::new(Mutex::new(None));
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1320.0, 840.0])
            .with_min_inner_size([920.0, 620.0]),
        ..Default::default()
    };

    let app_service = Arc::clone(&service);
    let app_startup_worker = Arc::clone(&startup_worker);
    let run_result = eframe::run_native(
        "TraceLens 系统可观测性与诊断",
        options,
        Box::new(move |creation_context| {
            let font_report = ui_font::install_fonts(&creation_context.egui_ctx);
            eprintln!("{}", font_report.summary());
            Ok(Box::new(TraceLensApp::new(
                creation_context,
                app_service,
                app_startup_worker,
            )))
        }),
    );

    if let Some(worker) = startup_worker
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
        && worker.join().is_err()
    {
        eprintln!("TraceLens storage startup worker panicked during shutdown");
    }
    if !wait_for_background_workers(&service, WORKER_SHUTDOWN_TIMEOUT) {
        eprintln!(
            "TraceLens background workers did not finish within {}s; shutting storage down anyway",
            WORKER_SHUTDOWN_TIMEOUT.as_secs()
        );
    }
    if let Some(storage) = service
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
        && let Err(error) = storage.shutdown()
    {
        eprintln!("TraceLens storage shutdown failed: {error}");
    }

    run_result
}

#[cfg(test)]
mod tests {
    use super::{SharedStorage, wait_for_background_workers};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn shutdown_wait_holds_storage_until_background_holder_exits() {
        let service: SharedStorage = Arc::new(Mutex::new(None));
        let holder = Arc::clone(&service);
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            drop(holder);
        });
        let started = Instant::now();
        assert!(wait_for_background_workers(
            &service,
            Duration::from_secs(2)
        ));
        assert!(started.elapsed() >= Duration::from_millis(40));
        handle.join().unwrap();
        assert!(wait_for_background_workers(
            &service,
            Duration::from_millis(1)
        ));
    }

    #[test]
    fn shutdown_wait_times_out_when_a_worker_still_holds_storage() {
        let service: SharedStorage = Arc::new(Mutex::new(None));
        let _holder = Arc::clone(&service);
        assert!(!wait_for_background_workers(
            &service,
            Duration::from_millis(20)
        ));
    }
}
