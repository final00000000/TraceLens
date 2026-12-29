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

use std::sync::{Arc, Mutex};

use app::{SharedStorage, StartupWorker, TraceLensApp};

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
        "TraceLens",
        options,
        Box::new(move |creation_context| {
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
