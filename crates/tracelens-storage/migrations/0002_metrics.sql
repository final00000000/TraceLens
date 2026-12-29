CREATE TABLE monitor_runs (
    run_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('recording', 'completed', 'interrupted', 'failed')),
    started_at_unix_ns INTEGER NOT NULL,
    ended_at_unix_ns INTEGER,
    sample_count INTEGER NOT NULL DEFAULT 0 CHECK (sample_count >= 0),
    dropped_samples INTEGER NOT NULL DEFAULT 0 CHECK (dropped_samples >= 0),
    last_error TEXT
);

CREATE TABLE metric_samples (
    metric_id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES monitor_runs(run_id) ON DELETE CASCADE,
    timestamp_unix_ns INTEGER NOT NULL,
    metric_type TEXT NOT NULL,
    metric_value REAL,
    unit TEXT NOT NULL,
    source TEXT NOT NULL,
    scope TEXT,
    process_id INTEGER CHECK (process_id BETWEEN 0 AND 4294967295),
    process_creation_time_100ns INTEGER CHECK (process_creation_time_100ns >= 0),
    collection_status TEXT NOT NULL CHECK (collection_status IN (
        'available', 'partial', 'first_sample', 'counter_reset', 'no_data', 'unsupported', 'failed'
    )),
    error_message TEXT,
    CHECK ((process_id IS NULL) = (process_creation_time_100ns IS NULL)),
    CHECK (
        (collection_status IN ('available', 'partial') AND metric_value IS NOT NULL) OR
        (collection_status NOT IN ('available', 'partial') AND metric_value IS NULL)
    )
);

CREATE INDEX idx_metrics_run_time_id
    ON metric_samples(run_id, timestamp_unix_ns, metric_id);
CREATE INDEX idx_metrics_run_type_time_id
    ON metric_samples(run_id, metric_type, timestamp_unix_ns, metric_id);
CREATE INDEX idx_metrics_run_process_time_id
    ON metric_samples(run_id, process_id, process_creation_time_100ns, timestamp_unix_ns, metric_id);
CREATE INDEX idx_metrics_timestamp
    ON metric_samples(timestamp_unix_ns, metric_id);
CREATE INDEX idx_monitor_runs_started
    ON monitor_runs(started_at_unix_ns DESC, run_id DESC);
