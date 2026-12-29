CREATE TABLE profiler_runs (
    run_id INTEGER PRIMARY KEY,
    name TEXT NOT NULL CHECK (length(trim(name)) > 0),
    state TEXT NOT NULL CHECK (state IN ('recording', 'completed', 'failed', 'interrupted')),
    depth TEXT NOT NULL CHECK (depth IN ('light', 'deep')),
    started_at_unix_ns INTEGER NOT NULL,
    ended_at_unix_ns INTEGER,
    config_json TEXT NOT NULL CHECK (length(config_json) <= 262144),
    stats_json TEXT NOT NULL DEFAULT '{}',
    sample_count INTEGER NOT NULL DEFAULT 0 CHECK (sample_count >= 0),
    dropped_samples INTEGER NOT NULL DEFAULT 0 CHECK (dropped_samples >= 0),
    last_error TEXT
);

CREATE INDEX idx_profiler_runs_started
    ON profiler_runs(started_at_unix_ns DESC, run_id DESC);

CREATE TABLE profiler_samples (
    sample_row_id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL REFERENCES profiler_runs(run_id) ON DELETE CASCADE,
    sample_id TEXT NOT NULL,
    qpc_timestamp INTEGER NOT NULL,
    process_id INTEGER,
    thread_id INTEGER NOT NULL,
    process_instance_id TEXT,
    stack_status TEXT NOT NULL,
    symbol_status TEXT NOT NULL,
    sample_json TEXT NOT NULL CHECK (length(sample_json) <= 1048576),
    UNIQUE(run_id, sample_id)
);

CREATE INDEX idx_profiler_samples_run_time
    ON profiler_samples(run_id, qpc_timestamp, sample_row_id);
CREATE INDEX idx_profiler_samples_run_pid_time
    ON profiler_samples(run_id, process_id, qpc_timestamp, sample_row_id);
CREATE INDEX idx_profiler_samples_run_tid_time
    ON profiler_samples(run_id, thread_id, qpc_timestamp, sample_row_id);
