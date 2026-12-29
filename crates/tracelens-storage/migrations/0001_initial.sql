CREATE TABLE sessions (
    session_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('recording', 'completed', 'interrupted', 'failed')),
    started_at_unix_ns INTEGER NOT NULL,
    ended_at_unix_ns INTEGER,
    etl_path TEXT,
    event_count INTEGER NOT NULL DEFAULT 0 CHECK (event_count >= 0),
    etw_events_lost INTEGER NOT NULL DEFAULT 0 CHECK (etw_events_lost >= 0),
    etw_log_buffers_lost INTEGER NOT NULL DEFAULT 0 CHECK (etw_log_buffers_lost >= 0),
    etw_realtime_buffers_lost INTEGER NOT NULL DEFAULT 0 CHECK (etw_realtime_buffers_lost >= 0),
    collector_queue_drops INTEGER NOT NULL DEFAULT 0 CHECK (collector_queue_drops >= 0),
    storage_queue_drops INTEGER NOT NULL DEFAULT 0 CHECK (storage_queue_drops >= 0),
    decode_errors INTEGER NOT NULL DEFAULT 0 CHECK (decode_errors >= 0),
    callback_panics INTEGER NOT NULL DEFAULT 0 CHECK (callback_panics >= 0),
    last_error TEXT
);

CREATE TABLE events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    timestamp_unix_ns INTEGER NOT NULL,
    kind INTEGER NOT NULL CHECK (kind = 1),
    process_action INTEGER NOT NULL CHECK (process_action IN (1, 2)),
    process_id INTEGER NOT NULL CHECK (process_id BETWEEN 0 AND 4294967295),
    parent_process_id INTEGER CHECK (parent_process_id BETWEEN 0 AND 4294967295),
    image_name TEXT,
    command_line TEXT
);

CREATE INDEX idx_events_session_time_id
    ON events(session_id, timestamp_unix_ns, event_id);
CREATE INDEX idx_events_session_process_time
    ON events(session_id, process_id, timestamp_unix_ns, event_id);
CREATE INDEX idx_sessions_started_time_id
    ON sessions(started_at_unix_ns DESC, session_id DESC);
