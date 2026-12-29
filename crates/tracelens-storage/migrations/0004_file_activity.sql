CREATE TABLE file_activity (
    activity_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER REFERENCES sessions(session_id) ON DELETE CASCADE,
    source INTEGER NOT NULL CHECK (source IN (1, 2)),
    timestamp_unix_ns INTEGER,
    operation INTEGER NOT NULL,
    process_id INTEGER CHECK (process_id BETWEEN 0 AND 4294967295),
    thread_id INTEGER CHECK (thread_id BETWEEN 0 AND 4294967295),
    volume_id TEXT,
    identity_scope TEXT,
    file_identity_kind INTEGER,
    file_identity BLOB,
    parent_file_identity BLOB,
    path TEXT,
    file_name TEXT,
    size_bytes INTEGER CHECK (size_bytes IS NULL OR size_bytes >= 0),
    journal_id TEXT,
    usn INTEGER,
    reason_bits INTEGER,
    usn_timestamp_filetime INTEGER,
    usn_name_utf16 BLOB,
    evidence TEXT NOT NULL,
    CHECK ((source = 1 AND journal_id IS NULL AND usn IS NULL) OR
           (source = 2 AND journal_id IS NOT NULL AND usn IS NOT NULL))
);

CREATE INDEX idx_file_activity_session_time_id
    ON file_activity(session_id, timestamp_unix_ns DESC, activity_id DESC);
CREATE INDEX idx_file_activity_file_time
    ON file_activity(volume_id, file_identity_kind, file_identity, timestamp_unix_ns DESC, activity_id DESC);
CREATE INDEX idx_file_activity_path_time
    ON file_activity(path COLLATE NOCASE, timestamp_unix_ns DESC, activity_id DESC);
CREATE INDEX idx_file_activity_process_time
    ON file_activity(session_id, process_id, timestamp_unix_ns DESC, activity_id DESC);
CREATE INDEX idx_file_activity_source_time
    ON file_activity(source, timestamp_unix_ns DESC, activity_id DESC);
CREATE UNIQUE INDEX idx_file_activity_usn_deduplicate
    ON file_activity(volume_id, journal_id, usn)
    WHERE source = 2 AND volume_id IS NOT NULL AND journal_id IS NOT NULL AND usn IS NOT NULL;

CREATE TABLE usn_journal_state (
    volume_id TEXT PRIMARY KEY,
    volume_root TEXT NOT NULL,
    journal_id TEXT NOT NULL,
    last_read_usn INTEGER NOT NULL,
    first_usn INTEGER NOT NULL,
    next_usn INTEGER NOT NULL,
    continuity_status TEXT NOT NULL CHECK (continuity_status IN ('continuous', 'gap', 'unsupported', 'unavailable')),
    gap_message TEXT,
    updated_at_unix_ns INTEGER NOT NULL
);

CREATE INDEX idx_usn_journal_state_status
    ON usn_journal_state(continuity_status, updated_at_unix_ns DESC);
