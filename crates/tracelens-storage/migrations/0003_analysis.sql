CREATE TABLE analysis_relations (
    session_id INTEGER NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    algorithm_version TEXT NOT NULL,
    relation_id TEXT NOT NULL,
    relation_type_json TEXT NOT NULL,
    confidence_level_json TEXT NOT NULL,
    source_event_ids_json TEXT NOT NULL,
    source_entity_ids_json TEXT NOT NULL,
    evidence_description TEXT NOT NULL,
    start_timestamp_unix_ns INTEGER NOT NULL,
    end_timestamp_unix_ns INTEGER NOT NULL,
    PRIMARY KEY (session_id, algorithm_version, relation_id),
    CHECK (end_timestamp_unix_ns >= start_timestamp_unix_ns)
);

CREATE INDEX idx_analysis_relations_session_time
    ON analysis_relations(session_id, start_timestamp_unix_ns, relation_id);
CREATE INDEX idx_analysis_relations_session_version_time
    ON analysis_relations(session_id, algorithm_version, start_timestamp_unix_ns, relation_id);

CREATE TABLE analysis_process_instances (
    session_id INTEGER NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    algorithm_version TEXT NOT NULL,
    process_instance_id TEXT NOT NULL,
    process_id INTEGER NOT NULL CHECK (process_id BETWEEN 0 AND 4294967295),
    parent_process_id INTEGER CHECK (parent_process_id BETWEEN 0 AND 4294967295),
    start_event_id INTEGER NOT NULL REFERENCES events(event_id) ON DELETE CASCADE,
    end_event_id INTEGER REFERENCES events(event_id) ON DELETE CASCADE,
    start_timestamp_unix_ns INTEGER NOT NULL,
    end_timestamp_unix_ns INTEGER,
    image_name TEXT,
    command_line TEXT,
    parent_instance_id TEXT,
    parent_resolution_json TEXT NOT NULL,
    child_instance_ids_json TEXT NOT NULL,
    source_event_ids_json TEXT NOT NULL,
    abnormal_exit INTEGER CHECK (abnormal_exit IN (0, 1)),
    superseded_without_observed_exit INTEGER NOT NULL CHECK (superseded_without_observed_exit IN (0, 1)),
    PRIMARY KEY (session_id, algorithm_version, process_instance_id),
    CHECK (end_timestamp_unix_ns IS NULL OR end_timestamp_unix_ns >= start_timestamp_unix_ns)
);

CREATE INDEX idx_analysis_process_session_time
    ON analysis_process_instances(session_id, algorithm_version, start_timestamp_unix_ns, process_instance_id);
CREATE INDEX idx_analysis_process_pid_time
    ON analysis_process_instances(
        session_id, algorithm_version, process_id, start_timestamp_unix_ns, process_instance_id
    );

CREATE TABLE analysis_unmatched_events (
    session_id INTEGER NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    algorithm_version TEXT NOT NULL,
    event_id INTEGER NOT NULL REFERENCES events(event_id) ON DELETE CASCADE,
    process_id INTEGER NOT NULL CHECK (process_id BETWEEN 0 AND 4294967295),
    reason TEXT NOT NULL,
    candidate_process_instance_ids_json TEXT NOT NULL,
    PRIMARY KEY (session_id, algorithm_version, event_id)
);

CREATE INDEX idx_analysis_unmatched_session_version
    ON analysis_unmatched_events(session_id, algorithm_version, event_id);

CREATE TABLE analysis_process_start_bursts (
    session_id INTEGER NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    algorithm_version TEXT NOT NULL,
    cluster_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    rule_version TEXT NOT NULL,
    start_timestamp_unix_ns INTEGER NOT NULL,
    end_timestamp_unix_ns INTEGER NOT NULL,
    window_millis INTEGER NOT NULL CHECK (window_millis > 0),
    threshold INTEGER NOT NULL CHECK (threshold > 0),
    observed_count INTEGER NOT NULL CHECK (observed_count >= threshold),
    peak_window_count INTEGER NOT NULL CHECK (peak_window_count >= threshold),
    qualifying_window_count INTEGER NOT NULL CHECK (qualifying_window_count > 0),
    process_instance_ids_json TEXT NOT NULL,
    process_ids_json TEXT NOT NULL,
    source_event_ids_json TEXT NOT NULL,
    confidence_level_json TEXT NOT NULL,
    completeness_json TEXT NOT NULL,
    evidence_description TEXT NOT NULL,
    PRIMARY KEY (session_id, algorithm_version, cluster_id),
    CHECK (end_timestamp_unix_ns >= start_timestamp_unix_ns)
);

CREATE INDEX idx_analysis_bursts_session_time
    ON analysis_process_start_bursts(session_id, start_timestamp_unix_ns, cluster_id);
CREATE INDEX idx_analysis_bursts_version_time
    ON analysis_process_start_bursts(session_id, algorithm_version, start_timestamp_unix_ns, cluster_id);
