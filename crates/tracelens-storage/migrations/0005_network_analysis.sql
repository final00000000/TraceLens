CREATE TABLE network_connections (
    network_connection_row_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    provider_guid TEXT NOT NULL,
    connection_source_key TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    first_observed_at_unix_ns INTEGER NOT NULL,
    last_observed_at_unix_ns INTEGER NOT NULL,
    ended_at_unix_ns INTEGER,
    lifecycle TEXT NOT NULL CHECK (lifecycle IN (
        'attempting', 'established', 'closed', 'failed', 'reset', 'timed_out',
        'identity_reused_without_close', 'unknown'
    )),
    timeout_kind TEXT CHECK (timeout_kind IS NULL OR timeout_kind IN (
        'connect_request', 'retransmission', 'keep_alive', 'disconnect'
    )),
    protocol INTEGER,
    local_address TEXT,
    local_port INTEGER CHECK (local_port BETWEEN 0 AND 65535),
    remote_address TEXT,
    remote_port INTEGER CHECK (remote_port BETWEEN 0 AND 65535),
    process_id INTEGER CHECK (process_id BETWEEN 0 AND 4294967295),
    process_start_key TEXT,
    process_attributed_at_unix_ns INTEGER,
    transmitted_bytes INTEGER NOT NULL DEFAULT 0 CHECK (transmitted_bytes >= 0),
    received_bytes INTEGER NOT NULL DEFAULT 0 CHECK (received_bytes >= 0),
    retransmitted_bytes INTEGER NOT NULL DEFAULT 0 CHECK (retransmitted_bytes >= 0),
    retransmission_count INTEGER NOT NULL DEFAULT 0 CHECK (retransmission_count >= 0),
    provider_reported_retransmission_count INTEGER CHECK (
        provider_reported_retransmission_count IS NULL OR provider_reported_retransmission_count >= 0
    ),
    observation_count INTEGER NOT NULL DEFAULT 0 CHECK (observation_count >= 0),
    UNIQUE (session_id, provider_guid, connection_source_key, generation)
);

CREATE INDEX idx_network_connections_session_time
    ON network_connections(session_id, first_observed_at_unix_ns, network_connection_row_id);
CREATE INDEX idx_network_connections_session_pid_time
    ON network_connections(session_id, process_id, first_observed_at_unix_ns, network_connection_row_id);
CREATE INDEX idx_network_connections_identity_active
    ON network_connections(session_id, provider_guid, connection_source_key, generation DESC, ended_at_unix_ns);

CREATE TABLE network_events (
    network_event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    network_connection_row_id INTEGER REFERENCES network_connections(network_connection_row_id) ON DELETE SET NULL,
    timestamp_unix_ns INTEGER NOT NULL,
    provider_guid TEXT NOT NULL,
    provider_name TEXT NOT NULL,
    provider_event_id INTEGER NOT NULL CHECK (provider_event_id BETWEEN 0 AND 65535),
    provider_event_version INTEGER NOT NULL CHECK (provider_event_version BETWEEN 0 AND 255),
    event_kind TEXT NOT NULL CHECK (event_kind IN (
        'attempt', 'established', 'closed', 'reconnect', 'transmit', 'receive',
        'retransmit', 'connect_failed', 'reset', 'timeout', 'other'
    )),
    timeout_kind TEXT CHECK (timeout_kind IN (
        'connect_request', 'retransmission', 'keep_alive', 'disconnect'
    )),
    protocol INTEGER,
    local_address TEXT,
    local_port INTEGER CHECK (local_port BETWEEN 0 AND 65535),
    remote_address TEXT,
    remote_port INTEGER CHECK (remote_port BETWEEN 0 AND 65535),
    process_id INTEGER CHECK (process_id BETWEEN 0 AND 4294967295),
    process_start_key TEXT,
    connection_source_key TEXT,
    status INTEGER CHECK (status BETWEEN 0 AND 4294967295),
    bytes INTEGER CHECK (bytes IS NULL OR bytes >= 0),
    reported_retransmission_count INTEGER CHECK (
        reported_retransmission_count IS NULL OR reported_retransmission_count >= 0
    ),
    connection_state INTEGER CHECK (connection_state BETWEEN 0 AND 4294967295),
    direction TEXT NOT NULL CHECK (direction IN ('transmit', 'receive', 'unknown'))
);

CREATE INDEX idx_network_events_session_time_id
    ON network_events(session_id, timestamp_unix_ns, network_event_id);
CREATE INDEX idx_network_events_session_provider_time
    ON network_events(session_id, provider_guid, timestamp_unix_ns, network_event_id);
CREATE INDEX idx_network_events_session_pid_time
    ON network_events(session_id, process_id, timestamp_unix_ns, network_event_id);
CREATE INDEX idx_network_events_connection_time
    ON network_events(network_connection_row_id, timestamp_unix_ns, network_event_id);

CREATE TABLE network_collection_statistics (
    session_id INTEGER PRIMARY KEY REFERENCES sessions(session_id) ON DELETE CASCADE,
    etw_events_lost INTEGER NOT NULL DEFAULT 0 CHECK (etw_events_lost >= 0),
    etw_log_buffers_lost INTEGER NOT NULL DEFAULT 0 CHECK (etw_log_buffers_lost >= 0),
    etw_realtime_buffers_lost INTEGER NOT NULL DEFAULT 0 CHECK (etw_realtime_buffers_lost >= 0),
    callbacks_seen INTEGER NOT NULL DEFAULT 0 CHECK (callbacks_seen >= 0),
    queue_dropped_events INTEGER NOT NULL DEFAULT 0 CHECK (queue_dropped_events >= 0),
    queue_saturated_events INTEGER NOT NULL DEFAULT 0 CHECK (queue_saturated_events >= 0),
    consumer_disconnected_drops INTEGER NOT NULL DEFAULT 0 CHECK (consumer_disconnected_drops >= 0),
    decode_errors INTEGER NOT NULL DEFAULT 0 CHECK (decode_errors >= 0),
    callback_panics INTEGER NOT NULL DEFAULT 0 CHECK (callback_panics >= 0),
    storage_queue_drops INTEGER NOT NULL DEFAULT 0 CHECK (storage_queue_drops >= 0),
    storage_write_failed_events INTEGER NOT NULL DEFAULT 0 CHECK (storage_write_failed_events >= 0),
    last_decode_error TEXT,
    last_storage_error TEXT,
    updated_at_unix_ns INTEGER NOT NULL
);
