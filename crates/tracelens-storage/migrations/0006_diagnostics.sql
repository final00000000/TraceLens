CREATE TABLE diagnostic_rules (
    rule_id TEXT NOT NULL CHECK (length(trim(rule_id)) BETWEEN 1 AND 256),
    rule_version INTEGER NOT NULL CHECK (rule_version > 0),
    schema_version INTEGER NOT NULL CHECK (schema_version > 0),
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    rule_json TEXT NOT NULL,
    updated_at_unix_ns INTEGER NOT NULL,
    PRIMARY KEY (rule_id, rule_version)
);

CREATE UNIQUE INDEX idx_diagnostic_rules_one_enabled_version
    ON diagnostic_rules(rule_id) WHERE enabled = 1;
CREATE INDEX idx_diagnostic_rules_enabled_priority
    ON diagnostic_rules(enabled, rule_id, rule_version DESC);

CREATE TABLE diagnostic_tasks (
    task_id INTEGER PRIMARY KEY AUTOINCREMENT,
    scenario_id TEXT NOT NULL CHECK (length(trim(scenario_id)) BETWEEN 1 AND 128),
    state TEXT NOT NULL CHECK (state IN (
        'pending', 'checking_sources', 'awaiting_consent', 'collecting', 'analyzing',
        'completed', 'cancelled', 'timed_out', 'failed', 'interrupted'
    )),
    created_at_unix_ns INTEGER NOT NULL,
    updated_at_unix_ns INTEGER NOT NULL,
    timeout_at_unix_ns INTEGER NOT NULL,
    session_id INTEGER REFERENCES sessions(session_id) ON DELETE SET NULL,
    monitor_run_id INTEGER REFERENCES monitor_runs(run_id) ON DELETE SET NULL,
    error_message TEXT,
    report_json TEXT,
    CHECK (updated_at_unix_ns >= created_at_unix_ns),
    CHECK (timeout_at_unix_ns > created_at_unix_ns)
);

CREATE INDEX idx_diagnostic_tasks_history
    ON diagnostic_tasks(created_at_unix_ns DESC, task_id DESC);
CREATE INDEX idx_diagnostic_tasks_state_updated
    ON diagnostic_tasks(state, updated_at_unix_ns DESC, task_id DESC);
CREATE INDEX idx_diagnostic_tasks_session
    ON diagnostic_tasks(session_id, created_at_unix_ns DESC, task_id DESC);
CREATE INDEX idx_diagnostic_tasks_monitor_run
    ON diagnostic_tasks(monitor_run_id, created_at_unix_ns DESC, task_id DESC);

CREATE TABLE diagnostic_rule_executions (
    task_id INTEGER NOT NULL REFERENCES diagnostic_tasks(task_id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    rule_version INTEGER NOT NULL CHECK (rule_version > 0),
    priority INTEGER NOT NULL,
    execution_json TEXT NOT NULL,
    PRIMARY KEY (task_id, rule_id, rule_version)
);

CREATE INDEX idx_diagnostic_rule_executions_task_priority
    ON diagnostic_rule_executions(task_id, priority DESC, rule_id, rule_version DESC);
