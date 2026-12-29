CREATE TABLE diagnostic_history (
    history_id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL REFERENCES diagnostic_tasks(task_id),
    title TEXT NOT NULL,
    notes TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    archived INTEGER NOT NULL DEFAULT 0 CHECK (archived IN (0, 1)),
    created_at_unix_ns INTEGER NOT NULL,
    updated_at_unix_ns INTEGER NOT NULL CHECK (updated_at_unix_ns >= created_at_unix_ns),
    start_unix_ns INTEGER NOT NULL,
    end_unix_ns INTEGER NOT NULL CHECK (end_unix_ns >= start_unix_ns),
    scenario_id TEXT NOT NULL,
    case_type_json TEXT NOT NULL,
    severity_json TEXT NOT NULL,
    algorithm_version TEXT NOT NULL,
    report_json TEXT NOT NULL
);

CREATE INDEX idx_diagnostic_history_creation ON diagnostic_history(created_at_unix_ns DESC, history_id DESC);
CREATE INDEX idx_diagnostic_history_active ON diagnostic_history(created_at_unix_ns DESC, history_id DESC) WHERE archived = 0;
CREATE INDEX idx_diagnostic_history_scenario ON diagnostic_history(scenario_id, created_at_unix_ns DESC, history_id DESC);
CREATE INDEX idx_diagnostic_history_case_type ON diagnostic_history(case_type_json, created_at_unix_ns DESC, history_id DESC);
CREATE INDEX idx_diagnostic_history_severity ON diagnostic_history(severity_json, created_at_unix_ns DESC, history_id DESC);
CREATE INDEX idx_diagnostic_history_interval ON diagnostic_history(end_unix_ns, start_unix_ns);

CREATE TABLE diagnostic_history_processes (
    history_id INTEGER NOT NULL REFERENCES diagnostic_history(history_id) ON DELETE CASCADE,
    session_id INTEGER NOT NULL,
    process_instance_id TEXT NOT NULL,
    pid INTEGER NOT NULL,
    PRIMARY KEY (history_id, session_id, process_instance_id, pid)
);

CREATE INDEX idx_diagnostic_history_process ON diagnostic_history_processes(session_id, process_instance_id, pid, history_id);

CREATE TABLE diagnostic_history_tags (
    history_id INTEGER NOT NULL REFERENCES diagnostic_history(history_id) ON DELETE CASCADE,
    tag TEXT NOT NULL,
    PRIMARY KEY (history_id, tag)
);

CREATE INDEX idx_diagnostic_history_tag ON diagnostic_history_tags(tag, history_id);

CREATE TABLE knowledge_cases (
    case_id INTEGER PRIMARY KEY AUTOINCREMENT,
    history_id INTEGER REFERENCES diagnostic_history(history_id) ON DELETE SET NULL,
    task_id INTEGER NOT NULL REFERENCES diagnostic_tasks(task_id),
    title TEXT NOT NULL,
    problem_description TEXT NOT NULL,
    environment TEXT NOT NULL,
    symptoms TEXT NOT NULL,
    diagnostic_process TEXT NOT NULL,
    solution TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    created_at_unix_ns INTEGER NOT NULL,
    evidence_json TEXT NOT NULL,
    candidates_json TEXT NOT NULL,
    evidence_truncated INTEGER NOT NULL CHECK (evidence_truncated IN (0, 1)),
    confirmation_json TEXT,
    confidence_json TEXT NOT NULL,
    archived INTEGER NOT NULL DEFAULT 0 CHECK (archived IN (0, 1))
);

CREATE INDEX idx_knowledge_case_creation ON knowledge_cases(created_at_unix_ns DESC, case_id DESC);
CREATE INDEX idx_knowledge_case_history ON knowledge_cases(history_id);
CREATE INDEX idx_knowledge_case_active ON knowledge_cases(created_at_unix_ns DESC, case_id DESC) WHERE archived = 0;

CREATE TABLE knowledge_case_tags (
    case_id INTEGER NOT NULL REFERENCES knowledge_cases(case_id) ON DELETE CASCADE,
    tag TEXT NOT NULL,
    PRIMARY KEY (case_id, tag)
);

CREATE INDEX idx_knowledge_case_tag ON knowledge_case_tags(tag, case_id);

CREATE TABLE knowledge_exports (
    export_id INTEGER PRIMARY KEY AUTOINCREMENT,
    history_id INTEGER REFERENCES diagnostic_history(history_id) ON DELETE SET NULL,
    template TEXT NOT NULL,
    format TEXT NOT NULL CHECK (format IN ('json', 'markdown', 'html', 'pdf')),
    redacted INTEGER NOT NULL CHECK (redacted IN (0, 1)),
    created_at_unix_ns INTEGER NOT NULL
);

CREATE INDEX idx_knowledge_export_creation ON knowledge_exports(created_at_unix_ns DESC, export_id DESC);
CREATE INDEX idx_knowledge_export_history ON knowledge_exports(history_id);
