CREATE TABLE IF NOT EXISTS projects (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    root_path   TEXT NOT NULL UNIQUE,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS scans (
    id                     INTEGER PRIMARY KEY,
    project_id             INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    status                 TEXT NOT NULL DEFAULT 'queued'
                           CHECK (status IN ('queued','running','completed','completed_with_errors','failed','cancelled')),
    network_checks_allowed INTEGER NOT NULL DEFAULT 0 CHECK (network_checks_allowed IN (0,1)),
    files_scanned          INTEGER NOT NULL DEFAULT 0,
    created_at             TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    started_at             TEXT,
    finished_at            TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_project ON scans(project_id, created_at);

CREATE TABLE IF NOT EXISTS scan_tool_results (
    id           INTEGER PRIMARY KEY,
    scan_id      INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    tool_name    TEXT NOT NULL,
    tool_version TEXT,
    state        TEXT NOT NULL CHECK (state IN ('succeeded','skipped','failed')),
    message      TEXT,
    started_at   TEXT,
    finished_at  TEXT,
    UNIQUE (scan_id, tool_name)
);

CREATE TABLE IF NOT EXISTS findings (
    id                 INTEGER PRIMARY KEY,
    scan_id            INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    tool_result_id     INTEGER NOT NULL REFERENCES scan_tool_results(id) ON DELETE CASCADE,
    fingerprint        TEXT NOT NULL,
    category           TEXT NOT NULL CHECK (category IN ('secret','code','dependency','config')),
    title              TEXT NOT NULL,
    severity           TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','informational')),
    verification       TEXT NOT NULL CHECK (verification IN ('confirmed','suspected','needs_manual_review')),
    file_path          TEXT,
    line_number        INTEGER CHECK (line_number IS NULL OR line_number > 0),
    rule_id            TEXT,
    description        TEXT,
    evidence_redacted  TEXT,
    impact             TEXT,
    recommendation     TEXT,
    created_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_findings_scan        ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity    ON findings(scan_id, severity);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);

CREATE TABLE IF NOT EXISTS finding_status_history (
    id         INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    status     TEXT NOT NULL CHECK (status IN ('open','in_progress','resolved','accepted_risk')),
    note       TEXT,
    changed_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_status_finding ON finding_status_history(finding_id, changed_at);

CREATE TABLE IF NOT EXISTS guard_events (
    id          INTEGER PRIMARY KEY,
    project_id  INTEGER REFERENCES projects(id) ON DELETE CASCADE,
    occurred_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    event_type  TEXT NOT NULL,
    action      TEXT NOT NULL CHECK (action IN ('logged','blocked')),
    source_ip   TEXT,
    method      TEXT,
    path        TEXT,
    rule_id     TEXT,
    detail      TEXT
);
CREATE INDEX IF NOT EXISTS idx_guard_events_time ON guard_events(project_id, occurred_at);

CREATE TABLE IF NOT EXISTS breaker_settings (
    id                   INTEGER PRIMARY KEY,
    project_id           INTEGER NOT NULL UNIQUE REFERENCES projects(id) ON DELETE CASCADE,
    enabled              INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)),
    mode                 TEXT NOT NULL DEFAULT 'detect' CHECK (mode IN ('detect','block')),
    allowlist            TEXT NOT NULL DEFAULT '[]',
    ip_limit_requests    INTEGER NOT NULL DEFAULT 100 CHECK (ip_limit_requests > 0),
    ip_limit_window_s    INTEGER NOT NULL DEFAULT 10  CHECK (ip_limit_window_s > 0),
    ip_block_s           INTEGER NOT NULL DEFAULT 300 CHECK (ip_block_s > 0),
    site_max_rps         INTEGER NOT NULL DEFAULT 100 CHECK (site_max_rps > 0),
    site_max_connections INTEGER NOT NULL DEFAULT 200 CHECK (site_max_connections > 0),
    site_max_latency_ms  INTEGER NOT NULL DEFAULT 3000 CHECK (site_max_latency_ms > 0),
    sustain_s            INTEGER NOT NULL DEFAULT 5   CHECK (sustain_s > 0),
    cooldown_initial_s   INTEGER NOT NULL DEFAULT 30  CHECK (cooldown_initial_s > 0),
    cooldown_max_s       INTEGER NOT NULL DEFAULT 300 CHECK (cooldown_max_s >= cooldown_initial_s),
    state                TEXT NOT NULL DEFAULT 'closed' CHECK (state IN ('closed','open','half_open')),
    current_cooldown_s   INTEGER NOT NULL DEFAULT 30,
    state_changed_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS breaker_events (
    id          INTEGER PRIMARY KEY,
    project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    occurred_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    from_state  TEXT NOT NULL CHECK (from_state IN ('closed','open','half_open')),
    to_state    TEXT NOT NULL CHECK (to_state   IN ('closed','open','half_open')),
    reason      TEXT NOT NULL,
    top_sources TEXT,
    cooldown_s  INTEGER
);
CREATE INDEX IF NOT EXISTS idx_breaker_events_time ON breaker_events(project_id, occurred_at);

CREATE TABLE IF NOT EXISTS local_credentials (
    id            INTEGER PRIMARY KEY CHECK (id = 1),
    username      TEXT NOT NULL CHECK (length(username) BETWEEN 1 AND 200),
    password_hash TEXT NOT NULL,
    updated_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS blocked_ips (
    id         INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    ip         TEXT NOT NULL,
    reason     TEXT NOT NULL,
    blocked_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_blocked_ips_lookup ON blocked_ips(project_id, ip, expires_at);