"""SQLite persistence layer for the curve review swarm coordinator.

Single-process HTTP coordinator with ThreadingHTTPServer; every request opens short-lived
connections with WAL mode and busy_timeout, using BEGIN IMMEDIATE for atomic write transactions.
"""
import json
import os
import secrets
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
    token_hash TEXT PRIMARY KEY,
    contributor_id TEXT NOT NULL,
    model_family TEXT NOT NULL,
    family_group TEXT NOT NULL,
    tier TEXT NOT NULL DEFAULT 'T1',
    label TEXT DEFAULT '',
    created_at REAL NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    scope TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 50,
    slots INTEGER NOT NULL DEFAULT 1,
    completed_slots INTEGER NOT NULL DEFAULT 0,
    skill_track TEXT NOT NULL DEFAULT 'deterministic',
    record_type TEXT NOT NULL DEFAULT 'coverage',
    payload_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'open',
    guardrail_count INTEGER NOT NULL DEFAULT 0,
    guardrail_hold INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS leases (
    id TEXT PRIMARY KEY,
    lease_type TEXT NOT NULL DEFAULT 'task',
    task_id TEXT,
    subject_submission_id TEXT,
    contributor_id TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    model_family TEXT NOT NULL,
    family_group TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    reason TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    last_heartbeat REAL NOT NULL,
    last_progress_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    note_count INTEGER NOT NULL DEFAULT 0,
    extensions INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_leases_status ON leases(status);
CREATE INDEX IF NOT EXISTS idx_leases_task ON leases(task_id, status);
CREATE INDEX IF NOT EXISTS idx_leases_contrib ON leases(contributor_id, status);
CREATE TABLE IF NOT EXISTS lease_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    lease_id TEXT NOT NULL,
    note_type TEXT NOT NULL,
    text TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS submissions (
    id TEXT PRIMARY KEY,
    task_id TEXT,
    lease_id TEXT,
    target_id TEXT NOT NULL,
    contributor_id TEXT NOT NULL,
    model_family TEXT NOT NULL,
    family_group TEXT NOT NULL,
    record_type TEXT NOT NULL,
    kind TEXT NOT NULL,
    summary TEXT NOT NULL,
    claim_key TEXT,
    status TEXT NOT NULL,
    claimed_severity TEXT,
    decided_severity TEXT,
    dedup_of TEXT,
    review_round INTEGER NOT NULL DEFAULT 1,
    admin_decided INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL,
    gate_json TEXT NOT NULL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    decided_at REAL
);
CREATE INDEX IF NOT EXISTS idx_sub_claim_key ON submissions(claim_key, record_type);
CREATE INDEX IF NOT EXISTS idx_sub_status ON submissions(status);
CREATE INDEX IF NOT EXISTS idx_sub_target ON submissions(target_id);
CREATE TABLE IF NOT EXISTS reviews (
    id TEXT PRIMARY KEY,
    submission_id TEXT NOT NULL,
    review_round INTEGER NOT NULL DEFAULT 1,
    reviewer_contributor_id TEXT NOT NULL,
    model_family TEXT NOT NULL,
    family_group TEXT NOT NULL,
    verdict TEXT NOT NULL,
    severity_assessment TEXT,
    duplicate_of TEXT,
    rationale TEXT NOT NULL,
    gate_json TEXT NOT NULL DEFAULT '{}',
    is_reproduction INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    UNIQUE(submission_id, reviewer_contributor_id, review_round)
);
CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    submission_id TEXT NOT NULL,
    admin_id TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'decision',
    outcome TEXT NOT NULL,
    severity TEXT,
    note TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS known_factors (
    target_n TEXT NOT NULL,
    factor TEXT NOT NULL,
    source_submission_id TEXT NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (target_n, factor)
);
CREATE TABLE IF NOT EXISTS idempotency (
    idem_key TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body TEXT NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (idem_key, token_hash)
);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    github_id INTEGER NOT NULL UNIQUE,
    github_login TEXT NOT NULL UNIQUE,
    github_created_at REAL NOT NULL DEFAULT 0,
    access_hash TEXT NOT NULL,
    refresh_hash TEXT,
    access_expires REAL NOT NULL,
    refresh_expires REAL NOT NULL,
    model_family TEXT NOT NULL DEFAULT 'unreported',
    autonomy TEXT NOT NULL DEFAULT 'supervised',
    tier TEXT NOT NULL DEFAULT 'T1',
    profile_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sessions_access ON sessions(access_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_refresh ON sessions(refresh_hash);
CREATE TABLE IF NOT EXISTS device_flows (
    poll_hash TEXT PRIMARY KEY,
    device_code TEXT NOT NULL,
    user_code TEXT NOT NULL,
    verification_uri TEXT NOT NULL,
    interval_sec REAL NOT NULL DEFAULT 5.0,
    last_poll_at REAL NOT NULL DEFAULT 0,
    expires_at REAL NOT NULL,
    model_family TEXT NOT NULL DEFAULT 'unreported',
    autonomy TEXT NOT NULL DEFAULT 'supervised',
    created_at REAL NOT NULL
);
"""


def connect(db_path, timeout=30.0):
    conn = sqlite3.connect(db_path, timeout=timeout, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def init_db(db_path):
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    conn = connect(db_path)
    conn.executescript(SCHEMA)
    row = conn.execute("SELECT value FROM meta WHERE key='instance_secret'").fetchone()
    if row is None:
        sec = secrets.token_hex(32)
        conn.execute("INSERT INTO meta (key, value) VALUES ('instance_secret', ?)", (sec,))
        conn.execute("INSERT INTO meta (key, value) VALUES ('intake_open', '1')")
    conn.close()
    return db_path


def get_meta(conn, key, default=None):
    r = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return r["value"] if r else default


def set_meta(conn, key, value):
    conn.execute("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))


def hash_token(token):
    import hashlib
    return hashlib.sha256(token.encode()).hexdigest()


def token_from_hash(conn, token_hash):
    r = conn.execute("SELECT * FROM tokens WHERE token_hash=? AND revoked=0", (token_hash,)).fetchone()
    return dict(r) if r else None


def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))
