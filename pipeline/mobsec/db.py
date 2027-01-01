"""SQLite storage for pipeline runs.

Tables follow the previous design (applications, test_results,
vulnerabilities, test_history) plus validation_results and risk_scores for
the validation and ML prioritization stages, which are stubs for now.
"""
import json
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS applications (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    package TEXT NOT NULL,
    build_type TEXT NOT NULL,
    repo_url TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
);
CREATE TABLE IF NOT EXISTS test_results (
    id INTEGER PRIMARY KEY,
    application_id INTEGER NOT NULL REFERENCES applications(id),
    build_number TEXT,
    commit_sha TEXT,
    apk_sha256 TEXT,
    mobsf_hash TEXT,
    started_at TEXT,
    finished_at TEXT,
    duration_s REAL,
    status TEXT NOT NULL,
    sast_status TEXT,
    dast_status TEXT,
    security_score INTEGER,
    raw_findings INTEGER,
    total_findings INTEGER,
    critical INTEGER, high INTEGER, medium INTEGER, low INTEGER,
    prioritization_model TEXT,
    report_dir TEXT
);
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id INTEGER PRIMARY KEY,
    test_result_id INTEGER NOT NULL REFERENCES test_results(id),
    fingerprint TEXT NOT NULL,
    issue_key TEXT NOT NULL,
    source TEXT NOT NULL,
    section TEXT,
    rule_id TEXT,
    title TEXT,
    description TEXT,
    severity TEXT,
    cwe TEXT,
    owasp_mobile TEXT,
    masvs TEXT,
    locations TEXT,
    evidence TEXT,
    mobsf_cvss REAL,
    cvss_vector TEXT,
    cvss_score REAL,
    cvss_rating TEXT,
    cvss_source TEXT,
    confirmed_dynamic INTEGER NOT NULL DEFAULT 0,
    UNIQUE (test_result_id, fingerprint)
);
CREATE TABLE IF NOT EXISTS test_history (
    id INTEGER PRIMARY KEY,
    test_result_id INTEGER NOT NULL REFERENCES test_results(id),
    stage TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    duration_s REAL,
    message TEXT
);
CREATE TABLE IF NOT EXISTS validation_results (
    id INTEGER PRIMARY KEY,
    vulnerability_id INTEGER NOT NULL REFERENCES vulnerabilities(id),
    status TEXT NOT NULL,
    validator TEXT,
    notes TEXT,
    validated_at TEXT
);
CREATE TABLE IF NOT EXISTS risk_scores (
    id INTEGER PRIMARY KEY,
    vulnerability_id INTEGER NOT NULL REFERENCES vulnerabilities(id),
    model TEXT NOT NULL,
    score REAL NOT NULL,
    rank INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
);
CREATE TABLE IF NOT EXISTS retest_results (
    id INTEGER PRIMARY KEY,
    test_result_id INTEGER NOT NULL REFERENCES test_results(id),
    fingerprint TEXT NOT NULL,
    issue_key TEXT NOT NULL,
    title TEXT,
    status TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vuln_fp ON vulnerabilities(fingerprint);
CREATE INDEX IF NOT EXISTS idx_results_app ON test_results(application_id);
"""

VULN_FIELDS = (
    'fingerprint', 'issue_key', 'source', 'section', 'rule_id', 'title',
    'description', 'severity', 'cwe', 'owasp_mobile', 'masvs', 'locations',
    'evidence', 'mobsf_cvss', 'cvss_vector', 'cvss_score', 'cvss_rating',
    'cvss_source', 'confirmed_dynamic',
)
RESULT_FIELDS = (
    'build_number', 'commit_sha', 'apk_sha256', 'mobsf_hash', 'started_at',
    'finished_at', 'duration_s', 'status', 'sast_status', 'dast_status',
    'security_score', 'raw_findings', 'total_findings', 'critical', 'high',
    'medium', 'low', 'prioritization_model', 'report_dir',
)


def connect(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute('PRAGMA foreign_keys = ON')
    conn.executescript(SCHEMA)
    return conn


def upsert_application(conn, app):
    conn.execute(
        'INSERT INTO applications (name, package, build_type, repo_url) '
        'VALUES (?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET '
        'package = excluded.package, build_type = excluded.build_type, '
        'repo_url = excluded.repo_url',
        (app['name'], app['package'], app['build_type'], app.get('repo_url')))
    row = conn.execute(
        'SELECT id FROM applications WHERE name = ?', (app['name'],)).fetchone()
    return row[0]


def insert_result(conn, app_id, result):
    cols = ', '.join(RESULT_FIELDS)
    marks = ', '.join('?' for _ in RESULT_FIELDS)
    cur = conn.execute(
        f'INSERT INTO test_results (application_id, {cols}) '  # noqa: S608
        f'VALUES (?, {marks})',
        (app_id, *(result.get(f) for f in RESULT_FIELDS)))
    return cur.lastrowid


def vuln_row(finding):
    row = dict(finding)
    row['locations'] = json.dumps(finding.get('locations', []))
    row['confirmed_dynamic'] = int(bool(finding.get('confirmed_dynamic')))
    return tuple(row.get(f) for f in VULN_FIELDS)


def validator_name(finding):
    """'<validator>:<scenario>', or only the validator when none ran."""
    scenario = finding.get('validation_scenario')
    if finding.get('validator') and scenario and scenario != 'none':
        return f'{finding["validator"]}:{scenario}'
    return finding.get('validator')


def insert_findings(conn, result_id, findings, model):
    cols = ', '.join(VULN_FIELDS)
    marks = ', '.join('?' for _ in VULN_FIELDS)
    for finding in findings:
        cur = conn.execute(
            f'INSERT INTO vulnerabilities (test_result_id, {cols}) '  # noqa: S608
            f'VALUES (?, {marks})',
            (result_id, *vuln_row(finding)))
        vuln_id = cur.lastrowid
        conn.execute(
            'INSERT INTO validation_results '
            '(vulnerability_id, status, validator, notes, validated_at) '
            'VALUES (?, ?, ?, ?, ?)',
            (vuln_id, finding.get('validation_status', 'belum_divalidasi'),
             validator_name(finding), finding.get('validation_notes'),
             finding.get('validated_at')))
        if 'priority_score' in finding:
            conn.execute(
                'INSERT INTO risk_scores (vulnerability_id, model, score, rank) '
                'VALUES (?, ?, ?, ?)',
                (vuln_id, model, finding['priority_score'],
                 finding['priority_rank']))


def insert_stages(conn, result_id, stages):
    for st in stages:
        conn.execute(
            'INSERT INTO test_history (test_result_id, stage, status, '
            'started_at, finished_at, duration_s, message) '
            'VALUES (?, ?, ?, ?, ?, ?, ?)',
            (result_id, st['stage'], st['status'], st.get('started_at'),
             st.get('finished_at'), st.get('duration_s'), st.get('message')))


def insert_retest(conn, result_id, rows):
    for r in rows:
        conn.execute(
            'INSERT INTO retest_results '
            '(test_result_id, fingerprint, issue_key, title, status) '
            'VALUES (?, ?, ?, ?, ?)',
            (result_id, r['fingerprint'], r['issue_key'], r['title'],
             r['status']))


def store_run(path, app, result, findings, stages, retest_rows=()):
    """Write one pipeline run in a single transaction; return its id."""
    conn = connect(path)
    try:
        with conn:
            app_id = upsert_application(conn, app)
            result_id = insert_result(conn, app_id, result)
            insert_findings(
                conn, result_id, findings, result.get('prioritization_model'))
            insert_stages(conn, result_id, stages)
            insert_retest(conn, result_id, retest_rows)
        return result_id
    finally:
        conn.close()


def previous_run(path, app_name, before_id):
    """Findings of the app's last comparable run before before_id.

    Failed runs (no SAST result) are skipped: comparing with them would
    report every finding as new and every old one as resolved. Returns
    (dast_status, findings) or (None, None) when there is no such run.
    """
    conn = connect(path)
    try:
        row = conn.execute(
            'SELECT t.id, t.dast_status FROM test_results t '
            'JOIN applications a ON a.id = t.application_id '
            "WHERE a.name = ? AND t.id < ? AND t.status != 'failed' "
            'ORDER BY t.id DESC LIMIT 1', (app_name, before_id)).fetchone()
        if not row:
            return None, None
        findings = [
            {'fingerprint': fp, 'issue_key': key, 'title': title, 'source': src}
            for fp, key, title, src in conn.execute(
                'SELECT fingerprint, issue_key, title, source '
                'FROM vulnerabilities WHERE test_result_id = ?', (row[0],))]
        return row[1], findings
    finally:
        conn.close()


def previous_fingerprints(path, app_name, before_id):
    """Fingerprints of the app's last comparable run, or None."""
    _, findings = previous_run(path, app_name, before_id)
    if findings is None:
        return None
    return {f['fingerprint'] for f in findings}
