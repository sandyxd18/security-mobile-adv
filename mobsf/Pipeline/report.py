"""Build the report shown in the dashboard and in the combined PDF.

The same structure comes from two places: a run stored in the pipeline
database (from_db), or the JSON a running pipeline posts before its run is
stored (from_payload). Every text value originates in the scanned app or in
tool output, so it is untrusted: it is coerced to str, capped in length and
escaped by the templates.
"""
import json
import math
from collections import Counter
from pathlib import Path

from django.conf import settings
from django.template.loader import get_template
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from mobsf.StaticAnalyzer.views.common.pdf import render_html_to_pdf

MAX_ROWS = 5000
MAX_TEXT = 4000
MAX_LOCATIONS = 200
UNVALIDATED = 'belum_divalidasi'
CONFIRMED = 'terkonfirmasi'

RATINGS = (
    ('critical', 'Kritis'), ('high', 'Tinggi'), ('medium', 'Sedang'),
    ('low', 'Rendah'),
)
VALIDATION = (
    (CONFIRMED, 'Terkonfirmasi'),
    ('tidak_terkonfirmasi', 'Tidak terkonfirmasi'),
    ('perlu_pemeriksaan_lanjutan', 'Perlu pemeriksaan lanjutan'),
    (UNVALIDATED, 'Belum divalidasi'),
)
SOURCES = (('sast', 'SAST'), ('dast', 'DAST'), ('sast+dast', 'SAST + DAST'))
RETEST = (
    ('baru', 'Baru'), ('tetap', 'Tetap'), ('teratasi', 'Teratasi'),
    ('tidak_diuji', 'Tidak diuji'),
)
RUN_STATUS = {
    'success': 'Sukses', 'partial': 'Sebagian', 'failed': 'Gagal',
    'skipped': 'Dilewati',
}
MODELS = {
    'cvss-baseline': 'CVSS (skala 0-10)',
    'random-forest-1': 'Random Forest (skala 0-3)',
}
SCENARIOS = {
    'scenario_exported_activity': 'Membuka activity yang diekspor',
    'scenario_exported_provider': 'Kueri ke content provider yang diekspor',
    'scenario_debuggable': 'Akses direktori privat lewat run-as',
    'scenario_cleartext': 'Perekaman lalu lintas HTTP',
    'scenario_tls': 'Proxy dengan sertifikat yang tidak dipercaya',
    'scenario_external_storage': 'Pemeriksaan penyimpanan eksternal',
    'scenario_sql_injection': 'SQL injection pada content provider',
}
RUN_TEXT = (
    'app', 'package', 'build_number', 'commit_sha', 'apk_sha256',
    'mobsf_hash', 'status', 'sast_status', 'dast_status',
    'prioritization_model',
)


class ReportError(ValueError):
    """The posted report does not have the expected structure."""


def text(value):
    return '' if value is None else str(value)[:MAX_TEXT]


def number(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value if math.isfinite(value) else None


def when(value):
    try:
        return parse_datetime(text(value))
    except ValueError:
        return None


def label(choices, value):
    return dict(choices).get(value, value)


def scenario_label(name, status):
    """Readable name of 'M5:scenario_cleartext', or why there is none."""
    key = text(name).rsplit(':', 1)[-1]
    if key not in ('', 'none'):
        return SCENARIOS.get(key, key)
    if status == UNVALIDATED:
        return 'Belum divalidasi'
    if status == 'perlu_pemeriksaan_lanjutan':
        return 'Tidak ada skenario yang selesai dijalankan'
    # A verdict exists, so a scenario did run; older runs lack its name.
    return 'Tidak tercatat pada build ini'


def finding_view(row):
    status = text(row.get('validation_status')) or UNVALIDATED
    source = text(row.get('source'))
    rating = text(row.get('cvss_rating'))
    locations = row.get('locations')
    if not isinstance(locations, list):
        locations = []
    return {
        'fingerprint': text(row.get('fingerprint')),
        'rank': number(row.get('priority_rank')),
        'score': number(row.get('priority_score')),
        'title': text(row.get('title')),
        'description': text(row.get('description')),
        'severity': text(row.get('severity')),
        'source': source,
        'source_label': label(SOURCES, source),
        'cwe': text(row.get('cwe')),
        'owasp': text(row.get('owasp_mobile')),
        'masvs': text(row.get('masvs')),
        'locations': [text(loc) for loc in locations[:MAX_LOCATIONS]],
        'evidence': text(row.get('evidence')),
        'cvss_vector': text(row.get('cvss_vector')),
        'cvss_score': number(row.get('cvss_score')),
        'cvss_rating': rating,
        'cvss_label': label(RATINGS, rating),
        'status': status,
        'status_label': label(VALIDATION, status),
        'scenario': scenario_label(row.get('validation_scenario'), status),
        'notes': text(row.get('validation_notes')),
        'validated_at': when(row.get('validated_at')),
    }


def by_rank(finding):
    rank = finding['rank']
    return (rank is None, rank or 0, -(finding['cvss_score'] or 0))


def counted(choices, values):
    counts = Counter(values)
    return [{'key': k, 'label': v, 'count': counts.get(k, 0)}
            for k, v in choices]


def build(run, findings, stages, retest):
    """Assemble the report from plain dicts."""
    view = {key: text(run.get(key)) for key in RUN_TEXT}
    view.update(
        id=run.get('id'),
        application_id=run.get('application_id'),
        started_at=when(run.get('started_at')),
        finished_at=when(run.get('finished_at')),
        duration_s=number(run.get('duration_s')),
        security_score=number(run.get('security_score')),
        raw_findings=number(run.get('raw_findings')),
        model_label=MODELS.get(
            view['prioritization_model'], view['prioritization_model']),
        status_label=RUN_STATUS.get(run.get('status'), text(run.get('status'))))
    rows = sorted((finding_view(f) for f in findings), key=by_rank)
    changes = [{
        'title': text(r.get('title')),
        'status': text(r.get('status')),
        'status_label': label(RETEST, text(r.get('status'))),
    } for r in retest]
    order = [key for key, _ in RETEST]
    changes.sort(key=lambda r: (
        order.index(r['status']) if r['status'] in order else len(order),
        r['title']))
    return {
        'run': view,
        'findings': rows,
        'ratings': counted(RATINGS, (f['cvss_rating'] for f in rows)),
        'validation': counted(VALIDATION, (f['status'] for f in rows)),
        'sources': counted(SOURCES, (f['source'] for f in rows)),
        'stages': [{
            'stage': text(s.get('stage')),
            'status': text(s.get('status')),
            'status_label': RUN_STATUS.get(
                s.get('status'), text(s.get('status'))),
            'duration_s': number(s.get('duration_s')),
            'message': text(s.get('message')),
        } for s in stages],
        'retest': changes,
        'retest_counts': counted(RETEST, (r['status'] for r in changes)),
    }


# ---------------------------------------------------------------- database
def json_list(value):
    try:
        return json.loads(value or '[]')
    except ValueError:
        return []


def stored_finding(vuln, model):
    row = {name: getattr(vuln, name) for name in (
        'fingerprint', 'title', 'description', 'source', 'severity', 'cwe',
        'owasp_mobile', 'masvs', 'evidence', 'cvss_vector', 'cvss_score',
        'cvss_rating')}
    row['locations'] = json_list(vuln.locations)
    checks = list(vuln.validations.all())
    if checks:
        last = max(checks, key=lambda c: c.pk)
        # Stored as "<validator>:<scenario>" (mobsec.db.validator_name).
        _, _, scenario = (last.validator or '').partition(':')
        row.update(
            validation_status=last.status, validation_scenario=scenario,
            validation_notes=last.notes, validated_at=last.validated_at)
    scores = [s for s in vuln.risk_scores.all() if s.model == model]
    if scores:
        last = max(scores, key=lambda s: s.pk)
        row.update(priority_score=last.score, priority_rank=last.rank)
    return row


def from_db(result):
    """Report of a stored run (a TestResult)."""
    run = {name: getattr(result, name) for name in (
        'id', 'application_id', 'build_number', 'commit_sha', 'apk_sha256',
        'mobsf_hash', 'started_at', 'finished_at', 'duration_s', 'status',
        'sast_status', 'dast_status', 'security_score', 'raw_findings',
        'prioritization_model')}
    run.update(app=result.application.name, package=result.application.package)
    vulns = result.vulnerabilities.prefetch_related(
        'validations', 'risk_scores')
    return build(
        run,
        [stored_finding(v, result.prioritization_model) for v in vulns],
        list(result.stages.order_by('id').values()),
        list(result.retests.values()))


# ------------------------------------------------------------ posted report
def dict_rows(data, key):
    rows = data.get(key) or []
    if not isinstance(rows, list) or len(rows) > MAX_ROWS:
        raise ReportError(f'{key} must be a list of at most {MAX_ROWS} items')
    if not all(isinstance(row, dict) for row in rows):
        raise ReportError(f'{key} must contain objects')
    return rows


def from_payload(data):
    """Report of a run that the pipeline posts as JSON."""
    if not isinstance(data, dict) or not isinstance(data.get('run'), dict):
        raise ReportError('report must be an object with a run')
    return build(data['run'], dict_rows(data, 'findings'),
                 dict_rows(data, 'stages'), dict_rows(data, 'retest'))


# --------------------------------------------------------------------- PDF
def render_pdf(report):
    base = Path(settings.BASE_DIR).as_posix()
    html = get_template('pdf/pipeline_report.html').render({
        **report,
        'base_url': 'file://' + ('' if base.startswith('/') else '/') + base,
        'timestamp': timezone.localtime(timezone.now()),
        'version': settings.MOBSF_VER,
    })
    return render_html_to_pdf(html)
