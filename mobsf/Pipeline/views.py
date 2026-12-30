"""Dashboard of the automated pipeline runs and its combined PDF report."""
import json
import logging
from functools import wraps

from django.conf import settings
from django.db import DatabaseError
from django.db.models import Count, Max, Q
from django.http import Http404, HttpResponse
from django.shortcuts import render
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods

from mobsf.MobSF.security import sanitize_filename
from mobsf.MobSF.views.api.api_middleware import make_api_response
from mobsf.MobSF.views.authentication import login_required
from mobsf.MobSF.views.helpers import request_method
from mobsf.Pipeline.forms import FindingFilterForm
from mobsf.Pipeline.models import Application, TestResult
from mobsf.Pipeline.report import (
    CONFIRMED,
    RUN_STATUS,
    ReportError,
    from_db,
    from_payload,
    render_pdf,
    when,
)

logger = logging.getLogger(__name__)
HISTORY_LIMIT = 200


def page(request, name, title, **context):
    context.update(title=title, page=name, version=settings.MOBSF_VER)
    return render(request, f'pipeline/{name}.html', context)


def needs_database(view):
    """Explain a missing or unreadable pipeline database instead of a 500."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if not settings.PIPELINE_DB:
            return page(request, 'empty', 'Pipeline', reason='unset')
        try:
            return view(request, *args, **kwargs)
        except DatabaseError:
            logger.exception('Cannot read the pipeline database')
            return page(request, 'empty', 'Pipeline', reason='unreadable')
    return wrapper


def get_run(run_id):
    run = TestResult.objects.select_related(
        'application').filter(pk=run_id).first()
    if run is None:
        raise Http404('No such pipeline run')
    return run


def run_rows(queryset):
    """Rows for the run tables, newest first."""
    queryset = queryset.select_related('application').annotate(
        confirmed=Count('vulnerabilities', filter=Q(
            vulnerabilities__validations__status=CONFIRMED))).order_by('-id')
    return [{
        'id': run.pk,
        'app': run.application.name,
        'package': run.application.package,
        'application_id': run.application_id,
        'build_number': run.build_number,
        'commit_sha': run.commit_sha,
        'finished_at': when(run.finished_at),
        'duration_s': run.duration_s,
        'status': run.status,
        'status_label': RUN_STATUS.get(run.status, run.status),
        'total': run.total_findings,
        'critical': run.critical,
        'high': run.high,
        'medium': run.medium,
        'low': run.low,
        'confirmed': run.confirmed,
    } for run in queryset]


def findings_page(request, run):
    report = from_db(run)
    form = FindingFilterForm(request.GET)
    total = len(report['findings'])
    report['findings'] = form.apply(report['findings'])
    return page(request, 'findings', f'{run.application.name} - Temuan',
                form=form, total=total, **report)


@login_required
@require_http_methods(['GET'])
@needs_database
def latest(request):
    """Findings of the most recent run."""
    run = TestResult.objects.select_related(
        'application').order_by('-id').first()
    if run is None:
        return page(request, 'empty', 'Pipeline', reason='no_runs')
    return findings_page(request, run)


@login_required
@require_http_methods(['GET'])
@needs_database
def findings(request, run_id):
    """Findings of one run, ordered by risk score."""
    return findings_page(request, get_run(run_id))


@login_required
@require_http_methods(['GET'])
@needs_database
def applications(request):
    """Latest run of every application."""
    newest = Application.objects.annotate(
        newest=Max('results__id')).values_list('newest', flat=True)
    rows = run_rows(TestResult.objects.filter(
        pk__in=[pk for pk in newest if pk]))
    rows.sort(key=lambda r: r['app'])
    return page(request, 'applications', 'Aplikasi', runs=rows)


@login_required
@require_http_methods(['GET'])
@needs_database
def history(request, app_id):
    """All runs of one application."""
    app = Application.objects.filter(pk=app_id).first()
    if app is None:
        raise Http404('No such application')
    rows = run_rows(
        TestResult.objects.filter(application=app))[:HISTORY_LIMIT]
    return page(request, 'history', f'{app.name} - Riwayat', runs=rows,
                app=app, run=rows[0] if rows else None)


@login_required
@require_http_methods(['GET'])
@needs_database
def retest(request, run_id):
    """Changes against the previous comparable run (spec S-09)."""
    run = get_run(run_id)
    return page(request, 'retest', f'{run.application.name} - Pengujian ulang',
                **from_db(run))


def pdf_response(report):
    name = sanitize_filename(
        f'security_report_{report["run"]["app"]}_'
        f'{report["run"]["build_number"]}.pdf')
    response = HttpResponse(
        render_pdf(report), content_type='application/pdf')
    response['Content-Disposition'] = f'attachment; filename="{name}"'
    return response


@login_required
@require_http_methods(['GET'])
@needs_database
def pdf(request, run_id):
    """Download the combined SAST, DAST and validation report."""
    return pdf_response(from_db(get_run(run_id)))


@request_method(['POST'])
@csrf_exempt
def api_report_pdf(request):
    """POST - render the PDF of a run the pipeline has not stored yet."""
    try:
        report = from_payload(json.loads(request.POST.get('report', '')))
    except (ReportError, ValueError, RecursionError) as exc:
        logger.warning('Pipeline report rejected: %s', type(exc).__name__)
        return make_api_response({'error': 'Invalid report'}, 400)
    try:
        return pdf_response(report)
    except RuntimeError:
        logger.exception('Error generating the pipeline PDF')
        return make_api_response({'error': 'Cannot generate PDF'}, 500)
