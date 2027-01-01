"""Tests for the pipeline dashboard and the combined PDF report.

The rows are written with the pipeline's own mobsec.db module, so a schema
change there that the dashboard models do not follow fails these tests.
"""
import json
import sys
import unittest
from io import BytesIO
from pathlib import Path

from pypdf import PdfReader

from django.conf import settings
from django.contrib.auth.models import User
from django.db import connections
from django.test import Client, TestCase, override_settings

from mobsf.Pipeline.report import (
    ReportError,
    from_payload,
    render_pdf,
)

PIPELINE_DIR = Path(settings.BASE_DIR).parent / 'pipeline'
if PIPELINE_DIR.is_dir():
    sys.path.insert(0, str(PIPELINE_DIR))
    from mobsec import db as mobsec_db
else:  # installed package without the pipeline sources
    mobsec_db = None

XSS = '<script>alert(1)</script>'
CONFIRMED = 'terkonfirmasi'
NOT_CONFIRMED = 'tidak_terkonfirmasi'
REVIEW = 'perlu_pemeriksaan_lanjutan'


def finding(n, **extra):
    row = {
        'fingerprint': f'fp{n}', 'issue_key': f'key{n}', 'source': 'sast',
        'section': 'code', 'rule_id': f'rule{n}', 'title': f'Finding {n}',
        'description': f'Description {n}', 'severity': 'high',
        'cwe': 'CWE-89', 'owasp_mobile': 'M4', 'masvs': 'MSTG-1',
        'locations': [f'com/demo/File{n}.java'], 'evidence': '',
        'cvss_vector': 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
        'cvss_score': 7.7, 'cvss_rating': 'high', 'cvss_source': 'cwe',
        'priority_score': 10.0 - n, 'priority_rank': n,
        'validation_status': REVIEW, 'validation_scenario': 'none',
        'validation_notes': 'no scenario for this finding type',
        'validator': 'on-device', 'validated_at': '2026-12-28T19:57:00+07:00',
    }
    row.update(extra)
    return row


FINDINGS = [
    finding(2, title='Exported provider', source='sast+dast',
            validation_status=CONFIRMED,
            validation_scenario='M8:scenario_exported_provider',
            validation_notes='content://demo.provider answered the query'),
    finding(1, title=f'SQL injection {XSS}'),
    finding(3, title='Cleartext traffic', source='dast', cvss_score=5.0,
            cvss_rating='medium', evidence='http://demo.test/login',
            validation_status=NOT_CONFIRMED,
            validation_scenario='M5:scenario_cleartext',
            validation_notes='no cleartext request recorded'),
]
STAGES = [
    {'stage': 'sast', 'status': 'success', 'duration_s': 60},
    {'stage': 'dast', 'status': 'failed', 'duration_s': 5,
     'message': f'boom {XSS}'},
]
RETEST = [
    {'fingerprint': 'fp1', 'issue_key': 'key1', 'title': 'SQL injection',
     'status': 'tetap'},
    {'fingerprint': 'fp9', 'issue_key': 'key9', 'title': 'Old debuggable flag',
     'status': 'teratasi'},
]


def run_row(build, **extra):
    row = {
        'app': 'demo', 'package': 'com.demo', 'build_number': str(build),
        'commit_sha': 'abcdef1234567890', 'apk_sha256': 'f' * 64,
        'mobsf_hash': 'a' * 32, 'started_at': '2026-12-28T19:50:00+07:00',
        'finished_at': '2026-12-28T19:57:52+07:00', 'duration_s': 201.4,
        'status': 'partial', 'sast_status': 'success', 'dast_status': 'failed',
        'security_score': 41, 'raw_findings': 9, 'total_findings': 3,
        'critical': 0, 'high': 2, 'medium': 1, 'low': 0,
        'prioritization_model': 'cvss-baseline', 'report_dir': '/srv/out',
    }
    row.update(extra)
    return row


def store(app, run, findings, stages=(), retest=()):
    """Write one run through the pipeline's own storage functions."""
    conn = connections['pipeline']
    conn.ensure_connection()
    raw = conn.connection
    app_id = mobsec_db.upsert_application(raw, {
        'name': app, 'package': f'com.{app}', 'build_type': 'gradle'})
    run_id = mobsec_db.insert_result(raw, app_id, run)
    mobsec_db.insert_findings(
        raw, run_id, findings, run['prioritization_model'])
    mobsec_db.insert_stages(raw, run_id, stages)
    mobsec_db.insert_retest(raw, run_id, retest)
    return app_id, run_id


@unittest.skipIf(mobsec_db is None, 'pipeline sources not available')
@override_settings(PIPELINE_DB='pipeline.db')
class PipelineTestCase(TestCase):
    databases = {'default', 'pipeline'}

    @classmethod
    def setUpClass(cls):
        conn = connections['pipeline']
        conn.ensure_connection()
        conn.connection.executescript(mobsec_db.SCHEMA)
        super().setUpClass()

    @classmethod
    def setUpTestData(cls):
        cls.user = User.objects.create_user('viewer', password='x')
        cls.other_app, cls.other_run = store('other', run_row(3), [finding(
            1, title='Finding of the other app')])
        cls.app_id, cls.old_run = store('demo', run_row(1), FINDINGS[:1])
        _, cls.run_id = store('demo', run_row(2), FINDINGS, STAGES, RETEST)

    def setUp(self):
        self.client.force_login(self.user)

    def url(self, suffix=''):
        return f'/pipeline/run/{self.run_id}/{suffix}'


@override_settings(DISABLE_AUTHENTICATION=False)
class AccessTests(PipelineTestCase):

    def test_every_page_needs_a_login(self):
        for path in ('/pipeline/', '/pipeline/apps/',
                     f'/pipeline/history/{self.app_id}/',
                     self.url(), self.url('retest/'), self.url('pdf/')):
            resp = Client().get(path)
            self.assertEqual(resp.status_code, 302, path)
            self.assertIn('/login/', resp['Location'], path)

    def test_pages_are_read_only(self):
        for path in ('/pipeline/', self.url(), self.url('pdf/')):
            self.assertEqual(self.client.post(path).status_code, 405, path)

    def test_api_needs_the_api_key(self):
        resp = Client().post('/api/v1/pipeline/report_pdf', {'report': '{}'})
        self.assertEqual(resp.status_code, 401)

    def test_unknown_run_is_404(self):
        for path in ('/pipeline/run/99999/', '/pipeline/run/99999/pdf/',
                     '/pipeline/run/99999/retest/', '/pipeline/history/99999/'):
            self.assertEqual(self.client.get(path).status_code, 404, path)


class FindingsPageTests(PipelineTestCase):

    def titles(self, query=''):
        resp = self.client.get(self.url() + query)
        self.assertEqual(resp.status_code, 200)
        return [f['title'] for f in resp.context['findings']]

    def test_landing_page_shows_the_latest_run(self):
        resp = self.client.get('/pipeline/')
        self.assertEqual(resp.context['run']['id'], self.run_id)

    def test_findings_are_ordered_by_rank(self):
        self.assertEqual(self.titles(), [
            f'SQL injection {XSS}', 'Exported provider', 'Cleartext traffic'])

    def test_filter_by_status_source_and_text(self):
        self.assertEqual(
            self.titles(f'?status={CONFIRMED}'), ['Exported provider'])
        self.assertEqual(self.titles('?source=dast'), ['Cleartext traffic'])
        self.assertEqual(self.titles('?q=EXPORTED'), ['Exported provider'])
        self.assertEqual(self.titles('?q=File3.java'), ['Cleartext traffic'])
        self.assertEqual(
            self.titles(f'?status={CONFIRMED}&source=dast'), [])

    def test_unknown_filter_value_is_reported_and_not_applied(self):
        resp = self.client.get(self.url() + '?status=bogus')
        self.assertEqual(len(resp.context['findings']), 3)
        self.assertContains(resp, 'Filter tidak dikenal')

    def test_counters_ignore_the_filter(self):
        resp = self.client.get(self.url() + '?source=dast')
        ratings = {r['key']: r['count'] for r in resp.context['ratings']}
        self.assertEqual(
            ratings, {'critical': 0, 'high': 2, 'medium': 1, 'low': 0})

    def test_evidence_and_scenario_are_shown(self):
        resp = self.client.get(self.url())
        self.assertContains(resp, 'content://demo.provider answered the query')
        self.assertContains(resp, 'http://demo.test/login')
        self.assertContains(resp, 'Kueri ke content provider yang diekspor')

    def test_missing_scenario_name_is_not_reported_as_not_run(self):
        # Runs stored before the scenario name was recorded.
        for status, expected in (
                (CONFIRMED, 'Tidak tercatat pada build ini'),
                (NOT_CONFIRMED, 'Tidak tercatat pada build ini'),
                (REVIEW, 'Tidak ada skenario yang selesai dijalankan'),
                (None, 'Belum divalidasi')):
            report = from_payload({'run': {}, 'findings': [finding(
                1, validation_status=status, validation_scenario=None)]})
            self.assertEqual(report['findings'][0]['scenario'], expected)

    def test_output_from_the_scanned_app_is_escaped(self):
        resp = self.client.get(self.url())
        self.assertNotContains(resp, XSS)
        self.assertContains(resp, '&lt;script&gt;alert(1)&lt;/script&gt;')

    def test_failed_stage_is_visible(self):
        resp = self.client.get(self.url())
        self.assertContains(resp, 'boom &lt;script&gt;')


class OtherPagesTests(PipelineTestCase):

    def test_apps_page_lists_the_latest_run_of_each_app(self):
        resp = self.client.get('/pipeline/apps/')
        rows = {r['app']: r['id'] for r in resp.context['runs']}
        self.assertEqual(
            rows, {'demo': self.run_id, 'other': self.other_run})

    def test_history_lists_only_the_runs_of_that_app(self):
        resp = self.client.get(f'/pipeline/history/{self.app_id}/')
        self.assertEqual([r['id'] for r in resp.context['runs']],
                         [self.run_id, self.old_run])

    def test_history_counts_confirmed_findings(self):
        resp = self.client.get(f'/pipeline/history/{self.app_id}/')
        self.assertEqual(resp.context['runs'][0]['confirmed'], 1)

    def test_retest_page_shows_resolved_findings(self):
        resp = self.client.get(self.url('retest/'))
        self.assertContains(resp, 'Old debuggable flag')
        self.assertContains(resp, 'Teratasi')


class PdfTests(PipelineTestCase):

    def payload(self):
        return {'run': run_row(2), 'findings': FINDINGS, 'stages': STAGES,
                'retest': RETEST}

    def test_pdf_download(self):
        resp = self.client.get(self.url('pdf/'))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp['Content-Type'], 'application/pdf')
        self.assertIn('attachment; filename="security_report_demo_2.pdf"',
                      resp['Content-Disposition'])
        self.assertTrue(resp.content.startswith(b'%PDF'))

    def test_model_label_names_the_scale(self):
        data = self.payload()
        for name, expected in (
                ('cvss-baseline', 'CVSS (skala 0-10)'),
                ('random-forest-1', 'Random Forest (skala 0-3)'),
                ('other', 'other')):
            data['run']['prioritization_model'] = name
            self.assertEqual(
                from_payload(data)['run']['model_label'], expected)

    def test_pdf_keeps_locations_and_notes_on_their_own_lines(self):
        data = self.payload()
        data['findings'] = [finding(
            1, locations=['com/demo/First.java', 'com/demo/Second.java'],
            validation_scenario='M5:scenario_cleartext',
            validation_notes='note of the validator')]
        reader = PdfReader(BytesIO(render_pdf(from_payload(data))))
        lines = [line.strip() for pdf_page in reader.pages
                 for line in pdf_page.extract_text().splitlines()]
        for expected in ('com/demo/First.java', 'com/demo/Second.java',
                         'note of the validator'):
            # Newer pypdf puts the row label on the line of the first value.
            self.assertTrue(
                any(line.endswith(expected) for line in lines), expected)

    def api_post(self, report):
        from mobsf.MobSF.init import api_key
        return Client().post(
            '/api/v1/pipeline/report_pdf', {'report': report},
            HTTP_AUTHORIZATION=api_key(settings.MOBSF_HOME))

    def test_api_renders_a_run_that_is_not_stored_yet(self):
        resp = self.api_post(json.dumps(self.payload()))
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.content.startswith(b'%PDF'))

    def test_api_rejects_malformed_reports(self):
        for bad in ('', 'not json', '[]', '{"run": 1}',
                    '{"run": {}, "findings": {"a": 1}}',
                    '{"run": {}, "findings": ["x"]}'):
            resp = self.api_post(bad)
            self.assertEqual(resp.status_code, 400, bad)
            self.assertIn('error', resp.json())

    def test_payload_and_database_give_the_same_report(self):
        from mobsf.Pipeline.report import from_db
        from mobsf.Pipeline.models import TestResult
        stored = from_db(TestResult.objects.get(pk=self.run_id))
        posted = from_payload(self.payload())
        for key in ('findings', 'ratings', 'validation', 'stages', 'retest'):
            self.assertEqual(stored[key], posted[key], key)

    def test_payload_with_wrong_value_types_is_coerced_or_rejected(self):
        data = self.payload()
        data['findings'] = [finding(1, cvss_score='high', priority_rank=None,
                                    locations='x')]
        report = from_payload(data)
        self.assertIsNone(report['findings'][0]['cvss_score'])
        self.assertEqual(report['findings'][0]['locations'], [])
        with self.assertRaises(ReportError):
            from_payload({'run': {}, 'findings': [{}] * 5001})


class NotConfiguredTests(TestCase):

    def test_page_explains_the_missing_database(self):
        self.client.force_login(User.objects.create_user('u', password='x'))
        with override_settings(PIPELINE_DB=''):
            resp = self.client.get('/pipeline/')
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'MOBSF_PIPELINE_DB')


class EmptyDatabaseTests(TestCase):
    databases = {'default', 'pipeline'}

    def test_unreadable_database_is_not_a_server_error(self):
        self.client.force_login(User.objects.create_user('u', password='x'))
        from unittest import mock

        from django.db.utils import OperationalError
        with override_settings(PIPELINE_DB='pipeline.db'), mock.patch(
                'mobsf.Pipeline.views.TestResult.objects') as objects:
            objects.select_related.side_effect = OperationalError('locked')
            resp = self.client.get('/pipeline/')
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'tidak dapat dibaca')
