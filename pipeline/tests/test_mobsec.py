"""Unit tests for the pipeline package (no MobSF or device needed).

Run from the pipeline directory: python3 -m unittest discover -s tests
"""
import csv
import io
import json
import sqlite3
import tempfile
import unittest
from unittest import mock
from pathlib import Path

from mobsec import (
    cvss, dast, db, evaluation, normalize, prioritize, report, retest,
    validate)
from mobsec.__main__ import main
from mobsec.mobsf import MobSFError

STATIC = {
    'package_name': 'org.example.vuln',
    'code_analysis': {'findings': {
        'android_insecure_ssl': {
            'files': {'a/Net.java': '10'},
            'metadata': {
                'description': 'Insecure SSL implementation', 'severity': 'high',
                'cwe': 'cwe-295', 'owasp-mobile': 'm3', 'masvs': 'network-3',
                'cvss': 7.4}},
        'android_logging': {
            'files': {'a/A.java': '1', 'a/B.java': '2'},
            'metadata': {
                'description': 'App logs information', 'severity': 'info',
                'cwe': 'cwe-532'}},
        'android_sql_raw_query': {
            'files': {'a/Db.java': '5'},
            'metadata': {
                'description': 'Raw SQL query <b>injection</b>',
                'severity': 'warning', 'cwe': 'CWE-89: SQL Injection',
                'masvs': 'code-6'}},
        'android_good_rule': {
            'files': {},
            'metadata': {'description': 'Good', 'severity': 'good'}},
    }},
    'manifest_analysis': {'manifest_findings': [
        {'rule': 'clear_text_traffic', 'title': '<strong>Clear text</strong>',
         'severity': 'high', 'description': 'usesCleartextTraffic=true',
         'component': []},
        {'rule': 'explicitly_exported',
         'title': 'Activity (org.example.vuln.Secret) is not Protected.',
         'severity': 'warning', 'description': 'exported',
         'component': ['Activity', 'org.example.vuln.Secret']},
        {'rule': 'has_network_security', 'title': 'NSC', 'severity': 'info',
         'description': '', 'component': []},
    ]},
    'network_security': {'network_findings': [
        {'scope': ['*'], 'severity': 'high',
         'description': 'Base config is configured to allow clear text traffic.'},
    ]},
    'certificate_analysis': {'certificate_findings': [
        ['warning', 'Signed with SHA1withRSA', 'Certificate algorithm SHA1'],
        ['info', 'v2 signature', 'Signature'],
    ]},
    'secrets': ['"api_key" : "AIzaSyA1234567890"'],
    'firebase_urls': [],
    'domains': {'evil.example': {'bad': 'yes', 'desc': 'malware'}},
}

DYNAMIC = {
    'tls_tests': {
        'has_cleartext': True, 'tls_misconfigured': False,
        'no_tls_pin_or_transparency': True,
        'pin_or_transparency_bypassed': False},
    'urls': ['http://api.example/login', 'https://ok.example/'],
    'exported_activity_tester': {'expact-0.png': 'org.example.vuln.Secret'},
    'domains': {},
}


class CvssTest(unittest.TestCase):
    def test_reference_vectors(self):
        cases = {
            'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H': 9.8,
            'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H': 10.0,
            'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N': 5.9,
            'AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N': 5.5,
            'AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N': 6.1,
            'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N': 7.4,
            'AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:N': 0.0,
        }
        for vector, expected in cases.items():
            with self.subTest(vector=vector):
                self.assertEqual(cvss.base_score(vector), expected)

    def test_roundup(self):
        self.assertEqual(cvss.roundup(4.02), 4.1)
        self.assertEqual(cvss.roundup(4.0), 4.0)

    def test_invalid_vector(self):
        with self.assertRaises(ValueError):
            cvss.base_score('AV:N/AC:L')
        with self.assertRaises(ValueError):
            cvss.base_score('AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')

    def test_table_vectors_are_valid(self):
        for vector in [*cvss.CWE_VECTORS.values(), *cvss.SEVERITY_VECTORS.values()]:
            self.assertGreater(cvss.base_score(vector), 0)

    def test_assess_and_rating(self):
        vector, score, label, origin = cvss.assess('cwe-295', 'high')
        self.assertEqual((score, label, origin), (7.4, 'high', 'cwe'))
        self.assertTrue(vector.startswith('CVSS:3.1/'))
        self.assertEqual(cvss.assess('CWE-99999', 'warning')[3], 'severity')
        self.assertEqual(cvss.rating(9.0), 'critical')
        self.assertEqual(cvss.normalize_cwe('CWE-89: SQL Injection'), 'CWE-89')
        self.assertEqual(cvss.normalize_cwe('n/a'), '')


class NormalizeTest(unittest.TestCase):
    def setUp(self):
        self.findings, self.raw = normalize.normalize(STATIC, DYNAMIC)
        self.by_key = {f['issue_key']: f for f in self.findings}

    def test_counts_and_skips(self):
        self.assertNotIn('android_logging', self.by_key)
        self.assertNotIn('android_good_rule', self.by_key)
        self.assertNotIn('has_network_security', self.by_key)
        self.assertGreater(self.raw, len(self.findings))

    def test_cleartext_merged_and_confirmed(self):
        f = self.by_key['cleartext-traffic']
        self.assertEqual(f['source'], 'sast+dast')
        self.assertTrue(f['confirmed_dynamic'])
        self.assertEqual(f['cwe'], 'CWE-319')
        self.assertEqual(f['severity'], 'high')
        self.assertIn('http://api.example/login', f['locations'])
        self.assertIn('Confirmed at runtime', f['description'])

    def test_exported_activity_correlated(self):
        f = self.by_key['exported:org.example.vuln.Secret']
        self.assertEqual(f['source'], 'sast+dast')
        self.assertIn('screenshot expact-0.png', f['evidence'])

    def test_tls_evidence_names_the_hosts(self):
        dynamic = {'tls_tests': {
            'tls_misconfigured': True, 'has_cleartext': True,
            'hosts': {'tls_misconfigured': ['api.example.com', 'x<b>'],
                      'has_cleartext': []}}}
        evidence = {f['issue_key']: f['evidence']
                    for f in normalize.tls_findings(dynamic)}
        self.assertEqual(evidence, {
            'tls-validation':
                'tls_tests.tls_misconfigured=true; hosts: api.example.com',
            'cleartext-traffic': 'tls_tests.has_cleartext=true'})

    def test_tls_code_rule_keyed(self):
        f = self.by_key['tls-validation']
        self.assertEqual(f['source'], 'sast')
        self.assertEqual(f['mobsf_cvss'], 7.4)
        self.assertEqual(self.by_key['tls-no-pinning']['source'], 'dast')

    def test_html_stripped_and_cwe_normalized(self):
        f = self.by_key['android_sql_raw_query']
        self.assertEqual(f['title'], 'Raw SQL query injection')
        self.assertEqual(f['cwe'], 'CWE-89')

    def test_secrets_masked(self):
        f = self.by_key['hardcoded-secrets']
        self.assertNotIn('AIzaSyA1234567890', json.dumps(f))

    def test_scored_and_fingerprinted(self):
        for f in self.findings:
            self.assertEqual(len(f['fingerprint']), 16)
            self.assertIn(f['cvss_rating'], cvss.SEVERITY_VECTORS.keys()
                          | {'low', 'medium', 'high', 'critical', 'none'})

    def test_sast_only(self):
        findings, _ = normalize.normalize(STATIC, None)
        self.assertTrue(all(f['source'] == 'sast' for f in findings))


class StagesTest(unittest.TestCase):
    def test_validate_and_prioritize(self):
        findings, _ = normalize.normalize(STATIC, DYNAMIC)
        findings, name = validate.validate(findings)
        self.assertEqual(name, 'none')
        self.assertTrue(all(
            f['validation_status'] == 'belum_divalidasi' for f in findings))
        ordered, rows, model = prioritize.prioritize(findings)
        self.assertEqual(model, 'cvss-baseline')
        scores = [f['cvss_score'] for f in ordered]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertEqual([f['priority_rank'] for f in ordered],
                         list(range(1, len(ordered) + 1)))
        self.assertEqual(len(rows), len(ordered))

    def test_bad_validator_spec(self):
        with self.assertRaises(ValueError):
            validate.validate([], 'no_function_here')

    def test_report_escapes(self):
        findings, _ = normalize.normalize(STATIC, None)
        findings[0]['title'] = '<script>alert(1)</script>'
        findings, _, _ = prioritize.prioritize(findings)
        run = {'app': '<b>app</b>', 'package': 'p', 'status': 'success',
               'raw_findings': 1, 'prioritization_model': 'cvss-baseline'}
        html = report.render_html(
            run, findings, [], report.summarize(findings), [])
        self.assertNotIn('<script>', html)
        self.assertNotIn('<b>app</b>', html)

    def test_db_roundtrip(self):
        findings, _ = normalize.normalize(STATIC, DYNAMIC)
        findings, _ = validate.validate(findings)
        findings, _, model = prioritize.prioritize(findings)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'p.db'
            app = {'name': 'demo', 'package': 'org.example.vuln',
                   'build_type': 'gradle'}
            run = {'status': 'success', 'prioritization_model': model}
            stages = [{'stage': 'sast', 'status': 'success', 'duration_s': 3}]
            first = db.store_run(path, app, run, findings, stages)
            second = db.store_run(path, app, run, findings[1:], stages)
            self.assertEqual(
                db.previous_fingerprints(path, 'demo', second),
                {f['fingerprint'] for f in findings})
            self.assertIsNone(db.previous_fingerprints(path, 'demo', first))
            conn = sqlite3.connect(path)
            count = conn.execute('SELECT COUNT(*) FROM vulnerabilities').fetchone()
            ranks = conn.execute('SELECT COUNT(*) FROM risk_scores').fetchone()
            apps = conn.execute('SELECT COUNT(*) FROM applications').fetchone()
            conn.close()
            self.assertEqual(count[0], 2 * len(findings) - 1)
            self.assertEqual(ranks[0], count[0])
            self.assertEqual(apps[0], 1)


class RetestTest(unittest.TestCase):
    def setUp(self):
        self.prev = [
            {'fingerprint': 'a', 'issue_key': 'k-a', 'title': 'A', 'source': 'sast'},
            {'fingerprint': 'b', 'issue_key': 'k-b', 'title': 'B', 'source': 'sast'},
            {'fingerprint': 'd', 'issue_key': 'k-d', 'title': 'D', 'source': 'dast'},
        ]
        self.cur = [
            {'fingerprint': 'a', 'issue_key': 'k-a', 'title': 'A', 'source': 'sast'},
            {'fingerprint': 'c', 'issue_key': 'k-c', 'title': 'C', 'source': 'sast'},
        ]

    def status(self, rows):
        return {r['fingerprint']: r['status'] for r in rows}

    def test_new_persisting_resolved(self):
        rows = retest.compare(self.cur, self.prev, dast_ok=True)
        self.assertEqual(self.status(rows),
                         {'a': 'tetap', 'c': 'baru', 'b': 'teratasi', 'd': 'teratasi'})
        self.assertEqual(retest.counts(rows),
                         {'baru': 1, 'tetap': 1, 'teratasi': 2, 'tidak_diuji': 0})

    def test_dast_failure_is_not_a_fix(self):
        rows = retest.compare(self.cur, self.prev, dast_ok=False)
        self.assertEqual(self.status(rows)['d'], 'tidak_diuji')
        self.assertEqual(self.status(rows)['b'], 'teratasi')

    def test_first_run(self):
        rows = retest.compare(self.cur, None)
        self.assertTrue(all(r['status'] == 'baru' for r in rows))

    def test_failed_runs_are_not_compared(self):
        findings, _ = normalize.normalize(STATIC, None)
        app = {'name': 'demo', 'package': 'p', 'build_type': 'gradle'}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'p.db'
            good = db.store_run(path, app, {'status': 'partial',
                                            'dast_status': 'failed'}, findings, [])
            db.store_run(path, app, {'status': 'failed'}, [], [])
            dast_status, previous = db.previous_run(path, 'demo', 10**9)
            self.assertEqual(dast_status, 'failed')
            self.assertEqual(len(previous), len(findings))
            self.assertIsNone(db.previous_run(path, 'demo', good)[1])


class EvaluationTest(unittest.TestCase):
    def write(self, name, text):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / name
        path.write_text(text, encoding='utf-8')
        return path

    def run_file(self, *findings):
        return self.write('prioritized.json', json.dumps({'findings': [
            {'fingerprint': fp, 'priority_rank': rank,
             'validation_status': status} for fp, rank, status in findings]}))

    def evaluate(self, *argv):
        with mock.patch('sys.stdout', new_callable=io.StringIO) as out:
            evaluation.main([str(a) for a in argv])
        return json.loads(out.getvalue())

    def test_labels_of_two_apps_do_not_overwrite_each_other(self):
        # The fingerprint is a hash of the issue key, so two apps share it.
        path = self.write('labels.csv', (
            'app,fingerprint,status,relevance\n'
            'ovaa,f1,terkonfirmasi,3\n'
            'dvfa,f1,tidak_terkonfirmasi,0\n'))
        labels = evaluation.load_labels(path)
        self.assertEqual(labels['ovaa']['f1']['relevance'], '3')
        self.assertEqual(labels['dvfa']['f1']['relevance'], '0')

    def test_a_later_label_file_fills_in_and_overrides(self):
        head = 'app,fingerprint,status,relevance\n'
        docs = self.write('a.csv', head + 'ovaa,f1,,2\novaa,f2,terkonfirmasi,1\n')
        expert = self.write('b.csv', head + 'ovaa,f1,terkonfirmasi,3\n'
                            'ovaa,f2,,0\n')
        labels = evaluation.load_labels(docs, expert)['ovaa']
        self.assertEqual((labels['f1']['status'], labels['f1']['relevance']),
                         ('terkonfirmasi', '3'))
        self.assertEqual((labels['f2']['status'], labels['f2']['relevance']),
                         ('terkonfirmasi', '0'))

    def test_label_file_errors_are_reported(self):
        for text, message in (
                ('fingerprint,status\nf1,terkonfirmasi\n', 'app'),
                ('app,fingerprint,status,relevance\na,f1,benar,1\n', 'benar'),
                ('app,fingerprint,status,relevance\na,f1,,5\n', '5'),
                ('app,fingerprint,status,relevance\na,f1,,1\na,f1,,2\n',
                 'f1')):
            with self.subTest(message), \
                    self.assertRaisesRegex(ValueError, message):
                evaluation.load_labels(self.write('labels.csv', text))

    def test_ndcg(self):
        rel = {'a': 3, 'b': 2, 'c': 0}
        self.assertAlmostEqual(evaluation.ndcg_at_k(['a', 'b', 'c'], rel), 1.0)
        worse = evaluation.ndcg_at_k(['c', 'b', 'a'], rel)
        self.assertLess(worse, 1.0)
        self.assertGreater(worse, 0.0)
        self.assertEqual(evaluation.ndcg_at_k(['a'], {'a': 0}), 0.0)
        # Only the top k count: the best item placed 11th scores zero gain.
        ranked = [f'x{i}' for i in range(10)] + ['a']
        rel = dict.fromkeys(ranked, 0) | {'a': 3}
        self.assertEqual(evaluation.ndcg_at_k(ranked, rel, k=10), 0.0)

    def test_ndcg_ideal_uses_only_findings_in_the_ranking(self):
        # 'z' was labelled but is not in this run: a perfect order of the
        # findings that are there scores 1.
        self.assertAlmostEqual(
            evaluation.ndcg_at_k(['a', 'b'], {'a': 2, 'b': 1, 'z': 3}), 1.0)

    def test_ndcg_rejects_an_unlabelled_finding(self):
        with self.assertRaisesRegex(ValueError, 'b'):
            evaluation.ndcg_at_k(['a', 'b'], {'a': 2})

    def test_precision(self):
        findings = [
            {'fingerprint': 'a', 'validation_status': 'terkonfirmasi'},
            {'fingerprint': 'b', 'validation_status': 'terkonfirmasi'},
            {'fingerprint': 'c', 'validation_status': 'belum_divalidasi'},
            {'fingerprint': 'd', 'validation_status': 'terkonfirmasi'},
            {'fingerprint': 'e', 'validation_status': 'terkonfirmasi'},
        ]
        labels = {'a': {'status': 'terkonfirmasi'},
                  'b': {'status': 'tidak_terkonfirmasi'},
                  'c': {'status': 'terkonfirmasi'},
                  'd': {'status': ''}}
        self.assertEqual(evaluation.precision(findings, labels), {
            'tp': 1, 'fp': 1, 'precision': 0.5, 'unlabelled': ['d', 'e']})

    def test_precision_command_pools_every_app(self):
        labels = self.write('labels.csv', (
            'app,fingerprint,status,relevance\n'
            'ovaa,f1,terkonfirmasi,3\n'
            'dvfa,f1,tidak_terkonfirmasi,0\n'))
        ovaa = self.run_file(('f1', 1, 'terkonfirmasi'))
        dvfa = self.run_file(('f1', 1, 'terkonfirmasi'))
        result = self.evaluate('precision', '--labels', labels, '--run',
                               f'ovaa={ovaa}', '--run', f'dvfa={dvfa}')
        self.assertEqual(result['apps']['ovaa']['precision'], 1.0)
        self.assertEqual(result['apps']['dvfa']['precision'], 0.0)
        self.assertEqual(result['precision'], 0.5)
        self.assertFalse(result['target_met'])

    def test_precision_target_needs_every_confirmed_finding_labelled(self):
        labels = self.write('labels.csv', (
            'app,fingerprint,status,relevance\novaa,f1,terkonfirmasi,3\n'))
        run = self.run_file(('f1', 1, 'terkonfirmasi'),
                            ('f2', 2, 'terkonfirmasi'))
        result = self.evaluate('precision', '--labels', labels,
                               '--run', f'ovaa={run}')
        self.assertEqual(result['precision'], 1.0)
        self.assertFalse(result['target_met'])

    def test_ndcg_command_averages_the_apps(self):
        labels = self.write('labels.csv', (
            'app,fingerprint,status,relevance\n'
            'ovaa,f1,,3\novaa,f2,,0\ndvfa,f1,,0\ndvfa,f2,,3\n'))
        base = self.run_file(('f1', 1, ''), ('f2', 2, ''))
        flipped = self.run_file(('f2', 1, ''), ('f1', 2, ''))
        result = self.evaluate(
            'ndcg', '--labels', labels,
            '--run', f'ovaa={base}', '--run', f'dvfa={base}',
            '--model-run', f'ovaa={base}', '--model-run', f'dvfa={flipped}')
        self.assertEqual(result['apps']['ovaa'], {'baseline': 1.0, 'model': 1.0})
        self.assertLess(result['apps']['dvfa']['baseline'], 1.0)
        self.assertEqual(result['model'], 1.0)
        self.assertLess(result['baseline'], 1.0)
        self.assertTrue(result['target_met'])

    def test_ndcg_command_needs_the_same_findings_in_both_runs(self):
        labels = self.write('labels.csv', (
            'app,fingerprint,status,relevance\novaa,f1,,3\novaa,f2,,0\n'))
        base = self.run_file(('f1', 1, ''), ('f2', 2, ''))
        model = self.run_file(('f1', 1, ''))
        with self.assertRaisesRegex(ValueError, 'ovaa'):
            self.evaluate('ndcg', '--labels', labels, '--run', f'ovaa={base}',
                          '--model-run', f'ovaa={model}')

    def test_ranking_order(self):
        findings = [{'fingerprint': 'b', 'priority_rank': 2},
                    {'fingerprint': 'a', 'priority_rank': 1}]
        self.assertEqual(evaluation.ranking(findings), ['a', 'b'])


def keep_status(status):
    """Build a validator that marks every finding with one status."""
    def validator(findings):
        return [dict(f, validation_status=status) for f in findings]
    return validator


class ValidationStatusTest(unittest.TestCase):
    def test_statuses_of_the_specification(self):
        for status in ('terkonfirmasi', 'tidak_terkonfirmasi',
                       'perlu_pemeriksaan_lanjutan', 'belum_divalidasi'):
            with self.subTest(status), mock.patch.object(
                    validate, 'load', return_value=keep_status(status)):
                findings, _ = validate.validate([{'issue_key': 'x'}], 'm:f')
                self.assertEqual(findings[0]['validation_status'], status)

    def test_other_statuses_are_rejected(self):
        for status in ('valid', 'false_positive', None):
            with self.subTest(status), mock.patch.object(
                    validate, 'load', return_value=keep_status(status)), \
                    self.assertRaises(ValueError):
                validate.validate([{'issue_key': 'x'}], 'm:f')


class FakeMobSF:
    """Stands in for MobSF: optional steps fail the way MobSF reports them."""

    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        def call(*args):
            self.calls.append(name)
            if name == 'activity_tester':
                raise MobSFError('HTTP 500 No Exported Activities found')
            if name == 'dynamic_report':
                return DYNAMIC
            return {'status': 'ok'}
        return call


def fake_adb(directory, state):
    """Write an adb stand-in that reports STATE for get-state."""
    path = Path(directory) / 'adb'
    path.write_text(f'#!/bin/sh\n[ "$3" = get-state ] && echo {state}\nexit 0\n')
    path.chmod(0o755)
    return str(path)


class DastTest(unittest.TestCase):
    def test_optional_steps_do_not_fail(self):
        fake = FakeMobSF()
        with tempfile.TemporaryDirectory() as tmp:
            device = {'adb': fake_adb(tmp, 'device'), 'serial': '10.0.2.2:5555',
                      'events': 1, 'settle': 0}
            notes = dast.run(fake, 'a' * 32, 'org.example.vuln', Path(tmp), device)
            self.assertTrue((Path(tmp) / 'dast.json').is_file())
        self.assertEqual(len(notes), 1)
        self.assertIn('exported activities', notes[0])
        self.assertEqual(fake.calls[-2:], ['dynamic_stop', 'dynamic_report'])

    def test_lost_device_fails_fast(self):
        fake = FakeMobSF()
        with tempfile.TemporaryDirectory() as tmp:
            device = {'adb': fake_adb(tmp, 'offline'), 'serial': '10.0.2.2:5555',
                      'events': 1, 'settle': 0}
            with self.assertRaisesRegex(RuntimeError, 'lost during DAST'):
                dast.run(fake, 'a' * 32, 'org.example.vuln', Path(tmp), device)
        self.assertNotIn('dynamic_stop', fake.calls)

    def test_rejects_bad_package(self):
        with self.assertRaises(ValueError):
            dast.check_target('x; rm -rf /', '10.0.2.2:5555')
        with self.assertRaises(ValueError):
            dast.check_target('org.example', 'host;id')


class CliTest(unittest.TestCase):
    def test_offline_stages(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'out'
            out.mkdir()
            (out / 'sast.json').write_text(json.dumps(STATIC))
            (out / 'dast.json').write_text(json.dumps(DYNAMIC))
            base = ['--out', str(out)]
            run = ['--app', 'demo', '--package', 'org.example.vuln',
                   '--db', str(Path(tmp) / 'p.db')]
            self.assertEqual(main([*base, 'exec', '--stage', 'sast', '--', 'true']), 0)
            self.assertEqual(main([*base, 'exec', '--stage', 'dast', 'false']), 1)
            for cmd in ('normalize', 'validate', 'prioritize'):
                self.assertEqual(main([*base, cmd]), 0, cmd)
            self.assertEqual(main([*base, 'report', *run, '--mail-to', '']), 0)
            self.assertEqual(main([*base, 'store', *run]), 0)
            stored = json.loads((out / 'run.json').read_text())
            self.assertEqual(stored['status'], 'partial')
            self.assertEqual(stored['dast_status'], 'failed')
            stages = json.loads((out / 'stages.json').read_text())
            self.assertEqual(
                [s['stage'] for s in stages],
                ['sast', 'dast', 'normalize', 'validate', 'prioritize', 'report'])
            with open(out / 'features.csv', encoding='utf-8') as fh:
                self.assertEqual(
                    tuple(next(csv.reader(fh))), prioritize.FEATURES)
            self.assertTrue((out / 'summary.html').is_file())
            retest_rows = json.loads((out / 'retest.json').read_text())
            self.assertTrue(retest_rows)
            self.assertTrue(all(r['status'] == 'baru' for r in retest_rows))

    def test_fault_injection_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'out'
            out.mkdir()
            (out / 'sast.json').write_text(json.dumps(STATIC))
            base = ['--out', str(out)]
            with mock.patch.dict('os.environ', {'MOBSEC_FAULT': 'validate'}):
                self.assertEqual(main([*base, 'normalize']), 0)
                self.assertEqual(main([*base, 'validate']), 1)
                self.assertEqual(main([*base, 'prioritize']), 0)
            stages = {s['stage']: s for s in
                      json.loads((out / 'stages.json').read_text())}
            self.assertEqual(stages['validate']['status'], 'failed')
            self.assertIn('injected fault', stages['validate']['message'])
            self.assertEqual(stages['prioritize']['status'], 'success')
            data = json.loads((out / 'prioritized.json').read_text())
            self.assertNotIn('validation_status', data['findings'][0])

    def test_store_fault(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'out'
            out.mkdir()
            run = ['store', '--app', 'a', '--package', 'p',
                   '--db', str(Path(tmp) / 'p.db')]
            with mock.patch.dict('os.environ', {'MOBSEC_FAULT': 'store'}):
                self.assertEqual(main(['--out', str(out), *run]), 1)
            self.assertFalse((out / 'run.json').exists())


if __name__ == '__main__':
    unittest.main()
