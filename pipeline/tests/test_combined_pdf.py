"""The combined PDF: fetched from MobSF in the report stage and e-mailed."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mobsec import db
from mobsec.__main__ import main
from mobsec.mobsf import MobSF, MobSFError

FINDING = {
    'fingerprint': 'fp1', 'issue_key': 'k1', 'source': 'sast',
    'title': 'Finding', 'severity': 'high', 'cwe': 'CWE-89',
    'owasp_mobile': 'M4', 'masvs': '', 'section': 'code', 'rule_id': 'r',
    'locations': ['a.java'], 'evidence': '', 'cvss_vector': '',
    'cvss_score': 7.7, 'cvss_rating': 'high', 'cvss_source': 'cwe',
}


class ReportStageTest(unittest.TestCase):
    def run_report(self, key='k', pdf=b'%PDF-1.4 x', error=None):
        """Run the report stage; return (exit code, out dir, mail, client)."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out = Path(tmp.name) / 'out'
        out.mkdir()
        (out / 'prioritized.json').write_text(json.dumps(
            {'raw_count': 1, 'findings': [FINDING], 'model': 'm'}))
        (out / 'stages.json').write_text(json.dumps(
            [{'stage': name, 'status': 'success', 'started_at': 'x'}
             for name in ('sast', 'normalize')]))
        env = {'MOBSF_API_KEY': key}
        with mock.patch.dict('os.environ', env), \
                mock.patch.object(MobSF, 'pipeline_pdf', return_value=pdf,
                                  side_effect=error) as fetch, \
                mock.patch('mobsec.report.send_mail') as mail:
            code = main(['--out', str(out), 'report', '--app', 'demo',
                         '--package', 'p', '--db', str(out / 'p.db'),
                         '--mail-to', 'a@example.test'])
        return code, out, mail, fetch

    def test_pdf_is_saved_and_attached(self):
        code, out, mail, fetch = self.run_report()
        self.assertEqual(code, 0)
        self.assertEqual(
            (out / 'security_report.pdf').read_bytes(), b'%PDF-1.4 x')
        self.assertIn(out / 'security_report.pdf', mail.call_args.args[3])
        sent = fetch.call_args.args[0]
        self.assertEqual(sent['run']['app'], 'demo')
        self.assertEqual(sent['findings'][0]['fingerprint'], 'fp1')
        self.assertEqual(sent['retest'][0]['status'], 'baru')
        self.assertEqual(sent['stages'][0]['stage'], 'sast')

    def test_mail_is_still_sent_when_mobsf_cannot_render(self):
        for error in (MobSFError('down'), TimeoutError('slow')):
            code, out, mail, _ = self.run_report(error=error)
            self.assertEqual(code, 0)
            self.assertTrue(mail.called)
            self.assertFalse((out / 'security_report.pdf').exists())
            stage = json.loads((out / 'stages.json').read_text())[-1]
            self.assertEqual(stage['status'], 'success')
            self.assertIn('combined PDF unavailable', stage['message'])

    def test_missing_api_key_does_not_stop_the_report(self):
        code, _, mail, _ = self.run_report(key='')
        self.assertEqual(code, 0)
        self.assertTrue(mail.called)

    def test_reply_that_is_not_a_pdf_is_not_saved(self):
        _, out, _, _ = self.run_report(pdf=b'<html>login</html>')
        self.assertFalse((out / 'security_report.pdf').exists())


class ScenarioStorageTest(unittest.TestCase):
    def test_scenario_is_kept_with_the_validator(self):
        rows = [
            {**FINDING, 'validator': 'on-device',
             'validation_status': 'terkonfirmasi',
             'validation_scenario': 'M5:scenario_cleartext'},
            {**FINDING, 'fingerprint': 'fp2', 'validator': 'on-device',
             'validation_scenario': 'none'},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / 'p.db')
            db.store_run(path, {'name': 'a', 'package': 'p',
                                'build_type': 'gradle'},
                         {'status': 'success'}, rows, [])
            conn = sqlite3.connect(path)
            self.addCleanup(conn.close)
            stored = [r[0] for r in conn.execute(
                'SELECT validator FROM validation_results ORDER BY id')]
        self.assertEqual(
            stored, ['on-device:M5:scenario_cleartext', 'on-device'])


if __name__ == '__main__':
    unittest.main()
