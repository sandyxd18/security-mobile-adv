"""Unit tests for the on-device validation module (spec S-04).

Run from the pipeline directory: python3 -m unittest discover -s tests
The scenarios talk to a fake device, so no emulator is needed here.
"""
import unittest

from mobsec import validator
from mobsec.validator import (
    CONFIRMED, Device, NEEDS_REVIEW, NOT_CONFIRMED, ScenarioError)


class Reply:
    """Stand-in for subprocess.CompletedProcess."""

    def __init__(self, stdout='', stderr='', returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


class FakeDevice(Device):
    """Device whose adb replies come from a script, no subprocess."""

    def __init__(self, package='org.example.app', replies=None, fail=False):
        super().__init__('adb', '127.0.0.1:15555', package)
        self.replies = replies or {}
        self.fail = fail
        self.calls = []

    def _run(self, args, timeout=None):
        self.calls.append(tuple(args))
        if self.fail:
            raise ScenarioError('adb failed: device offline')
        joined = ' '.join(args)
        for needle, reply in self.replies.items():
            if needle in joined:
                return reply
        if 'echo ready' in joined:  # the connect() handshake
            return Reply('ready')
        return Reply()


def finding(**kw):
    base = {
        'issue_key': '', 'title': '', 'source': 'sast', 'severity': 'warning',
        'locations': [], 'evidence': '', 'confirmed_dynamic': False,
    }
    base.update(kw)
    return base


class ExportedActivityTest(unittest.TestCase):
    def test_launch_without_permission_denial_confirms(self):
        dev = FakeDevice(replies={
            'am start': Reply('Starting: Intent { cmp=org.example.app/.Secret }')})
        f = finding(
            issue_key='exported:org.example.app.Secret',
            title='Activity (org.example.app.Secret) is not Protected.')
        status, _, evidence = validator.assess(f, dev)
        self.assertEqual(status, CONFIRMED)
        self.assertIn('Secret', evidence)

    def test_permission_denial_is_not_confirmed(self):
        dev = FakeDevice(replies={
            'am start': Reply(stderr='Permission Denial: starting Intent')})
        f = finding(
            issue_key='exported:org.example.app.Guarded',
            title='Activity (org.example.app.Guarded) is not Protected.')
        status, _, _ = validator.assess(f, dev)
        self.assertEqual(status, NOT_CONFIRMED)

    def test_adb_failure_needs_review(self):
        dev = FakeDevice(fail=True)
        f = finding(
            issue_key='exported:org.example.app.Secret',
            title='Activity (org.example.app.Secret) is not Protected.')
        status, _, _ = validator.assess(f, dev)
        self.assertEqual(status, NEEDS_REVIEW)

    def test_non_activity_component_has_no_launch_scenario(self):
        dev = FakeDevice()
        f = finding(
            issue_key='exported:org.example.app.Logger',
            title='Service (org.example.app.Logger) is not Protected.')
        status, scenario, _ = validator.assess(f, dev)
        self.assertEqual(status, NEEDS_REVIEW)
        self.assertEqual(scenario, 'none')


class DebuggableTest(unittest.TestCase):
    def test_run_as_listing_confirms(self):
        dev = FakeDevice(replies={'run-as': Reply('cache\nfiles\nshared_prefs\n')})
        status, _, evidence = validator.assess(
            finding(issue_key='app_is_debuggable'), dev)
        self.assertEqual(status, CONFIRMED)
        self.assertIn('shared_prefs', evidence)

    def test_run_as_refused_is_not_confirmed(self):
        dev = FakeDevice(replies={
            'run-as': Reply(stderr='run-as: Package not debuggable', returncode=1)})
        status, _, _ = validator.assess(
            finding(issue_key='app_is_debuggable'), dev)
        self.assertEqual(status, NOT_CONFIRMED)


class CleartextTest(unittest.TestCase):
    def test_real_http_url_confirms(self):
        f = finding(
            issue_key='cleartext-traffic', source='sast+dast',
            confirmed_dynamic=True,
            locations=['http://connectivitycheck.gstatic.com/generate_204',
                       'http://api.example.com/login'])
        status, _, evidence = validator.assess(f, FakeDevice())
        self.assertEqual(status, CONFIRMED)
        self.assertIn('api.example.com', evidence)

    def test_only_android_system_hosts_not_confirmed(self):
        f = finding(
            issue_key='cleartext-traffic', source='sast+dast',
            confirmed_dynamic=True,
            locations=['http://connectivitycheck.gstatic.com/generate_204',
                       'http://play.googleapis.com/generate_204'])
        status, _, _ = validator.assess(f, FakeDevice())
        self.assertEqual(status, NOT_CONFIRMED)

    def test_no_captured_traffic_needs_review(self):
        f = finding(issue_key='cleartext-traffic', source='sast',
                    locations=['network_security_config *'])
        status, _, _ = validator.assess(f, FakeDevice())
        self.assertEqual(status, NEEDS_REVIEW)


class TlsTest(unittest.TestCase):
    def test_mitm_accepted_confirms(self):
        f = finding(issue_key='tls-validation', source='dast',
                    confirmed_dynamic=True,
                    evidence='tls_tests.tls_misconfigured=true')
        status, _, _ = validator.assess(f, FakeDevice())
        self.assertEqual(status, CONFIRMED)

    def test_without_dast_result_needs_review(self):
        f = finding(issue_key='tls-validation', source='sast')
        status, _, _ = validator.assess(f, FakeDevice())
        self.assertEqual(status, NEEDS_REVIEW)


class ExternalStorageTest(unittest.TestCase):
    def test_files_written_externally_confirm(self):
        dev = FakeDevice(replies={
            'ls -R -1 /sdcard/Android/data/org.example.app':
                Reply('/sdcard/Android/data/org.example.app/files:\nnotes.txt\n')})
        status, _, evidence = validator.assess(
            finding(issue_key='android_read_write_external'), dev)
        self.assertEqual(status, CONFIRMED)
        self.assertIn('notes.txt', evidence)

    def test_empty_external_dir_not_confirmed(self):
        dev = FakeDevice(replies={
            'ls -R': Reply(stderr='No such file or directory', returncode=1)})
        status, _, _ = validator.assess(
            finding(issue_key='android_read_write_external'), dev)
        self.assertEqual(status, NOT_CONFIRMED)


# Real `dumpsys package providers` authority section (Android 11).
DUMPSYS = (
    '  [org.example.app.provider]:\n'
    '    Provider{1ba org.example.app/.DataProvider}\n'
    '      applicationInfo=ApplicationInfo{9b org.example.app}\n'
    '  [org.example.app.androidx-startup]:\n'
    '    Provider{6f org.example.app/androidx.startup.InitializationProvider}\n')


class SqlInjectionTest(unittest.TestCase):
    def test_injected_rows_confirm(self):
        dev = FakeDevice(replies={
            'dumpsys package providers': Reply(DUMPSYS),
            '--where 1=0': Reply('No result found.'),
            '--where 1=1': Reply('Row: 0 name=admin, password=secret'),
        })
        status, _, evidence = validator.assess(
            finding(issue_key='android_sql_raw_query'), dev)
        self.assertEqual(status, CONFIRMED)
        self.assertIn('org.example.app.provider', evidence)

    def test_framework_providers_are_ignored(self):
        self.assertEqual(
            FakeDevice(replies={'dumpsys': Reply(DUMPSYS)}).provider_authorities(),
            [('org.example.app.provider', '.DataProvider')])

    def test_no_differential_rows_needs_review(self):
        dev = FakeDevice(replies={
            'dumpsys package providers': Reply(DUMPSYS),
            '--where': Reply(stderr='Unknown URI', returncode=0),
        })
        status, _, _ = validator.assess(
            finding(issue_key='android_sql_raw_query'), dev)
        self.assertEqual(status, NEEDS_REVIEW)

    def test_no_exported_provider_needs_review(self):
        dev = FakeDevice(replies={
            'dumpsys package providers': Reply('nothing here')})
        status, _, _ = validator.assess(
            finding(issue_key='android_sql_raw_query'), dev)
        self.assertEqual(status, NEEDS_REVIEW)


class ExportedProviderTest(unittest.TestCase):
    def test_reachable_provider_confirms(self):
        # An app-level exception (not a permission block) means our shell uid
        # reached the exported provider.
        dev = FakeDevice(replies={
            'dumpsys package providers': Reply(DUMPSYS),
            'content query': Reply(stderr='IllegalArgumentException: Unknown URI')})
        f = finding(
            issue_key='exported:org.example.app.DataProvider',
            title='Content Provider (org.example.app.DataProvider) is not Protected.')
        status, scenario, _ = validator.assess(f, dev)
        self.assertEqual(status, CONFIRMED)
        self.assertEqual(scenario, 'M8:scenario_exported_provider')

    def test_permission_denied_provider_not_confirmed(self):
        dev = FakeDevice(replies={
            'dumpsys package providers': Reply(DUMPSYS),
            'content query': Reply(stderr='SecurityException: Permission Denial')})
        f = finding(
            issue_key='exported:org.example.app.DataProvider',
            title='Content Provider (org.example.app.DataProvider) is not Protected.')
        status, _, _ = validator.assess(f, dev)
        self.assertEqual(status, NOT_CONFIRMED)


class UnmatchedTest(unittest.TestCase):
    def test_finding_without_scenario_needs_review(self):
        for key in ('hardcoded-secrets', 'android_md5', 'android_insecure_random'):
            status, scenario, _ = validator.assess(finding(issue_key=key), FakeDevice())
            self.assertEqual(status, NEEDS_REVIEW, key)
            self.assertEqual(scenario, 'none')


class RunTest(unittest.TestCase):
    def test_run_sets_status_and_stamps_every_finding(self):
        dev = FakeDevice(replies={'run-as': Reply('files\nshared_prefs\n')})
        findings = [finding(issue_key='app_is_debuggable'),
                    finding(issue_key='hardcoded-secrets')]
        out = validator.validate_findings(findings, dev)
        self.assertEqual(out[0]['validation_status'], CONFIRMED)
        self.assertEqual(out[1]['validation_status'], NEEDS_REVIEW)
        for f in out:
            self.assertIn('validation_scenario', f)
            self.assertIn('validated_at', f)
            self.assertEqual(f['validator'], 'on-device')

    def test_missing_device_marks_everything_needs_review(self):
        findings = [finding(issue_key='app_is_debuggable')]
        out = validator.validate_findings(findings, Device('adb', '', ''))
        self.assertEqual(out[0]['validation_status'], NEEDS_REVIEW)


if __name__ == '__main__':
    unittest.main()
