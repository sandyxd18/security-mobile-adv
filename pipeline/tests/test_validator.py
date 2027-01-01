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

    def guarded(self, **extra):
        return finding(**{
            'issue_key': 'exported:Permission: org.example.app.OP, '
                         'protectionLevel: normal',
            'title': 'Activity (org.example.app.Guarded) is Protected by a '
                     'permission, but the protection level of the permission '
                     'should be checked.', **extra})

    def test_component_is_taken_from_the_title(self):
        dev = FakeDevice(replies={'am start': Reply('Starting: Intent { }')})
        status, _, _ = validator.assess(self.guarded(), dev)
        self.assertEqual(status, CONFIRMED)
        self.assertIn('org.example.app/org.example.app.Guarded', dev.calls[-1])

    def test_root_adb_drops_to_the_shell_user(self):
        # Root passes every permission check, so it proves nothing about
        # what another app can do.
        dev = FakeDevice(replies={
            'id -u': Reply('0\n'), 'su 2000 am start': Reply('Starting: Intent')})
        status, _, _ = validator.assess(self.guarded(), dev)
        self.assertEqual(status, CONFIRMED)
        self.assertEqual(dev.calls[-1][:4], ('shell', 'su', '2000', 'am'))

    def test_guard_that_the_shell_user_may_hold_needs_review(self):
        # The shell user holds hundreds of Android permissions.
        dev = FakeDevice(replies={'am start': Reply('Starting: Intent { }')})
        status, _, _ = validator.assess(self.guarded(
            issue_key='exported:Permission: android.permission.DUMP'), dev)
        self.assertEqual(status, NEEDS_REVIEW)

    def test_denied_by_a_permission_others_can_request_needs_review(self):
        dev = FakeDevice(replies={
            'am start': Reply(stderr='Permission Denial: starting Intent')})
        status, _, _ = validator.assess(self.guarded(), dev)
        self.assertEqual(status, NEEDS_REVIEW)

    def test_missing_component_needs_review(self):
        dev = FakeDevice(replies={'am start': Reply(
            'Starting: Intent { }', 'Error: Activity class does not exist.')})
        status, _, _ = validator.assess(self.guarded(), dev)
        self.assertEqual(status, NEEDS_REVIEW)

    def test_component_name_cannot_reach_the_device_shell(self):
        # The name comes from the APK; adb shell would run what follows ';'.
        for name in ('a.B;reboot', 'a.B$(reboot)', 'a.B reboot', 'a.B\nreboot'):
            dev = FakeDevice(replies={'am start': Reply('Starting:')})
            status, _, _ = validator.assess(finding(
                issue_key=f'exported:{name}',
                title=f'Activity ({name}) is not Protected.'), dev)
            self.assertEqual((status, dev.calls), (NEEDS_REVIEW, []), name)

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

    def test_run_as_without_a_verdict_needs_review(self):
        dev = FakeDevice(replies={'run-as': Reply(
            stderr='run-as: unknown package: org.example.app', returncode=1)})
        status, _, _ = validator.assess(
            finding(issue_key='app_is_debuggable'), dev)
        self.assertEqual(status, NEEDS_REVIEW)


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

    def test_only_android_system_hosts_needs_review(self):
        # The app may not have reached the code that sends the request.
        f = finding(
            issue_key='cleartext-traffic', source='sast+dast',
            confirmed_dynamic=True,
            locations=['http://connectivitycheck.gstatic.com/generate_204',
                       'http://play.googleapis.com/generate_204'])
        status, _, _ = validator.assess(f, FakeDevice())
        self.assertEqual(status, NEEDS_REVIEW)

    def test_no_captured_traffic_needs_review(self):
        f = finding(issue_key='cleartext-traffic', source='sast',
                    locations=['network_security_config *'])
        status, _, _ = validator.assess(f, FakeDevice())
        self.assertEqual(status, NEEDS_REVIEW)


class TlsTest(unittest.TestCase):
    def dast_finding(self, evidence, key='tls-validation', **extra):
        return finding(issue_key=key, source='dast', confirmed_dynamic=True,
                       evidence=evidence, **extra)

    def test_untrusted_certificate_accepted_by_the_app_confirms(self):
        status, _, evidence = validator.assess(self.dast_finding(
            'tls_tests.tls_misconfigured=true; hosts: api.example.com'),
            FakeDevice())
        self.assertEqual(status, CONFIRMED)
        self.assertIn('api.example.com', evidence)

    def test_result_without_a_host_needs_review(self):
        # It may be Android's own traffic (5 of 20 builds on 2027-01-01).
        status, _, _ = validator.assess(
            self.dast_finding('tls_tests.tls_misconfigured=true'),
            FakeDevice())
        self.assertEqual(status, NEEDS_REVIEW)

    def test_hosts_of_another_test_do_not_confirm(self):
        status, _, _ = validator.assess(self.dast_finding(
            'tls_tests.no_tls_pin_or_transparency=true; '
            'hosts: api.example.com'), FakeDevice())
        self.assertEqual(status, NEEDS_REVIEW)

    def test_cleartext_host_from_the_proxy_confirms(self):
        status, _, evidence = validator.assess(self.dast_finding(
            'tls_tests.has_cleartext=true; hosts: plain.example.com',
            key='cleartext-traffic', locations=[]), FakeDevice())
        self.assertEqual(status, CONFIRMED)
        self.assertIn('plain.example.com', evidence)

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

    def test_empty_external_dir_needs_review(self):
        dev = FakeDevice(replies={
            'ls -R': Reply(stderr='No such file or directory', returncode=1)})
        status, _, _ = validator.assess(
            finding(issue_key='android_read_write_external'), dev)
        self.assertEqual(status, NEEDS_REVIEW)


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

    def test_guarded_provider_needs_review(self):
        dev = FakeDevice(replies={
            'dumpsys package providers': Reply(DUMPSYS),
            'content query': Reply(stderr='SecurityException: Permission Denial')})
        status, _, evidence = validator.assess(finding(
            issue_key='exported:Permission: org.example.app.OP',
            title='Content Provider (org.example.app.DataProvider) is '
                  'Protected by a permission, but the protection level of the '
                  'permission should be checked.'), dev)
        self.assertEqual(status, NEEDS_REVIEW)
        self.assertIn('org.example.app.OP', evidence)

    def test_root_adb_queries_as_the_shell_user(self):
        for key in ('exported:org.example.app.DataProvider',
                    'android_sql_raw_query'):
            dev = FakeDevice(replies={
                'id -u': Reply('0\n'),
                'dumpsys package providers': Reply(DUMPSYS)})
            validator.assess(finding(
                issue_key=key, title='Content Provider '
                '(org.example.app.DataProvider) is not Protected.'), dev)
            queries = [c for c in dev.calls if 'query' in c]
            self.assertTrue(queries)
            for call in queries:
                self.assertEqual(call[:4], ('shell', 'su', '2000', 'content'))

    def test_provider_without_an_answer_needs_review(self):
        for reply in (Reply(stderr='error: device offline', returncode=1),
                      Reply(stderr='Could not find provider: x'), Reply()):
            dev = FakeDevice(replies={
                'dumpsys package providers': Reply(DUMPSYS),
                'content query': reply})
            status, _, _ = validator.assess(finding(
                issue_key='exported:org.example.app.DataProvider',
                title='Content Provider (org.example.app.DataProvider) is not '
                      'Protected.'), dev)
            self.assertEqual(status, NEEDS_REVIEW, reply)

    def test_odd_authority_is_not_queried(self):
        dev = FakeDevice(replies={'dumpsys package providers': Reply(
            DUMPSYS.replace('org.example.app.provider', 'x;reboot'))})
        self.assertEqual(dev.provider_authorities(), [])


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
