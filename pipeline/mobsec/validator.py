"""On-device vulnerability validation (spec S-04).

Each finding from normalization is matched to a scenario by its issue key.
A scenario exercises the weakness on the same Android emulator DAST used and
returns whether evidence was found. Status follows the terms of CD-2 and the
rule of B-04:

- ``terkonfirmasi``: the scenario ran to completion and found evidence.
- ``tidak_terkonfirmasi``: the device itself refused, for example access was
  denied to an unguarded component.
- ``perlu_pemeriksaan_lanjutan``: no scenario matched, the scenario could not
  be run (for example the device dropped out), or nothing was observed. A
  failed or empty test is never read as "the weakness is absent".

Plug it into the pipeline with ``validate --validator mobsec.validator:run``.
``run`` builds the device from the environment (the same variables DAST uses),
so the stub plug-in interface of :mod:`mobsec.validate` stays unchanged.
"""
import logging
import os
import re
import shlex
import subprocess
from datetime import datetime

log = logging.getLogger(__name__)

CONFIRMED = 'terkonfirmasi'
NOT_CONFIRMED = 'tidak_terkonfirmasi'
NEEDS_REVIEW = 'perlu_pemeriksaan_lanjutan'

# Hosts the Android system itself contacts over HTTP (captive-portal and
# connectivity checks). Traffic to these is not the app's own cleartext.
SYSTEM_HTTP_HOSTS = (
    'connectivitycheck.gstatic.com', 'connectivitycheck.android.com',
    'play.googleapis.com', 'www.google.com/gen_204', 'clients3.google.com',
    'goo.gl', 'www.w3.org',
)
COMPONENT_TITLE = re.compile(
    r'(Activity|Service|Content Provider|Broadcast Receiver)\s*\(([^)]*)\)?')
# Names come from the APK, and adb shell passes them to a shell.
COMPONENT_NAME = re.compile(r'[\w.$]+')
AUTHORITY = re.compile(r'[\w.-]+')
GUARD = re.compile(r'exported:Permission: ([\w.]+)')
SHELL_UID = '2000'
# `dumpsys package providers` authority section (Android 11):
#   [the.authority]:
#       Provider{hash package/.ClassName}
PROVIDER_BLOCK = re.compile(
    r'\[([^\]]+)\]:\s*\n\s*Provider\{\S+\s+(\S+?)/([^\s}]+)')
FRAMEWORK_PROVIDER = ('android.', 'androidx.', 'com.google.')
CLIP = 300


class ScenarioError(RuntimeError):
    """A scenario could not be run to completion (device or tooling fault)."""


def clip(text):
    """Trim adb output kept as evidence to one short, single-line string."""
    return ' '.join(str(text or '').split())[:CLIP]


class Device:
    """adb wrapper around one emulator serial and the app under test."""

    def __init__(self, adb, serial, package, timeout=120):
        self.adb = adb
        self.serial = serial
        self.package = package
        self.timeout = timeout
        self._is_root = None

    @property
    def ready(self):
        """True when a serial and package are known to run scenarios with."""
        return bool(self.serial and self.package)

    def _run(self, args, timeout=None):
        cmd = [self.adb, '-s', self.serial, *args]
        try:
            return subprocess.run(  # noqa: S603
                cmd, capture_output=True, text=True,
                timeout=timeout or self.timeout, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            raise ScenarioError(f'adb failed: {exc}') from exc

    def shell(self, *args, timeout=None):
        """Run an adb shell command and return the completed process."""
        return self._run(['shell', *args], timeout=timeout)

    def shell_as_app(self, *args, timeout=None):
        """Run a command without root, to test what another app could do.

        The emulator's adb runs as root, which passes every permission check.
        The shell user is denied permissions that only apps define.
        """
        if self._is_root is None:
            uid = self.shell('id', '-u', timeout=30).stdout.strip()
            self._is_root = uid == '0'
        prefix = ('su', SHELL_UID) if self._is_root else ()
        return self.shell(*prefix, *args, timeout=timeout)

    def connect(self):
        """Attach to the emulator; raise ScenarioError when unreachable."""
        self._run(['connect', self.serial], timeout=30)
        reply = self.shell('echo', 'ready', timeout=30)
        if 'ready' not in reply.stdout:
            raise ScenarioError(
                f'device {self.serial} not reachable: {clip(reply.stderr)}')

    def provider_authorities(self):
        """(authority, class) of the app's own content providers.

        Framework providers that ship inside the app (androidx startup,
        Google services) are left out; only the app's own providers remain.
        """
        reply = self.shell('dumpsys', 'package', 'providers', timeout=60)
        authorities = []
        for authority, package, cls in PROVIDER_BLOCK.findall(reply.stdout):
            if package != self.package or cls.startswith(FRAMEWORK_PROVIDER):
                continue
            if AUTHORITY.fullmatch(authority):
                authorities.append((authority, cls))
        return authorities


# --------------------------------------------------------------- scenarios
def component_type(finding):
    """Android component kind named in an exported finding's title."""
    match = COMPONENT_TITLE.match(finding.get('title', ''))
    return match.group(1) if match else ''


def component_name(finding):
    """Class of the exported component.

    It is read from the title, because a component guarded by a permission
    has the permission in its issue key.
    """
    match = COMPONENT_TITLE.match(finding.get('title', ''))
    name = match.group(2) if match else ''
    if not COMPONENT_NAME.fullmatch(name):
        raise ScenarioError('no usable component name in the finding')
    return name


def guard(finding):
    """Permission that protects the component, or an empty string."""
    match = GUARD.match(finding['issue_key'])
    return match.group(1) if match else ''


def denied(finding, evidence):
    """Result for a component that refused the shell user."""
    permission = guard(finding)
    if permission:
        raise ScenarioError(
            f'guarded by {permission}; another app may be able to request it')
    return False, evidence


def reached(finding, evidence):
    """Result for a component that answered the shell user."""
    permission = guard(finding)
    if permission.startswith('android.'):
        raise ScenarioError(
            f'guarded by {permission}, which the shell user may hold')
    return True, evidence


def scenario_exported_activity(device, finding):
    """M8: launch the exported activity as a user other than the app."""
    component = component_name(finding)
    reply = device.shell_as_app(
        'am', 'start', '-n', shlex.quote(f'{device.package}/{component}'),
        timeout=60)
    out = f'{reply.stdout}\n{reply.stderr}'
    if 'Permission Denial' in out:
        return denied(finding, f'am start refused: {clip(out)}')
    if 'Error' not in out and ('Starting:' in out or 'Status: ok' in out):
        return reached(finding, f'am start launched {component}')
    raise ScenarioError(f'am start gave no verdict: {clip(out)}')


def scenario_debuggable(device, finding):
    """M8: read the app's private directory through run-as."""
    reply = device.shell('run-as', device.package, 'ls', '-a', timeout=30)
    out = f'{reply.stdout}\n{reply.stderr}'
    if reply.returncode == 0 and 'run-as:' not in out and reply.stdout.strip():
        return True, f'run-as {device.package}: {clip(reply.stdout)}'
    if 'not debuggable' in out:
        return False, f'run-as refused: {clip(out)}'
    raise ScenarioError(f'run-as gave no verdict: {clip(out)}')


def proxy_hosts(finding, test):
    """The app's hosts that MobSF recorded for one of its TLS tests."""
    match = re.search(rf'tls_tests\.{test}=true; hosts: ([^;]+)',
                      finding.get('evidence') or '')
    return match.group(1).strip() if match else ''


def scenario_cleartext(device, finding):
    """M5: the app itself requested an http URL during the run."""
    hosts = proxy_hosts(finding, 'has_cleartext')
    if hosts:
        return True, clip(f'app sent cleartext HTTP to {hosts}')
    http = [u for u in finding.get('locations', []) if str(u).startswith('http://')]
    if not http:
        raise ScenarioError('no captured traffic to judge')
    real = [u for u in http if not is_system_host(u)]
    if real:
        return True, f'app requested {real[0]}'
    raise ScenarioError('only Android system connectivity checks were '
                        'cleartext; the app itself sent no request')


def scenario_tls(device, finding):
    """M5: MobSF's MITM test saw the app accept an untrusted certificate.

    Without the host the result is not proof: the proxy is set for the whole
    device, and Android's own connectivity check accepts any certificate.
    """
    hosts = proxy_hosts(finding, 'tls_misconfigured')
    if hosts:
        return True, clip('MITM test: app completed TLS with an untrusted '
                          f'certificate for {hosts}')
    raise ScenarioError('no TLS connection of the app itself was recorded')


def scenario_external_storage(device, finding):
    """M9: the app left files on external storage, readable by any app."""
    target = f'/sdcard/Android/data/{device.package}'
    reply = device.shell('ls', '-R', '-1', target, timeout=30)
    files = [line for line in reply.stdout.splitlines()
             if line.strip() and not line.rstrip().endswith(':')]
    if reply.returncode == 0 and files:
        return True, f'{target}: {clip(", ".join(files[:10]))}'
    # The code that writes may not have run during DAST.
    raise ScenarioError(f'no app files under {target}')


def scenario_sql_injection(device, finding):
    """M4: an exported provider returns more rows for an always-true WHERE."""
    authorities = device.provider_authorities()
    if not authorities:
        raise ScenarioError('no exported content provider to query')
    for authority, _ in authorities:
        uri = f'content://{authority}'
        false = device.shell_as_app('content', 'query', '--uri', uri,
                                    '--where', '1=0', timeout=30)
        true = device.shell_as_app('content', 'query', '--uri', uri,
                                   '--where', '1=1', timeout=30)
        if 'Row:' in true.stdout and 'Row:' not in false.stdout:
            return True, f'{uri}: WHERE 1=1 returned rows, WHERE 1=0 did not'
    raise ScenarioError(
        'providers need a path or row test; injection not auto-confirmed')


def scenario_exported_provider(device, finding):
    """M8: an exported content provider is reachable by any other app."""
    component = component_name(finding).rsplit('.', 1)[-1]
    match = [a for a, cls in device.provider_authorities()
             if cls.rsplit('.', 1)[-1] == component]
    if not match:
        raise ScenarioError(f'no authority registered for {component}')
    uri = f'content://{match[0]}'
    reply = device.shell_as_app('content', 'query', '--uri', uri, timeout=30)
    out = f'{reply.stdout}\n{reply.stderr}'
    if 'Permission Denial' in out or 'SecurityException' in out:
        return denied(finding, f'{uri}: access denied')
    # An error raised by the provider itself also means it was reached.
    if not any(sign in out for sign in ('Row:', 'No result found', 'Exception')):
        raise ScenarioError(f'{uri} gave no verdict: {clip(out)}')
    return reached(
        finding, f'{uri} reachable by any app (no permission enforced)')


# issue key (or a predicate) -> (OWASP category, scenario function)
SCENARIOS = (
    ('android_sql_raw_query', 'M4', scenario_sql_injection),
    ('cleartext-traffic', 'M5', scenario_cleartext),
    ('tls-validation', 'M5', scenario_tls),
    ('app_is_debuggable', 'M8', scenario_debuggable),
    ('android_read_write_external', 'M9', scenario_external_storage),
)


def is_system_host(url):
    """True when the http URL belongs to an Android system connectivity check."""
    return any(host in url for host in SYSTEM_HTTP_HOSTS)


def pick_scenario(finding):
    """Return (name, function) for a finding, or ('none', None)."""
    key = finding['issue_key']
    for match, category, func in SCENARIOS:
        if key == match:
            return f'{category}:{func.__name__}', func
    if key.startswith('exported:'):
        kind = component_type(finding)
        if kind == 'Activity':
            return 'M8:scenario_exported_activity', scenario_exported_activity
        if kind == 'Content Provider':
            return 'M8:scenario_exported_provider', scenario_exported_provider
    return 'none', None


def assess(finding, device):
    """Validate one finding: return (status, scenario_name, evidence)."""
    name, func = pick_scenario(finding)
    if func is None:
        return NEEDS_REVIEW, 'none', 'no scenario for this finding type'
    try:
        confirmed, evidence = func(device, finding)
    except ScenarioError as exc:
        log.info('validate %s: needs review (%s)', finding['issue_key'], exc)
        return NEEDS_REVIEW, name, str(exc)
    return (CONFIRMED if confirmed else NOT_CONFIRMED), name, evidence


def stamp(finding, status, scenario, evidence):
    """Write the validation fields onto a finding in place."""
    finding['validation_status'] = status
    finding['validation_scenario'] = scenario
    finding['validation_notes'] = evidence
    finding['validator'] = 'on-device'
    finding['validated_at'] = datetime.now().astimezone().isoformat(
        timespec='seconds')
    return finding


def validate_findings(findings, device):
    """Validate every finding against the device; returns the same list."""
    if not device.ready:
        log.warning('no emulator serial/package: all findings need review')
        for finding in findings:
            stamp(finding, NEEDS_REVIEW, 'none',
                  'validation did not run: no device')
        return findings
    try:
        device.connect()
    except ScenarioError as exc:
        log.warning('device not reachable: all findings need review (%s)', exc)
        for finding in findings:
            stamp(finding, NEEDS_REVIEW, 'none', f'device not reachable: {exc}')
        return findings
    counts = {}
    for finding in findings:
        status, scenario, evidence = assess(finding, device)
        stamp(finding, status, scenario, evidence)
        counts[status] = counts.get(status, 0) + 1
    log.info('validation done: %s', counts)
    return findings


def run(findings):
    """Validator entry point for ``validate --validator mobsec.validator:run``.

    Reads the emulator from the same environment DAST uses, plus
    ``MOBSEC_PACKAGE`` for the app under test.
    """
    device = Device(
        os.environ.get('MOBSF_ADB_BINARY', 'adb'),
        os.environ.get('MOBSF_ANALYZER_IDENTIFIER', ''),
        os.environ.get('MOBSEC_PACKAGE', ''))
    return validate_findings(findings, device)
