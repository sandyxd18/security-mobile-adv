"""DAST stage: drive MobSF dynamic analysis on the Android emulator.

Steps: start analysis (MobSF installs the APK and prepares the device),
attach Frida with the default hooks, exercise the UI with monkey, launch
exported activities, run the TLS/SSL tests, stop, and fetch the report.
"""
import json
import logging
import re
import subprocess
import time

from .mobsf import MobSFError

log = logging.getLogger(__name__)

DEFAULT_HOOKS = (
    'api_monitor', 'ssl_pinning_bypass', 'root_bypass',
    'debugger_check_bypass', 'dump_clipboard',
)
PACKAGE = re.compile(r'^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$')
SERIAL = re.compile(r'^[A-Za-z0-9.:_-]+$')


def check_target(package, serial):
    if not PACKAGE.match(package or ''):
        raise ValueError(f'invalid package name {package!r}')
    if not SERIAL.match(serial or ''):
        raise ValueError(f'invalid device serial {serial!r}')


def adb(adb_path, serial, *args, timeout=120):
    cmd = [adb_path, '-s', serial, *args]
    return subprocess.run(  # noqa: S603
        cmd, capture_output=True, text=True, timeout=timeout, check=False)


def exercise(adb_path, serial, package, events):
    """Send random UI events to the app so more code paths run."""
    res = adb(
        adb_path, serial, 'shell', 'monkey', '-p', package,
        '--throttle', '300', '--pct-syskeys', '0', '-v', str(events),
        timeout=events + 120)
    log.info('monkey exit %s: %s', res.returncode, res.stdout[-200:])


def require_device(adb_path, serial):
    """Fail fast when the device dropped out during the optional steps.

    Without this check MobSF's stop call waits for the missing device until
    the client timeout (30 minutes), as happened when the emulator crashed.
    """
    adb(adb_path, serial, 'connect', serial, timeout=30)
    res = adb(adb_path, serial, 'get-state', timeout=30)
    state = (res.stdout.strip() or res.stderr.strip())[:120]
    if state != 'device':
        raise RuntimeError(f'device {serial} lost during DAST (adb: {state})')


def step(name, func, *args):
    start = time.monotonic()
    log.info('DAST step: %s', name)
    result = func(*args)
    log.info('DAST step %s done in %.0fs', name, time.monotonic() - start)
    return result


def optional(notes, name, func, *args):
    """Run a step whose failure limits coverage but does not fail DAST.

    MobSF answers some normal outcomes with an error (for example "No
    Exported Activities found"), so these are recorded as notes.
    """
    try:
        return step(name, func, *args)
    except (MobSFError, OSError, subprocess.SubprocessError) as exc:
        log.warning('DAST step %s skipped: %s', name, exc)
        notes.append(f'{name}: {exc}'[:300])
        return None


def run(client, checksum, package, out, device):
    """Run dynamic analysis; device = {adb, serial, events, settle}.

    Returns the list of notes for optional steps that did not complete.
    """
    serial = device['serial']
    check_target(package, serial)
    notes = []
    adb(device['adb'], serial, 'connect', serial, timeout=30)
    start = step('start analysis', client.dynamic_start, checksum)
    mode = (start or {}).get('selected_mode') or (start or {}).get('mode')
    if mode:
        log.info('MobSF analysis mode: %s', mode)
    step('frida instrument', client.instrument, checksum, DEFAULT_HOOKS)
    time.sleep(device.get('settle', 10))
    optional(notes, 'monkey', exercise, device['adb'], serial, package,
             device.get('events', 300))
    optional(notes, 'exported activities',
             client.activity_tester, checksum, 'exported')
    optional(notes, 'tls tests', client.tls_tests, checksum)
    require_device(device['adb'], serial)
    step('stop analysis', client.dynamic_stop, checksum)
    report = step('report', client.dynamic_report, checksum)
    (out / 'dast.json').write_text(json.dumps(report), encoding='utf-8')
    (out / 'dast_notes.json').write_text(json.dumps(notes), encoding='utf-8')
    return notes
