# -*- coding: utf_8 -*-
"""Security tests on data in transit."""
import re
import logging
from json import dump
from pathlib import Path

from django.conf import settings

from mobsf.DynamicAnalyzer.views.android.frida_core import (
    Frida,
)
from mobsf.DynamicAnalyzer.tools.webproxy import (
    get_traffic,
    stop_httptools,
)


# A request line as written by mitm_capture.py. Anchored to the line start, so
# a URL in a header or a body is not taken for a request.
REQUEST = re.compile(
    r'^(?:GET|POST|HEAD|PUT|DELETE|CONNECT|OPTIONS|TRACE|PATCH) '
    r'(https?)://([A-Za-z0-9.-]{1,253})(?::\d{1,5})?(?:[/?# ]|$)',
    re.MULTILINE)
# The proxy is set for the whole device, so it also sees Android and Google
# Play services. The connectivity check, for one, accepts any certificate.
# Traffic to these domains cannot be attributed to the app under test.
SYSTEM_DOMAINS = (
    'android.com',
    'google.com',
    'googleapis.com',
    'gstatic.com',
    'gvt1.com',
    'gvt2.com',
)
MAX_HOSTS = 50
logger = logging.getLogger(__name__)


def is_system_host(host):
    """Check if the host belongs to Android or Google Play services."""
    return any(host == domain or host.endswith(f'.{domain}')
               for domain in SYSTEM_DOMAINS)


def app_hosts(data):
    """Hosts requested over http and https, without the system's own."""
    hosts = {'http': set(), 'https': set()}
    for scheme, host in REQUEST.findall(data or ''):
        host = host.lower().rstrip('.')
        if host and not is_system_host(host):
            hosts[scheme].add(host)
    return {scheme: sorted(found)[:MAX_HOSTS]
            for scheme, found in hosts.items()}


def record_traffic(test_status, test, data):
    """Mark the test positive when the app, not the system, used TLS."""
    found = app_hosts(data)
    for key, hosts in (('has_cleartext', found['http']),
                       (test, found['https'])):
        if not hosts:
            continue
        test_status[key] = True
        known = test_status['hosts'].get(key, [])
        test_status['hosts'][key] = sorted({*known, *hosts})[:MAX_HOSTS]


def run_tls_tests(request, md5_hash, env, package, test_pkg, duration):
    """Run all TLS test cases."""
    test_status = {
        'tls_misconfigured': False,
        'no_tls_pin_or_transparency': False,
        'pin_or_transparency_bypassed': False,
        'has_cleartext': False,
        'hosts': {},
    }
    version = env.get_android_version()
    env.enable_adb_reverse_tcp(version)
    env.set_global_proxy(version)
    # Test 1: Remove Root CA, Run App, No TLS Pinning Bypass
    env.adb_command(['am', 'force-stop', package], True)
    logger.info('Running TLS Misconfiguration Test')
    env.configure_proxy(test_pkg, request)
    env.install_mobsf_ca('remove')
    env.run_app(package)
    env.wait(duration)
    stop_httptools()
    record_traffic(test_status, 'tls_misconfigured', get_traffic(test_pkg))
    # Test 2: Install Root CA, Run App, No TLS Pinning Bypass
    env.adb_command(['am', 'force-stop', package], True)
    logger.info('Running TLS Pinning/Certificate Transparency Test')
    env.configure_proxy(test_pkg, request)
    env.run_app(package)
    env.wait(duration)
    stop_httptools()
    record_traffic(test_status, 'no_tls_pin_or_transparency', get_traffic(test_pkg))
    # Test 3: MobSF TLS Pinning Bypass Check
    env.adb_command(['am', 'force-stop', package], True)
    logger.info('Running TLS Pinning/Certificate Transparency Bypass Test')
    env.configure_proxy(test_pkg, request)
    frd = Frida(
        md5_hash,
        package,
        ['ssl_pinning_bypass', 'debugger_check_bypass', 'root_bypass'],
        None,
        None,
        None,
        env.identifier,
    )
    if not frd.instrument():
        raise RuntimeError(
            frd.last_error or 'Unable to start Frida instrumentation')
    try:
        env.wait(duration)
    finally:
        Frida.close_active(md5_hash, env.identifier, package)
    stop_httptools()
    record_traffic(test_status, 'pin_or_transparency_bypassed', get_traffic(test_pkg))
    env.adb_command(['am', 'force-stop', package], True)
    out = Path(settings.UPLD_DIR) / md5_hash / 'mobsf_tls_tests.json'
    with out.open('w', encoding='utf-8') as target:
        dump(test_status, target)
    return test_status
