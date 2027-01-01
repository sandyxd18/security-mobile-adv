"""Turn MobSF static and dynamic reports into one deduplicated finding list.

Every finding gets the same fields whatever its origin (see new_finding),
an issue key that identifies the weakness and where it is, and a CVSS v3.1
vector and score from mobsec.cvss. Findings with the same issue key are
merged; when a static finding and a dynamic one share a key, the merged
finding is marked as confirmed at runtime.
"""
import hashlib
import re

from . import cvss

SEVERITY_RANK = {'info': 0, 'hotspot': 1, 'warning': 2, 'high': 3}
REPORTED = {'high', 'warning', 'hotspot'}
TAGS = re.compile(r'<[^>]+>')
HOST = re.compile(r'[A-Za-z0-9.-]{1,253}')
MAX_EVIDENCE_HOSTS = 5

MANIFEST_CWE = {
    'clear_text_traffic': 'CWE-319',
    'app_is_debuggable': 'CWE-489',
    'app_in_test_mode': 'CWE-489',
    'app_allowbackup': 'CWE-530',
    'allowbackup_not_set': 'CWE-530',
    'task_affinity_set': 'CWE-1021',
    'non_standard_launchmode': 'CWE-1021',
    'task_hijacking': 'CWE-1021',
    'task_hijacking2': 'CWE-1021',
    'improper_provider_permission': 'CWE-926',
    'sms_receiver_port_found': 'CWE-926',
    'dialer_code_found': 'CWE-926',
}
# Static rules that describe the same weakness a dynamic test can confirm.
TLS_CODE_RULES = {
    'android_insecure_ssl',
    'android_ssl_pinning',
    'android_webview_ignore_ssl',
}


def new_finding(**kw):
    """Return a finding dict with every field present."""
    finding = {
        'issue_key': '',
        'source': 'sast',
        'section': '',
        'rule_id': '',
        'title': '',
        'description': '',
        'severity': 'info',
        'cwe': '',
        'owasp_mobile': '',
        'masvs': '',
        'locations': [],
        'mobsf_cvss': None,
        'evidence': '',
        'confirmed_dynamic': False,
    }
    finding.update(kw)
    finding['cwe'] = cvss.normalize_cwe(finding['cwe'])
    return finding


def clean(text):
    """Strip HTML tags MobSF puts in titles and collapse whitespace."""
    return ' '.join(TAGS.sub(' ', str(text or '')).split())


# ---------------------------------------------------------------- SAST
def code_findings(report):
    findings = report.get('code_analysis', {}).get('findings', {})
    for rule_id, item in findings.items():
        meta = item.get('metadata', {})
        if meta.get('severity') not in REPORTED:
            continue
        key = 'tls-validation' if rule_id in TLS_CODE_RULES else rule_id
        yield new_finding(
            issue_key=key,
            section='code',
            rule_id=rule_id,
            title=clean(meta.get('description')),
            description=clean(meta.get('description')),
            severity=meta['severity'],
            cwe=meta.get('cwe', ''),
            owasp_mobile=meta.get('owasp-mobile', ''),
            masvs=meta.get('masvs', ''),
            locations=sorted(item.get('files') or {}),
            mobsf_cvss=meta.get('cvss'),
        )


def manifest_issue(rule, component):
    """Issue key and CWE for a manifest rule."""
    if rule == 'clear_text_traffic':
        return 'cleartext-traffic', 'CWE-319'
    if rule.startswith(('exported', 'explicitly_exported')):
        name = component[-1] if isinstance(component, list) else component
        return f'exported:{name}', 'CWE-926'
    return rule, MANIFEST_CWE.get(rule, '')


def manifest_findings(report):
    items = report.get('manifest_analysis', {}).get('manifest_findings', [])
    for m in items:
        if m.get('severity') not in REPORTED:
            continue
        key, cwe = manifest_issue(m.get('rule', ''), m.get('component'))
        component = m.get('component')
        if isinstance(component, list):
            component = ' '.join(str(c) for c in component)
        yield new_finding(
            issue_key=key,
            section='manifest',
            rule_id=m.get('rule', ''),
            title=clean(m.get('title')),
            description=clean(m.get('description')),
            severity=m['severity'],
            cwe=cwe,
            locations=[f'AndroidManifest.xml {component or ""}'.strip()],
        )


def network_issue(description):
    text = description.lower()
    if 'cleartext' in text or 'clear text' in text:
        return 'cleartext-traffic', 'CWE-319'
    if 'trust' in text or 'certificate' in text or 'pin' in text:
        return 'tls-validation', 'CWE-295'
    return '', ''


def network_findings(report):
    items = report.get('network_security', {}).get('network_findings', [])
    for n in items:
        if n.get('severity') not in REPORTED:
            continue
        desc = clean(n.get('description'))
        key, cwe = network_issue(desc)
        yield new_finding(
            issue_key=key or 'network:' + desc[:60],
            section='network',
            rule_id='network_security_config',
            title=desc.split('.')[0],
            description=desc,
            severity=n['severity'],
            cwe=cwe,
            locations=[f'network_security_config {s}' for s in n.get('scope', [])],
        )


def certificate_cwe(title):
    text = title.lower()
    if 'sha1' in text or 'md5' in text:
        return 'CWE-327'
    if 'debug' in text:
        return 'CWE-321'
    return ''


def certificate_findings(report):
    items = report.get('certificate_analysis', {}).get('certificate_findings', [])
    for sev, desc, title in items:
        if sev not in REPORTED:
            continue
        yield new_finding(
            issue_key='certificate:' + clean(title)[:60],
            section='certificate',
            rule_id='certificate',
            title=clean(title),
            description=clean(desc),
            severity=sev,
            cwe=certificate_cwe(title),
            locations=['APK signing certificate'],
        )


def mask(secret):
    """Keep the key name and a hint of the value, never the whole value."""
    secret = str(secret)
    name, sep, value = secret.partition(':')
    shown = value.strip() if sep else secret
    hint = shown[:4] + '…' if len(shown) > 4 else '…'
    return f'{name.strip()}: {hint}' if sep else hint


def secret_findings(report):
    secrets = report.get('secrets') or []
    if not secrets:
        return
    yield new_finding(
        issue_key='hardcoded-secrets',
        section='secrets',
        rule_id='secrets',
        title=f'Possible hardcoded secrets ({len(secrets)})',
        description=(
            'Strings that look like keys, tokens or passwords were found '
            'in the app. Values are masked here; see the MobSF report.'),
        severity='warning',
        cwe='CWE-798',
        locations=[mask(s) for s in secrets[:50]],
    )


def firebase_findings(report):
    for fb in report.get('firebase_urls') or []:
        if fb.get('severity') not in REPORTED:
            continue
        yield new_finding(
            issue_key='firebase:' + clean(fb.get('title'))[:60],
            section='firebase',
            rule_id='firebase',
            title=clean(fb.get('title')),
            description=clean(fb.get('description')),
            severity=fb['severity'],
            cwe='CWE-200',
        )


def bad_domain_findings(domains, source):
    for domain, info in (domains or {}).items():
        if info.get('bad') != 'yes':
            continue
        yield new_finding(
            issue_key=f'malicious-domain:{domain}',
            source=source,
            section='domains',
            rule_id='malicious_domain',
            title=f'Malicious domain: {domain}',
            description=clean(info.get('desc', '')),
            severity='high',
            cwe='CWE-200',
            locations=[domain],
        )


def sast_findings(report):
    """All findings from a MobSF static report_json."""
    out = []
    for extract in (code_findings, manifest_findings, network_findings,
                    certificate_findings, secret_findings, firebase_findings):
        out.extend(extract(report))
    out.extend(bad_domain_findings(report.get('domains'), 'sast'))
    return out


# ---------------------------------------------------------------- DAST
TLS_RESULTS = {
    'has_cleartext': (
        'cleartext-traffic', 'CWE-319', 'high',
        'Cleartext HTTP traffic observed at runtime'),
    'tls_misconfigured': (
        'tls-validation', 'CWE-295', 'high',
        'App accepted an untrusted TLS certificate (MITM possible)'),
    'no_tls_pin_or_transparency': (
        'tls-no-pinning', 'CWE-295', 'warning',
        'No certificate pinning or transparency enforced'),
}


def tls_evidence(tests, result):
    """The test and the app's hosts behind it, as MobSF recorded them."""
    hosts = [h for h in (tests.get('hosts') or {}).get(result) or []
             if HOST.fullmatch(str(h))][:MAX_EVIDENCE_HOSTS]
    evidence = f'tls_tests.{result}=true'
    return f'{evidence}; hosts: {", ".join(hosts)}' if hosts else evidence


def tls_findings(dynamic):
    tests = dynamic.get('tls_tests') or {}
    for result, (key, cwe, sev, title) in TLS_RESULTS.items():
        if not tests.get(result):
            continue
        yield new_finding(
            issue_key=key,
            source='dast',
            section='tls',
            rule_id=f'tls_test:{result}',
            title=title,
            description=f'MobSF TLS/SSL test "{result}" was positive.',
            severity=sev,
            cwe=cwe,
            evidence=tls_evidence(tests, result),
        )


def cleartext_url_findings(dynamic):
    urls = [u for u in dynamic.get('urls') or [] if str(u).startswith('http://')]
    if not urls:
        return
    yield new_finding(
        issue_key='cleartext-traffic',
        source='dast',
        section='traffic',
        rule_id='http_urls',
        title='Cleartext HTTP URLs requested at runtime',
        description='The app requested plain HTTP URLs during the test.',
        severity='warning',
        cwe='CWE-319',
        locations=sorted(set(urls))[:50],
        evidence=f'{len(urls)} http:// URL(s) in captured traffic',
    )


def exported_activity_findings(dynamic):
    launched = dynamic.get('exported_activity_tester') or {}
    for screenshot, activity in launched.items():
        yield new_finding(
            issue_key=f'exported:{activity}',
            source='dast',
            section='activity',
            rule_id='exported_activity_tester',
            title=f'Exported activity can be launched by other apps: {activity}',
            description=(
                'MobSF launched this exported activity from outside the '
                'app and captured its screen.'),
            severity='warning',
            cwe='CWE-926',
            locations=[activity],
            evidence=f'screenshot {screenshot}',
        )


def dast_findings(dynamic):
    """All findings from a MobSF dynamic report_json."""
    if not dynamic:
        return []
    out = []
    for extract in (tls_findings, cleartext_url_findings,
                    exported_activity_findings):
        out.extend(extract(dynamic))
    out.extend(bad_domain_findings(dynamic.get('domains'), 'dast'))
    return out


# ------------------------------------------------------- merge + score
def merge_into(target, other):
    confirms = 'dast' not in target['source'] and other['source'] == 'dast'
    if SEVERITY_RANK[other['severity']] > SEVERITY_RANK[target['severity']]:
        target['severity'] = other['severity']
    sources = set(target['source'].split('+')) | set(other['source'].split('+'))
    target['source'] = '+'.join(s for s in ('sast', 'dast') if s in sources)
    target['locations'] = sorted(set(target['locations']) | set(other['locations']))
    for field in ('cwe', 'owasp_mobile', 'masvs', 'mobsf_cvss'):
        if not target[field]:
            target[field] = other[field]
    if other['evidence']:
        target['evidence'] = '; '.join(
            e for e in (target['evidence'], other['evidence']) if e)
    if confirms:
        target['description'] += f' Confirmed at runtime: {other["title"]}.'


def fingerprint(issue_key):
    return hashlib.sha1(issue_key.encode(), usedforsecurity=False).hexdigest()[:16]


def score(finding):
    vector, base, label, origin = cvss.assess(finding['cwe'], finding['severity'])
    finding.update(
        cvss_vector=vector, cvss_score=base,
        cvss_rating=label, cvss_source=origin)


def normalize(static_report, dynamic_report=None):
    """Return deduplicated, scored findings sorted by issue key."""
    merged = {}
    raw = sast_findings(static_report or {}) + dast_findings(dynamic_report)
    for finding in raw:
        key = finding['issue_key']
        if key in merged:
            merge_into(merged[key], finding)
        else:
            merged[key] = finding
    out = []
    for key in sorted(merged):
        finding = merged[key]
        finding['fingerprint'] = fingerprint(key)
        finding['confirmed_dynamic'] = 'dast' in finding['source']
        if not finding['locations']:
            # App-wide findings (TLS behaviour, secrets summary, Firebase):
            # the location is the whole app at runtime or the APK.
            finding['locations'] = [
                'app runtime (DAST)' if finding['source'] == 'dast' else 'APK']
        score(finding)
        out.append(finding)
    return out, len(raw)
