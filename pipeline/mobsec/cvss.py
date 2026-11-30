"""CVSS v3.1 base score from a vector, and default vectors per weakness.

MobSF rules carry a bare CVSS number at most, and manifest, network,
certificate and dynamic findings carry none. To score every finding the
same way, each finding gets a CVSS v3.1 base vector: from its CWE when the
CWE is in CWE_VECTORS, otherwise from MobSF's severity. The score is then
computed from that vector with the FIRST specification formulas.
"""
import math

METRICS = {
    'AV': {'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.2},
    'AC': {'L': 0.77, 'H': 0.44},
    'UI': {'N': 0.85, 'R': 0.62},
    'C': {'H': 0.56, 'L': 0.22, 'N': 0.0},
    'I': {'H': 0.56, 'L': 0.22, 'N': 0.0},
    'A': {'H': 0.56, 'L': 0.22, 'N': 0.0},
}
PR_UNCHANGED = {'N': 0.85, 'L': 0.62, 'H': 0.27}
PR_CHANGED = {'N': 0.85, 'L': 0.68, 'H': 0.5}
REQUIRED = ('AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A')
PREFIX = 'CVSS:3.1/'

# Base vectors for the weaknesses MobSF reports on Android apps. They
# describe the typical exploitation of the weakness in a mobile app and are
# a starting point for validation, not a verdict on a specific finding.
CWE_VECTORS = {
    # Information exposure, logging, cleartext storage
    'CWE-200': 'AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
    'CWE-276': 'AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N',
    'CWE-312': 'AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
    'CWE-532': 'AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N',
    'CWE-530': 'AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    'CWE-922': 'AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
    # Transport security
    'CWE-295': 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N',
    'CWE-319': 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
    # Cryptography and secrets
    'CWE-321': 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    'CWE-326': 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
    'CWE-327': 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
    'CWE-328': 'AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N',
    'CWE-329': 'AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N',
    'CWE-330': 'AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N',
    'CWE-649': 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
    'CWE-798': 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    # Injection and WebView
    'CWE-78': 'AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
    'CWE-79': 'AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
    'CWE-89': 'AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
    'CWE-749': 'AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N',
    # Components and platform hardening
    'CWE-250': 'AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N',
    'CWE-489': 'AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
    'CWE-919': 'AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N',
    'CWE-926': 'AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N',
    'CWE-1021': 'AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N',
}

SEVERITY_VECTORS = {
    'high': 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N',
    'warning': 'AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N',
    'info': 'AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N',
    'hotspot': 'AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N',
}


def roundup(value):
    """Round up to one decimal as defined in CVSS v3.1 Appendix A."""
    scaled = round(value * 100000)
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (math.floor(scaled / 10000) + 1) / 10.0


def parse_vector(vector):
    """Parse a base vector into a dict; raise ValueError if invalid."""
    body = vector[len(PREFIX):] if vector.startswith(PREFIX) else vector
    parts = dict(p.split(':', 1) for p in body.split('/') if ':' in p)
    missing = [m for m in REQUIRED if m not in parts]
    if missing:
        raise ValueError(f'missing metrics {missing} in {vector}')
    if parts['S'] not in ('U', 'C') or parts['PR'] not in PR_UNCHANGED:
        raise ValueError(f'invalid S or PR in {vector}')
    for metric, table in METRICS.items():
        if parts[metric] not in table:
            raise ValueError(f'invalid {metric} in {vector}')
    return parts


def base_score(vector):
    """Return the CVSS v3.1 base score of a vector."""
    m = parse_vector(vector)
    changed = m['S'] == 'C'
    priv = (PR_CHANGED if changed else PR_UNCHANGED)[m['PR']]
    iss = 1 - (
        (1 - METRICS['C'][m['C']])
        * (1 - METRICS['I'][m['I']])
        * (1 - METRICS['A'][m['A']]))
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = (
        8.22 * METRICS['AV'][m['AV']] * METRICS['AC'][m['AC']]
        * priv * METRICS['UI'][m['UI']])
    if impact <= 0:
        return 0.0
    total = impact + exploitability
    if changed:
        total *= 1.08
    return roundup(min(total, 10))


def rating(score):
    """Return the qualitative severity rating of a base score."""
    if score == 0:
        return 'none'
    if score < 4.0:
        return 'low'
    if score < 7.0:
        return 'medium'
    if score < 9.0:
        return 'high'
    return 'critical'


def normalize_cwe(cwe):
    """Return 'CWE-<n>' for inputs like 'cwe-312' or 'CWE-312: text'."""
    if not cwe:
        return ''
    head = str(cwe).strip().split(':')[0].split()[0].upper()
    if head.startswith('CWE-') and head[4:].isdigit():
        return head
    return ''


def assess(cwe, severity):
    """Pick a vector for a finding and score it.

    Returns (vector, score, rating, source) where source says whether the
    vector came from the CWE table or the severity fallback.
    """
    key = normalize_cwe(cwe)
    if key in CWE_VECTORS:
        vector, source = CWE_VECTORS[key], 'cwe'
    else:
        vector = SEVERITY_VECTORS.get(severity, SEVERITY_VECTORS['info'])
        source = 'severity'
    score = base_score(vector)
    return PREFIX + vector, score, rating(score), source
