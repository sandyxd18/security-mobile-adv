"""Prioritization stage.

The default model is the CVSS baseline: findings are ranked by CVSS v3.1
base score, then by whether the weakness was observed at runtime, then by
MobSF severity and the number of affected locations. This is the baseline
the ML model will be compared against (NDCG@10, spec S-07).

An ML model can be plugged in with --model module:function. The function
receives the feature rows (see FEATURES) and returns one score per row,
higher meaning more urgent. Every run also writes features.csv so labelled
runs can be collected for training.
"""
import csv

from . import cvss
from .normalize import SEVERITY_RANK
from .validate import load

BASELINE = 'cvss-baseline'
CVSS_METRICS = ('AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A')
FEATURES = (
    'fingerprint', 'issue_key', 'section', 'cwe', 'masvs_group',
    *(f'cvss_{m}' for m in CVSS_METRICS),
    'cvss_score', 'mobsf_cvss', 'severity_rank', 'from_sast', 'from_dast',
    'confirmed_dynamic', 'n_locations', 'validation_status', 'label',
)


def features(finding):
    """One feature row; 'label' is left empty for manual labelling."""
    metrics = cvss.parse_vector(finding['cvss_vector'])
    row = {
        'fingerprint': finding['fingerprint'],
        'issue_key': finding['issue_key'],
        'section': finding['section'],
        'cwe': finding['cwe'],
        'masvs_group': (finding.get('masvs') or '').split('-')[0].lower(),
        'cvss_score': finding['cvss_score'],
        'mobsf_cvss': finding.get('mobsf_cvss') or '',
        'severity_rank': SEVERITY_RANK[finding['severity']],
        'from_sast': int('sast' in finding['source']),
        'from_dast': int('dast' in finding['source']),
        'confirmed_dynamic': int(bool(finding['confirmed_dynamic'])),
        'n_locations': len(finding.get('locations') or []),
        'validation_status': finding.get('validation_status', ''),
        'label': '',
    }
    row.update({f'cvss_{m}': metrics[m] for m in CVSS_METRICS})
    return row


def baseline_key(finding):
    return (
        finding['cvss_score'],
        int(bool(finding['confirmed_dynamic'])),
        SEVERITY_RANK[finding['severity']],
        len(finding.get('locations') or []),
    )


def prioritize(findings, spec=None):
    """Set priority_score and priority_rank (1 = most urgent)."""
    rows = [features(f) for f in findings]
    if spec:
        scores = list(load(spec)(rows))
        if len(scores) != len(findings):
            raise ValueError('model returned a different number of scores')
        for finding, value in zip(findings, scores):
            finding['priority_score'] = float(value)
        ordered = sorted(
            findings, key=lambda f: (f['priority_score'], *baseline_key(f)),
            reverse=True)
    else:
        for finding in findings:
            finding['priority_score'] = finding['cvss_score']
        ordered = sorted(findings, key=baseline_key, reverse=True)
    for rank, finding in enumerate(ordered, start=1):
        finding['priority_rank'] = rank
    return ordered, rows, (spec or BASELINE)


def write_features(rows, path):
    with open(path, 'w', newline='', encoding='utf-8') as fh:
        writer = csv.DictWriter(fh, fieldnames=FEATURES)
        writer.writeheader()
        writer.writerows(rows)
