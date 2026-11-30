"""Retest comparison between two runs of the same app (spec S-09).

Each finding of the current run is 'baru' (new) or 'tetap' (still present)
compared with the previous comparable run; findings of the previous run that
are gone are 'teratasi' (resolved). A finding that only DAST can observe is
'tidak_diuji' (not tested) instead of resolved when DAST did not complete in
the current run, so a failed DAST stage cannot make issues look fixed.
"""
NEW = 'baru'
PERSISTING = 'tetap'
RESOLVED = 'teratasi'
UNTESTED = 'tidak_diuji'
STATUSES = (NEW, PERSISTING, RESOLVED, UNTESTED)


def row(finding, status):
    return {
        'fingerprint': finding['fingerprint'],
        'issue_key': finding['issue_key'],
        'title': finding.get('title', ''),
        'source': finding.get('source', ''),
        'status': status,
    }


def compare(current, previous, dast_ok=True):
    """Return retest rows.

    current: findings of this run. previous: findings of the previous
    comparable run (list of dicts with fingerprint, issue_key, title,
    source), or None when this is the app's first comparable run.
    """
    if previous is None:
        return [row(f, NEW) for f in current]
    before = {f['fingerprint']: f for f in previous}
    rows = [row(f, PERSISTING if f['fingerprint'] in before else NEW)
            for f in current]
    seen = {f['fingerprint'] for f in current}
    for fp, finding in before.items():
        if fp in seen:
            continue
        dast_only = finding.get('source') == 'dast'
        rows.append(row(finding, UNTESTED if dast_only and not dast_ok
                        else RESOLVED))
    return rows


def counts(rows):
    out = dict.fromkeys(STATUSES, 0)
    for r in rows:
        out[r['status']] += 1
    return out
