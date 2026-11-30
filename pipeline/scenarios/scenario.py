"""Test scenarios for the thesis specifications (CD-2, S-01 to S-17).

Runs inside the lab VM as the lab user (standard library only):

  scenario.py trigger <app> [--fault STAGE] [--label L]   start a scan
  scenario.py push <app> [--label L] [--count N]          commit + push
  scenario.py evaluate [--since ISO] [--out report.md]    measure the specs

Every scan started by this tool is appended to the run manifest
(~/scenarios/runs.jsonl) with its label and injected fault, so the
evaluation knows which builds belong to which scenario.
"""
import argparse
import base64
import http.cookiejar
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from urllib import parse, request

# HTTPS front ends, verified against the lab CA in the system trust store.
JENKINS = os.environ.get('JENKINS_URL', 'https://127.0.0.1:8080')
MAILPIT = os.environ.get('MAILPIT_URL', 'https://127.0.0.1:8025')
MAILPIT_SECRET = Path('/etc/mobsec-lab/mailpit.secret')
JENKINS_HOME = Path(os.environ.get('JENKINS_HOME', '/var/lib/jenkins'))
GIT_ROOT = Path('/srv/git')
STATE = Path.home() / 'scenarios'
MANIFEST = STATE / 'runs.jsonl'
DB = Path(os.environ.get(
    'PIPELINE_DB', str(Path.home() / 'mobsec-pipeline' / 'pipeline.db')))
APPS_CONF = Path('/etc/jenkins/casc/apps.conf')

PIPELINE_STAGES = ('build', 'sast', 'dast', 'normalize', 'validate',
                   'prioritize', 'report')
RECIPIENTS = {'security-team@mobsec-lab.local', 'developers@mobsec-lab.local'}
# Spec S-17 rules: expected Jenkins result and whether later stages run.
FAULT_RULES = {
    'build': ('FAILURE', 'stop'),
    'sast': ('FAILURE', 'stop'),
    'dast': ('UNSTABLE', 'continue'),
    'normalize': ('FAILURE', 'stop'),
    'validate': ('UNSTABLE', 'continue'),
    'prioritize': ('UNSTABLE', 'continue'),
    'report': ('UNSTABLE', 'continue'),
    'store': ('UNSTABLE', 'continue'),
}
REQUIRED = {
    'vulnerability type': lambda f: bool(f.get('title') and (
        f.get('cwe') or f.get('rule_id'))),
    'severity': lambda f: bool(f.get('severity') and f.get('cvss_rating')),
    'location': lambda f: bool(f.get('locations')),
    'source': lambda f: f.get('source') in ('sast', 'dast', 'sast+dast'),
}


def now_iso():
    return datetime.now().astimezone().isoformat(timespec='seconds')


# --------------------------------------------------------------- Jenkins
class Jenkins:
    def __init__(self):
        password = os.environ.get('JENKINS_ADMIN_PASSWORD') or read_secret()
        token = base64.b64encode(f'admin:{password}'.encode()).decode()
        self.auth = {'Authorization': f'Basic {token}'}
        self.opener = request.build_opener(
            request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.crumb = None

    def call(self, path, data=None, headers=None):
        req = request.Request(
            JENKINS + path, data=data,
            headers={**self.auth, **(headers or {})},
            method='POST' if data is not None else 'GET')
        return self.opener.open(req, timeout=60)

    def json(self, path):
        with self.call(path) as resp:
            return json.load(resp)

    def post(self, path, fields):
        if self.crumb is None:
            c = self.json('/crumbIssuer/api/json')
            self.crumb = {c['crumbRequestField']: c['crumb']}
        body = parse.urlencode(fields).encode()
        with self.call(path, body, self.crumb) as resp:
            return resp.headers.get('Location', '')

    def build(self, job, number):
        tree = ('number,result,duration,timestamp,building,'
                'actions[causes[shortDescription],parameters[name,value]]')
        return self.json(f'/job/{job}/{number}/api/json?tree={tree}')

    def last_number(self, job):
        info = self.json(f'/job/{job}/api/json?tree=lastBuild[number]')
        return (info.get('lastBuild') or {}).get('number', 0)

    def wait_queue(self, location, limit=600):
        path = parse.urlparse(location).path.rstrip('/') + '/api/json'
        deadline = time.time() + limit
        while time.time() < deadline:
            item = self.json(path)
            if item.get('executable'):
                return item['executable']['number']
            time.sleep(3)
        raise TimeoutError(f'queue item {location} never started')

    def wait_done(self, job, number, limit=3900):
        deadline = time.time() + limit
        while time.time() < deadline:
            info = self.build(job, number)
            if not info.get('building'):
                return info
            time.sleep(15)
        raise TimeoutError(f'{job} #{number} still running')


def read_secret():
    for line in Path('/etc/jenkins/lab-secrets').read_text().splitlines():
        if line.startswith('JENKINS_ADMIN_PASSWORD='):
            return line.split('=', 1)[1]
    raise RuntimeError('JENKINS_ADMIN_PASSWORD not found')


def record(entry):
    STATE.mkdir(exist_ok=True)
    with MANIFEST.open('a', encoding='utf-8') as fh:
        fh.write(json.dumps(entry) + '\n')


def manifest():
    if not MANIFEST.is_file():
        return []
    return [json.loads(line) for line in MANIFEST.read_text().splitlines()
            if line.strip()]


# --------------------------------------------------------------- actions
def cmd_trigger(args):
    jenkins = Jenkins()
    job = f'scan-{args.app}'
    location = jenkins.post(
        f'/job/{job}/buildWithParameters', {'FAULT': args.fault})
    number = jenkins.wait_queue(location)
    print(f'{job} #{number} started (fault={args.fault})', flush=True)
    info = jenkins.wait_done(job, number)
    # A real failure (service stopped by the operator) is recorded under the
    # stage expected to fail so S-17 evaluates it with the same rules.
    fault = args.expected_failure or args.fault
    record({'label': args.label, 'job': job, 'build': number, 'fault': fault,
            'injected': args.expected_failure is None, 'trigger': 'api',
            'at': now_iso()})
    print(f'{job} #{number}: {info["result"]}')


def git(*cmd, cwd=None):
    subprocess.run(['git', *cmd], cwd=cwd, check=True,  # noqa: S603, S607
                   capture_output=True, text=True)


def push_change(app, label, index, patch=None):
    """Commit a real file change to the app repository and push it.

    Without a patch the change is one line in SCENARIO_TRIGGER.md; with a
    patch (spec S-09) the source change itself is committed.
    """
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / app
        git('clone', '-q', str(GIT_ROOT / f'{app}.git'), str(work))
        if patch:
            git('apply', '--index', str(Path(patch).resolve()), cwd=work)
        else:
            marker = work / 'SCENARIO_TRIGGER.md'
            with marker.open('a', encoding='utf-8') as fh:
                fh.write(f'- {now_iso()} {label} #{index}\n')
            git('add', marker.name, cwd=work)
        git('-c', 'user.name=scenario', '-c', 'user.email=dev@mobsec-lab.local',
            'commit', '-q', '-m', f'scenario {label} #{index}', cwd=work)
        git('push', '-q', 'origin', 'HEAD:main', cwd=work)


def cmd_push(args):
    jenkins = Jenkins()
    job = f'scan-{args.app}'
    for i in range(1, args.count + 1):
        before = jenkins.last_number(job)
        push_change(args.app, args.label, i, args.patch)
        deadline = time.time() + 300
        number = before
        while number == before and time.time() < deadline:
            time.sleep(5)
            number = jenkins.last_number(job)
        if number == before:
            print(f'{job}: push #{i} did not start a build', flush=True)
            record({'label': args.label, 'job': job, 'build': None,
                    'fault': 'none', 'trigger': 'push', 'at': now_iso()})
            continue
        info = jenkins.wait_done(job, number)
        record({'label': args.label, 'job': job, 'build': number,
                'fault': 'none', 'trigger': 'push', 'at': now_iso()})
        print(f'{job} #{number} (push {i}/{args.count}): {info["result"]}',
              flush=True)


# ------------------------------------------------------------ evaluation
def archive(job, number):
    return JENKINS_HOME / 'jobs' / job / 'builds' / str(number) / 'archive' / 'out'


def load(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return default


def collect(jenkins, entries):
    runs = []
    for e in entries:
        if not e.get('build'):
            runs.append({**e, 'missing': True})
            continue
        info = jenkins.build(e['job'], e['build'])
        out = archive(e['job'], e['build'])
        causes = [c.get('shortDescription', '') for a in info.get('actions', [])
                  for c in a.get('causes', []) or []]
        runs.append({
            **e,
            'result': info.get('result'),
            'start': info['timestamp'] / 1000,
            'duration_s': info['duration'] / 1000,
            'causes': causes,
            'stages': load(out / 'stages.json', []),
            'run': load(out / 'run.json'),
            'findings': (load(out / 'prioritized.json')
                         or load(out / 'validated.json')
                         or load(out / 'findings.json') or {}).get('findings'),
            'prioritized': load(out / 'prioritized.json'),
            'retest': load(out / 'retest.json'),
            'artifacts': sorted(p.name for p in out.glob('*')) if out.is_dir() else [],
            'log': log_tail(e['job'], e['build']),
        })
    return runs


def log_tail(job, number):
    path = JENKINS_HOME / 'jobs' / job / 'builds' / str(number) / 'log'
    try:
        return path.read_text(errors='replace')[-20000:]
    except OSError:
        return ''


def mailpit_auth():
    """Basic auth header for the Mailpit API (spec S-12: it needs a login)."""
    values = {}
    for line in MAILPIT_SECRET.read_text().splitlines():
        key, _, value = line.partition('=')
        values[key] = value
    token = f'{values["MAILPIT_USER"]}:{values["MAILPIT_PASSWORD"]}'
    return {'Authorization': 'Basic ' + base64.b64encode(token.encode()).decode()}


def mailpit_messages():
    req = request.Request(f'{MAILPIT}/api/v1/messages?limit=1000',
                          headers=mailpit_auth())
    with request.urlopen(req, timeout=30) as resp:  # noqa: S310
        return json.load(resp).get('messages', [])


def stage_map(run):
    return {s['stage']: s for s in run.get('stages') or []}


def pct(part, whole):
    return 100.0 * part / whole if whole else 0.0


def verdict(ok):
    return 'LULUS' if ok else 'BELUM LULUS'


def s01(runs):
    rows = [r for r in runs if r.get('trigger') == 'push' and r['fault'] == 'none']
    ok = 0
    lines = []
    for r in rows:
        st = stage_map(r)
        good = (not r.get('missing') and r['result'] == 'SUCCESS'
                and all(st.get(s, {}).get('status') == 'success'
                        for s in PIPELINE_STAGES)
                and any('SCM change' in c for c in r['causes']))
        ok += good
        if not good:
            failed = [s for s in PIPELINE_STAGES
                      if st.get(s, {}).get('status') != 'success']
            lines.append(f'  - {r["job"]} #{r.get("build")}: {r.get("result")}, '
                         f'stages not successful: {failed}')
    rate = pct(ok, len(rows))
    head = (f'S-01 pipeline automation: {ok}/{len(rows)} push-triggered runs '
            f'completed every stage without intervention ({rate:.0f}%, '
            f'target >= 95% of 20) -> {verdict(len(rows) >= 20 and rate >= 95)}')
    return [head, *lines]


def s02(runs):
    frameworks = {}
    for line in APPS_CONF.read_text().splitlines():
        parts = line.split()
        if parts and not parts[0].startswith('#'):
            frameworks[f'scan-{parts[0]}'] = parts[1]
    done = {}
    for r in runs:
        st = stage_map(r)
        if (st.get('sast', {}).get('status') == 'success'
                and 'summary.html' in r.get('artifacts', [])):
            done[r['job']] = frameworks.get(r['job'], '?')
    fw = set(done.values())
    ok = len(done) >= 5 and len(fw) >= 2
    return [f'S-02 artefact coverage: {len(done)} apps scanned with a report '
            f'({", ".join(sorted(done))}), frameworks {sorted(fw)} -> {verdict(ok)}']


def duplicate_keys(findings):
    """Count duplicates by issue key and by (type, title, locations)."""
    keys = [f['issue_key'] for f in findings]
    semantic = [(f.get('cwe') or f.get('rule_id'), f.get('title', '').lower(),
                 tuple(sorted(f.get('locations') or []))) for f in findings]
    return (len(keys) - len(set(keys))) + (len(semantic) - len(set(semantic)))


def s03(runs):
    total = complete = dups = 0
    missing = {}
    for r in runs:
        for f in r.get('findings') or []:
            total += 1
            gaps = [name for name, check in REQUIRED.items() if not check(f)]
            complete += not gaps
            for g in gaps:
                missing[g] = missing.get(g, 0) + 1
        dups += duplicate_keys(r.get('findings') or [])
    ok = total and complete == total and dups == 0
    return [f'S-03 SAST/DAST integration: {complete}/{total} findings have every '
            f'required field ({pct(complete, total):.1f}%), missing {missing or "-"},'
            f' {dups} duplicates after normalization -> {verdict(ok)}']


def has_model_inputs(f):
    vector = f.get('cvss_vector', '')
    exploit = all(f'{m}:' in vector for m in ('AV', 'AC', 'PR', 'UI'))
    return (bool(f.get('issue_key')) and bool(f.get('severity'))
            and isinstance(f.get('cvss_score'), (int, float)) and exploit
            and bool(f.get('validation_status')))


def s06(runs):
    total = ok = 0
    models = set()
    for r in runs:
        pri = r.get('prioritized')
        if not pri:
            continue
        models.add(pri.get('model'))
        ranks = sorted(f.get('priority_rank', 0) for f in pri['findings'])
        valid_ranks = ranks == list(range(1, len(ranks) + 1))
        for f in pri['findings']:
            total += 1
            ok += bool(valid_ranks and isinstance(f.get('priority_score'),
                                                  (int, float))
                       and has_model_inputs(f))
    return [f'S-06 risk score and ranking: {ok}/{total} findings have a numeric '
            f'score, a rank and all model inputs ({pct(ok, total):.1f}%), models '
            f'{sorted(models)} -> {verdict(total and ok == total)} (with the CVSS '
            'baseline; the ML model is not trained yet)']


def s08(runs, messages):
    by_subject = {}
    for m in messages:
        by_subject.setdefault(m.get('Subject', ''), []).append(m)
    sent = received = both = 0
    delays = []
    for r in runs:
        report = stage_map(r).get('report', {})
        if r.get('missing') or report.get('status') != 'success':
            continue
        app = r['job'].removeprefix('scan-')
        prefix = f'[mobsec] {app} build {r["build"]}:'
        sent += 1
        hits = [m for subj, ms in by_subject.items() if subj.startswith(prefix)
                for m in ms]
        if not hits:
            continue
        received += 1
        to = {a['Address'] for a in hits[0].get('To') or []}
        both += RECIPIENTS <= to
        created = datetime.fromisoformat(hits[0]['Created'].replace('Z', '+00:00'))
        delays.append(created.timestamp() - (r['start'] + r['duration_s']))
    worst = max(delays) if delays else None
    rate = pct(received, sent)
    worst_text = f'{worst:.0f}' if worst is not None else '-'
    ok = sent and rate >= 95 and both == received and (worst or 0) <= 300
    return [f'S-08 reporting: {received}/{sent} e-mails received ({rate:.0f}%, '
            f'target >= 95%), {both} sent to both teams, report available at '
            f'most {worst_text} s after the pipeline ended (negative = before; '
            f'target <= 300 s) -> {verdict(ok)}']


def s09(runs, expect_file):
    if not expect_file:
        return ['S-09 retest: no expectation file given (--expect), skipped']
    expect = load(expect_file, {})
    lines, correct, total = [], 0, 0
    for r in runs:
        if r.get('label') != expect.get('label'):
            continue
        got = {row['issue_key']: row['status'] for row in r.get('retest') or []}
        for key, status in expect['statuses'].items():
            total += 1
            correct += got.get(key) == status
            if got.get(key) != status:
                lines.append(f'  - {key}: expected {status}, got {got.get(key)}')
    head = (f'S-09 retest: {correct}/{total} test findings have the right status '
            f'(new/still present/resolved) -> {verdict(total and correct == total)}')
    return [head, *lines]


def s10(runs):
    done = [r for r in runs if not r.get('missing')]
    per_app = {}
    for r in done:
        per_app.setdefault(r['job'], []).append(r['duration_s'])
    parts = [f'{job} max {max(d) / 60:.1f} min avg {sum(d) / len(d) / 60:.1f} min'
             for job, d in sorted(per_app.items())]
    worst = max((r['duration_s'] for r in done), default=0)
    return [f'S-10 execution time: longest run {worst / 60:.1f} min (target <= 60)'
            f' -> {verdict(done and worst <= 3600)}',
            *[f'  - {p}' for p in parts]]


def check_fault(r):
    """Return a list of problems with how one injected fault was handled."""
    fault = r['fault']
    expected_result, rule = FAULT_RULES[fault]
    st = stage_map(r)
    problems = []
    if r.get('result') != expected_result:
        problems.append(f'Jenkins result {r.get("result")} != {expected_result}')
    if fault == 'store':
        if r.get('run'):
            problems.append('run.json exists although store failed')
        if 'post-processing failed' not in r.get('log', ''):
            problems.append('store failure not in the Jenkins log')
        return problems
    rec = st.get(fault)
    if not rec or rec.get('status') != 'failed' or not rec.get('message'):
        problems.append(f'stage {fault} failure (and its cause) not recorded')
    later = PIPELINE_STAGES[PIPELINE_STAGES.index(fault) + 1:-1] \
        if fault in PIPELINE_STAGES else ()
    ran = [s for s in later if s in st]
    if rule == 'stop' and ran:
        problems.append(f'stages ran after a stopping failure: {ran}')
    if rule == 'continue' and any(st.get(s, {}).get('status') != 'success'
                                  for s in later):
        problems.append(f'later stages did not all succeed: {later}')
    if not r.get('run'):
        problems.append('no run record stored')
    return problems


def s17(runs):
    faults = [r for r in runs if r['fault'] != 'none' and not r.get('missing')]
    lines, ok = [], 0
    for r in faults:
        problems = check_fault(r)
        ok += not problems
        status = 'ok' if not problems else '; '.join(problems)
        lines.append(f'  - {r["label"]}: fault={r["fault"]} {r["job"]} '
                     f'#{r["build"]} -> {r.get("result")}: {status}')
    covered = sorted({r['fault'] for r in faults})
    all_stages = set(FAULT_RULES) <= set(covered)
    head = (f'S-17 failure handling: {ok}/{len(faults)} injected failures recorded '
            f'with their cause and handled by the rules; stages covered '
            f'{covered} -> {verdict(faults and ok == len(faults) and all_stages)}')
    return [head, *lines]


def db_summary():
    if not DB.is_file():
        return ['database: not found']
    conn = sqlite3.connect(DB)
    try:
        query = 'SELECT COUNT(*) FROM {}'  # table names are fixed below
        counts = {t: conn.execute(query.format(t)).fetchone()[0]
                  for t in ('applications', 'test_results', 'vulnerabilities',
                            'test_history', 'validation_results', 'risk_scores',
                            'retest_results')}
    finally:
        conn.close()
    return ['database rows: ' + ', '.join(f'{k}={v}' for k, v in counts.items())]


def cmd_evaluate(args):
    entries = [e for e in manifest() if e['at'] >= (args.since or '')]
    if args.label:
        entries = [e for e in entries if e['label'].startswith(args.label)]
    runs = collect(Jenkins(), entries)
    normal = [r for r in runs if r['fault'] == 'none']
    lines = [f'# Scenario evaluation {now_iso()}',
             f'runs evaluated: {len(runs)} (since {args.since or "start"})', '']
    for block in (s01(normal), s02(normal), s03(normal), s06(normal),
                  s08(runs, mailpit_messages()), s09(normal, args.expect),
                  s10(runs), s17(runs), db_summary()):
        lines.extend(block)
        lines.append('')
    text = '\n'.join(lines)
    print(text)
    if args.out:
        Path(args.out).write_text(text, encoding='utf-8')


def main(argv=None):
    ap = argparse.ArgumentParser(prog='scenario')
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('trigger')
    p.add_argument('app')
    p.add_argument('--fault', default='none', choices=['none', *FAULT_RULES])
    p.add_argument('--label', default='manual')
    p.add_argument('--expected-failure', choices=list(FAULT_RULES),
                   help='a real failure was caused by hand in this stage')
    p = sub.add_parser('push')
    p.add_argument('app')
    p.add_argument('--label', default='push')
    p.add_argument('--count', type=int, default=1)
    p.add_argument('--patch', help='git patch to commit instead of a marker line')
    p = sub.add_parser('evaluate')
    p.add_argument('--since', help='ISO timestamp; only runs recorded after it')
    p.add_argument('--label', help='only runs whose label starts with this')
    p.add_argument('--expect', help='S-09 expectation JSON')
    p.add_argument('--out')
    args = ap.parse_args(argv)
    {'trigger': cmd_trigger, 'push': cmd_push,
     'evaluate': cmd_evaluate}[args.cmd](args)
    return 0


if __name__ == '__main__':
    sys.exit(main())
