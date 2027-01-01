"""Command line entry point: python3 -m mobsec --out DIR <stage> [...].

Each stage reads and writes JSON files in the output directory, and every
stage's status and duration is appended to stages.json so that a failed
stage is recorded and later stages can still produce a report (S-17).
"""
import argparse
import contextlib
import json
import logging
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from . import dast, db, normalize, prioritize, report, retest, sast, validate
from .mobsf import MobSF, MobSFError

log = logging.getLogger('mobsec')
PDF_TIMEOUT = 120  # seconds; spec S-08 allows 5 minutes for the report


def now():
    return datetime.now().astimezone().isoformat(timespec='seconds')


def read(out, name, default=None):
    return report.load_json(out / name, default)


def write(out, name, data):
    (out / name).write_text(json.dumps(data, indent=1), encoding='utf-8')


@contextlib.contextmanager
def stage(out, name):
    """Record a stage in stages.json; failures are recorded, then re-raised."""
    record = {'stage': name, 'status': 'success', 'started_at': now()}
    start = time.monotonic()
    try:
        inject_fault(name)
        yield record
    except BaseException as exc:
        record['status'] = 'failed'
        record['message'] = f'{type(exc).__name__}: {exc}'[:500]
        raise
    finally:
        record['finished_at'] = now()
        record['duration_s'] = round(time.monotonic() - start, 1)
        stages = [s for s in read(out, 'stages.json', []) if s['stage'] != name]
        stages.append(record)
        write(out, 'stages.json', stages)


def inject_fault(name):
    """Fail on purpose when MOBSEC_FAULT names this stage (spec S-17 tests)."""
    if os.environ.get('MOBSEC_FAULT', 'none') == name:
        raise RuntimeError(f'injected fault (MOBSEC_FAULT={name})')


def client(**kwargs):
    return MobSF(
        os.environ.get('MOBSF_URL', 'https://127.0.0.1:8000'),
        os.environ.get('MOBSF_API_KEY', ''), **kwargs)


# ------------------------------------------------------------- stages
def cmd_exec(args, out):
    with stage(out, args.stage):
        res = subprocess.run(args.command, check=False)  # noqa: S603
        if res.returncode:
            raise RuntimeError(f'{args.command[0]} exited {res.returncode}')


def cmd_sast(args, out):
    with stage(out, 'sast'):
        info = sast.run(client(), Path(args.apk), out)
        write(out, 'run_info.json', info)


def cmd_dast(args, out):
    with stage(out, 'dast') as record:
        info = read(out, 'run_info.json') or {}
        if not info.get('mobsf_hash'):
            raise RuntimeError('no SAST result: DAST needs the MobSF hash')
        device = {
            'adb': os.environ.get('MOBSF_ADB_BINARY', 'adb'),
            'serial': os.environ.get('MOBSF_ANALYZER_IDENTIFIER', ''),
            'events': args.events,
            'settle': args.settle,
        }
        notes = dast.run(
            client(), info['mobsf_hash'], args.package, out, device)
        if notes:
            record['message'] = 'partial coverage: ' + '; '.join(notes)


def cmd_normalize(args, out):
    with stage(out, 'normalize'):
        static = read(out, 'sast.json')
        if static is None:
            raise RuntimeError('sast.json missing')
        findings, raw = normalize.normalize(static, read(out, 'dast.json'))
        write(out, 'findings.json', {'raw_count': raw, 'findings': findings})
        log.info('%d raw findings -> %d after deduplication', raw, len(findings))


def cmd_validate(args, out):
    with stage(out, 'validate') as record:
        data = read(out, 'findings.json')
        data['findings'], name = validate.validate(data['findings'], args.validator)
        data['validator'] = name
        record['message'] = f'validator: {name}'
        write(out, 'validated.json', data)


def cmd_prioritize(args, out):
    with stage(out, 'prioritize') as record:
        data = read(out, 'validated.json') or read(out, 'findings.json')
        ordered, rows, model = prioritize.prioritize(data['findings'], args.model)
        data.update(findings=ordered, model=model)
        record['message'] = f'model: {model}'
        write(out, 'prioritized.json', data)
        prioritize.write_features(rows, out / 'features.csv')


def latest_findings(out):
    for name in ('prioritized.json', 'validated.json', 'findings.json'):
        data = read(out, name)
        if data:
            return data
    return {'raw_count': 0, 'findings': [], 'model': 'none'}


def overall_status(stages):
    status = {s['stage']: s['status'] for s in stages}
    if status.get('sast') != 'success' or status.get('normalize') != 'success':
        return 'failed'
    if any(v != 'success' for v in status.values()):
        return 'partial'
    return 'success'


def run_record(args, out, data, stages):
    info = read(out, 'run_info.json') or {}
    started = stages[0]['started_at'] if stages else now()
    findings = data['findings']
    ratings = {r: sum(f['cvss_rating'] == r for f in findings)
               for r in ('critical', 'high', 'medium', 'low')}
    return {
        'app': args.app, 'package': args.package,
        'build_number': args.build_number, 'commit_sha': args.commit,
        'apk_sha256': info.get('apk_sha256'), 'mobsf_hash': info.get('mobsf_hash'),
        'started_at': started, 'finished_at': now(),
        'duration_s': round(sum(s.get('duration_s') or 0 for s in stages), 1),
        'status': overall_status(stages),
        'sast_status': next((s['status'] for s in stages if s['stage'] == 'sast'),
                            'skipped'),
        'dast_status': next((s['status'] for s in stages if s['stage'] == 'dast'),
                            'skipped'),
        'security_score': info.get('security_score'),
        'raw_findings': data.get('raw_count', 0),
        'total_findings': len(findings),
        'prioritization_model': data.get('model', 'none'),
        'report_dir': str(out.resolve()),
        **ratings,
    }


def report_links(run):
    base = os.environ.get('MOBSF_PUBLIC_URL', 'https://127.0.0.1:8000')
    links = []
    if os.environ.get('BUILD_URL'):
        links.append(('Jenkins build', os.environ['BUILD_URL']))
    if run.get('mobsf_hash'):
        links.append(('MobSF static report',
                      f'{base}/static_analyzer/{run["mobsf_hash"]}/'))
        if run.get('dast_status') == 'success':
            links.append(('MobSF DAST PDF',
                          f'{base}/dynamic_pdf/{run["mobsf_hash"]}/'))
    return links


def compute_retest(args, out, data, run):
    """Compare with the app's previous comparable run; write retest.json."""
    if run['status'] == 'failed':
        rows = []
    else:
        _, previous = db.previous_run(args.db, args.app, sys.maxsize)
        rows = retest.compare(
            data['findings'], previous, run['dast_status'] == 'success')
    status = {r['fingerprint']: r['status'] for r in rows}
    for finding in data['findings']:
        finding['retest_status'] = status.get(finding['fingerprint'], '')
    write(out, 'retest.json', rows)
    return rows


def fetch_combined_pdf(out, payload):
    """Save security_report.pdf; return a note when MobSF cannot render it.

    The PDF is an extra: without it the summary and the e-mail still go out
    (spec S-17), so failures are noted on the stage instead of raised.
    """
    try:
        pdf = client(timeout=PDF_TIMEOUT).pipeline_pdf(payload)
        if not pdf.startswith(b'%PDF'):
            raise MobSFError('the reply is not a PDF')
    except (MobSFError, OSError) as exc:
        log.warning('combined PDF unavailable: %s', exc)
        return f'combined PDF unavailable: {exc}'[:500]
    (out / 'security_report.pdf').write_bytes(pdf)
    return ''


def cmd_report(args, out):
    with stage(out, 'report') as record:
        data = latest_findings(out)
        stages = read(out, 'stages.json', [])
        run = run_record(args, out, data, stages)
        rows = compute_retest(args, out, data, run)
        summary = report.summarize(data['findings'], retest.counts(rows))
        html = report.render_html(
            run, data['findings'], stages, summary, report_links(run))
        (out / 'summary.html').write_text(html, encoding='utf-8')
        report.write_csv(data['findings'], out / 'findings.csv')
        note = fetch_combined_pdf(out, {
            'run': run, 'findings': data['findings'], 'stages': stages,
            'retest': rows})
        if note:
            record['message'] = note
        if args.mail_to:
            subject = (f'[mobsec] {args.app} build {args.build_number}: '
                       f'{run["status"]}, {run["high"] + run["critical"]} '
                       'high/critical')
            report.send_mail(
                {'host': args.smtp_host, 'port': args.smtp_port,
                 'tls': args.smtp_tls,
                 'sender': args.mail_from, 'to': args.mail_to},
                subject, html,
                [out / 'findings.csv', out / 'security_report.pdf',
                 out / 'static_report.pdf'])


def cmd_store(args, out):
    inject_fault('store')
    data = latest_findings(out)
    stages = read(out, 'stages.json', [])
    run = run_record(args, out, data, stages)
    app = {'name': args.app, 'package': args.package,
           'build_type': args.build_type, 'repo_url': args.repo}
    result_id = db.store_run(
        args.db, app, run, data['findings'], stages,
        read(out, 'retest.json', []))
    run['test_result_id'] = result_id
    write(out, 'run.json', run)
    log.info('stored run %s (%s) in %s', result_id, run['status'], args.db)


# ---------------------------------------------------------------- CLI
def run_args(p):
    p.add_argument('--app', required=True)
    p.add_argument('--package', required=True)
    p.add_argument('--build-type', default='gradle')
    p.add_argument('--repo', default='')
    p.add_argument('--build-number', default='')
    p.add_argument('--commit', default='')
    p.add_argument('--db', default=os.environ.get(
        'PIPELINE_DB', str(Path.home() / 'mobsec-pipeline' / 'pipeline.db')))


def parser():
    ap = argparse.ArgumentParser(prog='mobsec')
    ap.add_argument('--out', default='out')
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('exec', help='run a command as a recorded stage')
    p.add_argument('--stage', required=True)
    p.add_argument('command', nargs=argparse.REMAINDER)
    sub.add_parser('sast').add_argument('--apk', required=True)
    p = sub.add_parser('dast')
    p.add_argument('--package', required=True)
    p.add_argument('--events', type=int, default=300)
    p.add_argument('--settle', type=int, default=10)
    sub.add_parser('normalize')
    sub.add_parser('validate').add_argument('--validator')
    sub.add_parser('prioritize').add_argument('--model')
    p = sub.add_parser('report')
    run_args(p)
    p.add_argument('--mail-to', default=os.environ.get('REPORT_TO', ''))
    p.add_argument('--mail-from', default='mobsec-pipeline@mobsec-lab.local')
    p.add_argument('--smtp-host', default=os.environ.get('SMTP_HOST', '127.0.0.1'))
    p.add_argument('--smtp-port', type=int,
                   default=int(os.environ.get('SMTP_PORT', '1025')))
    # Spec S-13: STARTTLS is required unless explicitly turned off.
    p.add_argument('--smtp-tls', choices=['starttls', 'none'],
                   default=os.environ.get('SMTP_TLS', 'starttls'))
    run_args(sub.add_parser('store'))
    return ap


COMMANDS = {
    'exec': cmd_exec, 'sast': cmd_sast, 'dast': cmd_dast,
    'normalize': cmd_normalize, 'validate': cmd_validate,
    'prioritize': cmd_prioritize, 'report': cmd_report, 'store': cmd_store,
}


def main(argv=None):
    logging.basicConfig(
        level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    args = parser().parse_args(argv)
    if args.cmd == 'exec':
        if args.command[:1] == ['--']:
            args.command = args.command[1:]
        if not args.command:
            raise SystemExit('exec: no command given')
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    try:
        COMMANDS[args.cmd](args, out)
    except Exception as exc:  # recorded in stages.json by stage()
        log.error('%s failed: %s', args.cmd, exc)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
