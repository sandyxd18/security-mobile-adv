"""Access control checks for spec S-12 (run inside the lab VM).

1. Every protected page and endpoint of MobSF, Jenkins and Mailpit is
   requested without credentials; it passes when it answers 401/403 or
   redirects to a login page.
2. Two temporary MobSF users are created, one Viewer and one Maintainer,
   and role-specific actions are tried with each: a Viewer may read reports
   but not delete scans or manage users. The users are removed afterwards.

  python3 access_check.py [--hash MD5] [--out result.md]
"""
import argparse
import http.cookiejar
import os
import re
import secrets
import sqlite3
import subprocess
import sys
from pathlib import Path
from urllib import error, parse, request

MOBSF = os.environ.get('MOBSF_URL', 'https://127.0.0.1:8000')
JENKINS = os.environ.get('JENKINS_URL', 'https://127.0.0.1:8080')
MAILPIT = os.environ.get('MAILPIT_URL', 'https://127.0.0.1:8025')
MOBSF_DIR = Path(os.environ.get('MOBSF_DIR', str(Path.home() / 'mobsf')))
DB = Path.home() / 'mobsec-pipeline' / 'pipeline.db'

# Public in upstream MobSF; /about shows only the MobSF version.
PUBLIC_BY_DESIGN = ('/login/', '/robots.txt', '/about')
MOBSF_PAGES = (
    '/', '/analyze/', '/recent_scans/', '/users/', '/create_user/', '/tasks',
    '/status/', '/api_docs', '/dynamic_analysis/', '/httptools',
    '/static_analyzer/{h}/', '/pdf/{h}/', '/appsec_dashboard/{h}/',
    '/manifest_view/{h}/', '/download_binary/{h}/', '/android_dynamic/{h}',
    '/dynamic_report/{h}', '/dynamic_pdf/{h}/', '/compare/{h}/{h}/',
    '/source_code/?md5={h}', '/list_suppressions/',
    '/pipeline/', '/pipeline/apps/', '/pipeline/history/1/',
    '/pipeline/run/1/', '/pipeline/run/1/retest/', '/pipeline/run/1/pdf/',
)
MOBSF_POSTS = ('/upload/', '/delete_scan/', '/create_user/', '/delete_user/',
               '/suppress_by_rule/', '/mobsfy/', '/execute_adb/')
MOBSF_API = ('/api/v1/scans', '/api/v1/report_json', '/api/v1/download_pdf',
             '/api/v1/delete_scan', '/api/v1/dynamic/report_json',
             '/api/v1/android/adb_command', '/api/v1/pipeline/report_pdf')
JENKINS_PAGES = ('/', '/api/json', '/job/scan-androgoat/',
                 '/job/scan-androgoat/lastBuild/consoleText', '/credentials/',
                 '/manage/', '/script')
MAILPIT_PAGES = ('/', '/api/v1/messages')


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch(url, data=None, opener=None, headers=None):
    """Return (status, location) without following redirects."""
    opener = opener or request.build_opener(NoRedirect)
    req = request.Request(url, data=data, headers=headers or {},
                          method='POST' if data is not None else 'GET')
    try:
        with opener.open(req, timeout=30) as resp:
            return resp.status, resp.headers.get('Location', ''), resp.read()
    except error.HTTPError as exc:
        return exc.code, exc.headers.get('Location', ''), b''
    except error.URLError as exc:
        return 0, str(exc.reason), b''


def rejected(status, location):
    return status in (401, 403) or (
        300 <= status < 400 and 'login' in location.lower())


def unauthenticated(checksum):
    rows = []
    for path in MOBSF_PAGES:
        url = MOBSF + path.format(h=checksum)
        rows.append(('MobSF page', 'GET', path, *fetch(url)[:2]))
    for path in MOBSF_POSTS:
        rows.append(('MobSF action', 'POST', path,
                     *fetch(MOBSF + path, data=b'md5=' + checksum.encode())[:2]))
    for path in MOBSF_API:
        rows.append(('MobSF API', 'POST', path,
                     *fetch(MOBSF + path, data=b'hash=' + checksum.encode())[:2]))
    for path in JENKINS_PAGES:
        rows.append(('Jenkins', 'GET', path, *fetch(JENKINS + path)[:2]))
    for path in MAILPIT_PAGES:
        rows.append(('Mailpit', 'GET', path, *fetch(MAILPIT + path)[:2]))
    return [(*r, rejected(r[3], r[4])) for r in rows]


def public_pages():
    return [(path, fetch(MOBSF + path)[0]) for path in PUBLIC_BY_DESIGN]


# ------------------------------------------------------------- roles
def manage(code):
    """Run Django code in MobSF's environment."""
    env = dict(os.environ)
    for line in Path('/etc/mobsf/env').read_text().splitlines():
        if '=' in line and not line.startswith('#'):
            key, value = line.split('=', 1)
            env[key] = value
    subprocess.run(  # noqa: S603
        [str(MOBSF_DIR / '.venv' / 'bin' / 'python'), 'manage.py', 'shell',
         '-c', code], cwd=MOBSF_DIR, env=env, check=True,
        capture_output=True, text=True)


def create_user(name, password, group):
    manage(
        'from django.contrib.auth.models import User, Group\n'
        f'u, _ = User.objects.get_or_create(username={name!r})\n'
        f'u.set_password({password!r}); u.is_staff = False; u.save()\n'
        f'u.groups.set([Group.objects.get(name={group!r})])\n')


def delete_users(names):
    manage('from django.contrib.auth.models import User\n'
           f'User.objects.filter(username__in={list(names)!r}).delete()\n')


def login(name, password):
    jar = http.cookiejar.CookieJar()
    opener = request.build_opener(NoRedirect, request.HTTPCookieProcessor(jar))
    _, _, body = fetch(MOBSF + '/login/', opener=opener)
    token = re.search(rb'name="csrfmiddlewaretoken" value="([^"]+)"', body)
    if not token:
        raise RuntimeError('no CSRF token on the login page')
    data = parse.urlencode({
        'csrfmiddlewaretoken': token.group(1).decode(),
        'username': name, 'password': password}).encode()
    status, location, _ = fetch(MOBSF + '/login/', data=data, opener=opener,
                                headers={'Referer': MOBSF + '/login/'})
    if not (300 <= status < 400 and 'login' not in location):
        raise RuntimeError(f'login as {name} failed ({status})')
    csrf = next(c.value for c in jar if c.name == 'csrftoken')
    return opener, csrf


def post_as(session, path, fields):
    opener, csrf = session
    data = parse.urlencode(fields).encode()
    return fetch(MOBSF + path, data=data, opener=opener,
                 headers={'X-CSRFToken': csrf, 'Referer': MOBSF + '/'})[0]


def role_checks(checksum):
    users = {'s12-viewer': 'Viewer', 's12-maintainer': 'Maintainer'}
    pw = {u: secrets.token_urlsafe(16) for u in users}
    rows = []
    try:
        for user, group in users.items():
            create_user(user, pw[user], group)
        viewer = login('s12-viewer', pw['s12-viewer'])
        maint = login('s12-maintainer', pw['s12-maintainer'])
        bogus = '0' * 32
        cases = (
            ('Viewer reads recent scans', viewer, 'GET', '/recent_scans/', True),
            ('Viewer reads a static report', viewer, 'GET',
             f'/static_analyzer/{checksum}/', True),
            ('Viewer reads the pipeline dashboard', viewer, 'GET',
             '/pipeline/', True),
            ('Viewer deletes a scan', viewer, 'POST', '/delete_scan/', False),
            ('Viewer opens user management', viewer, 'GET', '/users/', False),
            ('Maintainer deletes a scan (unknown hash)', maint, 'POST',
             '/delete_scan/', True),
            ('Maintainer opens user management', maint, 'GET', '/users/', False),
        )
        for name, session, method, path, allowed in cases:
            if method == 'GET':
                status, location, _ = fetch(MOBSF + path, opener=session[0])
            else:
                status, location = post_as(session, path, {'md5': bogus}), ''
            # A 5xx answer grants nothing, but it is a defect of its own:
            # the denial should be a clean 403 (reported in the note column).
            denied = rejected(status, location) or status >= 500
            note = 'denied by a server error, not 403' if status >= 500 else ''
            rows.append((name, status, allowed, denied != allowed, note))
    finally:
        delete_users(users)
    return rows


def latest_hash():
    conn = sqlite3.connect(DB)
    try:
        row = conn.execute('SELECT mobsf_hash FROM test_results WHERE '
                           'mobsf_hash IS NOT NULL ORDER BY id DESC').fetchone()
        return row[0]
    finally:
        conn.close()


def report(checksum):
    unauth = unauthenticated(checksum)
    roles = role_checks(checksum)
    lines = ['# S-12 access control check', '',
             '| Service | Method | Path | Status | Rejected |', '|---|---|---|---|---|']
    for service, method, path, status, location, ok in unauth:
        target = f' -> {location}' if location else ''
        lines.append(f'| {service} | {method} | `{path}` | {status}{target} | '
                     f'{"yes" if ok else "**NO**"} |')
    lines += ['', 'Public by design: ' + ', '.join(
        f'`{p}` ({s})' for p, s in public_pages()), '',
        '| Role case | Status | Should be allowed | Correct | Note |',
        '|---|---|---|---|---|']
    lines += [f'| {n} | {s} | {"yes" if a else "no"} | '
              f'{"yes" if ok else "**NO**"} | {note} |'
              for n, s, a, ok, note in roles]
    passed = sum(r[-1] for r in unauth)
    role_ok = sum(r[3] for r in roles)
    lines += ['', f'Unauthenticated access rejected: {passed}/{len(unauth)} '
              f'({100 * passed / len(unauth):.0f}%, target 100%).',
              f'Role rules respected: {role_ok}/{len(roles)}.']
    return '\n'.join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(prog='access_check')
    ap.add_argument('--hash', help='MobSF scan hash to probe report URLs with')
    ap.add_argument('--out')
    args = ap.parse_args(argv)
    text = report(args.hash or latest_hash())
    print(text)
    if args.out:
        Path(args.out).write_text(text, encoding='utf-8')
    return 0


if __name__ == '__main__':
    sys.exit(main())
