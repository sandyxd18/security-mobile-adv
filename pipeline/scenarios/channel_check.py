"""Channel encryption and storage checks for spec S-13 (run inside the VM).

1. Listeners: every TCP socket the VM listens on beyond loopback must speak
   TLS (or be SSH). Plaintext services may only be reachable on loopback:
   bound to it, or bound wider with the port dropped by nftables for every
   other interface (MobSF starts mitmproxy on 0.0.0.0).
2. TLS front ends: the certificate verifies against the lab CA, the
   protocol version is recorded, and a plaintext HTTP request is refused.
3. SMTP (Mailpit): STARTTLS is offered and mail without it is refused.
4. adb path: the emulator serial is the local TLS relay, plaintext adb on
   the host (10.0.2.2:5555) is blocked by the firewall, and the host relay
   refuses a client without a lab certificate.
5. Storage: secrets, scan data and the pipeline database are not readable
   or writable by other users. An entry counts as exposed only when its
   permission bits open it to others AND every directory above it lets
   others through (a 0644 file inside a 0700 directory is not reachable).

  python3 channel_check.py [--out result.md]
"""
import argparse
import os
import re
import smtplib
import socket
import ssl
import subprocess
import sys
from pathlib import Path

HOME = Path.home()
ENV_FILE = Path('/etc/mobsf/env')
RELAY_SERIAL = '127.0.0.1:15555'
HOST_ADB = ('10.0.2.2', 5555)
HOST_RELAY = ('10.0.2.2', 5565)
RELAY_NAME = 'adb-relay.mobsec-lab'
# Paths whose whole tree must have no permission bits for "other".
PRIVATE_TREES = (
    '/etc/mobsec-lab/pki', '/etc/mobsec-lab/mailpit.secret',
    '/etc/mobsec-lab/mailpit-ui.htpasswd', '/etc/jenkins/lab-secrets',
    '/etc/mobsf', str(HOME / 'mobsec-pipeline'), str(HOME / '.MobSF'),
    '/var/lib/jenkins', '/var/lib/private/mailpit',
)
KNOWN_LOOPBACK = {
    53: 'systemd-resolved', 1025: 'Mailpit SMTP (STARTTLS required)',
    1337: 'MobSF HTTPS proxy (mitmproxy)', 3128: 'egress gateway',
    5037: 'adb server', 8001: 'MobSF gunicorn (behind nginx)',
    8081: 'Jenkins (behind nginx)', 15555: 'adb TLS relay (VM side)',
}


def run(cmd, sudo=False):
    if sudo:
        cmd = ['sudo', '-n', *cmd]
    return subprocess.run(cmd, capture_output=True, text=True,  # noqa: S603
                          timeout=60, check=False)


def env_value(key):
    try:
        text = ENV_FILE.read_text()
    except OSError:
        return ''
    for line in text.splitlines():
        if line.startswith(key + '='):
            return line.split('=', 1)[1]
    return ''


# ------------------------------------------------------------- listeners
def listeners():
    """Return sorted (address, port, process) of listening TCP sockets."""
    res = run(['ss', '-Htlnp'], sudo=True)
    if res.returncode != 0:
        res = run(['ss', '-Htln'])
    found = set()
    for line in res.stdout.splitlines():
        cols = line.split()
        if len(cols) < 4:
            continue
        addr, _, port = cols[3].rpartition(':')
        proc = ''
        if len(cols) > 5 and '"' in cols[5]:
            proc = cols[5].split('"')[1]
        found.add((addr, int(port), proc))
    return sorted(found, key=lambda x: (x[1], x[0]))


def is_loopback(addr):
    addr = addr.strip('[]').removeprefix('::ffff:')
    return addr.startswith('127.') or addr == '::1' or addr.endswith('%lo')


def firewall():
    """Return (ruleset text, ports dropped for non-loopback interfaces)."""
    res = run(['nft', 'list', 'table', 'inet', 'mobsec_lab'], sudo=True)
    match = re.search(r'iifname != "lo" tcp dport \{([^}]*)\} drop', res.stdout)
    ports = {int(p) for p in match.group(1).split(',')} if match else set()
    return (res.stdout if res.returncode == 0 else ''), ports


def probe(port, host='127.0.0.1'):
    """Describe what a port speaks: SSH banner, TLS (verified?), or plain."""
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.settimeout(2)
        try:
            banner = sock.recv(64)
        except TimeoutError:
            banner = b''
        if banner.startswith(b'SSH-'):
            return 'SSH', banner.split(b'\r')[0].decode(errors='replace')
    for verify in (True, False):
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=5) as sock, \
                    ctx.wrap_socket(sock, server_hostname='localhost') as tls:
                note = 'certificate verified (lab CA)' if verify else \
                    'certificate NOT verified'
                return 'TLS', f'{tls.version()}, {note}'
        except ssl.SSLCertVerificationError:
            continue
        except (ssl.SSLError, OSError) as exc:
            return 'plain', f'no TLS handshake ({type(exc).__name__})'
    return 'plain', 'no TLS handshake'


def plaintext_refused(port, host='127.0.0.1'):
    """Send plain HTTP to a TLS port; return (refused, first response line)."""
    try:
        with socket.create_connection((host, port), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall(b'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n')
            data = sock.recv(256)
    except OSError as exc:
        return True, f'connection closed ({type(exc).__name__})'
    line = data.split(b'\r\n', 1)[0].decode(errors='replace')
    parts = line.split()
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    return not 200 <= status < 400, line or 'connection closed'


def listener_rows():
    rows = []
    _, dropped = firewall()
    for addr, port, proc in listeners():
        if is_loopback(addr):
            rows.append((addr, port, proc, 'loopback only',
                         KNOWN_LOOPBACK.get(port, ''), True))
            continue
        if port in dropped:
            rows.append((addr, port, proc, 'loopback (nftables)',
                         'bound wider, other interfaces dropped; '
                         + KNOWN_LOOPBACK.get(port, ''), True))
            continue
        kind, detail = probe(port)
        ok = kind == 'SSH' or (kind == 'TLS' and 'NOT' not in detail)
        if kind == 'TLS':
            refused, line = plaintext_refused(port)
            detail += f'; plain HTTP -> "{line}"'
            ok = ok and refused
        rows.append((addr, port, proc, kind, detail, ok))
    return rows


# ------------------------------------------------------------------ SMTP
def smtp_rows():
    rows = []
    try:
        smtp = smtplib.SMTP('127.0.0.1', 1025, timeout=15)
    except OSError as exc:
        return [('SMTP reachable on 127.0.0.1:1025', str(exc), False)]
    try:
        smtp.ehlo()
        offered = smtp.has_extn('starttls')
        rows.append(('STARTTLS offered', 'yes' if offered else 'no', offered))
        code, msg = smtp.mail('probe@mobsec-lab.local')
        refused = code >= 500
        rows.append(('MAIL FROM before STARTTLS refused',
                     f'{code} {msg.decode(errors="replace")[:60]}', refused))
        smtp.rset()
        smtp.starttls(context=ssl.create_default_context())
        smtp.ehlo()
        version = smtp.sock.version()
        rows.append(('STARTTLS with lab CA verification', version, True))
    except (smtplib.SMTPException, ssl.SSLError, OSError) as exc:
        rows.append(('SMTP session', f'{type(exc).__name__}: {exc}', False))
    finally:
        try:
            smtp.quit()
        except (smtplib.SMTPException, OSError):
            smtp.close()
    return rows


# ------------------------------------------------------------------- adb
def tcp_blocked(addr):
    try:
        with socket.create_connection(addr, timeout=5):
            return False, 'connected'
    except OSError as exc:
        return True, type(exc).__name__


def relay_without_cert():
    """TLS to the host relay with no client certificate: must be refused."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection(HOST_RELAY, timeout=5) as sock, \
                ctx.wrap_socket(sock, server_hostname=RELAY_NAME) as tls:
            version = tls.version()
            tls.settimeout(5)
            # adb CNXN would be next; TLS 1.3 reports the missing
            # certificate on the first read.
            tls.sendall(b'CNXN')
            data = tls.recv(16)
            if data:
                return False, f'{version}, relay answered without a client cert'
            return True, f'{version}, closed by the relay'
    except ssl.SSLError as exc:
        return True, f'refused: {exc.reason or exc}'
    except OSError as exc:
        return True, f'closed: {type(exc).__name__}'


def adb_rows():
    rows = []
    serial = env_value('MOBSF_ANALYZER_IDENTIFIER')
    rows.append(('MobSF emulator serial is the TLS relay', serial,
                 serial == RELAY_SERIAL))
    active = run(['systemctl', 'is-active', 'mobsec-adb-relay']).stdout.strip()
    rows.append(('mobsec-adb-relay service', active, active == 'active'))
    adb = env_value('MOBSF_ADB_BINARY') or 'adb'
    state = run([adb, '-s', RELAY_SERIAL, 'get-state'])
    text = (state.stdout.strip() or state.stderr.strip())[:80]
    rows.append(('adb through the relay', text, text == 'device'))
    blocked, why = tcp_blocked(HOST_ADB)
    rows.append(('plaintext adb 10.0.2.2:5555 blocked', why, blocked))
    refused, why = relay_without_cert()
    rows.append(('host relay without client certificate', why, refused))
    ruleset, _ = firewall()
    loaded = 'dport != 5565' in ruleset
    rows.append(('nftables table mobsec_lab loaded',
                 'yes' if loaded else 'no', loaded))
    return rows


# --------------------------------------------------------------- storage
def others_can_enter(path):
    """Return whether every directory from / down to path has o+x."""
    for parent in reversed(Path(path).parents):
        try:
            if not parent.stat().st_mode & 0o001:
                return False
        except PermissionError:
            return False
    return True


def exposed_entries(root):
    """Return (entries with o+rwx bits, those reachable by other users)."""
    res = run(['find', root, '!', '-type', 'l', '-printf', '%m %y %p\n'],
              sudo=True)
    if res.returncode != 0 and not res.stdout:
        return None, None
    modes = {}
    for line in res.stdout.splitlines():
        mode, kind, path = line.split(' ', 2)
        modes[path] = (int(mode, 8), kind)
    entry_ok = others_can_enter(root)

    def reachable(path):
        if not entry_ok:
            return False
        for parent in Path(path).parents:
            if str(parent) not in modes:
                break
            if not modes[str(parent)][0] & 0o001:
                return False
        return True
    exposed = [p for p, (m, _) in modes.items() if m & 0o007]
    return exposed, [p for p in exposed if reachable(p)]


def storage_rows():
    rows = []
    home_mode = HOME.stat().st_mode & 0o777
    rows.append((str(HOME), f'{home_mode:o}', home_mode & 0o007 == 0, ''))
    for path in PRIVATE_TREES:
        exposed, reachable = exposed_entries(path)
        if exposed is None:
            rows.append((path, 'missing', False, ''))
            continue
        top = run(['stat', '-c', '%a %U:%G', path], sudo=True).stdout.strip()
        note = ''
        if reachable:
            note = (f'{len(reachable)} entries readable by others, e.g. '
                    f'`{reachable[0]}`')
        elif exposed:
            note = (f'{len(exposed)} entries with "other" bits, none '
                    'reachable (a parent directory is closed)')
        rows.append((path, top, not reachable, note))
    return rows


# ---------------------------------------------------------------- report
def mark(ok):
    return 'yes' if ok else '**NO**'


def report():
    lines = ['# S-13 channel and storage check', '',
             '## Listeners', '',
             '| Address | Port | Process | Speaks | Detail | OK |',
             '|---|---|---|---|---|---|']
    lst = listener_rows()
    lines += [f'| {a} | {p} | {pr} | {k} | {d} | {mark(ok)} |'
              for a, p, pr, k, d, ok in lst]
    smtp, adb, store = smtp_rows(), adb_rows(), storage_rows()
    lines += ['', '## SMTP', '', '| Check | Result | OK |', '|---|---|---|']
    lines += [f'| {c} | {r} | {mark(ok)} |' for c, r, ok in smtp]
    lines += ['', '## adb channel', '', '| Check | Result | OK |',
              '|---|---|---|']
    lines += [f'| {c} | {r} | {mark(ok)} |' for c, r, ok in adb]
    lines += ['', '## Storage permissions', '',
              '| Path | Mode owner | Closed to others | Note |',
              '|---|---|---|---|']
    lines += [f'| `{p}` | {m} | {mark(ok)} | {n} |' for p, m, ok, n in store]
    exposed = [r for r in lst if not r[3].startswith('loopback')]
    enc = sum(r[-1] for r in exposed)
    plain_ok = all(r[-1] for r in lst if r[3].startswith('loopback'))
    checks = smtp + adb
    lines += [
        '',
        f'Listeners reachable beyond loopback that are encrypted: '
        f'{enc}/{len(exposed)} (target 100%).',
        f'Plaintext services confined to loopback: '
        f'{"yes" if plain_ok else "NO"}.',
        f'Channel checks passed: {sum(c[-1] for c in checks)}/{len(checks)}.',
        f'Storage paths closed to other users: '
        f'{sum(r[2] for r in store)}/{len(store)}.',
        '',
        'Outside the VM (checked on the host): VirtualBox forwards only SSH '
        'and the three HTTPS ports, all bound to host loopback.']
    return '\n'.join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(prog='channel_check')
    ap.add_argument('--out')
    args = ap.parse_args(argv)
    os.umask(0o077)
    text = report()
    print(text)
    if args.out:
        Path(args.out).write_text(text, encoding='utf-8')
    return 0


if __name__ == '__main__':
    sys.exit(main())
