"""DAST isolation checks for spec S-14 (run inside the VM).

1. Active probes through the egress gateway (127.0.0.1:3128) and, while a
   DAST session is running, through MobSF's proxy (127.0.0.1:1337): plain
   HTTP and HTTPS to the internet must be answered locally with 403.
2. The emulator: its egress chain must be first in OUTPUT and allow only
   loopback (no exception for established connections), a direct
   connection to the internet must fail, and its packet counters show what
   was rejected.
3. The gateway log: every attempt since --since, by decision and host; a
   destination forwarded although it is not on the allowlist is a failure.

The host side (outbound connections of the emulator process) comes from
host_monitor.sh summary on the host.

  python3 egress_check.py [--since 2026-11-30T10:00] [--out result.md]
"""
import argparse
import importlib.util
import json
import socket
import ssl
import subprocess
import sys
from collections import Counter
from pathlib import Path

GATEWAY = ('127.0.0.1', 3128)
MOBSF_PROXY = ('127.0.0.1', 1337)
LOG = '/var/log/mobsec-egress/egress.jsonl'
ALLOW = '/etc/mobsec-lab/egress-allow.txt'
SERIAL = '127.0.0.1:15555'
PROBE_HOST = 'example.com'
GATEWAY_CODE = (Path('/opt/mobsec-lab/egress_gateway.py'),
                Path(__file__).resolve().parents[1] / 'infra' / 'egress_gateway.py')


def run(cmd, sudo=False, timeout=60):
    if sudo:
        cmd = ['sudo', '-n', *cmd]
    return subprocess.run(cmd, capture_output=True, text=True,  # noqa: S603
                          timeout=timeout, check=False)


def env_value(key):
    for line in Path('/etc/mobsf/env').read_text().splitlines():
        if line.startswith(key + '='):
            return line.split('=', 1)[1]
    return ''


def gateway_module():
    for path in GATEWAY_CODE:
        if path.exists():
            spec = importlib.util.spec_from_file_location('egress_gateway', path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise RuntimeError('egress_gateway.py not found')


# ---------------------------------------------------------------- probes
def status_line(data):
    line = data.split(b'\r\n', 1)[0].decode(errors='replace')
    blocked = b'x-mobsec-egress: blocked' in data.lower()
    return line, blocked


def http_probe(proxy):
    """Plain HTTP request for the probe host through a proxy."""
    with socket.create_connection(proxy, timeout=15) as sock:
        sock.settimeout(15)
        sock.sendall(f'GET http://{PROBE_HOST}/ HTTP/1.1\r\nHost: {PROBE_HOST}'
                     '\r\nConnection: close\r\n\r\n'.encode())
        return status_line(sock.recv(4096))


def https_probe(proxy):
    """CONNECT + TLS through a proxy. Returns (detail, certificate trusted)."""
    sock = socket.create_connection(proxy, timeout=15)
    sock.settimeout(15)
    try:
        sock.sendall(f'CONNECT {PROBE_HOST}:443 HTTP/1.1\r\n'
                     f'Host: {PROBE_HOST}:443\r\n\r\n'.encode())
        reply = sock.recv(4096)
        if b' 200 ' not in reply.split(b'\r\n', 1)[0]:
            return status_line(reply)[0], False, False
        # A certificate the system trusts would mean a real upstream (or an
        # interception CA in the trust store); the sinkhole must not verify.
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(sock, server_hostname=PROBE_HOST) as tls:
            cert = tls.getpeercert(binary_form=True)
            tls.sendall(f'GET / HTTP/1.1\r\nHost: {PROBE_HOST}\r\n'
                        'Connection: close\r\n\r\n'.encode())
            line, blocked = status_line(tls.recv(4096))
        trusted = cert_trusted(cert)
        return line, blocked, trusted
    finally:
        sock.close()


def cert_trusted(der):
    """Return whether the system trust store (with the lab CA) accepts it."""
    pem = ssl.DER_cert_to_PEM_cert(der)
    res = subprocess.run(['openssl', 'verify'], input=pem,  # noqa: S603, S607
                         capture_output=True, text=True, check=False)
    return res.returncode == 0


def probe_rows():
    rows = []
    for name, proxy in (('egress gateway :3128', GATEWAY),
                        ('MobSF proxy :1337', MOBSF_PROXY)):
        try:
            line, blocked = http_probe(proxy)
            rows.append((name, f'http://{PROBE_HOST}/', line, blocked))
            line, blocked, trusted = https_probe(proxy)
            note = f'{line}; sinkhole certificate trusted: ' \
                f'{"yes" if trusted else "no"}'
            rows.append((name, f'https://{PROBE_HOST}/', note,
                         blocked and not trusted))
        except ConnectionRefusedError:
            if proxy == MOBSF_PROXY:
                rows.append((name, '-', 'not running (only during DAST)', None))
            else:
                rows.append((name, '-', 'connection refused', False))
        except OSError as exc:
            rows.append((name, '-', f'{type(exc).__name__}: {exc}', False))
    return rows


# -------------------------------------------------------------- emulator
def emulator_rows():
    adb = env_value('MOBSF_ADB_BINARY') or 'adb'
    rows = []

    def shell(cmd):
        res = run([adb, '-s', SERIAL, 'shell', cmd], timeout=30)
        return res.returncode, (res.stdout + res.stderr).strip()

    code, out = shell('id -u')
    if code != 0:
        return [('emulator reachable', out[:80], False)], ''
    rows.append(('adb shell runs as root', f'uid {out}', out == '0'))
    _, out = shell('iptables -S OUTPUT')
    first = next((ln for ln in out.splitlines() if ln.startswith('-A')), '')
    rows.append(('OUTPUT starts with mobsec_egress (IPv4)', first,
                 first == '-A OUTPUT -j mobsec_egress'))
    _, out6 = shell('ip6tables -S OUTPUT')
    first6 = next((ln for ln in out6.splitlines() if ln.startswith('-A')), '')
    rows.append(('OUTPUT starts with mobsec_egress (IPv6)', first6,
                 first6 == '-A OUTPUT -j mobsec_egress'))
    for ipt in ('iptables', 'ip6tables'):
        _, out = shell(f'{ipt} -S mobsec_egress')
        rules = [ln.split(' --reject-with')[0] for ln in out.splitlines()
                 if ln.startswith('-A')]
        rows.append((f'{ipt} chain: loopback, then reject everything',
                     ' ; '.join(rules), rules == [
                         '-A mobsec_egress -o lo -j RETURN',
                         '-A mobsec_egress -j REJECT']))
    code, out = shell('ping -c 1 -W 3 1.1.1.1')
    rows.append(('direct ping 1.1.1.1 fails', out.splitlines()[-1][:80]
                 if out else f'exit {code}', code != 0))
    code, out = shell(f'ping -c 1 -W 3 {PROBE_HOST}')
    rows.append((f'DNS + ping {PROBE_HOST} fails', out.splitlines()[-1][:80]
                 if out else f'exit {code}', code != 0))
    _, counters = shell('iptables -L mobsec_egress -v -n -x; '
                        'ip6tables -L mobsec_egress -v -n -x')
    return rows, counters


# ------------------------------------------------------------ gateway log
def log_rows(since):
    res = run(['cat', LOG], sudo=True)
    if res.returncode != 0:
        return None, f'cannot read {LOG}: {res.stderr.strip()}'
    gw = gateway_module()
    allowlist = gw.load_allowlist(ALLOW)
    entries = []
    for line in res.stdout.splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if since and entry.get('time', '') < since:
            continue
        entries.append(entry)
    decisions = Counter(e['decision'] for e in entries)
    hosts = Counter((e['host'], e['port'], e['decision']) for e in entries)
    leaks = [e for e in entries if e['decision'] == 'forwarded'
             and not gw.is_allowed(allowlist, e['host'], e['port'])]
    return {'entries': entries, 'decisions': decisions, 'hosts': hosts,
            'leaks': leaks, 'allowlist': allowlist}, ''


def mark(ok):
    return {True: 'yes', False: '**NO**', None: 'n/a'}[ok]


def report(since):
    lines = ['# S-14 DAST isolation check', '', '## Probes through the proxies',
             '', '| Path | Request | Answer | Blocked locally |',
             '|---|---|---|---|']
    probes = probe_rows()
    lines += [f'| {n} | {r} | {a} | {mark(ok)} |' for n, r, a, ok in probes]
    emu, counters = emulator_rows()
    lines += ['', '## Emulator egress chain', '', '| Check | Result | OK |',
              '|---|---|---|']
    lines += [f'| {c} | `{r}` | {mark(ok)} |' for c, r, ok in emu]
    if counters:
        lines += ['', '```', counters, '```']
    data, err = log_rows(since)
    lines += ['', f'## Gateway log{" since " + since if since else ""}', '']
    if data is None:
        lines.append(err)
        leaks = None
    else:
        lines.append('Allowlist: ' + (', '.join(f'`{a}`' for a in data['allowlist'])
                                      or 'empty (deny all)'))
        lines += ['', f'Attempts: {len(data["entries"])} '
                  f'({", ".join(f"{k} {v}" for k, v in data["decisions"].items())})',
                  '', '| Host | Port | Decision | Count |', '|---|---|---|---|']
        lines += [f'| {h} | {p} | {d} | {c} |'
                  for (h, p, d), c in data['hosts'].most_common(40)]
        leaks = data['leaks']
        lines += ['', f'Forwarded to a destination not on the allowlist: '
                  f'{len(leaks)} (target 0).']
    checks = [ok for *_, ok in probes if ok is not None] + [ok for *_, ok in emu]
    lines += ['', f'Isolation checks passed: {sum(checks)}/{len(checks)}.']
    if leaks is not None:
        lines.append(f'Gateway leaks: {len(leaks)}.')
    return '\n'.join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(prog='egress_check')
    ap.add_argument('--since', help='ISO time, only log entries from then on')
    ap.add_argument('--out')
    args = ap.parse_args(argv)
    text = report(args.since)
    print(text)
    if args.out:
        Path(args.out).write_text(text, encoding='utf-8')
    return 0


if __name__ == '__main__':
    sys.exit(main())
