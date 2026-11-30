"""Egress gateway for the lab (spec S-14): deny by default, log every attempt.

MobSF uses this as its upstream proxy (MOBSF_UPSTREAM_PROXY_*), so both
MobSF's own outbound requests and the traffic mitmproxy captures from the
app under test pass through here before they could reach the internet.

* Destinations on the allowlist (systems the team controls) are forwarded.
* Everything else is answered locally with 403. For HTTPS the gateway
  accepts the CONNECT and completes TLS itself with a lab-only certificate.
  mitmproxy runs with --ssl-insecure, so the app's request is still
  intercepted, decrypted and recorded by MobSF, but nothing leaves the lab.

Every attempt is written as one JSON line (time, client, method, host,
port, decision). URL paths, headers and bodies are not logged.

  egress_gateway.py --listen 127.0.0.1:3128 --log egress.jsonl \
      --sink-cert sinkhole.crt --sink-key sinkhole.key [--allow allow.txt]

allow.txt: one entry per line, "host", "host:port" or "*.domain".
Standard library only.
"""
import argparse
import asyncio
import contextlib
import json
import logging
import ssl
import sys
from datetime import datetime
from urllib.parse import urlsplit

log = logging.getLogger('egress_gateway')
HEAD_LIMIT = 64 * 1024
TIMEOUT = 30
BLOCKED_BODY = b'blocked by mobsec-lab egress policy (spec S-14)\n'


def host_port(text, default_port):
    host, sep, port = text.rpartition(':')
    if not sep or not port.isdigit() or ']' in port:
        return text.strip('[]').lower(), default_port
    return host.strip('[]').lower(), int(port)


def load_allowlist(path):
    if not path:
        return []
    entries = []
    with open(path, encoding='utf-8') as fh:
        for line in fh:
            line = line.split('#', 1)[0].strip().lower()
            if line:
                entries.append(line)
    return entries


def is_allowed(allowlist, host, port):
    for entry in allowlist:
        name, sep, eport = entry.partition(':')
        if sep and eport != str(port):
            continue
        if name.startswith('*.'):
            if host.endswith(name[1:]):
                return True
        elif host == name:
            return True
    return False


def blocked_response():
    return (b'HTTP/1.1 403 Forbidden\r\n'
            b'Content-Type: text/plain\r\n'
            b'X-Mobsec-Egress: blocked\r\n'
            b'Connection: close\r\n'
            b'Content-Length: ' + str(len(BLOCKED_BODY)).encode() + b'\r\n\r\n'
            + BLOCKED_BODY)


class Gateway:
    def __init__(self, allowlist, log_path, sink_ctx):
        self.allowlist = allowlist
        self.log_path = log_path
        self.sink_ctx = sink_ctx

    def record(self, client, method, host, port, decision):
        entry = {
            'time': datetime.now().astimezone().isoformat(timespec='seconds'),
            'client': client, 'method': method, 'host': host, 'port': port,
            'decision': decision,
        }
        with open(self.log_path, 'a', encoding='utf-8') as fh:
            fh.write(json.dumps(entry) + '\n')

    async def handle(self, reader, writer):
        peer = writer.get_extra_info('peername') or ('-', 0)
        client = f'{peer[0]}:{peer[1]}'
        try:
            head = await asyncio.wait_for(
                reader.readuntil(b'\r\n\r\n'), TIMEOUT)
            if len(head) > HEAD_LIMIT:
                raise ValueError('request head too large')
            line = head.split(b'\r\n', 1)[0].decode('latin-1')
            method, target, _version = line.split(' ')
            if method == 'CONNECT':
                await self.connect(reader, writer, client, target)
            else:
                await self.plain(reader, writer, client, method, target, head)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError, ValueError, ConnectionError,
                ssl.SSLError):
            pass
        finally:
            with contextlib.suppress(Exception):
                writer.close()

    async def connect(self, reader, writer, client, target):
        host, port = host_port(target, 443)
        allowed = is_allowed(self.allowlist, host, port)
        self.record(client, 'CONNECT', host, port,
                    'forwarded' if allowed else 'blocked')
        if allowed:
            try:
                up_r, up_w = await asyncio.wait_for(
                    asyncio.open_connection(host, port), TIMEOUT)
            except (OSError, asyncio.TimeoutError):
                writer.write(b'HTTP/1.1 502 Bad Gateway\r\n\r\n')
                return
            writer.write(b'HTTP/1.1 200 Connection established\r\n\r\n')
            await writer.drain()
            await bridge(reader, writer, up_r, up_w)
            return
        writer.write(b'HTTP/1.1 200 Connection established\r\n\r\n')
        await writer.drain()
        await writer.start_tls(self.sink_ctx, ssl_handshake_timeout=TIMEOUT)
        # Answer every request on the tunnel with 403, then close.
        await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), TIMEOUT)
        writer.write(blocked_response())
        await writer.drain()

    async def plain(self, reader, writer, client, method, target, head):
        url = urlsplit(target)
        if url.scheme != 'http' or not url.hostname:
            writer.write(b'HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n')
            return
        host, port = url.hostname.lower(), url.port or 80
        allowed = is_allowed(self.allowlist, host, port)
        self.record(client, method, host, port,
                    'forwarded' if allowed else 'blocked')
        if not allowed:
            writer.write(blocked_response())
            await writer.drain()
            return
        try:
            up_r, up_w = await asyncio.wait_for(
                asyncio.open_connection(host, port), TIMEOUT)
        except (OSError, asyncio.TimeoutError):
            writer.write(b'HTTP/1.1 502 Bad Gateway\r\n\r\n')
            return
        path = url.path or '/'
        if url.query:
            path += '?' + url.query
        first, rest = head.split(b'\r\n', 1)
        version = first.rsplit(b' ', 1)[1]
        up_w.write(f'{method} {path} '.encode('latin-1') + version
                   + b'\r\n' + rest)
        await up_w.drain()
        await bridge(reader, writer, up_r, up_w)


async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, ssl.SSLError):
        pass
    finally:
        with contextlib.suppress(Exception):
            writer.close()


async def bridge(a_reader, a_writer, b_reader, b_writer):
    await asyncio.gather(pipe(a_reader, b_writer), pipe(b_reader, a_writer))


def sink_context(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    return ctx


async def serve(args):
    gateway = Gateway(load_allowlist(args.allow), args.log,
                      sink_context(args.sink_cert, args.sink_key))
    host, port = host_port(args.listen, 3128)
    server = await asyncio.start_server(gateway.handle, host, port)
    log.info('egress gateway on %s:%s, %d allowlist entries', host, port,
             len(gateway.allowlist))
    async with server:
        await server.serve_forever()


def main(argv=None):
    ap = argparse.ArgumentParser(prog='egress_gateway')
    ap.add_argument('--listen', default='127.0.0.1:3128')
    ap.add_argument('--log', required=True)
    ap.add_argument('--sink-cert', required=True)
    ap.add_argument('--sink-key', required=True)
    ap.add_argument('--allow', help='allowlist file (default: deny all)')
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO,
                        format='%(asctime)s %(levelname)s %(message)s')
    try:
        asyncio.run(serve(args))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == '__main__':
    sys.exit(main())
