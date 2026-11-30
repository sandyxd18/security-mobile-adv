"""Tests for the lab channel tools (specs S-13, S-14) and SMTP STARTTLS.

They start the relay and the gateway on free loopback ports with throwaway
certificates from openssl (skipped when openssl is missing).
"""
import argparse
import asyncio
import importlib.util
import json
import shutil
import smtplib
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from mobsec import report

INFRA = Path(__file__).resolve().parents[1] / 'infra'


def load(name):
    spec = importlib.util.spec_from_file_location(name, INFRA / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gateway = load('egress_gateway')
relay = load('tls_relay')


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def openssl(*args):
    subprocess.run(['openssl', *args], check=True,  # noqa: S603, S607
                   capture_output=True)


def make_pki(d):
    """CA, relay server/client leaves from it, and a self-signed sinkhole."""
    ec = ('-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes')
    openssl('req', '-x509', *ec, '-days', '2', '-subj', '/CN=test CA',
            '-addext', 'basicConstraints=critical,CA:TRUE',
            '-addext', 'keyUsage=critical,keyCertSign',
            '-keyout', f'{d}/ca.key', '-out', f'{d}/ca.crt')
    for name, cn, eku, san in (
            ('server', 'adb-relay.mobsec-lab', 'serverAuth',
             'DNS:adb-relay.mobsec-lab'),
            ('client', 'mobsec-lab-vm', 'clientAuth', '')):
        ext = Path(d, f'{name}.ext')
        ext.write_text('basicConstraints=critical,CA:FALSE\n'
                       'keyUsage=critical,digitalSignature\n'
                       f'extendedKeyUsage={eku}\n'
                       'subjectKeyIdentifier=hash\n'
                       'authorityKeyIdentifier=keyid,issuer\n'
                       + (f'subjectAltName={san}\n' if san else ''))
        openssl('req', '-new', *ec, '-subj', f'/CN={cn}',
                '-keyout', f'{d}/{name}.key', '-out', f'{d}/{name}.csr')
        openssl('x509', '-req', '-in', f'{d}/{name}.csr', '-CA', f'{d}/ca.crt',
                '-CAkey', f'{d}/ca.key', '-CAcreateserial', '-days', '2',
                '-extfile', str(ext), '-out', f'{d}/{name}.crt')
    openssl('req', '-x509', *ec, '-days', '2', '-subj', '/CN=sinkhole',
            '-keyout', f'{d}/sink.key', '-out', f'{d}/sink.crt')


@unittest.skipUnless(shutil.which('openssl'), 'openssl not installed')
class ChannelTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.d = cls.tmp.name
        make_pki(cls.d)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()


class AllowlistTests(unittest.TestCase):
    def test_matching(self):
        allow = ['api.lab.local', 'git.lab.local:443', '*.corp.example']
        self.assertTrue(gateway.is_allowed(allow, 'api.lab.local', 80))
        self.assertTrue(gateway.is_allowed(allow, 'git.lab.local', 443))
        self.assertFalse(gateway.is_allowed(allow, 'git.lab.local', 80))
        self.assertTrue(gateway.is_allowed(allow, 'a.b.corp.example', 443))
        self.assertFalse(gateway.is_allowed(allow, 'evilcorp.example', 443))
        self.assertFalse(gateway.is_allowed(allow, 'corp.example.evil', 443))
        self.assertFalse(gateway.is_allowed([], 'example.com', 443))

    def test_host_port(self):
        self.assertEqual(gateway.host_port('Example.COM:8443', 443),
                         ('example.com', 8443))
        self.assertEqual(gateway.host_port('example.com', 443),
                         ('example.com', 443))
        self.assertEqual(gateway.host_port('[::1]:443', 80), ('::1', 443))

    def test_allowlist_file_ignores_comments(self):
        with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False) as fh:
            fh.write('# comment only\n\nApi.Lab.Local  # trailing\n')
        try:
            self.assertEqual(gateway.load_allowlist(fh.name), ['api.lab.local'])
        finally:
            Path(fh.name).unlink()


class GatewayTests(ChannelTestBase):
    async def start(self, allow):
        self.log = Path(self.d, 'egress.jsonl')
        self.log.unlink(missing_ok=True)
        gw = gateway.Gateway(allow, str(self.log), gateway.sink_context(
            f'{self.d}/sink.crt', f'{self.d}/sink.key'))
        server = await asyncio.start_server(gw.handle, '127.0.0.1', 0)
        return server, server.sockets[0].getsockname()[1]

    def entries(self):
        return [json.loads(x) for x in self.log.read_text().splitlines()]

    def test_blocked_plain_http(self):
        async def scenario():
            server, port = await self.start([])
            async with server:
                r, w = await asyncio.open_connection('127.0.0.1', port)
                w.write(b'GET http://example.com/secret?q=1 HTTP/1.1\r\n'
                        b'Host: example.com\r\n\r\n')
                data = await r.read()
                w.close()
                return data
        data = asyncio.run(scenario())
        self.assertTrue(data.startswith(b'HTTP/1.1 403'))
        self.assertIn(b'X-Mobsec-Egress: blocked', data)
        [entry] = self.entries()
        self.assertEqual((entry['method'], entry['host'], entry['port'],
                          entry['decision']), ('GET', 'example.com', 80, 'blocked'))
        self.assertNotIn('secret', self.log.read_text())  # no paths logged

    def test_blocked_connect_is_answered_by_sinkhole(self):
        async def scenario():
            server, port = await self.start([])
            async with server:
                r, w = await asyncio.open_connection('127.0.0.1', port)
                w.write(b'CONNECT example.com:443 HTTP/1.1\r\n'
                        b'Host: example.com:443\r\n\r\n')
                head = await r.readuntil(b'\r\n\r\n')
                # A client that verifies certificates must refuse the sinkhole.
                strict = ssl.create_default_context()
                with self.assertRaises(ssl.SSLCertVerificationError):
                    await w.start_tls(strict, server_hostname='example.com')
                w.close()
                # mitmproxy (--ssl-insecure) accepts it and gets a 403.
                r, w = await asyncio.open_connection('127.0.0.1', port)
                w.write(b'CONNECT example.com:443 HTTP/1.1\r\n\r\n')
                await r.readuntil(b'\r\n\r\n')
                loose = ssl.create_default_context()
                loose.check_hostname = False
                loose.verify_mode = ssl.CERT_NONE
                await w.start_tls(loose, server_hostname='example.com')
                w.write(b'GET / HTTP/1.1\r\nHost: example.com\r\n\r\n')
                data = await r.read()
                w.close()
                return head, data
        head, data = asyncio.run(scenario())
        self.assertIn(b' 200 ', head)
        self.assertTrue(data.startswith(b'HTTP/1.1 403'))
        self.assertEqual([e['decision'] for e in self.entries()],
                         ['blocked', 'blocked'])

    def test_allowed_destination_is_forwarded(self):
        seen = []

        async def upstream(reader, writer):
            seen.append(await reader.readuntil(b'\r\n\r\n'))
            writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n'
                         b'Connection: close\r\n\r\nok')
            await writer.drain()
            writer.close()

        async def scenario():
            up = await asyncio.start_server(upstream, '127.0.0.1', 0)
            up_port = up.sockets[0].getsockname()[1]
            server, port = await self.start([f'127.0.0.1:{up_port}'])
            async with up, server:
                r, w = await asyncio.open_connection('127.0.0.1', port)
                w.write(f'GET http://127.0.0.1:{up_port}/x?y=1 HTTP/1.1\r\n'
                        f'Host: 127.0.0.1:{up_port}\r\n\r\n'.encode())
                data = await r.read()
                w.close()
                return data
        data = asyncio.run(scenario())
        self.assertTrue(data.startswith(b'HTTP/1.1 200'))
        self.assertTrue(seen[0].startswith(b'GET /x?y=1 HTTP/1.1\r\n'))
        self.assertEqual(self.entries()[0]['decision'], 'forwarded')


class RelayTests(ChannelTestBase):
    def args(self, mode, listen, target, cert):
        return argparse.Namespace(
            mode=mode, listen=('127.0.0.1', listen),
            target=('127.0.0.1', target), cert=f'{self.d}/{cert}.crt',
            key=f'{self.d}/{cert}.key', ca=f'{self.d}/ca.crt',
            server_name='adb-relay.mobsec-lab')

    def test_end_to_end_and_client_certificate_required(self):
        async def echo(reader, writer):
            while data := await reader.read(1024):
                writer.write(data.upper())
                await writer.drain()
            writer.close()

        async def scenario():
            target = await asyncio.start_server(echo, '127.0.0.1', 0)
            t_port = target.sockets[0].getsockname()[1]
            s_port, c_port = free_port(), free_port()
            tasks = [
                asyncio.create_task(relay.serve(
                    self.args('server', s_port, t_port, 'server'))),
                asyncio.create_task(relay.serve(
                    self.args('client', c_port, s_port, 'client')))]
            await asyncio.sleep(0.3)
            try:
                # Through both relays: plain in, TLS 1.3 between, plain out.
                r, w = await asyncio.open_connection('127.0.0.1', c_port)
                w.write(b'host:version')
                await w.drain()
                through = await asyncio.wait_for(r.read(64), 5)
                w.close()
                # Straight to the server relay without a client certificate.
                ctx = ssl.create_default_context(cafile=f'{self.d}/ca.crt')
                r, w = await asyncio.open_connection(
                    '127.0.0.1', s_port, ssl=ctx,
                    server_hostname='adb-relay.mobsec-lab')
                version = w.get_extra_info('ssl_object').version()
                w.write(b'host:version')
                try:
                    leaked = await asyncio.wait_for(r.read(64), 5)
                except (ssl.SSLError, ConnectionError):
                    leaked = b''
                w.close()
                return through, version, leaked
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                target.close()
        through, version, leaked = asyncio.run(scenario())
        self.assertEqual(through, b'HOST:VERSION')
        self.assertEqual(version, 'TLSv1.3')
        self.assertEqual(leaked, b'')


class FakeSMTP(threading.Thread):
    """Minimal SMTP server that never offers STARTTLS."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.commands = []

    def run(self):
        conn, _ = self.sock.accept()
        with conn, conn.makefile('rwb') as fh:
            fh.write(b'220 fake ESMTP\r\n')
            fh.flush()
            for line in fh:
                cmd = line.strip().decode()
                self.commands.append(cmd.split(' ', 1)[0].upper())
                if cmd.upper().startswith('EHLO'):
                    fh.write(b'250-fake\r\n250 SIZE 1000000\r\n')
                elif cmd.upper() == 'DATA':
                    fh.write(b'354 go ahead\r\n')
                    fh.flush()
                    for body in fh:
                        if body in (b'.\r\n', b'.\n'):
                            break
                    fh.write(b'250 queued\r\n')
                elif cmd.upper() == 'QUIT':
                    fh.write(b'221 bye\r\n')
                    fh.flush()
                    return
                else:
                    fh.write(b'250 ok\r\n')
                fh.flush()


class StartTlsTests(unittest.TestCase):
    def send(self, tls):
        server = FakeSMTP()
        server.start()
        cfg = {'host': '127.0.0.1', 'port': server.port, 'tls': tls,
               'sender': 'ci@lab.local', 'to': 'team@lab.local'}
        try:
            report.send_mail(cfg, 'subject', '<p>x</p>', [])
        finally:
            server.join(5)
            server.sock.close()
        return server.commands

    def test_server_without_starttls_is_refused(self):
        with self.assertRaises(smtplib.SMTPNotSupportedError):
            self.send('starttls')

    def test_plain_mode_sends_without_tls(self):
        with mock.patch.object(smtplib.SMTP, 'starttls') as starttls:
            commands = self.send('none')
        starttls.assert_not_called()
        self.assertIn('DATA', commands)


if __name__ == '__main__':
    unittest.main()
