"""Mutual-TLS TCP relay for lab channels without TLS of their own (spec S-13).

adb between the VM and the emulator on the host is plain TCP, and MobSF's
proxy traffic rides on it (adb reverse). The relay wraps it in TLS 1.3 with
certificates from the lab CA on both sides:

  host:  tls_relay.py server --listen 127.0.0.1:5565 --target 127.0.0.1:5555 \
             --cert adb-relay-server.crt --key adb-relay-server.key --ca ca.crt
  VM:    tls_relay.py client --listen 127.0.0.1:15555 --target 10.0.2.2:5565 \
             --server-name adb-relay.mobsec-lab \
             --cert adb-relay-client.crt --key adb-relay-client.key --ca ca.crt

The server only accepts clients that present a lab CA certificate; the
client only connects to a server whose certificate names --server-name.
Standard library only.
"""
import argparse
import asyncio
import contextlib
import logging
import ssl
import sys

log = logging.getLogger('tls_relay')
CHUNK = 65536


def host_port(text):
    host, sep, port = text.rpartition(':')
    if not sep or not port.isdigit():
        raise argparse.ArgumentTypeError(f'expected HOST:PORT, got {text!r}')
    return host.strip('[]'), int(port)


def server_context(cert, key, ca):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    ctx.load_verify_locations(ca)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def client_context(cert, key, ca):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # verifies cert + hostname
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    ctx.load_verify_locations(ca)
    return ctx


async def pipe(reader, writer):
    try:
        while data := await reader.read(CHUNK):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, ssl.SSLError, asyncio.IncompleteReadError):
        pass
    finally:
        with contextlib.suppress(Exception):
            writer.close()


async def bridge(a_reader, a_writer, b_reader, b_writer):
    await asyncio.gather(pipe(a_reader, b_writer), pipe(b_reader, a_writer))


def peer_name(writer):
    cert = writer.get_extra_info('peercert') or {}
    for field in cert.get('subject', ()):
        for key, value in field:
            if key == 'commonName':
                return value
    return '-'


async def serve(args):
    target_host, target_port = args.target
    if args.mode == 'server':
        tls = server_context(args.cert, args.key, args.ca)

        async def handle(reader, writer):
            log.info('client %s (%s) connected',
                     writer.get_extra_info('peername'), peer_name(writer))
            try:
                up_r, up_w = await asyncio.open_connection(target_host, target_port)
            except OSError as exc:
                log.warning('target %s:%s unreachable: %s',
                            target_host, target_port, exc)
                writer.close()
                return
            await bridge(reader, writer, up_r, up_w)

        listen_tls = tls
    else:
        tls = client_context(args.cert, args.key, args.ca)

        async def handle(reader, writer):
            try:
                up_r, up_w = await asyncio.open_connection(
                    target_host, target_port, ssl=tls,
                    server_hostname=args.server_name,
                    ssl_handshake_timeout=15)
            except (OSError, ssl.SSLError) as exc:
                log.warning('relay %s:%s unreachable: %s',
                            target_host, target_port, exc)
                writer.close()
                return
            await bridge(reader, writer, up_r, up_w)

        listen_tls = None
    host, port = args.listen
    server = await asyncio.start_server(
        handle, host, port, ssl=listen_tls,
        ssl_handshake_timeout=15 if listen_tls else None)
    log.info('%s listening on %s:%s -> %s:%s', args.mode, host, port,
             target_host, target_port)
    async with server:
        await server.serve_forever()


def main(argv=None):
    ap = argparse.ArgumentParser(prog='tls_relay')
    ap.add_argument('mode', choices=['server', 'client'])
    ap.add_argument('--listen', type=host_port, required=True)
    ap.add_argument('--target', type=host_port, required=True)
    ap.add_argument('--cert', required=True)
    ap.add_argument('--key', required=True)
    ap.add_argument('--ca', required=True)
    ap.add_argument('--server-name', default='adb-relay.mobsec-lab')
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
