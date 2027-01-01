"""Minimal MobSF REST API client (standard library only)."""
import json
import mimetypes
import uuid
from pathlib import Path
from urllib import error, parse, request


class MobSFError(RuntimeError):
    """MobSF returned an error or could not be reached."""


class MobSF:
    def __init__(self, base_url, api_key, timeout=1800):
        if not api_key:
            raise MobSFError('MOBSF_API_KEY is empty')
        self.base = base_url.rstrip('/')
        self.key = api_key
        self.timeout = timeout

    def _send(self, path, body, content_type):
        req = request.Request(
            f'{self.base}{path}',
            data=body,
            method='POST',
            headers={
                'Authorization': self.key,
                'Content-Type': content_type,
            },
        )
        try:
            with request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                return resp.read()
        except error.HTTPError as exc:
            detail = exc.read()[:500].decode('utf-8', 'replace')
            raise MobSFError(f'{path}: HTTP {exc.code} {detail}') from exc
        except error.URLError as exc:
            raise MobSFError(f'{path}: {exc.reason}') from exc

    def post(self, path, **fields):
        """POST form fields and return the decoded JSON reply."""
        body = parse.urlencode(fields, doseq=True).encode()
        raw = self._send(path, body, 'application/x-www-form-urlencoded')
        return json.loads(raw)

    def post_raw(self, path, **fields):
        """POST form fields and return the raw reply bytes."""
        body = parse.urlencode(fields, doseq=True).encode()
        return self._send(path, body, 'application/x-www-form-urlencoded')

    def upload(self, file_path):
        """Upload an APK; returns {'hash', 'scan_type', 'file_name'}."""
        path = Path(file_path)
        boundary = uuid.uuid4().hex
        ctype = mimetypes.guess_type(path.name)[0] or 'application/octet-stream'
        head = (
            f'--{boundary}\r\n'
            f'Content-Disposition: form-data; name="file"; '
            f'filename="{path.name}"\r\n'
            f'Content-Type: {ctype}\r\n\r\n').encode()
        tail = f'\r\n--{boundary}--\r\n'.encode()
        body = head + path.read_bytes() + tail
        raw = self._send(
            '/api/v1/upload', body,
            f'multipart/form-data; boundary={boundary}')
        return json.loads(raw)

    # Static analysis
    def scan(self, checksum):
        return self.post('/api/v1/scan', hash=checksum, re_scan=0)

    def report_json(self, checksum):
        return self.post('/api/v1/report_json', hash=checksum)

    def scorecard(self, checksum):
        return self.post('/api/v1/scorecard', hash=checksum)

    def pdf(self, checksum):
        return self.post_raw('/api/v1/download_pdf', hash=checksum)

    def pipeline_pdf(self, report):
        """Render the combined PDF of a run that is not stored yet."""
        return self.post_raw(
            '/api/v1/pipeline/report_pdf', report=json.dumps(report))

    # Dynamic analysis (Android)
    def dynamic_start(self, checksum):
        return self.post('/api/v1/dynamic/start_analysis', hash=checksum)

    def instrument(self, checksum, hooks, frida_code=''):
        return self.post(
            '/api/v1/frida/instrument',
            hash=checksum,
            default_hooks=','.join(hooks),
            auxiliary_hooks='',
            frida_code=frida_code)

    def activity_tester(self, checksum, test):
        return self.post('/api/v1/android/activity', hash=checksum, test=test)

    def tls_tests(self, checksum):
        return self.post('/api/v1/android/tls_tests', hash=checksum)

    def dynamic_stop(self, checksum):
        return self.post('/api/v1/dynamic/stop_analysis', hash=checksum)

    def dynamic_report(self, checksum):
        return self.post('/api/v1/dynamic/report_json', hash=checksum)
