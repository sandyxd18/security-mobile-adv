"""SAST stage: upload the APK to MobSF, scan it and save the reports."""
import hashlib
import json
import logging

from .mobsf import MobSFError

log = logging.getLogger(__name__)


def sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as fh:
        for block in iter(lambda: fh.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def run(client, apk, out):
    """Scan apk; write sast.json, scorecard.json and static_report.pdf."""
    upload = client.upload(apk)
    checksum = upload['hash']
    log.info('uploaded %s as %s, scanning', upload.get('file_name'), checksum)
    client.scan(checksum)
    report = client.report_json(checksum)
    (out / 'sast.json').write_text(json.dumps(report), encoding='utf-8')
    info = {
        'mobsf_hash': checksum,
        'apk_sha256': sha256(apk),
        'package': report.get('package_name', ''),
        'security_score': None,
    }
    try:
        card = client.scorecard(checksum)
        (out / 'scorecard.json').write_text(json.dumps(card), encoding='utf-8')
        info['security_score'] = card.get('security_score')
    except MobSFError as exc:
        log.warning('scorecard unavailable: %s', exc)
    try:
        (out / 'static_report.pdf').write_bytes(client.pdf(checksum))
    except MobSFError as exc:
        log.warning('static PDF unavailable: %s', exc)
    return info
