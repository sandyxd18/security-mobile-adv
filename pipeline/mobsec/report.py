"""Output stage: HTML summary, findings CSV and the e-mail to the team."""
import csv
import json
import smtplib
import ssl
from collections import Counter
from email.message import EmailMessage
from html import escape
from pathlib import Path

CSV_FIELDS = (
    'priority_rank', 'priority_score', 'cvss_score', 'cvss_rating',
    'cvss_vector', 'cvss_source', 'severity', 'title', 'cwe', 'owasp_mobile',
    'masvs', 'source', 'confirmed_dynamic', 'validation_status',
    'retest_status', 'section',
    'rule_id', 'issue_key', 'fingerprint', 'locations', 'evidence',
)
RATING_COLORS = {
    'critical': '#7f1d1d', 'high': '#b91c1c', 'medium': '#b45309',
    'low': '#1d4ed8', 'none': '#4b5563',
}
STATUS_COLORS = {'success': '#15803d', 'failed': '#b91c1c', 'skipped': '#4b5563'}
TOP_N = 10


def write_csv(findings, path):
    with open(path, 'w', newline='', encoding='utf-8') as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS, extrasaction='ignore')
        writer.writeheader()
        for finding in findings:
            row = dict(finding)
            row['locations'] = ' | '.join(finding.get('locations') or [])
            writer.writerow(row)


def summarize(findings, retest_counts=None):
    """Counts for the report; retest_counts comes from retest.counts()."""
    ratings = Counter(f['cvss_rating'] for f in findings)
    sources = Counter(f['source'] for f in findings)
    validation = Counter(
        f.get('validation_status') or 'belum_divalidasi' for f in findings)
    diff = None
    if retest_counts and (
            retest_counts.get('tetap') or retest_counts.get('teratasi')
            or retest_counts.get('tidak_diuji')):
        diff = retest_counts
    return {'ratings': ratings, 'sources': sources, 'diff': diff,
            'validation': validation}


def badge(text, color):
    return (
        f'<span style="background:{color};color:#fff;padding:1px 6px;'
        f'border-radius:3px;font-size:12px">{escape(str(text))}</span>')


def table(headers, rows):
    head = ''.join(
        f'<th style="text-align:left;border-bottom:2px solid #ccc;'
        f'padding:4px 8px">{escape(h)}</th>' for h in headers)
    body = ''.join(
        '<tr>' + ''.join(
            f'<td style="border-bottom:1px solid #eee;padding:4px 8px;'
            f'vertical-align:top">{cell}</td>' for cell in row) + '</tr>'
        for row in rows)
    return (
        '<table style="border-collapse:collapse;font-size:13px;width:100%">'
        f'<tr>{head}</tr>{body}</table>')


def stage_rows(stages):
    for st in stages:
        color = STATUS_COLORS.get(st['status'], '#4b5563')
        yield (
            escape(st['stage']), badge(st['status'], color),
            f'{st.get("duration_s") or 0:.0f} s',
            escape((st.get('message') or '')[:200]))


def finding_rows(findings):
    for f in findings:
        yield (
            str(f.get('priority_rank', '')),
            badge(f'{f["cvss_score"]:.1f} {f["cvss_rating"]}',
                  RATING_COLORS[f['cvss_rating']]),
            escape(f['title'][:160]),
            escape(f['cwe'] or '-'),
            escape(f['source']),
            escape(f.get('validation_status', '')),
        )


def render_html(run, findings, stages, summary, links):
    ratings = summary['ratings']
    counts = ' &nbsp; '.join(
        badge(f'{ratings.get(r, 0)} {r}', RATING_COLORS[r])
        for r in ('critical', 'high', 'medium', 'low'))
    sources = ', '.join(
        f'{escape(k)}: {v}' for k, v in sorted(summary['sources'].items()))
    diff = summary['diff']
    diff_text = (
        f'Retest vs previous run: {diff["baru"]} new, {diff["tetap"]} still '
        f'present, {diff["teratasi"]} resolved, {diff["tidak_diuji"]} not '
        'tested' if diff else 'first recorded run for this app')
    link_html = ' | '.join(
        f'<a href="{escape(url)}">{escape(name)}</a>' for name, url in links)
    validation = summary.get('validation') or {}
    validation_text = ', '.join(
        f'{escape(status)}: {count}'
        for status, count in sorted(validation.items())) or 'not run'
    return f"""<!doctype html>
<html><body style="font-family:Arial,Helvetica,sans-serif;color:#111;max-width:960px">
<h2 style="margin-bottom:4px">Mobile security scan: {escape(run['app'])}</h2>
<div style="color:#555">{escape(run['package'])} &middot; build
{escape(str(run.get('build_number', '')))} &middot; commit
{escape(str(run.get('commit_sha', ''))[:10])} &middot;
{escape(run.get('finished_at', ''))} &middot; status
{badge(run['status'], STATUS_COLORS.get(run['status'], '#b45309'))}</div>
<p>{counts}</p>
<p>{len(findings)} findings after deduplication (from {run['raw_findings']} raw
MobSF findings). Source: {sources}. {escape(diff_text)}.
Prioritization model: <b>{escape(run['prioritization_model'])}</b>.
Validation: {escape(validation_text)}.</p>
<h3>Top {TOP_N} by priority</h3>
{table(('Rank', 'CVSS v3.1', 'Finding', 'CWE', 'Source', 'Validation'),
       finding_rows(findings[:TOP_N]))}
<h3>Pipeline stages</h3>
{table(('Stage', 'Status', 'Duration', 'Message'), stage_rows(stages))}
<p style="color:#555;font-size:12px">Full list in findings.csv. {link_html}</p>
</body></html>"""


def send_mail(cfg, subject, html, attachments):
    msg = EmailMessage()
    msg['Subject'] = subject
    msg['From'] = cfg['sender']
    msg['To'] = cfg['to']
    msg.set_content('This report is HTML; open it in an HTML-capable client.')
    msg.add_alternative(html, subtype='html')
    for path in attachments:
        path = Path(path)
        if not path.is_file():
            continue
        maintype, subtype = {
            '.pdf': ('application', 'pdf'),
            '.csv': ('text', 'csv'),
            '.json': ('application', 'json'),
        }.get(path.suffix, ('application', 'octet-stream'))
        msg.add_attachment(
            path.read_bytes(), maintype=maintype, subtype=subtype,
            filename=path.name)
    with smtplib.SMTP(cfg['host'], cfg['port'], timeout=30) as smtp:
        if cfg.get('tls', 'starttls') == 'starttls':
            # No silent fallback: a server without STARTTLS raises
            # SMTPNotSupportedError and the report stage fails visibly.
            smtp.starttls(context=ssl.create_default_context())
        smtp.send_message(msg)


def load_json(path, default=None):
    path = Path(path)
    if not path.is_file():
        return default
    return json.loads(path.read_text(encoding='utf-8'))
