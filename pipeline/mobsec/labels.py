"""Expert labelling: blind rating sheets, agreement and merging.

  python3 -m mobsec.labels export --run ovaa=ovaa/prioritized.json ... \
      --context labels/context.json --expert A --out sheet-A.xlsx
  python3 -m mobsec.labels merge --sheet sheet-A.xlsx --sheet sheet-B.xlsx \
      --out labels/expert.csv --discuss discuss.csv [--resolved discuss.csv]

The sheets show what was found and where, never the severity, CVSS score,
rank or validation status, and every expert gets the findings in another
order. Findings the experts disagree on are written to the --discuss file;
they fill in the agreed status and relevance there and pass it back with
--resolved. The workbook text is in Indonesian, for the experts. Reading
and writing workbooks needs openpyxl (pip install openpyxl).
"""
import argparse
import csv
import itertools
import json
import random
import re
import sys

from . import evaluation

UNSURE = 'tidak_yakin'
RATINGS = (evaluation.CONFIRMED, evaluation.REJECTED, UNSURE)
RUNTIME_NOTE = ' Confirmed at runtime:'
REPORT_NOTE = '; see the MobSF report.'
# The engine's TLS results are no evidence for the experts: say what the
# finding claims instead.
TLS_CLAIMS = {
    'has_cleartext': 'The app sends data over HTTP, without encryption.',
    'tls_misconfigured': 'The app makes HTTPS connections without properly '
                         'checking the server certificate.',
    'no_tls_pin_or_transparency': 'The app does not pin the certificate of '
                                  'its server and does not require '
                                  'certificate transparency.',
}
TLS_RESULT = re.compile(r'MobSF TLS/SSL test "(\w+)" was positive\.')
MAX_LOCATIONS = 8
KAPPA_TARGET = 0.6

COLUMNS = ('no', 'app', 'fingerprint', 'title', 'description', 'locations',
           'context', 'status', 'relevance', 'reason')
HEADERS = ('No', 'Aplikasi', 'ID', 'Temuan', 'Penjelasan alat', 'Lokasi',
           'Bukti', 'Status', 'Relevansi (0-3)', 'Alasan singkat')
WIDTHS = (5, 11, 10, 34, 40, 34, 70, 20, 12, 36)
INPUTS = ('status', 'relevance', 'reason')
SHEET = 'Penilaian'
FIRST_ROW = 4

GUIDE = (
    ('Panduan penilaian temuan', None),
    ('Yang diisi', 'Hanya tiga kolom kuning di lembar Penilaian: Status, '
     'Relevansi, dan Alasan singkat. Kolom lain jangan diubah.'),
    ('Cara menilai', 'Nilai setiap baris dari kolom Bukti. Kerjakan sendiri '
     'tanpa membahasnya dengan penilai lain. Kode aplikasi yang diuji '
     'terlampir dan boleh dibuka.'),
    ('Klaim alat', 'Kolom Temuan dan Penjelasan alat berisi klaim alat, '
     'yang bisa saja salah. Tugas Anda menilai apakah klaim itu benar.'),
    ('Pemanasan', 'Kerjakan 10 baris pertama dulu, lalu tanyakan ke peneliti '
     'bila ada definisi yang belum jelas. Setelah itu lanjutkan sampai habis.'),
    ('Status', None),
    ('terkonfirmasi', 'Kelemahan yang disebut memang ada di aplikasi ini.'),
    ('tidak_terkonfirmasi', 'Deteksi salah: kelemahan itu tidak ada, atau '
     'kode yang ditunjuk tidak melakukan hal yang disebut.'),
    ('tidak_yakin', 'Bukti tidak cukup. Baris ini akan dibahas bersama.'),
    ('Relevansi', 'Seberapa mendesak temuan ini diperbaiki bila aplikasinya '
     'dipakai sungguhan.'),
    ('3', 'Bisa dieksploitasi langsung dan berdampak pada data atau akun '
     'pengguna.'),
    ('2', 'Bisa dieksploitasi dengan syarat, misalnya ada aplikasi jahat di '
     'ponsel atau penyerang di jaringan yang sama.'),
    ('1', 'Kelemahan kecil: sulit dimanfaatkan atau dampaknya kecil.'),
    ('0', 'Deteksi salah atau hanya informasi. Status tidak_terkonfirmasi '
     'selalu bernilai 0.'),
    ('Contoh isian', 'Temuan: kata sandi admin tertulis di kode. Status: '
     'terkonfirmasi. Relevansi: 3. Alasan singkat: kata sandi dipakai untuk '
     'masuk ke server dan bisa dibaca siapa pun yang membongkar APK.'),
)


# ---------------------------------------------------------------- sheets
def sheet_description(text):
    """Return the tool's explanation without its own test results."""
    text = text.split(RUNTIME_NOTE)[0].replace(REPORT_NOTE, '.')
    return TLS_RESULT.sub(lambda m: TLS_CLAIMS.get(m[1], ''), text)


def sheet_rows(runs, context=None):
    """Return one blind row per app and finding, for {app: findings}."""
    context = context or {}
    rows = {}
    for app, findings in runs.items():
        for f in findings:
            key = (app, f['fingerprint'])
            if key in rows:
                continue
            locations = list(f.get('locations') or [])
            shown = locations[:MAX_LOCATIONS]
            if len(locations) > len(shown):
                shown.append(f'(+{len(locations) - len(shown)})')
            rows[key] = {
                'app': app, 'fingerprint': f['fingerprint'],
                'title': f['title'],
                'description': sheet_description(f['description']),
                'locations': '\n'.join(shown),
                'context': context.get(key, '')}
    return list(rows.values())


def for_review(runs, path):
    """Drop labelled findings, except those marked 'expert' for review.

    Apps that the label file does not mention keep every finding.
    """
    labels = evaluation.load_label_file(path)
    return {app: [f for f in findings if app not in labels
                  or labels[app].get(f['fingerprint'], {}).get('review')
                  == 'expert']
            for app, findings in runs.items()}


def shuffle(rows, expert):
    """Return the rows in this expert's own, repeatable order."""
    rows = list(rows)
    random.Random(f'mobsec-labels-{expert}').shuffle(rows)
    return rows


def load_context(path):
    """Read {app: {fingerprint: text}} into {(app, fingerprint): text}."""
    with open(path, encoding='utf-8') as fh:
        return {(app, fp): text for app, items in json.load(fh).items()
                for fp, text in items.items()}


def write_workbook(path, rows, expert):
    from openpyxl import Workbook
    from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter
    from openpyxl.worksheet.datavalidation import DataValidation

    font, bold = Font(name='Arial', size=10), Font(name='Arial', size=10,
                                                   bold=True)
    wrap = Alignment(wrap_text=True, vertical='top')
    head = PatternFill('solid', fgColor='D9E2F3')
    yellow = PatternFill('solid', fgColor='FFF9DB')
    line = Side(style='thin', color='BFBFBF')
    border = Border(left=line, right=line, top=line, bottom=line)

    def put(sheet, row, column, value, style=font):
        cell = sheet.cell(row, column, ILLEGAL_CHARACTERS_RE.sub('', value)
                          if isinstance(value, str) else value)
        if isinstance(value, str):
            cell.data_type = 's'  # scan text must never become a formula
        cell.font, cell.alignment = style, wrap
        return cell

    book = Workbook()
    guide = book.active
    guide.title = 'Petunjuk'
    for row, (name, text) in enumerate(GUIDE, 1):
        put(guide, row, 1, name, bold)
        put(guide, row, 2, text or '')
    guide.column_dimensions['A'].width = 24
    guide.column_dimensions['B'].width = 95

    sheet = book.create_sheet(SHEET)
    put(sheet, 1, 1, 'Penilai', bold)
    put(sheet, 1, 2, expert, bold)
    put(sheet, 2, 1, 'Isi kolom kuning saja. Definisi ada di lembar '
        'Petunjuk.').alignment = Alignment(wrap_text=False)
    for column, (title, width) in enumerate(zip(HEADERS, WIDTHS), 1):
        cell = put(sheet, FIRST_ROW - 1, column, title, bold)
        cell.fill, cell.border = head, border
        sheet.column_dimensions[get_column_letter(column)].width = width
    for number, row in enumerate(rows, 1):
        values = {'no': number, **row}
        for column, name in enumerate(COLUMNS, 1):
            cell = put(sheet, FIRST_ROW + number - 1, column,
                       values.get(name))
            cell.border = border
            if name in INPUTS:
                cell.fill = yellow
    last = FIRST_ROW + len(rows) - 1
    for name, options in (('status', RATINGS), ('relevance', '0123')):
        letter = get_column_letter(COLUMNS.index(name) + 1)
        check = DataValidation('list', formula1=f'"{",".join(options)}"',
                               showErrorMessage=True)
        sheet.add_data_validation(check)
        check.add(f'{letter}{FIRST_ROW}:{letter}{last}')
    sheet.freeze_panes = sheet.cell(FIRST_ROW, COLUMNS.index('title') + 2)
    sheet.page_setup.orientation = 'landscape'
    sheet.page_setup.fitToHeight = 0
    sheet.sheet_properties.pageSetUpPr.fitToPage = True
    book.save(path)


def rating_error(rating):
    """Return what is wrong with one filled row, or an empty string."""
    if rating['status'] not in RATINGS:
        return f'status {rating["status"]!r}'
    if rating['relevance'] not in evaluation.RELEVANCE[1:]:
        return f'relevance {rating["relevance"]!r}'
    if rating['status'] == evaluation.REJECTED and rating['relevance'] != '0':
        return f'{evaluation.REJECTED} with relevance above 0'
    return ''


def read_workbook(path):
    """Return (expert, {(app, fingerprint): rating}) of a filled sheet."""
    from openpyxl import load_workbook

    def text(value):
        if isinstance(value, float) and value.is_integer():
            value = int(value)
        return '' if value is None else str(value).strip()

    sheet = load_workbook(path, data_only=True)[SHEET]
    ratings, errors = {}, []
    for number, cells in enumerate(
            sheet.iter_rows(min_row=FIRST_ROW, max_col=len(COLUMNS),
                            values_only=True), FIRST_ROW):
        row = dict(zip(COLUMNS, map(text, cells)))
        if not row['fingerprint']:
            continue
        rating = {name: row[name] for name in INPUTS}
        error = rating_error(rating)
        if error:
            errors.append(f'row {number}: {error}')
        ratings[(row['app'], row['fingerprint'])] = rating
    if errors:
        raise ValueError(f'{path}: ' + '; '.join(errors))
    return text(sheet.cell(1, 2).value), ratings


# ------------------------------------------------------------- agreement
def kappa(a, b):
    """Cohen's kappa of two raters; None when chance agreement is 100%."""
    if not a:
        return None
    n = len(a)
    observed = sum(x == y for x, y in zip(a, b)) / n
    expected = sum(a.count(v) * b.count(v) for v in set(a) | set(b)) / n ** 2
    return (observed - expected) / (1 - expected) if expected < 1 else None


def weighted_kappa(a, b):
    """Cohen's kappa with quadratic weights, for the 0 to 3 scale."""
    if not a:
        return None
    n = len(a)
    observed = sum((x - y) ** 2 for x, y in zip(a, b)) / n
    expected = sum((x - y) ** 2 for x in a for y in b) / n ** 2
    return 1 - observed / expected if expected else None


def agreement(sheets):
    """Kappa of every pair of experts, for {expert: ratings}."""
    report = []
    for one, two in itertools.combinations(sheets, 2):
        keys = sorted(sheets[one])
        status, relevance = (
            [[cast(sheets[e][k][name]) for k in keys] for e in (one, two)]
            for name, cast in (('status', str), ('relevance', int)))
        report.append({'pair': f'{one}-{two}', 'findings': len(keys),
                       'status_kappa': kappa(*status),
                       'relevance_kappa': weighted_kappa(*relevance)})
    return report


def merge(sheets, resolved=None):
    """Return (final labels, rows to discuss) for {expert: ratings}.

    A label is final when every expert gave the same status and relevance,
    or when the discussion settled it (resolved).
    """
    resolved = resolved or {}
    keys = set().union(*sheets.values())
    for expert, ratings in sheets.items():
        if missing := keys - set(ratings):
            raise ValueError(f'{expert} did not rate {sorted(missing)}')
    final, discuss = {}, []
    for key in sorted(keys):
        given = {e: r[key] for e, r in sheets.items()}
        votes = {(r['status'], r['relevance']) for r in given.values()}
        settled = resolved.get(key, {})
        if settled.get('status'):
            votes = {(settled['status'], settled['relevance'])}
        status, relevance = next(iter(votes))
        rating = {'status': status, 'relevance': relevance}
        if len(votes) == 1 and status != UNSURE:
            if error := rating_error(rating):
                raise ValueError(f'{key}: {error}')
            final[key] = rating
            continue
        discuss.append({
            'app': key[0], 'fingerprint': key[1], 'status': '',
            'relevance': '',
            **{e: f'{r["status"]} / {r["relevance"]}: {r["reason"]}'
               for e, r in given.items()}})
    return final, discuss


# ----------------------------------------------------------------- files
def write_csv(path, rows, fields):
    with open(path, 'w', newline='', encoding='utf-8') as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def write_labels(path, final, source):
    write_csv(path, [{'app': app, 'fingerprint': fp, **rating,
                      'source': source}
                     for (app, fp), rating in sorted(final.items())],
              ('app', 'fingerprint', 'status', 'relevance', 'source'))


def read_resolved(path):
    with open(path, newline='', encoding='utf-8') as fh:
        return {(r['app'], r['fingerprint']): r for r in csv.DictReader(fh)}


def export(args):
    context = load_context(args.context) if args.context else None
    runs = evaluation.load_runs(args.run)
    if args.labelled:
        runs = for_review(runs, args.labelled)
    rows = sheet_rows(runs, context)
    write_workbook(args.out, shuffle(rows, args.expert), args.expert)
    print(f'{args.out}: {len(rows)} findings')


def combine(args):
    sheets = {}
    for path in args.sheet:
        expert, ratings = read_workbook(path)
        if expert in sheets:
            raise ValueError(f'two sheets from expert {expert}')
        sheets[expert] = ratings
    final, discuss = merge(
        sheets, read_resolved(args.resolved) if args.resolved else None)
    write_labels(args.out, final, 'expert ' + '+'.join(sheets))
    if discuss:
        write_csv(args.discuss, discuss, tuple(discuss[0]))
    print(json.dumps({'agreement': agreement(sheets),
                      'kappa_target': KAPPA_TARGET, 'final': len(final),
                      'to_discuss': len(discuss)}, indent=1))


def main(argv=None):
    ap = argparse.ArgumentParser(prog='mobsec.labels')
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('export', help='write a blind sheet for one expert')
    p.add_argument('--run', required=True, action='append',
                   metavar='APP=FILE', help='prioritized.json of one app')
    p.add_argument('--labelled', help='label file: only its findings with '
                   'review=expert go on the sheet')
    p.add_argument('--context', help='JSON with evidence text per finding')
    p.add_argument('--expert', required=True, help='code of the expert')
    p.add_argument('--out', required=True)
    p.set_defaults(func=export)
    p = sub.add_parser('merge', help='merge the filled sheets into labels')
    p.add_argument('--sheet', required=True, action='append')
    p.add_argument('--out', required=True)
    p.add_argument('--discuss', default='discuss.csv')
    p.add_argument('--resolved', help='a filled --discuss file')
    p.set_defaults(func=combine)
    args = ap.parse_args(argv)
    args.func(args)
    return 0


if __name__ == '__main__':
    sys.exit(main())
