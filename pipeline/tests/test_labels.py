"""Unit tests for the labelling tools (expert sheets, agreement, merging)."""
import csv
import importlib.util
import tempfile
import unittest
from pathlib import Path

from mobsec import evaluation, labels, normalize

HAS_XLSX = importlib.util.find_spec('openpyxl') is not None


def finding(fp, **extra):
    return {
        'fingerprint': fp, 'issue_key': f'key-{fp}', 'title': f'Title {fp}',
        'description': 'Weak thing. Confirmed at runtime: seen it.',
        'locations': ['a/B.java'], 'evidence': 'some proof', 'cwe': 'CWE-89',
        'severity': 'high', 'cvss_score': 7.7, 'cvss_rating': 'high',
        'cvss_vector': 'CVSS:3.1/AV:L', 'mobsf_cvss': 5.9,
        'validation_status': 'terkonfirmasi', 'confirmed_dynamic': True,
        'priority_rank': 1, 'priority_score': 7.7, 'source': 'sast+dast',
        'section': 'code', **extra}


def rating(status='terkonfirmasi', relevance='1', reason=''):
    return {'status': status, 'relevance': relevance, 'reason': reason}


class SheetRowsTest(unittest.TestCase):
    def test_rows_hide_what_the_system_decided(self):
        rows = labels.sheet_rows({'ovaa': [finding('f1')]})
        self.assertEqual(set(rows[0]), {
            'app', 'fingerprint', 'title', 'description', 'locations',
            'context'})
        text = ' '.join(map(str, rows[0].values()))
        for hidden in ('7.7', 'high', 'CVSS', 'terkonfirmasi', 'Confirmed'):
            self.assertNotIn(hidden, text)

    def test_one_row_per_app_and_finding(self):
        rows = labels.sheet_rows({
            'ovaa': [finding('f1'), finding('f2'), finding('f1')],
            'dvfa': [finding('f1')]})
        self.assertEqual([(r['app'], r['fingerprint']) for r in rows],
                         [('ovaa', 'f1'), ('ovaa', 'f2'), ('dvfa', 'f1')])

    def test_rows_do_not_report_the_result_of_the_tls_tests(self):
        for test in normalize.TLS_RESULTS:
            found, = normalize.tls_findings({'tls_tests': {test: True}})
            rows = labels.sheet_rows({'ovaa': [finding(
                'f1', description=found['description'])]})
            self.assertNotIn('positive', rows[0]['description'])
            self.assertNotIn('MobSF', rows[0]['description'])
            self.assertTrue(rows[0]['description'])

    def test_rows_do_not_point_to_the_report(self):
        rows = labels.sheet_rows({'ovaa': [finding(
            'f1', description='Keys were found. Values are masked here; '
                              'see the MobSF report.')]})
        self.assertEqual(rows[0]['description'],
                         'Keys were found. Values are masked here.')

    def test_context_is_added_to_its_own_app_only(self):
        rows = labels.sheet_rows(
            {'ovaa': [finding('f1')], 'dvfa': [finding('f1')]},
            {('ovaa', 'f1'): 'line 10: exec(sql)'})
        self.assertEqual([r['context'] for r in rows],
                         ['line 10: exec(sql)', ''])

    def test_each_expert_gets_the_same_findings_in_another_order(self):
        rows = labels.sheet_rows(
            {'ovaa': [finding(f'f{i}') for i in range(20)]})
        a, again, b = (labels.shuffle(rows, e) for e in ('A', 'A', 'B'))
        self.assertEqual(a, again)
        self.assertNotEqual(a, rows)
        self.assertNotEqual(a, b)
        self.assertCountEqual([r['fingerprint'] for r in a],
                              [r['fingerprint'] for r in b])


class ReviewTest(unittest.TestCase):
    def test_labelled_apps_keep_only_findings_marked_for_review(self):
        runs = {'ovaa': [finding('f1'), finding('f2')],
                'dvfa': [finding('f1'), finding('f2')]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'train.csv'
            path.write_text('app,fingerprint,status,relevance,review\n'
                            'dvfa,f1,terkonfirmasi,1,\n'
                            'dvfa,f2,,0,expert\n', encoding='utf-8')
            kept = labels.for_review(runs, path)
        self.assertEqual({a: [f['fingerprint'] for f in fs]
                          for a, fs in kept.items()},
                         {'ovaa': ['f1', 'f2'], 'dvfa': ['f2']})


class KappaTest(unittest.TestCase):
    def test_known_value(self):
        # 20 yes/yes, 5 yes/no, 10 no/yes, 15 no/no: kappa is 0.4.
        a = ['y'] * 25 + ['n'] * 25
        b = ['y'] * 20 + ['n'] * 5 + ['y'] * 10 + ['n'] * 15
        self.assertAlmostEqual(labels.kappa(a, b), 0.4)

    def test_limits(self):
        self.assertEqual(labels.kappa(['y', 'n'], ['y', 'n']), 1.0)
        self.assertEqual(labels.kappa(['y', 'n'], ['n', 'y']), -1.0)
        # Everyone always gave one answer: chance agreement is already 100%.
        self.assertIsNone(labels.kappa(['y', 'y'], ['y', 'y']))
        self.assertIsNone(labels.kappa([], []))

    def test_weighted_kappa_forgives_near_misses(self):
        near = labels.weighted_kappa([0, 1, 2, 3], [0, 1, 2, 2])
        far = labels.weighted_kappa([0, 1, 2, 3], [0, 1, 2, 0])
        self.assertEqual(labels.weighted_kappa([0, 3], [0, 3]), 1.0)
        self.assertGreater(near, far)
        # Squared differences: 1/4 per item seen, 32/16 expected by chance.
        self.assertAlmostEqual(near, 0.875)


class MergeTest(unittest.TestCase):
    def test_agreement_becomes_the_label(self):
        key = ('ovaa', 'f1')
        final, discuss = labels.merge({'A': {key: rating()},
                                       'B': {key: rating(reason='x')}})
        self.assertEqual(final[key]['status'], 'terkonfirmasi')
        self.assertEqual(final[key]['relevance'], '1')
        self.assertEqual(discuss, [])

    def test_disagreement_waits_for_discussion(self):
        key = ('ovaa', 'f1')
        final, discuss = labels.merge(
            {'A': {key: rating(relevance='3', reason='why A')},
             'B': {key: rating(relevance='1', reason='why B')}})
        self.assertEqual(final, {})
        self.assertEqual(discuss, [{
            'app': 'ovaa', 'fingerprint': 'f1', 'status': '', 'relevance': '',
            'A': 'terkonfirmasi / 3: why A', 'B': 'terkonfirmasi / 1: why B'}])

    def test_unsure_is_not_agreement(self):
        key = ('ovaa', 'f1')
        unsure = rating(status='tidak_yakin')
        final, discuss = labels.merge({'A': {key: unsure}, 'B': {key: unsure}})
        self.assertEqual(final, {})
        self.assertEqual(len(discuss), 1)

    def test_resolution_settles_a_disagreement(self):
        key = ('ovaa', 'f1')
        final, discuss = labels.merge(
            {'A': {key: rating(relevance='3')}, 'B': {key: rating()}},
            {key: {'status': 'terkonfirmasi', 'relevance': '2'}})
        self.assertEqual(final[key]['relevance'], '2')
        self.assertEqual(discuss, [])

    def test_blank_resolution_leaves_it_open(self):
        key = ('ovaa', 'f1')
        final, discuss = labels.merge(
            {'A': {key: rating(relevance='3')}, 'B': {key: rating()}},
            {key: {'status': '', 'relevance': ''}})
        self.assertEqual(final, {})
        self.assertEqual(len(discuss), 1)

    def test_sheets_must_cover_the_same_findings(self):
        with self.assertRaisesRegex(ValueError, 'f2'):
            labels.merge({'A': {('ovaa', 'f1'): rating()},
                          'B': {('ovaa', 'f1'): rating(),
                                ('ovaa', 'f2'): rating()}})


class RatingErrorsTest(unittest.TestCase):
    def test_complete_rating_is_accepted(self):
        self.assertEqual(labels.rating_error(rating()), '')
        self.assertEqual(labels.rating_error(
            rating('tidak_terkonfirmasi', '0')), '')

    def test_problems(self):
        for bad in (rating(status=''), rating(relevance=''),
                    rating(status='ya'), rating(relevance='4'),
                    rating('tidak_terkonfirmasi', '2')):
            with self.subTest(bad):
                self.assertTrue(labels.rating_error(bad))


class AgreementTest(unittest.TestCase):
    def test_every_pair_is_reported(self):
        keys = [('ovaa', f'f{i}') for i in range(4)]
        base = {k: rating(relevance=str(i)) for i, k in enumerate(keys)}
        flipped = dict(base)
        flipped[keys[0]] = rating('tidak_terkonfirmasi', '0')
        report = labels.agreement({'A': base, 'B': base, 'C': flipped})
        self.assertEqual([r['pair'] for r in report],
                         ['A-B', 'A-C', 'B-C'])
        self.assertEqual(report[0]['relevance_kappa'], 1.0)
        self.assertEqual(report[0]['findings'], 4)


class LabelFileTest(unittest.TestCase):
    def test_written_labels_are_read_by_the_evaluation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'expert.csv'
            labels.write_labels(path, {('ovaa', 'f1'): {
                'status': 'terkonfirmasi', 'relevance': '2'}}, 'expert')
            loaded = evaluation.load_labels(path)
            self.assertEqual(loaded['ovaa']['f1']['relevance'], '2')
            with open(path, newline='', encoding='utf-8') as fh:
                self.assertEqual(next(csv.DictReader(fh))['source'], 'expert')


@unittest.skipUnless(HAS_XLSX, 'openpyxl is not installed')
class WorkbookTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'A.xlsx'
        self.rows = labels.sheet_rows(
            {'ovaa': [finding('f1', title='=cmd()'), finding('f2')]},
            {('ovaa', 'f1'): '+1 line'})
        labels.write_workbook(self.path, self.rows, 'A')

    def fill(self, *values):
        import openpyxl
        book = openpyxl.load_workbook(self.path)
        sheet = book[labels.SHEET]
        for row, (status, relevance) in enumerate(values, labels.FIRST_ROW):
            sheet.cell(row, labels.COLUMNS.index('status') + 1, status)
            sheet.cell(row, labels.COLUMNS.index('relevance') + 1, relevance)
        book.save(self.path)

    def test_filled_workbook_is_read_back(self):
        self.fill(('terkonfirmasi', 3), ('tidak_terkonfirmasi', '0'))
        name, ratings = labels.read_workbook(self.path)
        self.assertEqual(name, 'A')
        self.assertEqual(ratings[('ovaa', 'f1')],
                         rating('terkonfirmasi', '3'))
        self.assertEqual(ratings[('ovaa', 'f2')],
                         rating('tidak_terkonfirmasi', '0'))

    def test_incomplete_workbook_names_the_rows(self):
        self.fill(('terkonfirmasi', 3), ('', ''))
        with self.assertRaisesRegex(ValueError, f'{labels.FIRST_ROW + 1}'):
            labels.read_workbook(self.path)

    def test_scan_text_is_never_a_formula(self):
        import openpyxl
        book = openpyxl.load_workbook(self.path)
        types = {c.data_type for sheet in book for row in sheet.iter_rows()
                 for c in row}
        self.assertNotIn('f', types)


if __name__ == '__main__':
    unittest.main()
