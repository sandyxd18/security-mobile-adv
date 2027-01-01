"""Unit tests for the risk model (Random Forest Regression, S-07)."""
import csv
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mobsec import evaluation, prioritize, risk_model

HAS_SKLEARN = importlib.util.find_spec('sklearn') is not None
LABELS = Path(__file__).resolve().parent.parent / 'labels'
TRAINING = ('androgoat', 'dvfa', 'dvma')


def finding(fp='f1', **extra):
    return {
        'fingerprint': fp, 'issue_key': f'key-{fp}', 'section': 'code',
        'cwe': 'CWE-89', 'masvs': 'MSTG-PLATFORM-2', 'severity': 'high',
        'cvss_score': 7.7, 'mobsf_cvss': 5.9, 'source': 'sast',
        'cvss_vector': 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
        'confirmed_dynamic': False, 'locations': ['a/B.java'],
        'validation_status': 'perlu_pemeriksaan_lanjutan', **extra}


def model(**extra):
    """One split on the CVSS score: 0.5 at or below 5, 2.5 above."""
    return {
        'name': 'random-forest-test', 'features': ['cvss_score'],
        'trees': [{'feature': [0, -1, -1], 'threshold': [5.0, 0, 0],
                   'left': [1, -1, -1], 'right': [2, -1, -1],
                   'value': [1.5, 0.5, 2.5]}], **extra}


class EncodeTest(unittest.TestCase):
    def encode(self, **extra):
        return risk_model.encode(prioritize.features(finding(**extra)))

    def test_categories_become_flags(self):
        row = self.encode()
        self.assertEqual(row['cwe=CWE-89'], 1)
        self.assertEqual(row['section=code'], 1)

    def test_validation_status_is_ordered(self):
        rejected, review, pending, confirmed = (
            self.encode(validation_status=status)['validation']
            for status in ('tidak_terkonfirmasi', 'perlu_pemeriksaan_lanjutan',
                           'belum_divalidasi', 'terkonfirmasi'))
        self.assertLess(rejected, review)
        self.assertEqual(review, pending)
        self.assertLess(review, confirmed)

    def test_cvss_metrics_keep_their_order(self):
        def metric(value):
            return self.encode(
                cvss_vector=f'CVSS:3.1/AV:{value}/AC:L/PR:N/UI:N/S:U/'
                'C:H/I:H/A:N')['cvss_AV']
        self.assertLess(metric('P'), metric('L'))
        self.assertLess(metric('L'), metric('A'))
        self.assertLess(metric('A'), metric('N'))

    def test_findings_are_scored_when_the_validation_stage_failed(self):
        # Spec S-17: prioritize reads findings.json then, without a status.
        unvalidated = finding()
        del unvalidated['validation_status']
        ordered, _, _ = prioritize.prioritize(
            [unvalidated, finding('f2')], 'mobsec.risk_model:score')
        self.assertEqual(ordered[0]['priority_score'],
                         ordered[1]['priority_score'])

    def test_identity_of_a_finding_is_not_a_feature(self):
        self.assertEqual(self.encode(), self.encode(fp='other'))


class ForestTest(unittest.TestCase):
    def test_score_follows_the_tree(self):
        rows = [prioritize.features(finding(cvss_score=s))
                for s in (5.0, 5.1)]
        self.assertEqual(risk_model.predict(model(), rows), [0.5, 2.5])

    def test_score_is_the_mean_of_the_trees(self):
        forest = model()
        forest['trees'].append({'feature': [-1], 'threshold': [0],
                                'left': [-1], 'right': [-1], 'value': [1.5]})
        rows = [prioritize.features(finding())]
        self.assertEqual(risk_model.predict(forest, rows), [2.0])

    def test_a_broken_model_file_is_refused(self):
        tree = model()['trees'][0]
        for broken in (
                {'trees': []},
                {'trees': [{**tree, 'left': [0, -1, -1]}]},
                {'trees': [{**tree, 'right': [9, -1, -1]}]},
                {'trees': [{**tree, 'feature': [3, -1, -1]}]},
                {'trees': [{**tree, 'value': [1.5]}]}):
            with self.subTest(broken), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / 'm.json'
                path.write_text(json.dumps(model(**broken)))
                with self.assertRaises(ValueError):
                    risk_model.load_model(path)


class ShippedModelTest(unittest.TestCase):
    SPEC = 'mobsec.risk_model:score'

    def test_pipeline_ranks_with_the_shipped_model(self):
        findings = [finding(f'f{i}', cvss_score=s)
                    for i, s in enumerate((3.7, 7.7, 5.1))]
        ordered, _, name = prioritize.prioritize(findings, self.SPEC)
        self.assertEqual(name, risk_model.load_model()['name'])
        scores = [f['priority_score'] for f in ordered]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertTrue(all(0 <= s <= 3 for s in scores))

    def test_the_baseline_can_be_chosen_by_name(self):
        ordered, _, name = prioritize.prioritize(
            [finding('low', cvss_score=4.0), finding('high')], 'cvss-baseline')
        self.assertEqual(name, 'cvss-baseline')
        self.assertEqual([f['priority_score'] for f in ordered], [7.7, 4.0])

    def test_ranked_test_apps_can_be_compared_with_the_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            risk_model.rank_runs(['allsafe', 'ovaa'], tmp)
            runs = {app: evaluation.load_run(LABELS / 'runs' / f'{app}.json')
                    for app in ('allsafe', 'ovaa')}
            ranked = {app: evaluation.load_run(Path(tmp) / f'{app}.json')
                      for app in runs}
        labels = {app: {f['fingerprint']: {'relevance': str(i % 4)}
                        for i, f in enumerate(findings)}
                  for app, findings in runs.items()}
        result = evaluation.ndcg_report(runs, ranked, labels)
        self.assertEqual(set(result['apps']['ovaa']), {'baseline', 'model'})

    def test_equal_scores_are_ordered_by_cvss(self):
        findings = [finding('low', cvss_score=7.6), finding('high'),
                    finding('last', cvss_score=4.0)]
        with mock.patch.object(risk_model, 'load_model', return_value=model()):
            ordered, _, _ = prioritize.prioritize(findings, self.SPEC)
        self.assertEqual([(f['fingerprint'], f['priority_score'])
                          for f in ordered],
                         [('high', 2.5), ('low', 2.5), ('last', 0.5)])

    def scores(self, variants):
        return risk_model.score([prioritize.features(f) for f in variants])

    def recorded_findings(self):
        for app in TRAINING:
            yield from evaluation.load_run(LABELS / 'runs' / f'{app}.json')

    def test_evidence_never_lowers_the_score(self):
        for f in self.recorded_findings():
            scores = self.scores([{**f, 'validation_status': status}
                                  for status in (
                                      'tidak_terkonfirmasi',
                                      'perlu_pemeriksaan_lanjutan',
                                      'terkonfirmasi')])
            self.assertEqual(scores, sorted(scores), f['issue_key'])

    def test_higher_cvss_never_lowers_the_score(self):
        for f in self.recorded_findings():
            scores = self.scores([{**f, 'validation_status': 'terkonfirmasi',
                                   'cvss_score': value}
                                  for value in (2.0, 5.0, 7.0, 9.8)])
            self.assertEqual(scores, sorted(scores), f['issue_key'])

    def test_no_test_app_in_the_training_data(self):
        self.assertEqual(
            risk_model.load_model()['trained_on']['apps'], list(TRAINING))


class DatasetTest(unittest.TestCase):
    def test_every_finding_of_the_fixed_runs_has_a_validation_status(self):
        status = risk_model.load_validation(LABELS / 'validation.csv')
        for app in (*TRAINING, 'allsafe', 'ovaa'):
            for f in evaluation.load_run(LABELS / 'runs' / f'{app}.json'):
                self.assertIn((app, f['fingerprint']), status)

    def test_a_missing_status_stops_the_training(self):
        with self.assertRaisesRegex(ValueError, 'demo.*f1'):
            risk_model.with_validation({'demo': [finding()]}, {})

    def test_unknown_status_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'v.csv'
            with open(path, 'w', newline='') as fh:
                csv.writer(fh).writerows([
                    ('app', 'fingerprint', 'validation_status'),
                    ('demo', 'f1', 'maybe')])
            with self.assertRaisesRegex(ValueError, 'maybe'):
                risk_model.load_validation(path)


@unittest.skipUnless(HAS_SKLEARN, 'scikit-learn is not installed')
class TrainingTest(unittest.TestCase):
    PARAMS = {'max_depth': 3, 'min_samples_leaf': 1, 'max_features': 1.0}

    def data(self):
        """Three apps where relevance follows the CWE, against CVSS."""
        runs, relevance = {}, {}
        for app in ('a', 'b', 'c'):
            runs[app] = [
                finding(f'{app}{i}', cwe='CWE-1' if i % 3 else 'CWE-2',
                        cvss_score=4.0 + i / 10) for i in range(12)]
            relevance[app] = {f['fingerprint']: 0 if i % 3 else 3
                              for i, f in enumerate(runs[app])}
        return runs, relevance

    def test_exported_trees_predict_like_scikit_learn(self):
        runs, relevance = self.data()
        rows, y = risk_model.training_rows(runs, relevance)
        names = risk_model.feature_names(rows)
        forest = risk_model.fit(rows, y, names, self.PARAMS, trees=20)
        exported = risk_model.export(forest, names)
        expected = forest.predict(risk_model.matrix(rows, names))
        for got, want in zip(risk_model.predict(exported, rows), expected):
            self.assertAlmostEqual(got, want, places=4)

    def test_cross_validation_never_trains_on_the_held_out_app(self):
        runs, relevance = self.data()
        seen = []
        original = risk_model.fit

        def spy(rows, *args, **kwargs):
            seen.append({r['fingerprint'][0] for r in rows})
            return original(rows, *args, **kwargs)

        risk_model.fit = spy
        try:
            scores = risk_model.cross_validate(
                runs, relevance, self.PARAMS, trees=5)
        finally:
            risk_model.fit = original
        self.assertEqual(seen, [{'b', 'c'}, {'a', 'c'}, {'a', 'b'}])
        self.assertEqual(set(scores), {'a', 'b', 'c'})

    def test_model_learns_what_cvss_misses(self):
        runs, relevance = self.data()
        scores = risk_model.cross_validate(
            runs, relevance, self.PARAMS, trees=20)
        baseline = risk_model.baseline_scores(runs, relevance)
        for app in runs:
            self.assertGreater(scores[app], baseline[app])

    def test_nested_choice_ignores_the_outer_app(self):
        runs, relevance = self.data()
        chosen = []
        original = risk_model.choose

        def spy(inner_runs, *args, **kwargs):
            chosen.append(sorted(inner_runs))
            return original(inner_runs, *args, **kwargs)

        risk_model.choose = spy
        try:
            risk_model.nested_cross_validate(
                runs, relevance, [self.PARAMS], trees=3)
        finally:
            risk_model.choose = original
        self.assertEqual(chosen, [['b', 'c'], ['a', 'c'], ['a', 'b']])


if __name__ == '__main__':
    unittest.main()
