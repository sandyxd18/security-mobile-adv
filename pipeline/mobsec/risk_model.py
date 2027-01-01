"""Risk model (spec S-07): Random Forest Regression, CD-3 section 1.3.6.

The pipeline uses the trained forest with

  python3 -m mobsec ... prioritize --model mobsec.risk_model:score

and needs only the standard library: the trees are stored as JSON, so no
pickle is loaded. Training needs scikit-learn:

  python3 -m mobsec.risk_model evaluate   # cross-validation against CVSS
  python3 -m mobsec.risk_model train      # writes risk_model.json

Ranking the recorded runs of the test apps for S-07 does not:

  python3 -m mobsec.risk_model rank --out model

The target is the relevance label (0 to 3). Only the training apps are used;
the test apps (allsafe, ovaa) wait for the expert labels.
"""
import argparse
import csv
import itertools
import json
import sys
from pathlib import Path

from . import evaluation, prioritize, validate

MODEL_PATH = Path(__file__).with_name('risk_model.json')
LABELS = Path(__file__).resolve().parent.parent / 'labels'
TRAINING_APPS = ('androgoat', 'dvfa', 'dvma')
TEST_APPS = ('allsafe', 'ovaa')
NAME = 'random-forest-1'
TREES = 300
SEED = 2026
MAX_RELEVANCE = 3
TREE_KEYS = ('feature', 'threshold', 'left', 'right', 'value')

# Input features, CD-3 table 3.9.
CATEGORIES = ('section', 'cwe', 'masvs_group')
NUMBERS = ('severity_rank', 'cvss_score', 'from_sast', 'from_dast',
           'confirmed_dynamic', 'n_locations')
METRICS = {
    'AV': 'PLAN', 'AC': 'HL', 'PR': 'HLN', 'UI': 'RN',
    'C': 'NLH', 'I': 'NLH', 'A': 'NLH',
}
VALIDATION = {
    'tidak_terkonfirmasi': 0, 'perlu_pemeriksaan_lanjutan': 1,
    'belum_divalidasi': 1, 'terkonfirmasi': 2,
}
# The score may only rise with these. Without this rule the few labels taught
# the forest that a finding the validator could not confirm is urgent.
RISING = {'validation', 'severity_rank', 'cvss_score',
          *(f'cvss_{metric}' for metric in METRICS)}

# Parameters tried in cross-validation. Kept small: there are 68 labels.
GRID = [
    {'max_depth': depth, 'min_samples_leaf': leaf, 'max_features': share}
    for depth, leaf, share in itertools.product(
        (3, 5, None), (1, 2, 4), (0.33, 0.66, 1.0))]


def encode(row):
    """Turn one prioritize.features() row into {feature name: number}."""
    values = {name: float(row[name]) for name in NUMBERS}
    for metric, order in METRICS.items():
        values[f'cvss_{metric}'] = order.index(row[f'cvss_{metric}'])
    # Empty when the validation stage failed: prioritize still runs (S-17).
    values['validation'] = VALIDATION[
        row['validation_status'] or validate.PENDING]
    for name in CATEGORIES:
        if row[name]:
            values[f'{name}={row[name]}'] = 1
    return values


# Scoring needs the standard library only.

def check_tree(tree, n_features):
    size = len(tree['feature'])
    if not size or any(len(tree[key]) != size for key in TREE_KEYS):
        raise ValueError('risk model: tree arrays differ in length')
    for node, feature in enumerate(tree['feature']):
        if feature == -1:
            continue
        # A child always comes after its parent, so a walk always ends.
        children = (tree['left'][node], tree['right'][node])
        if not 0 <= feature < n_features or not all(
                node < child < size for child in children):
            raise ValueError(f'risk model: bad node {node}')


def load_model(path=MODEL_PATH):
    with open(path, encoding='utf-8') as fh:
        model = json.load(fh)
    if not model['trees']:
        raise ValueError('risk model: no trees')
    for tree in model['trees']:
        check_tree(tree, len(model['features']))
    return model


def walk(tree, vector):
    node = 0
    while tree['feature'][node] != -1:
        side = ('left' if vector[tree['feature'][node]]
                <= tree['threshold'][node] else 'right')
        node = tree[side][node]
    return tree['value'][node]


def predict(model, rows):
    """Mean prediction of the trees for each feature row."""
    scores = []
    for vector in matrix(rows, model['features']):
        values = [walk(tree, vector) for tree in model['trees']]
        scores.append(round(sum(values) / len(values), 4))
    return scores


def matrix(rows, names):
    encoded = [encode(row) for row in rows]
    return [[values.get(name, 0) for name in names] for values in encoded]


def score(rows):
    """Entry point for prioritize --model."""
    return predict(load_model(), rows)


score.model_name = NAME


# Training data

def load_validation(path):
    """Return {(app, fingerprint): validation_status}."""
    status = {}
    with open(path, newline='', encoding='utf-8') as fh:
        for row in csv.DictReader(fh):
            if row['validation_status'] not in validate.STATUSES:
                raise ValueError(f'{path}: unknown validation_status '
                                 f'{row["validation_status"]!r}')
            status[row['app'], row['fingerprint']] = row['validation_status']
    return status


def with_validation(runs, status):
    """Copy the runs with the status of the on-device validation."""
    missing = [f'{app} {f["fingerprint"]}' for app, findings in runs.items()
               for f in findings if (app, f['fingerprint']) not in status]
    if missing:
        raise ValueError(f'no validation status for {missing}')
    return {app: [{**f, 'validation_status': status[app, f['fingerprint']]}
                  for f in findings] for app, findings in runs.items()}


def load_runs(apps):
    runs = {app: evaluation.load_run(LABELS / 'runs' / f'{app}.json')
            for app in apps}
    return with_validation(runs, load_validation(LABELS / 'validation.csv'))


def load_training(labels=None):
    runs = load_runs(TRAINING_APPS)
    rows = evaluation.load_labels(*(labels or [LABELS / 'train.csv']))
    return runs, {app: evaluation.relevance_map(rows[app]) for app in runs}


def rank_runs(apps, out):
    """Rank recorded runs with the model, for evaluation ndcg --model-run."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    for app, findings in load_runs(apps).items():
        ordered, _, name = prioritize.prioritize(
            findings, 'mobsec.risk_model:score')
        with open(out / f'{app}.json', 'w', encoding='utf-8') as fh:
            json.dump({'model': name, 'findings': ordered}, fh, indent=1)


def training_rows(runs, relevance):
    rows, target = [], []
    for app, findings in runs.items():
        for finding in findings:
            rows.append(prioritize.features(finding))
            target.append(relevance[app][finding['fingerprint']])
    return rows, target


def feature_names(rows):
    return sorted({name for row in rows for name in encode(row)})


# Training and evaluation need scikit-learn.

def fit(rows, target, names, params, trees=TREES, seed=SEED):
    from sklearn.ensemble import RandomForestRegressor
    forest = RandomForestRegressor(
        n_estimators=trees, random_state=seed,
        monotonic_cst=[int(name in RISING) for name in names], **params)
    return forest.fit(matrix(rows, names), target)


def export(forest, names):
    trees = []
    for estimator in forest.estimators_:
        tree = estimator.tree_
        leaf = [child == -1 for child in tree.children_left]
        trees.append({
            'feature': [-1 if end else int(f)
                        for end, f in zip(leaf, tree.feature)],
            'threshold': [0 if end else float(t)
                          for end, t in zip(leaf, tree.threshold)],
            'left': [int(n) for n in tree.children_left],
            'right': [int(n) for n in tree.children_right],
            'value': [round(float(v[0][0]), 6) for v in tree.value],
        })
    return {'features': names, 'trees': trees}


def rank(findings, scores):
    """Fingerprints from most to least urgent, CVSS order on equal scores."""
    pairs = sorted(zip(scores, findings), reverse=True,
                   key=lambda p: (p[0], *prioritize.baseline_key(p[1])))
    return [finding['fingerprint'] for _, finding in pairs]


def baseline_scores(runs, relevance, k=10):
    return {app: evaluation.ndcg_at_k(
        rank(findings, [0] * len(findings)), relevance[app], k)
        for app, findings in runs.items()}


def held_out_score(runs, relevance, app, params, trees, seed, k=10):
    """NDCG@k on one app of a model trained on the others."""
    others = {name: f for name, f in runs.items() if name != app}
    rows, target = training_rows(others, relevance)
    names = feature_names(rows)
    model = export(fit(rows, target, names, params, trees, seed), names)
    scores = predict(model, [prioritize.features(f) for f in runs[app]])
    return evaluation.ndcg_at_k(rank(runs[app], scores), relevance[app], k)


def cross_validate(runs, relevance, params, trees=TREES, seed=SEED):
    """Leave one app out: {app: NDCG@10}."""
    return {app: held_out_score(runs, relevance, app, params, trees, seed)
            for app in runs}


def choose(runs, relevance, grid, trees=TREES, seed=SEED):
    """Parameters with the best mean NDCG@10; the first one wins a tie."""
    return max(grid, key=lambda params: round(evaluation.mean(list(
        cross_validate(runs, relevance, params, trees, seed).values())), 6))


def nested_cross_validate(runs, relevance, grid, trees=TREES, seed=SEED):
    """Leave one app out, choosing the parameters without that app.

    This is the number to report: cross_validate() with the chosen
    parameters has already seen every app and looks too good.
    """
    result = {}
    for app in runs:
        inner = {name: f for name, f in runs.items() if name != app}
        params = choose(inner, relevance, grid, trees, seed)
        result[app] = held_out_score(
            runs, relevance, app, params, trees, seed)
    return result


def without_validation(runs):
    return {app: [{**f, 'validation_status': validate.PENDING}
                  for f in findings]
            for app, findings in runs.items()}


def evaluation_report(runs, relevance, grid, trees=TREES, seed=SEED):
    def summary(scores):
        return {'apps': {app: round(v, 4) for app, v in scores.items()},
                'mean': round(evaluation.mean(list(scores.values())), 4)}

    return {
        'metric': 'NDCG@10, leave one app out', 'seed': seed,
        'baseline_cvss': summary(baseline_scores(runs, relevance)),
        'model': summary(nested_cross_validate(
            runs, relevance, grid, trees, seed)),
        'model_without_validation_status': summary(nested_cross_validate(
            without_validation(runs), relevance, grid, trees, seed)),
    }


def train(runs, relevance, grid, trees=TREES, seed=SEED):
    import sklearn
    params = choose(runs, relevance, grid, trees, seed)
    rows, target = training_rows(runs, relevance)
    names = feature_names(rows)
    forest = fit(rows, target, names, params, trees, seed)
    importance = sorted(zip(forest.feature_importances_, names), reverse=True)
    return {
        'name': NAME,
        'trained_on': {'apps': list(runs), 'findings': len(rows)},
        'params': {**params, 'n_estimators': trees, 'random_state': seed},
        'scikit_learn': sklearn.__version__,
        'importance': {name: round(float(v), 4)
                       for v, name in importance if v >= 0.0001},
        **export(forest, names),
    }


def main(argv=None):
    ap = argparse.ArgumentParser(prog='mobsec.risk_model')
    ap.add_argument('command', choices=('evaluate', 'train', 'rank'))
    ap.add_argument('--labels', action='append',
                    help='label file; repeat to let a later file override')
    ap.add_argument('--seed', type=int, default=SEED)
    ap.add_argument('--out', help='model file (train) or directory (rank)')
    args = ap.parse_args(argv)
    if args.command == 'rank':
        if not args.out:
            ap.error('rank needs --out')
        rank_runs(TEST_APPS, args.out)
        return 0
    runs, relevance = load_training(labels=args.labels)
    if args.command == 'evaluate':
        result = evaluation_report(runs, relevance, GRID, seed=args.seed)
    else:
        model = train(runs, relevance, GRID, seed=args.seed)
        with open(args.out or MODEL_PATH, 'w', encoding='utf-8') as fh:
            json.dump(model, fh, separators=(',', ':'))
            fh.write('\n')
        result = {key: model[key] for key in (
            'name', 'trained_on', 'params', 'scikit_learn', 'importance')}
    print(json.dumps(result, indent=1))
    return 0


if __name__ == '__main__':
    sys.exit(main())
