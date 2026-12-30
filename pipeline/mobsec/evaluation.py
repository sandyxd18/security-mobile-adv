"""Evaluation against reference labels (specs S-05 and S-07).

  python3 -m mobsec.evaluation precision --labels labels.csv \
      --run ovaa=out/ovaa/prioritized.json [--run APP=FILE ...]
  python3 -m mobsec.evaluation ndcg --labels labels.csv \
      --run APP=FILE ... [--model-run APP=FILE ...] [--k 10]

labels.csv has one row per app and finding (see labels/README.md):
  app          app name as in infra/apps.conf
  fingerprint  finding fingerprint; apps share fingerprints, so a label is
               only valid together with its app
  status       'terkonfirmasi', 'tidak_terkonfirmasi' or empty (S-05)
  relevance    0 to 3, or empty (S-07)
"""
import argparse
import csv
import json
import math
import sys

CONFIRMED = 'terkonfirmasi'
REJECTED = 'tidak_terkonfirmasi'
LABEL_STATUSES = ('', CONFIRMED, REJECTED)
RELEVANCE = ('', '0', '1', '2', '3')
PRECISION_TARGET = 0.9


def load_labels(*paths):
    """Return {app: {fingerprint: row}}; later files override earlier ones."""
    labels = {}
    for path in paths:
        for app, rows in load_label_file(path).items():
            merged = labels.setdefault(app, {})
            for fp, row in rows.items():
                kept = {k: v for k, v in row.items() if v}
                merged[fp] = {**row, **merged.get(fp, {}), **kept}
    return labels


def load_label_file(path):
    labels = {}
    with open(path, newline='', encoding='utf-8') as fh:
        reader = csv.DictReader(fh)
        missing = {'app', 'fingerprint', 'status', 'relevance'} - set(
            reader.fieldnames or ())
        if missing:
            raise ValueError(f'{path}: missing columns {sorted(missing)}')
        for row in reader:
            where = f'{path}:{reader.line_num}'
            for column, allowed in (('status', LABEL_STATUSES),
                                    ('relevance', RELEVANCE)):
                row[column] = (row[column] or '').strip()
                if row[column] not in allowed:
                    raise ValueError(
                        f'{where}: {column} {row[column]!r} is not one of '
                        f'{[a for a in allowed if a]}')
            app = labels.setdefault(row['app'], {})
            if row['fingerprint'] in app:
                raise ValueError(f'{where}: second label for {row["app"]} '
                                 f'{row["fingerprint"]}')
            app[row['fingerprint']] = row
    return labels


def load_run(path):
    with open(path, encoding='utf-8') as fh:
        return json.load(fh)['findings']


def load_runs(specs):
    """Read repeated APP=FILE arguments into {app: findings}."""
    runs = {}
    for spec in specs or ():
        app, sep, path = spec.partition('=')
        if not sep:
            raise ValueError(f'expected APP=FILE, got {spec!r}')
        if app in runs:
            raise ValueError(f'two runs given for {app}')
        runs[app] = load_run(path)
    return runs


def ratio(tp, fp):
    return tp / (tp + fp) if tp + fp else None


def precision(findings, labels):
    """TP/(TP+FP) over findings the system marked confirmed."""
    tp = fp = 0
    unlabelled = []
    for f in findings:
        if f.get('validation_status') != CONFIRMED:
            continue
        status = labels.get(f['fingerprint'], {}).get('status')
        if not status:
            unlabelled.append(f['fingerprint'])
        elif status == CONFIRMED:
            tp += 1
        else:
            fp += 1
    return {'tp': tp, 'fp': fp, 'precision': ratio(tp, fp),
            'unlabelled': unlabelled}


def precision_report(runs, labels):
    """Precision per app and pooled over all apps."""
    apps = {app: precision(findings, labels.get(app, {}))
            for app, findings in runs.items()}
    tp = sum(r['tp'] for r in apps.values())
    fp = sum(r['fp'] for r in apps.values())
    value = ratio(tp, fp)
    complete = not any(r['unlabelled'] for r in apps.values())
    return {'apps': apps, 'tp': tp, 'fp': fp, 'precision': value,
            'target_met': complete and (value or 0) >= PRECISION_TARGET}


def dcg(relevances):
    return sum((2 ** rel - 1) / math.log2(i + 2)
               for i, rel in enumerate(relevances))


def ndcg_at_k(ranked_fingerprints, relevance, k=10):
    """NDCG@k of a ranking against graded relevance {fingerprint: int}.

    The ideal order is taken over the ranked findings only, so labels of
    findings that are not in this run do not lower the score.
    """
    missing = [fp for fp in ranked_fingerprints if fp not in relevance]
    if missing:
        raise ValueError(f'findings without a relevance label: {missing}')
    gains = [relevance[fp] for fp in ranked_fingerprints]
    best = dcg(sorted(gains, reverse=True)[:k])
    return dcg(gains[:k]) / best if best else 0.0


def ranking(findings):
    ordered = sorted(findings, key=lambda f: f.get('priority_rank') or 10**9)
    return [f['fingerprint'] for f in ordered]


def relevance_map(labels):
    return {fp: int(row['relevance']) for fp, row in labels.items()
            if row['relevance'] != ''}


def mean(values):
    return sum(values) / len(values)


def ndcg_report(runs, model_runs, labels, k=10):
    """NDCG@k per app and averaged, for the baseline and the model."""
    if model_runs and set(model_runs) != set(runs):
        raise ValueError('--run and --model-run must name the same apps')
    apps = {}
    for app, findings in runs.items():
        rel = relevance_map(labels.get(app, {}))
        base = ranking(findings)
        apps[app] = {'baseline': ndcg_at_k(base, rel, k)}
        if model_runs:
            model = ranking(model_runs[app])
            if sorted(model) != sorted(base):
                raise ValueError(f'{app}: the model run and the baseline run '
                                 'contain different findings')
            apps[app]['model'] = ndcg_at_k(model, rel, k)
    result = {'apps': apps,
              'baseline': mean([r['baseline'] for r in apps.values()])}
    if model_runs:
        result['model'] = mean([r['model'] for r in apps.values()])
        result['target_met'] = result['model'] > result['baseline']
    return result


def main(argv=None):
    ap = argparse.ArgumentParser(prog='mobsec.evaluation')
    sub = ap.add_subparsers(dest='cmd', required=True)
    for name in ('precision', 'ndcg'):
        p = sub.add_parser(name)
        p.add_argument('--labels', required=True, action='append',
                       help='repeat to let a later file override')
        p.add_argument('--run', required=True, action='append',
                       metavar='APP=FILE', help='prioritized.json of one app')
        if name == 'ndcg':
            p.add_argument('--model-run', action='append', metavar='APP=FILE',
                           help='prioritized.json ranked by the model')
            p.add_argument('--k', type=int, default=10)
    args = ap.parse_args(argv)
    labels = load_labels(*args.labels)
    runs = load_runs(args.run)
    if args.cmd == 'precision':
        result = precision_report(runs, labels)
    else:
        result = ndcg_report(runs, load_runs(args.model_run), labels, args.k)
    print(json.dumps(result, indent=1))
    return 0


if __name__ == '__main__':
    sys.exit(main())
