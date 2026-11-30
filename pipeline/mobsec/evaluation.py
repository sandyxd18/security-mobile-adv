"""Evaluation against expert labels (specs S-05 and S-07).

  python3 -m mobsec.evaluation precision --labels expert.csv --run prioritized.json
  python3 -m mobsec.evaluation ndcg --labels expert.csv --run prioritized.json \
      [--model-run model_prioritized.json] [--k 10]

expert.csv columns: fingerprint, expert_status, relevance
  expert_status  'terkonfirmasi' or 'tidak_terkonfirmasi' (S-05)
  relevance      graded expert risk, an integer agreed before testing,
                 for example 0 (none) to 3 (critical) (S-07)
Rows can be produced from features.csv, which has one row per finding.
"""
import argparse
import csv
import json
import math
import sys

CONFIRMED = {'terkonfirmasi', 'valid'}


def load_labels(path):
    with open(path, newline='', encoding='utf-8') as fh:
        return {row['fingerprint']: row for row in csv.DictReader(fh)}


def load_run(path):
    with open(path, encoding='utf-8') as fh:
        return json.load(fh)['findings']


def precision(findings, labels):
    """TP/(TP+FP) over findings the system marked confirmed."""
    tp = fp = 0
    for f in findings:
        if f.get('validation_status') not in CONFIRMED:
            continue
        label = labels.get(f['fingerprint'])
        if label is None:
            continue
        if label['expert_status'] in CONFIRMED:
            tp += 1
        else:
            fp += 1
    value = tp / (tp + fp) if tp + fp else None
    return {'tp': tp, 'fp': fp, 'precision': value}


def dcg(relevances):
    return sum((2 ** rel - 1) / math.log2(i + 2)
               for i, rel in enumerate(relevances))


def ndcg_at_k(ranked_fingerprints, relevance, k=10):
    """NDCG@k of a ranking against graded relevance {fingerprint: int}."""
    gains = [relevance.get(fp, 0) for fp in ranked_fingerprints[:k]]
    ideal = sorted(relevance.values(), reverse=True)[:k]
    best = dcg(ideal)
    return dcg(gains) / best if best else 0.0


def ranking(findings):
    ordered = sorted(findings, key=lambda f: f.get('priority_rank') or 10**9)
    return [f['fingerprint'] for f in ordered]


def relevance_map(labels):
    return {fp: int(row['relevance']) for fp, row in labels.items()
            if str(row.get('relevance', '')).strip() != ''}


def main(argv=None):
    ap = argparse.ArgumentParser(prog='mobsec.evaluation')
    sub = ap.add_subparsers(dest='cmd', required=True)
    for name in ('precision', 'ndcg'):
        p = sub.add_parser(name)
        p.add_argument('--labels', required=True)
        p.add_argument('--run', required=True, help='baseline prioritized.json')
        if name == 'ndcg':
            p.add_argument('--model-run', help='prioritized.json from the model')
            p.add_argument('--k', type=int, default=10)
    args = ap.parse_args(argv)
    labels = load_labels(args.labels)
    findings = load_run(args.run)
    if args.cmd == 'precision':
        result = precision(findings, labels)
        result['target_met'] = (result['precision'] or 0) >= 0.9
    else:
        rel = relevance_map(labels)
        result = {'baseline': ndcg_at_k(ranking(findings), rel, args.k)}
        if args.model_run:
            result['model'] = ndcg_at_k(
                ranking(load_run(args.model_run)), rel, args.k)
            result['target_met'] = result['model'] > result['baseline']
    print(json.dumps(result, indent=1))
    return 0


if __name__ == '__main__':
    sys.exit(main())
