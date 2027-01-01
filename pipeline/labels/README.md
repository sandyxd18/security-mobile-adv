# Reference labels (S-05 and S-07)

| File | Content |
|---|---|
| `runs/<app>.json` | Findings of one complete run (SAST and DAST) per app, ranked by the CVSS baseline. The fixed data set for S-07. |
| `train.csv` | Labels of the training apps, from documentation and code review. |
| `validation.csv` | Status of the on-device validation per finding of `runs/`, an input of the model. |
| `ghera.csv` | S-05 labels from the Ghera benchmark (no relevance). |
| `context.json` | Evidence shown to the experts (Indonesian). |
| `expert.csv` | Labels of the test apps, from the experts. Not there yet. |

## Split

The split is by app, so nothing about a test app is seen in training. It was
fixed on 2026-12-07 from the finding counts, before any labelling.

| Set | Apps | Findings | Labelled by |
|---|---|---|---|
| Training | AndroGoat, DVFA, DVMA | 68 | documentation, VRT, code review |
| Test | Allsafe, OVAA | 39 | experts |

Both test apps have more than ten findings, so NDCG@10 leaves some out, and
both frameworks are in the training set. The test set has no Flutter app: with
10 findings DVFA is too small, and DVMA would take over half of the labels.

AndroGoat has 21 findings in `runs/` and 22 labels: one finding only exists
with the S-09 patch.

## Scales

`status` (S-05): `terkonfirmasi` when the reported weakness is really in the
app, `tidak_terkonfirmasi` when the detection is wrong.

`relevance` (S-07), fixed before labelling:

| Value | Meaning |
|---|---|
| 3 | Directly exploitable, with impact on user data or accounts |
| 2 | Exploitable under a condition, such as a malicious app on the phone or an attacker on the same network |
| 1 | Minor weakness: hard to use or small impact |
| 0 | Wrong detection or information only |

The sources in `train.csv` are the app's own documentation (README,
SOLUTIONS or docs/vulnerabilities), the Bugcrowd Vulnerability Rating Taxonomy
(VRT, release 2026-07-08) and the app's code. CVSS is not used, because it is
the baseline of S-07. Documentation only proves that a weakness is there; a
finding it does not mention still needs a look at the code.

Rows with `review` = `expert` were not clear. They are added to the experts'
sheet, and the expert label replaces the one in `train.csv`.

## Ghera

[Ghera](https://bitbucket.org/secure-it-i/android-app-vulnerability-benchmarks)
(BSD-3, commit `ea1dbe2`) has a vulnerable and a secure version of each app,
so it gives wrong detections that are certain, which the test apps cannot. On
2026-12-07 the engine scanned all 122 benign and secure APKs (static only):

- 59 benchmarks have both versions.
- In 19, the engine reports the weakness in the vulnerable version only.
- In 7, it reports the same finding in both. Comparing the code showed that the
  finding in the secure version is wrong in 6.
- In the other 33 it reports nothing about the weakness, or the finding was
  not clear enough to label.

`ghera.csv` has the findings of the first two groups: 27 `terkonfirmasi` in
vulnerable versions and 6 `tidak_terkonfirmasi` in secure ones. `app` is
`ghera/<category>/<benchmark>/<version>`. Two findings were left out:

- InsecureSSLSocket, secure version: it only adds the host name check and still
  trusts every certificate, so the finding is right.
- SQLlite-SQLInjection, vulnerable version: the finding points at the table
  creation, not at the injection.

Use the Bitbucket repository: the APKs are missing from the GitHub mirror. The
APKs are prebuilt, and nearly all share the package name
`edu.ksu.cs.benign`, so the pipeline, which builds from Git, cannot run them
yet. They target Android 8.1 and have not been run on the emulator.

## Expert labels

Workbooks need openpyxl (`pip install openpyxl`). One sheet per expert, with
44 findings: 39 of the test apps and 5 for review.

```bash
python3 -m mobsec.labels export --expert A --out sheet-A.xlsx \
  --labelled labels/train.csv --context labels/context.json \
  $(for a in allsafe ovaa androgoat dvfa dvma; do echo --run $a=labels/runs/$a.json; done)
```

When the sheets are back:

```bash
python3 -m mobsec.labels merge --sheet sheet-A.xlsx --sheet sheet-B.xlsx \
  --out labels/expert.csv --discuss discuss.csv
```

This prints Cohen's kappa for the status and quadratic weighted kappa for the
relevance (target 0.6 for both), measured before any discussion. Findings the
experts disagree on go to `discuss.csv`. Fill in the agreed `status` and
`relevance` there and run the same command with `--resolved discuss.csv`.

Before the sheets go out, the model must not be tuned on the test apps, and
the person who trains it should not be one of the experts.

## Risk model

`mobsec/risk_model.py` trains a Random Forest Regression on the relevance
labels with the features of CD-3 table 3.9. Training needs scikit-learn
(1.10.0 was used); scoring does not.

```bash
python3 -m mobsec.risk_model evaluate --seed 2026   # about a minute
python3 -m mobsec.risk_model train                  # writes mobsec/risk_model.json
```

It uses the 67 labelled findings in `runs/` (the 68th label belongs to a
finding that only exists with the S-09 patch). `validation.csv` comes from the
lab runs of 2026-12-28 and 2026-12-30. Nine findings differ from those runs
(not reported, or without the DAST evidence); their status follows from the
evidence recorded in `runs/`.

On 2027-01-01 two faults of the validator were corrected in `validation.csv`,
and the model was trained again with the same settings:

- `tls-validation` in AndroGoat, Allsafe and OVAA went from `terkonfirmasi` to
  `perlu_pemeriksaan_lanjutan`. The engine's TLS tests used to count the traffic of
  Android itself, and the recorded runs do not say which host was contacted.
  The DAST findings on TLS in `runs/` have the same weakness; the labels judge
  them on the code.
- All nine `tidak_terkonfirmasi` rows became `perlu_pemeriksaan_lanjutan`:
  cleartext traffic (5), external storage (3) and a guarded activity of DVMA
  (1). Seeing nothing during DAST was read as "the weakness is absent". The
  labels in `train.csv` are judged separately and were not changed.

`evaluate` leaves one app out at a time and chooses the parameters without that
app, so the scores are not flattered by the choice. NDCG@10 on 2027-01-01,
lowest and highest of four seeds (2026, 1, 2, 3):

| App left out | CVSS order | Model | Random order (mean) |
|---|---|---|---|
| AndroGoat (21) | 0.58 | 0.49 to 0.51 | 0.50 |
| DVFA (10) | 0.95 | 0.54 to 0.63 | 0.60 |
| DVMA (36) | 0.58 | 0.69 to 0.70 | 0.58 |
| Mean | 0.70 | 0.57 to 0.61 | 0.56 |

The model does not beat CVSS, and on average it is hardly better than a random
order. It is better on DVMA only. With three apps, each run learns from two,
and DVFA has only four findings with a relevance above 0. Leaving out the
validation status gives 0.59 to 0.62, so that feature does not help yet.

Two versions were tried. The first had no order constraints and scored 0.59 to
0.64, but it ranked a finding first because the validator could *not* confirm
it. The score may now only rise with the validation status, the severity and
the CVSS values. That rule was kept although the result was lower (0.55 to
0.59; both versions were measured before the corrections of 2027-01-01).
Nothing else was tuned on these numbers.

The result that counts for S-07 is the one on Allsafe and OVAA, with the expert
labels. Once those labels are in and S-07 has been measured, more labelled apps
are the way to improve the model.

## Evaluation

```bash
python3 -m mobsec.risk_model rank --out model
python3 -m mobsec.evaluation ndcg --labels labels/expert.csv \
  --run allsafe=labels/runs/allsafe.json --run ovaa=labels/runs/ovaa.json \
  --model-run allsafe=model/allsafe.json --model-run ovaa=model/ovaa.json
python3 -m mobsec.evaluation precision \
  --labels labels/train.csv --labels labels/expert.csv \
  --run allsafe=validated/allsafe.json ...
```
