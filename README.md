# Security Mobile Adv

An automated security pipeline for Android apps. Every push to an app's
repository builds the APK, tests it statically and dynamically, tries to prove
the findings on an emulator, and ranks them by risk.

Capstone project of a three-person team, S1 Computer Engineering, Telkom
University: *SAST and DAST for Automated Android Vulnerability Validation and
Risk Prioritisation*.

```
Git push -> Jenkins -> Build APK -> SAST -> DAST -> Normalize
         -> Validate on the emulator -> Rank by risk
         -> Dashboard, PDF, CSV, e-mail, SQLite
```

## Start here

| You want to | Read |
|---|---|
| join the work (Indonesian) | [docs/PANDUAN-TIM.md](docs/PANDUAN-TIM.md) |
| understand or run the pipeline and the lab | [pipeline/README.md](pipeline/README.md) |
| work on labels or the risk model | [pipeline/labels/README.md](pipeline/labels/README.md) |
| see the coding and security rules | [AGENTS.md](AGENTS.md) |

## Try it without the lab

Python 3.12 or 3.13 is enough; the pipeline uses the standard library only.
This ranks the stored findings of one app and writes an HTML report:

```bash
cd pipeline
mkdir -p out && cp labels/runs/androgoat.json out/findings.json
python3 -m mobsec --out out validate
python3 -m mobsec --out out prioritize --model mobsec.risk_model:score
python3 -m mobsec --out out report --app androgoat --package owasp.sat.agoat --db out/demo.db
```

Open `pipeline/out/summary.html`. Without an emulator the findings stay
`belum_divalidasi`, and without the analysis engine there is no PDF.

## Repository

| Path | Content |
|---|---|
| `pipeline/` | Jenkins stages, normalization, validation, risk model, reports, lab setup, tests |
| `mobsf/Pipeline/` | dashboard and combined PDF |
| `mobsf/` (the rest) | analysis engine: SAST, DAST, web interface, REST API |
| `docs/` | team guide |

## Status

The pipeline runs end to end in the lab. The risk model does not rank better
than the CVSS order yet. Its final measurement, and the precision of the
validation, wait for the experts' labels. Details are in the
[known limitations](pipeline/README.md#known-limitations).

## License

GPL-3.0-only, see [LICENSE](LICENSE). The analysis engine is a modified copy of
an open-source project; [NOTICE.md](NOTICE.md) names it and its authors.

Scan only apps that you own or are allowed to test.
