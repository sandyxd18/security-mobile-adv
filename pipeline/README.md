# Pipeline and lab

The flow from the design document (CD-3). "The engine" is the analysis engine
in `mobsf/`; its file, variable and header names keep their original prefix
(see `NOTICE.md`).

```
Git push -> Jenkins -> Build APK -> SAST (engine REST API)
         -> DAST (engine + Frida, Android API 30 emulator)
         -> Normalization, deduplication, CVSS v3.1
         -> [Validation]       (on-device scenarios: M4/M5/M8/M9)
         -> [ML prioritization] (Random Forest, or the CVSS baseline)
         -> Output: web dashboard, combined PDF, HTML summary,
            findings.csv, e-mail (Mailpit), SQLite
```

## Lab topology

| Component | Where | Notes |
|---|---|---|
| VM `mobsec-lab` (Ubuntu 24.04, VirtualBox) | host, CPUs 0-5 | HTTPS: engine :8000, Jenkins :8080, Mailpit :8025; Git in `/srv/git` |
| AVD `mobsf-api30` (google_apis x86_64) | host, CPUs 6-11 | adb 5555 on host loopback, reached only through the adb TLS relay |
| adb TLS relay | host :5565 and VM :15555 | mutual TLS 1.3 (lab CA); the VM uses `127.0.0.1:15555` as emulator serial |
| Engine proxy :1337 | VM, loopback | the device reaches it through `adb reverse`, inside the TLS relay |
| Egress gateway :3128 | VM, loopback | the engine's upstream proxy; deny by default, logs every attempt |

VM ports forwarded to host `127.0.0.1`: ssh 2222, and HTTPS 8000, 8080, 8025.

### Security controls (specs S-12, S-13, S-14)

- **Access (S-12).** The engine and Jenkins require a login; Mailpit's UI and
  API need HTTP basic auth (password generated into
  `/etc/mobsec-lab/mailpit.secret`, mode 0640 root:lab user).
- **Channels (S-13).** A lab CA (`25-tls.sh`, `/etc/mobsec-lab/pki`, root
  only) issues the certificates. nginx terminates TLS for the engine and Jenkins,
  which listen on loopback only; Mailpit serves its UI over TLS and requires
  STARTTLS on SMTP, and the pipeline refuses to send mail without it. adb,
  which has no TLS of its own, runs through `infra/tls_relay.py`. Only SSH
  and TLS listen beyond loopback, and nftables (`45-isolation.sh`) drops the
  backend ports from other interfaces and lets the VM open only the relay
  port on the host (10.0.2.2 is host loopback under VirtualBox NAT).
  Secrets, the engine's data directory, Jenkins home and the pipeline database
  are closed to other users (`UMask=0027`, `o-rwx`).
- **DAST isolation (S-14).** The emulator gets an iptables chain after
  every boot (`connect_emulator.sh`) that rejects every outbound packet
  except loopback and replies, so an app cannot reach the internet
  directly. Proxied traffic goes app -> `adb reverse` -> mitmproxy ->
  `infra/egress_gateway.py`, which answers anything not on
  `/etc/mobsec-lab/egress-allow.txt` (empty = deny all) locally with 403.
  For HTTPS it completes TLS with a self-signed sinkhole certificate, so
  the engine still records the request while nothing leaves the lab.
  Every attempt is logged to `/var/log/mobsec-egress/egress.jsonl`.

Import `/etc/mobsec-lab/pki/ca.crt` into the host browser to open the UIs
without certificate warnings.

Two findings from building the lab:

1. **The emulator cannot run inside the VM.** Nested KVM in VirtualBox
   crashed the guest kernel (`kvm_intel` `vmx_vmexit` NULL dereference) as
   soon as the Android emulator started, so the emulator runs on the host.
2. **VirtualBox and KVM must not share CPU cores.** With both hypervisors on
   the same cores the emulator dies with `KVM: entry failed, hardware error
   0x0`. The VM is pinned to CPUs 0-5 (`start_vm.sh`) and the emulator to
   CPUs 6-11 (`start_emulator.sh`). VirtualBox affinity has to be set at
   start because `VBoxHeadless` is setuid root.

The AVD also needs dm-verity disabled once (`connect_emulator.sh --prepare`),
otherwise the engine cannot remount `/system`, falls back to Frida Gadget mode,
and the TLS/SSL tests are unavailable.

## Layout

```
pipeline/
  Jenkinsfile              Jenkins stages
  mobsec/                  Python package (standard library only)
    mobsf.py               engine REST client
    sast.py, dast.py       SAST and DAST stages
    normalize.py           common finding schema, dedup, SAST-DAST correlation
    cvss.py                CVSS v3.1 calculator + vectors per CWE
    validate.py            validation plug-in loader (--validator hook)
    validator.py           on-device validation scenarios (S-04)
    prioritize.py          CVSS baseline + features.csv (--model hook)
    risk_model.py          Random Forest: training, evaluation, scoring
    risk_model.json        the trained forest (300 trees, no pickle)
    db.py                  SQLite
    report.py              HTML, CSV, e-mail
  scripts/build.sh         APK build (gradle | flutter, Flutter pinned per app)
  tests/                   unit tests
  infra/
    create_vm.sh           VM from the cloud image + cloud-init
    apps.conf              test apps
    tls_relay.py           mutual-TLS relay for adb (S-13)
    egress_gateway.py      deny-by-default upstream proxy for DAST (S-14)
    host/                  setup_emulator.sh, start_emulator.sh, start_adb_relay.sh,
                           start_vm.sh, sync_pipeline.sh
    provision/             10-android-sdk, 20-mobsf, 25-tls, 30-jenkins-git-mail,
                           35-build-tools, 40-apps, 45-isolation
  scenarios/               test scenario tools (S-01..S-17), see below
    jenkins/               casc.yaml, jobs.groovy
```

## Running

On the host:

```bash
pipeline/infra/create_vm.sh            # once
pipeline/infra/host/setup_emulator.sh  # once: portable JDK, SDK and AVD in ~/Android
pipeline/infra/host/start_vm.sh
pipeline/infra/host/start_emulator.sh
```

In the VM, once and in order: `10-android-sdk.sh`, `20-mobsf.sh`,
`25-tls.sh`, `30-jenkins-git-mail.sh`, `35-build-tools.sh`, `40-apps.sh`,
`45-isolation.sh`. Then on the host `start_adb_relay.sh start` (also called
by `start_emulator.sh`; it copies the relay certificate from the VM once),
and in the VM `connect_emulator.sh --prepare` (later boots:
`connect_emulator.sh`, which also re-applies the emulator egress block).

When migrating a VM provisioned before 25-tls.sh existed, stop Jenkins
before running `25-tls.sh` (nginx takes over :8080), and remove the old
proxy forward on the host: `VBoxManage controlvm mobsec-lab natpf1 delete
mobsfproxy`.

After changing pipeline code, publish a snapshot to the VM's Git server
(committed inside the VM only):

```bash
pipeline/infra/host/sync_pipeline.sh "message"
```

A push to an app repository in the VM starts its scan: the `post-receive`
hook calls `notifyCommit`, Jenkins polls and runs `scan-<app>`. The job can
also be started from the Jenkins UI.

## Outputs per build (`out/`, also archived by Jenkins)

| File | Content |
|---|---|
| `sast.json`, `dast.json` | raw engine reports |
| `dast_notes.json` | optional DAST steps that did not complete |
| `findings.json` | normalized findings + raw finding count |
| `validated.json`, `prioritized.json` | validation and prioritization output |
| `features.csv` | per-finding features for model training (`label` left empty) |
| `summary.html`, `findings.csv` | report; e-mailed to Mailpit |
| `security_report.pdf` | combined SAST + DAST + validation PDF; e-mailed |
| `static_report.pdf` | SAST PDF; e-mailed |
| `stages.json`, `run.json` | status and duration per stage, run summary |

The SQLite database is `~/mobsec-pipeline/pipeline.db` in the VM, with tables
`applications`, `test_results`, `vulnerabilities`, `test_history`,
`validation_results` and `risk_scores`.

## Dashboard and combined PDF

The web interface shows the stored runs at `/pipeline/` (Django app `mobsf/Pipeline`),
for every logged-in role:

| Page | Content |
|---|---|
| `/pipeline/` | findings of the latest run, by risk score, with filters |
| `/pipeline/apps/` | latest run of each app |
| `/pipeline/history/<app>/` | all runs of one app |
| `/pipeline/run/<id>/` | findings, stages, validation scenario, evidence |
| `/pipeline/run/<id>/retest/` | new, persisting and resolved findings (S-09) |
| `/pipeline/run/<id>/pdf/` | combined PDF |

- `MOBSF_PIPELINE_DB` (set by `20-mobsf.sh`) names the pipeline database.
  The engine opens it with `mode=ro` and never migrates it: `mobsec/db.py` owns
  the schema, and the Django tests fill the tables through that module so a
  schema change that breaks the dashboard fails there.
- The report stage runs before the run is stored, so it posts the run to
  `POST /api/v1/pipeline/report_pdf` (API key, form field `report` with
  `run`, `findings`, `stages` and `retest` as JSON) and gets the same PDF as
  the download button. When the engine cannot render it, the stage records the
  reason and the e-mail still goes out without that attachment.
- `validation_results.validator` holds `<validator>:<scenario>`. Runs stored
  before 2026-12-30 have no scenario name.

## Normalization and CVSS

- Every finding has an `issue_key`; findings with the same key are merged,
  for example `cleartext-traffic` from the manifest, the network security
  config and the DAST TLS test. When both SAST and DAST report it,
  `source = sast+dast` and `confirmed_dynamic = true`.
- Exported activities are correlated per class (`exported:<class>`) between
  the manifest and the exported activity tester.
- The CVSS v3.1 vector comes from a per-CWE table (`cvss.CWE_VECTORS`), or
  from the engine's severity when the CWE is not in the table; the score is
  computed with the FIRST specification formulas. The engine's own CVSS number is
  kept in `mobsf_cvss`, and `cvss_source` records where the vector came from.
- Secret values are masked before they reach the report or the database.

## Plugging in validation and an ML model

```bash
python3 -m mobsec --out out validate --validator package.module:function
python3 -m mobsec --out out prioritize --model package.module:function
```

- A validator receives the finding list and returns it with
  `validation_status` set to `terkonfirmasi`, `tidak_terkonfirmasi`,
  `perlu_pemeriksaan_lanjutan` (the terms of S-04) or `belum_divalidasi`.
- The built-in validator is `mobsec.validator:run`. It reuses the DAST
  emulator (serial from `MOBSF_ANALYZER_IDENTIFIER`, app from
  `MOBSEC_PACKAGE`) and runs one scenario per finding type:
  exported activity (`am start`) and exported provider (`content query`)
  for M8, `run-as` of the private directory for debuggable apps (M8),
  external-storage listing for M9, captured-traffic and the engine's MITM checks
  for M5, and a differential `WHERE` query against exported providers for
  M4. A finding is `terkonfirmasi` only with evidence, `tidak_terkonfirmasi`
  only when the device itself refused (access denied to an unguarded
  component, app not debuggable), and `perlu_pemeriksaan_lanjutan` when no
  scenario matched, the scenario could not run, or nothing was observed (rule
  B-04). No traffic or no files during DAST only means that the code may not
  have run. Android system connectivity checks are filtered out of the
  cleartext evidence.
- The emulator's adb runs as root, which passes every permission check. The
  activity and provider scenarios therefore run as the `shell` user (uid
  2000). That user holds many `android.*` permissions, so a component guarded
  by one of those is never confirmed this way.
- A model receives the feature rows (columns in `prioritize.FEATURES`) and
  returns one score per row, higher meaning more urgent. The CVSS baseline
  ranking stays available for the NDCG@10 comparison (S-07).
- The Jenkinsfile passes `mobsec.risk_model:score`. Set
  `RISK_MODEL=cvss-baseline` in the global Jenkins environment to rank by
  CVSS instead. The risk score of the forest is 0 to 3 (the relevance scale),
  the CVSS score 0 to 10, so scores of runs with different models cannot be
  compared. Training and results: `labels/README.md`.

## Reference labels

`labels/` holds the training labels, the fixed test runs and the steps for
collecting expert labels (S-05, S-07). See `labels/README.md`.

## Known limitations

- DAST supports Android up to API 30.
- Flutter apps ignore the system proxy, so their HTTP(S) traffic is usually
  not captured by the engine's proxy and TLS results for Flutter apps can be
  false negatives.
- The engine's proxy is set for the whole device, so it also sees Android's own
  traffic. The TLS tests name the contacted hosts and leave out Android and
  Google domains (`SYSTEM_DOMAINS` in the engine's `tests_tls.py`). An app that only
  talks to a Google API is therefore not judged.
- The risk model does not beat the CVSS order in cross-validation yet (mean
  NDCG@10 0.57 to 0.61 against 0.70), so S-07 is not met. See
  `labels/README.md`.
- On-device validation: all 18 confirmed findings that have a reference
  label (AndroGoat and DVMA, `labels/train.csv`, from documentation and
  code review) are correct. The confirmed findings of Allsafe, OVAA and
  DVFA have no label yet, so S-05 is not settled. It also under-confirms: the
  egress block (S-14) keeps an app from reaching its real cleartext host,
  components guarded by a requestable (`normal`) permission refuse the `shell`
  user, and SQL injection is only confirmed when a provider answers a
  path-less query. These become `perlu_pemeriksaan_lanjutan`.
- External storage is confirmed only when the app wrote a file during DAST, so
  the status can differ between builds (DVMA: confirmed in some, in need of
  review in others).

## Scenario checks

`scenarios/run_suite.sh` runs the scenario parts inside the VM, for example
`s12` (access control), `s13` (channel encryption and storage permissions,
`channel_check.py`) and `s14 [SINCE]` (DAST isolation: probes through the
proxies, the emulator's egress chain and the gateway log,
`egress_check.py`). The host side of S-14 is
`scenarios/host_monitor.sh summary`, which lists connections of the
emulator process that leave the host (target: none).

## Unit tests

```bash
cd pipeline && python3 -m unittest discover -s tests
```

The dashboard tests need the engine's environment (from the repository root):

```bash
python3 manage.py test mobsf.Pipeline
```
