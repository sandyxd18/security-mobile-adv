# Notice

## Analysis engine

The code in `mobsf/`, `docker/` and `scripts/`, and the setup files in the root
directory, come from the **Mobile Security Framework (MobSF)**, version 4.7.1:

- Source: <https://github.com/MobSF/Mobile-Security-Framework-MobSF>
- Author: Ajin Abraham and the MobSF contributors
- License: GNU General Public License v3.0 only, see [LICENSE](LICENSE)

This repository is a **modified version**. The Security Mobile Adv team has
changed it since 2026-11-24; the Git history has every change with its date.
The team added `pipeline/` and `mobsf/Pipeline/` and changed parts of the
engine, for example the TLS tests in `mobsf/DynamicAnalyzer/`.

This project is not affiliated with or endorsed by the MobSF project. Please do
not send questions about this repository to its authors.

The folder `mobsf/`, the `MOBSF_*` variables and the API header keep their
original names, so that fixes from the original project can still be merged.

## Other components

Licenses of bundled tools and data are in [LICENSES/](LICENSES/). The sources of
the reference labels are listed in
[pipeline/labels/README.md](pipeline/labels/README.md).

Keep this file, `LICENSE` and `LICENSES/` when you copy or publish the code. The
GPL requires it.
