# Contributing

Team members: follow [docs/PANDUAN-TIM.md](../docs/PANDUAN-TIM.md) (Indonesian).
In short:

1. Create a branch from `master`: `feat/...`, `fix/...` or `docs/...`.
2. Write the test together with the code.
3. Run `python3 -m unittest discover -s tests` in `pipeline/` and `tox -e lint`.
4. Open a pull request against `master` of this repository, not the repository
   it was forked from, and ask one team member for a review.

Follow the security rules in [AGENTS.md](../AGENTS.md). Never commit passwords,
tokens, API keys or personal data.

Contributions are licensed under GPL-3.0-only, like the rest of the code.
