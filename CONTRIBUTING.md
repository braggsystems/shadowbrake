# Contributing to Shadowbrake

Thanks for helping improve Shadowbrake. By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

Shadowbrake supports Python 3.10 and newer.

```bash
git clone https://github.com/braggsystems/shadowbrake.git
cd shadowbrake
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

## Checks

Run these before opening a pull request. CI runs the same commands on Python 3.10 through 3.13.

```bash
ruff check .
ruff format .
mypy
pytest --cov=shadowbrake --cov-report=term-missing
python -m build
```

## Zero runtime dependencies

The `shadowbrake` package uses only the Python standard library. Do not add runtime dependencies to `[project] dependencies`. Development tooling belongs in `[project.optional-dependencies] dev`.

## Pull requests

- Open an issue first for large changes or new public APIs.
- Keep each pull request focused on one change.
- Add or update tests for behavior changes. Coverage must stay at or above 90%.
- Keep the code fully typed under `mypy --strict`.
- Update `README.md` and `CHANGELOG.md` when user-facing behavior changes.
- Use [Conventional Commits](https://www.conventionalcommits.org/) style titles, for example `fix(audit): handle empty logs`.
- Safety-related code should fail closed.

## Reporting bugs and requesting features

Use the issue templates. Report security issues privately as described in [SECURITY.md](SECURITY.md).
