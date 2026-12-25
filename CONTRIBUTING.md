# Contributing to SprayHawk

Thanks for your interest in improving SprayHawk. Contributions of all sizes are
welcome — bug reports, new features, documentation, and translations (SprayHawk
ships with English, Azerbaijani and Turkish interfaces).

## Legal / ethical note

SprayHawk is a tool for **authorized** penetration testing, CTFs and lab
environments only. By contributing you agree that your contribution is intended
to support defensive and authorized offensive security work, not unauthorized
access. Please do not open issues asking for help attacking systems you do not
own or have written permission to test.

## Getting started

```bash
git clone https://github.com/SynoiX777/sprayhawk.git
cd sprayhawk
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

Run the tool:

```bash
sprayhawk --help
```

## Running the tests

```bash
pytest -q
```

All tests must pass before a pull request can be merged. CI runs the suite on
Python 3.10–3.13.

## Submitting changes

1. Create a branch off `main` (`git checkout -b feat/my-change`).
2. Make your change and add or update tests where it makes sense.
3. Run `pytest -q` locally and make sure it is green.
4. Open a pull request describing **what** changed and **why**.

## Adding a new interface language

Strings live in the `STRINGS` dictionary in `sprayhawk.py`, keyed by a string id
with `en`/`az`/`tr` entries. To add a language, add your language code to every
entry and to the `--lang` choices in `main()`.

## Reporting security issues

Please do not file public issues for security-sensitive problems. See
[SECURITY.md](SECURITY.md).
