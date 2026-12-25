# Changelog

All notable changes to SprayHawk are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/).

## [Unreleased]
### Added
- **Pass-the-Hash** (`-H` / `--hashes`): spray an NTLM hash instead of a
  password over SMB (`--ps`).
- **Lockout-aware auto-pacing** (`--auto-pace`, `--observation-window`):
  derive a safe wait between spray rounds from the lockout policy.
- **Resume / state file** (`--state`): persist attempted combinations and skip
  them when resuming an interrupted spray.
- **Kerberos username enumeration** (`--user-enum`): passwordless, no-lockout
  user discovery that also flags AS-REP-roastable accounts.
- MIT `LICENSE`.
- `pyproject.toml` — SprayHawk is now pip-installable and exposes a `sprayhawk`
  console command.
- `pytest` test suite covering translation, the detection-probability
  heuristic, wordlist loading and result export.
- GitHub Actions CI running the tests on Python 3.10–3.13.
- CodeQL security analysis workflow.
- Dependabot configuration for pip and GitHub Actions updates.
- `CONTRIBUTING.md`, `SECURITY.md` and a bug-report issue template.
- `examples/` with sample lab wordlists.

## [3.2.0]
### Added
- Live ping / latency indicator with a signal icon.
- Detection Probability Index (heuristic, visual/analysis only).
- Glitch banner animation and an HTML cyber report (`--html-report`).
- `-MU` / `--multiuser` multi-user brute-force mode.
- `--check-policy` lockout-policy check.
- `--lang` interface in English, Azerbaijani and Turkish.

### Fixed
- Attempt-count statistics in Hydra mode.

[Unreleased]: https://github.com/SynoiX777/sprayhawk/compare/v3.2.0...HEAD
[3.2.0]: https://github.com/SynoiX777/sprayhawk/releases/tag/v3.2.0
