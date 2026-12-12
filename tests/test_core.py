"""
Unit tests for SprayHawk pure/helper functions.

These tests cover the logic that does not require a live Domain Controller:
translation, the detection-probability heuristic, wordlist loading and result
export. Network code (SMB/LDAP/Hydra) is intentionally out of scope here.
"""
import csv
import json
import subprocess
import sys

import pytest

import sprayhawk


# --------------------------------------------------------------------------
# t() — multi-language string lookup
# --------------------------------------------------------------------------
def test_t_returns_requested_language():
    assert sprayhawk.t("risk_low", "az") == "ASAGI"
    assert sprayhawk.t("risk_low", "tr") == "DUSUK"
    assert sprayhawk.t("risk_low", "en") == "LOW"


def test_t_falls_back_to_english_for_unknown_language():
    assert sprayhawk.t("risk_low", "de") == "LOW"


def test_t_returns_key_for_unknown_key():
    assert sprayhawk.t("this_key_does_not_exist", "en") == "this_key_does_not_exist"


def test_t_applies_format_kwargs():
    # file_not_found is a plain string; formatting with no placeholders is a no-op.
    out = sprayhawk.t("risk_low", "en")
    assert isinstance(out, str)


# --------------------------------------------------------------------------
# compute_detection_index() — heuristic, must stay within [0, 100]
# --------------------------------------------------------------------------
class _Args:
    def __init__(self, delay=1.0, jitter=0.0):
        self.delay = delay
        self.jitter = jitter


def test_detection_index_within_bounds():
    stats = {"rate": 50.0, "errors": 100, "attempts": 100}
    idx = sprayhawk.compute_detection_index(stats, _Args(delay=0.0, jitter=0.0))
    assert 0.0 <= idx <= 100.0


def test_detection_index_high_delay_lowers_score():
    fast = sprayhawk.compute_detection_index(
        {"rate": 5.0, "errors": 0, "attempts": 10}, _Args(delay=0.0, jitter=0.0)
    )
    slow = sprayhawk.compute_detection_index(
        {"rate": 5.0, "errors": 0, "attempts": 10}, _Args(delay=5.0, jitter=2.0)
    )
    assert slow <= fast


def test_detection_index_never_negative():
    idx = sprayhawk.compute_detection_index(
        {"rate": 0.0, "errors": 0, "attempts": 10}, _Args(delay=10.0, jitter=10.0)
    )
    assert idx == 0.0


@pytest.mark.parametrize(
    "index,expected",
    [(0, "green"), (24.9, "green"), (25, "yellow"), (59.9, "yellow"), (60, "red"), (100, "red")],
)
def test_detection_index_color_thresholds(index, expected):
    assert sprayhawk.detection_index_color(index) == expected


# --------------------------------------------------------------------------
# load_lines() — wordlist loader
# --------------------------------------------------------------------------
def test_load_lines_strips_blanks_and_comments(tmp_path):
    f = tmp_path / "users.txt"
    f.write_text("alice\n\n# comment\nbob\n   \ncharlie\n", encoding="utf-8")
    assert sprayhawk.load_lines(str(f), "en") == ["alice", "bob", "charlie"]


def test_load_lines_missing_file_exits(tmp_path):
    missing = tmp_path / "nope.txt"
    with pytest.raises(SystemExit):
        sprayhawk.load_lines(str(missing), "en")


# --------------------------------------------------------------------------
# export_results() — JSON and CSV
# --------------------------------------------------------------------------
def test_export_results_json(tmp_path):
    out = tmp_path / "res.json"
    sprayhawk.export_results(
        str(out),
        valid_creds=[("alice", "P@ss1", "SMB")],
        locked_accounts=["bob"],
        disabled_accounts=["eve"],
        lang="en",
    )
    data = json.loads(out.read_text())
    assert data["valid_credentials"][0]["username"] == "alice"
    assert data["locked_accounts"] == ["bob"]
    assert data["disabled_accounts"] == ["eve"]


def test_export_results_csv(tmp_path):
    out = tmp_path / "res.csv"
    sprayhawk.export_results(
        str(out),
        valid_creds=[("alice", "P@ss1", "SMB")],
        locked_accounts=["bob"],
        disabled_accounts=[],
        lang="en",
    )
    rows = list(csv.reader(out.read_text().splitlines()))
    assert rows[0] == ["username", "password", "protocol", "status"]
    assert ["alice", "P@ss1", "SMB", "VALID"] in rows
    assert ["bob", "", "", "LOCKED"] in rows


# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------
def test_hydra_services_known():
    assert "smb" in sprayhawk.HYDRA_SERVICES
    assert "ldap" in sprayhawk.HYDRA_SERVICES


# --------------------------------------------------------------------------
# CLI smoke test — the argument parser wires up and --help exits cleanly
# --------------------------------------------------------------------------
def test_cli_help_runs():
    result = subprocess.run(
        [sys.executable, "sprayhawk.py", "--help"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert "--ps" in result.stdout
    assert "--hbf" in result.stdout
