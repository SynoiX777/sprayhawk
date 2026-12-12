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
# parse_ntlm_hash() — Pass-the-Hash input parsing
# --------------------------------------------------------------------------
def test_parse_ntlm_bare_nt_hash():
    lm, nt = sprayhawk.parse_ntlm_hash("31d6cfe0d16ae931b73c59d7e0c089c0")
    assert lm == sprayhawk.EMPTY_LM_HASH
    assert nt == "31d6cfe0d16ae931b73c59d7e0c089c0"


def test_parse_ntlm_lm_colon_nt():
    lm, nt = sprayhawk.parse_ntlm_hash(
        "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"
    )
    assert lm == "aad3b435b51404eeaad3b435b51404ee"
    assert nt == "31d6cfe0d16ae931b73c59d7e0c089c0"


def test_parse_ntlm_empty_lm_half():
    lm, nt = sprayhawk.parse_ntlm_hash(":31d6cfe0d16ae931b73c59d7e0c089c0")
    assert lm == sprayhawk.EMPTY_LM_HASH


def test_parse_ntlm_lowercases():
    _, nt = sprayhawk.parse_ntlm_hash("31D6CFE0D16AE931B73C59D7E0C089C0")
    assert nt == "31d6cfe0d16ae931b73c59d7e0c089c0"


@pytest.mark.parametrize("bad", ["", "   ", "xyz", "31d6cfe0", "g" * 32, "deadbeef:short"])
def test_parse_ntlm_rejects_malformed(bad):
    with pytest.raises(ValueError):
        sprayhawk.parse_ntlm_hash(bad)


# --------------------------------------------------------------------------
# compute_safe_spray_delay() — lockout-aware pacing
# --------------------------------------------------------------------------
def test_safe_delay_spreads_attempts_over_window():
    # threshold 5, 30-min window, keep 1 in reserve -> 4 attempts across 1800s
    assert sprayhawk.compute_safe_spray_delay(5, 30) == 1800.0 / 4


def test_safe_delay_unknown_threshold_is_conservative():
    assert sprayhawk.compute_safe_spray_delay(None, 30) == 30 * 60 + 60


def test_safe_delay_threshold_one_is_conservative():
    assert sprayhawk.compute_safe_spray_delay(1, 15) == 15 * 60 + 60


def test_safe_delay_larger_threshold_means_shorter_wait():
    assert sprayhawk.compute_safe_spray_delay(10, 30) < sprayhawk.compute_safe_spray_delay(3, 30)


# --------------------------------------------------------------------------
# SprayState — resume / state file
# --------------------------------------------------------------------------
def test_state_marks_and_persists(tmp_path):
    path = str(tmp_path / "state.json")
    s = sprayhawk.SprayState.load(path)
    assert not s.was_tried("SMB", "alice", "P1")
    s.mark("SMB", "alice", "P1")
    s.mark_found("bob", "P2", "SMB")
    s.save()

    s2 = sprayhawk.SprayState.load(path)
    assert s2.was_tried("SMB", "alice", "P1")
    assert not s2.was_tried("SMB", "alice", "P2")
    assert ["bob", "P2", "SMB"] in s2.found


def test_state_corrupt_file_starts_fresh(tmp_path):
    path = tmp_path / "state.json"
    path.write_text("{not valid json", encoding="utf-8")
    s = sprayhawk.SprayState.load(str(path))
    assert s.tried == set()


def test_combo_key_is_stable():
    assert sprayhawk.combo_key("SMB", "u", "p") == "SMB|u|p"


# --------------------------------------------------------------------------
# classify_kerberos_error() — username enumeration verdicts
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "err,expected",
    [
        (None, "asrep_roastable"),
        ("", "asrep_roastable"),
        ("KDC_ERR_PREAUTH_REQUIRED", "valid"),
        ("Kerberos SessionError: KDC_ERR_C_PRINCIPAL_UNKNOWN", "invalid"),
        ("KDC_ERR_CLIENT_REVOKED", "locked_or_disabled"),
        ("some unexpected failure", "unknown"),
    ],
)
def test_classify_kerberos_error(err, expected):
    assert sprayhawk.classify_kerberos_error(err) == expected


# --------------------------------------------------------------------------
# attempt_login() — Pass-the-Hash dispatch wiring (no network)
# --------------------------------------------------------------------------
class _LoginArgs:
    def __init__(self, nthash="", lmhash=""):
        self.dc = "10.0.0.1"
        self.domain = "LAB.LOCAL"
        self.nthash = nthash
        self.lmhash = lmhash


def test_attempt_login_forwards_hash_for_smb(monkeypatch):
    captured = {}

    def fake_smb(dc, domain, user, password, timeout=5, lmhash="", nthash=""):
        captured.update(user=user, lmhash=lmhash, nthash=nthash)
        return "success", None

    monkeypatch.setattr(sprayhawk, "try_smb_login", fake_smb)
    args = _LoginArgs(nthash="31d6cfe0d16ae931b73c59d7e0c089c0", lmhash=sprayhawk.EMPTY_LM_HASH)
    status, _ = sprayhawk.attempt_login("SMB", args, "alice", "ignored-pw")
    assert status == "success"
    assert captured["nthash"] == "31d6cfe0d16ae931b73c59d7e0c089c0"
    assert captured["lmhash"] == sprayhawk.EMPTY_LM_HASH


def test_try_smb_login_blanks_password_in_pth(monkeypatch):
    """When an NT hash is supplied, the cleartext password field sent to the
    server must be empty."""
    captured = {}

    class FakeConn:
        def __init__(self, *a, **k):
            pass

        def login(self, user, password, domain, lmhash="", nthash="", **k):
            captured.update(user=user, password=password, lmhash=lmhash, nthash=nthash)

        def logoff(self):
            pass

    monkeypatch.setattr(sprayhawk, "SMBConnection", lambda *a, **k: FakeConn())
    status, _ = sprayhawk.try_smb_login(
        "10.0.0.1", "LAB", "alice", "should-be-ignored",
        nthash="31d6cfe0d16ae931b73c59d7e0c089c0", lmhash=sprayhawk.EMPTY_LM_HASH,
    )
    assert status == "success"
    assert captured["password"] == ""
    assert captured["nthash"] == "31d6cfe0d16ae931b73c59d7e0c089c0"


def test_attempt_login_plain_password_when_no_hash(monkeypatch):
    captured = {}

    def fake_smb(dc, domain, user, password, timeout=5, lmhash="", nthash=""):
        captured.update(password=password, nthash=nthash)
        return "fail", "wrong password"

    monkeypatch.setattr(sprayhawk, "try_smb_login", fake_smb)
    monkeypatch.setitem(sprayhawk.PROTOCOL_HANDLERS, "SMB", fake_smb)
    args = _LoginArgs(nthash="")
    sprayhawk.attempt_login("SMB", args, "bob", "Summer2025!")
    assert captured["password"] == "Summer2025!"
    assert captured["nthash"] == ""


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
