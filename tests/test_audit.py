# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aaron K. Clark
"""Audit log writer tests."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from kalimcp import audit


@pytest.fixture(autouse=True)
def _reset(monkeypatch):
    audit.reset_for_test()
    monkeypatch.delenv("KALIMCP_LOG_FILE", raising=False)
    monkeypatch.delenv("KALIMCP_NO_LOG", raising=False)
    yield
    audit.reset_for_test()


def _read_lines(path: Path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def test_explicit_path_used(tmp_path):
    target = tmp_path / "audit.log"
    audit.configure(path=target)
    audit.log("test", foo="bar")
    rows = _read_lines(target)
    assert rows[0]["event"] == "test"
    assert rows[0]["foo"] == "bar"


def test_env_path_used(tmp_path, monkeypatch):
    target = tmp_path / "envlog.log"
    monkeypatch.setenv("KALIMCP_LOG_FILE", str(target))
    audit.configure()
    audit.log("test")
    assert target.exists()


def test_disabled_no_op(tmp_path):
    target = tmp_path / "audit.log"
    audit.configure(path=target, disabled=True)
    audit.log("test")
    assert not target.exists()


def test_KALIMCP_NO_LOG_disables(tmp_path, monkeypatch):
    monkeypatch.setenv("KALIMCP_NO_LOG", "1")
    audit.configure(path=tmp_path / "x.log")
    audit.log("test")
    assert not (tmp_path / "x.log").exists()


def test_one_line_per_event(tmp_path):
    target = tmp_path / "audit.log"
    audit.configure(path=target)
    for i in range(20):
        audit.log("burst", n=i)
    rows = _read_lines(target)
    assert len(rows) == 20
    assert [r["n"] for r in rows] == list(range(20))


def test_ts_and_event_cannot_be_overwritten(tmp_path):
    target = tmp_path / "audit.log"
    audit.configure(path=target)
    audit.log("real", ts="fake")
    rows = _read_lines(target)
    assert rows[0]["event"] == "real"
    assert rows[0]["ts"] != "fake"


def test_unwritable_explicit_path_warns_and_disables(monkeypatch, capsys):
    bad = Path("/proc/kalimcp-bad.log")
    resolved = audit.configure(path=bad)
    assert resolved is None
    assert "not writable" in capsys.readouterr().err


def test_silent_swallow_on_write_failure(tmp_path):
    target = tmp_path / "audit.log"
    audit.configure(path=target)
    target.unlink()
    target.mkdir()  # opening for append against a directory will fail
    audit.log("should_not_raise")  # must not raise


def test_time_block_returns_elapsed_ms():
    import time as _time
    with audit.time_block() as elapsed:
        _time.sleep(0.01)
    e = elapsed()
    assert isinstance(e, float)
    assert e >= 10
    assert e < 1000  # sanity bound


# ---------- redact_argv ----------


def test_redact_space_separated_flag_value():
    """The classic `-p value` shape is hashed (and the flag kept)."""
    out = audit.redact_argv(["hydra", "-p", "hunter2", "host"], {"-p"})
    assert out[1] == "-p"
    assert out[2].startswith("hmac:")
    assert "hunter2" not in out


def test_redact_fused_flag_equals_value():
    """`--wordlist=value` (john's shape) redacts the value half only."""
    out = audit.redact_argv(
        ["john", "--wordlist=/loot/creds.txt", "hashes"], {"--wordlist", "-w"}
    )
    assert out[1].startswith("--wordlist=hmac:")
    assert "/loot/creds.txt" not in " ".join(out)


def test_redact_by_value_embedded_in_positional():
    """A password fused into a `user:pass@host` positional is redacted
    even though no flag points at it (fail-closed path)."""
    out = audit.redact_argv(
        ["impacket-secretsdump", "admin:hunter2@dc.corp.local"],
        secret_flags={"-password"},
        secret_values=["hunter2"],
    )
    joined = " ".join(out)
    assert "hunter2" not in joined
    # Surrounding structure is preserved so the log still shows shape.
    assert "admin:" in out[1] and "@dc.corp.local" in out[1]
    assert "hmac:" in out[1]


def test_redact_by_value_skips_too_short_secret():
    """A 1-2 char secret would corrupt every token — left alone here."""
    out = audit.redact_argv(["tool", "ab", "value"], None, secret_values=["ab"])
    assert out == ["tool", "ab", "value"]


def test_redact_noop_without_flags_or_values():
    argv = ["nmap", "-sV", "10.0.0.1"]
    assert audit.redact_argv(argv, None) == argv
    assert audit.redact_argv(argv, None, []) == argv


def test_redact_fused_empty_value_not_hashed():
    """`--password=` (empty value) must NOT become the empty-string digest:
    that fabricates a 'secret' in the forensic log and erases the signal
    that a blank value was passed (#52)."""
    out = audit.redact_argv(["tool", "--password="], {"--password"})
    assert out == ["tool", "--password="]
    assert "hmac:" not in " ".join(out)


def test_redact_space_separated_empty_value_not_hashed():
    """A blank value after a secret flag (`-p ''`) is left intact, not
    turned into the empty-string digest (#52)."""
    out = audit.redact_argv(["tool", "-p", "", "host"], {"-p"})
    assert out == ["tool", "-p", "", "host"]


def test_redact_short_flag_value_still_hashed():
    """A short-but-real secret behind a flag is still redacted — the flag
    path is the documented safety net for 1-2 char secrets the by-value
    path can't touch. Only the *empty* value is exempt (#52)."""
    spaced = audit.redact_argv(["tool", "-p", "ab", "host"], {"-p"})
    assert spaced[2] != "ab"
    assert spaced[2].startswith("hmac:")
    fused = audit.redact_argv(["tool", "--pw=ab"], {"--pw"})
    assert fused[1].startswith("--pw=hmac:")


# ---------- redact_text (#15: the exception/error string sink) ----------


def test_redact_text_replaces_secret_substring():
    out = audit.redact_text("connect failed: user:hunter2@dc", ["hunter2"])
    assert "hunter2" not in out
    assert "hmac:" in out
    assert "user:" in out and "@dc" in out  # surrounding text preserved


def test_redact_text_skips_too_short_and_empty():
    assert audit.redact_text("ab cd", ["ab"]) == "ab cd"  # < min length
    assert audit.redact_text("", ["hunter2"]) == ""
    assert audit.redact_text("nothing secret", None) == "nothing secret"


# ---------- file mode (#10) ----------


def test_log_file_created_0600(tmp_path):
    target = tmp_path / "audit.log"
    audit.configure(path=target)
    audit.log("test")
    assert target.stat().st_mode & 0o777 == 0o600


def test_existing_loose_log_tightened_on_configure(tmp_path):
    target = tmp_path / "audit.log"
    target.write_text("preexisting\n", encoding="utf-8")
    target.chmod(0o644)
    audit.configure(path=target)
    assert target.stat().st_mode & 0o777 == 0o600


def test_writable_probe_does_not_create_loose_file(tmp_path):
    target = tmp_path / "probe.log"
    audit.configure(path=target)  # probes via _writable, creating the file
    assert target.exists()
    assert target.stat().st_mode & 0o777 == 0o600


# ---------- keyed redaction tokens (#101) ----------


def test_token_is_not_the_plain_digest():
    digest = hashlib.sha256(b"hunter2").hexdigest()[:8]
    assert digest not in audit.redaction_token("hunter2")


def test_key_is_owner_only_and_stable_across_restarts(isolated_redaction_key, monkeypatch):
    first = audit.redaction_token("hunter2")
    assert isolated_redaction_key.stat().st_mode & 0o777 == 0o600
    assert [p.name for p in isolated_redaction_key.parent.iterdir()] == ["redaction.key"]
    monkeypatch.setattr(audit, "_redaction_key", None)  # new process
    assert audit.redaction_token("hunter2") == first


def test_different_installs_produce_different_tokens(isolated_redaction_key, monkeypatch):
    first = audit.redaction_token("hunter2")
    isolated_redaction_key.unlink()
    monkeypatch.setattr(audit, "_redaction_key", None)
    assert audit.redaction_token("hunter2") != first


def test_key_created_by_another_server_wins(isolated_redaction_key, monkeypatch):
    other = b"k" * 32

    def lose_race(_src, dst):
        Path(dst).write_bytes(other)
        raise FileExistsError

    monkeypatch.setattr(audit.os, "link", lose_race)
    assert audit._load_or_create_key(isolated_redaction_key) == other


@pytest.mark.parametrize("content", [b"", b"short"])
def test_unusable_key_still_redacts(isolated_redaction_key, capsys, content):
    isolated_redaction_key.parent.mkdir()
    isolated_redaction_key.write_bytes(content)
    assert audit.redact_text("pw=hunter2", ["hunter2"]).startswith("pw=hmac:")
    assert "can't be verified later" in capsys.readouterr().err
    assert isolated_redaction_key.read_bytes() == content  # never overwritten


def test_lookup_command_prints_matching_token(monkeypatch, capsys):
    monkeypatch.setattr("getpass.getpass", lambda _prompt: "hunter2")
    assert audit.main() == 0
    assert capsys.readouterr().out.strip() == audit.redaction_token("hunter2")
