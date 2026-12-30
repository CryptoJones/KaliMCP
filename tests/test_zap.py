# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aaron K. Clark
"""Tests for the OWASP ZAP wrapper.

The argv-contract test patches ``run.run`` (no subprocess spawns).
``_parse_report`` is driven directly against a temp report file —
the only on-disk I/O here is the pytest ``tmp_path`` fixture.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from kalimcp.tools import zap


@pytest.fixture(autouse=True)
def reports_dir(tmp_path, monkeypatch):
    root = tmp_path.resolve() / "reports"
    monkeypatch.setattr(zap, "REPORTS_DIR", root)
    return root


def _fake_result(stdout: str = "ok") -> dict:
    return {
        "exit_code": 0,
        "elapsed_s": 0.01,
        "stdout": stdout,
        "stderr": "",
        "truncated": False,
        "timed_out": False,
        "argv": [],
    }


# ---------- argv contract ----------


@pytest.mark.asyncio
async def test_zap_default_argv(reports_dir):
    with patch("kalimcp.tools.zap.run.run", new=AsyncMock(return_value=_fake_result())) as m:
        await zap.baseline_scan(target="https://example.com/")
    argv = m.call_args.args[0]
    out = Path(argv[argv.index("-quickout") + 1])
    assert out.parent == reports_dir
    assert out.name.endswith(".kalimcp_zap_report.json")
    assert argv == [
        "zaproxy",
        "-cmd",
        "-quickurl",
        "https://example.com/",
        "-quickout",
        str(out),
        "-quickprogress",
    ]
    assert reports_dir.stat().st_mode & 0o777 == 0o700


@pytest.mark.asyncio
@pytest.mark.parametrize("absolute", [False, True])
async def test_zap_custom_report_path_in_argv(reports_dir, absolute):
    expected = reports_dir / "acme" / "r.json"
    with patch("kalimcp.tools.zap.run.run", new=AsyncMock(return_value=_fake_result())) as m:
        await zap.baseline_scan(
            target="https://example.com/",
            report_path=str(expected) if absolute else "acme/r.json",
        )
    argv = m.call_args.args[0]
    assert "-quickurl" in argv and argv[argv.index("-quickurl") + 1] == "https://example.com/"
    out = Path(argv[argv.index("-quickout") + 1])
    assert out.parent == expected.parent
    assert out.name.endswith(".r.json")
    assert expected.parent.is_dir()


@pytest.mark.asyncio
async def test_zap_timeout_passed_through():
    with patch("kalimcp.tools.zap.run.run", new=AsyncMock(return_value=_fake_result())) as m:
        await zap.baseline_scan(target="https://example.com/", timeout_seconds=42)
    assert m.call_args.kwargs.get("timeout") == 42


@pytest.mark.asyncio
async def test_zap_dash_target_rejected_without_running():
    with patch("kalimcp.tools.zap.run.run", new=AsyncMock()) as m:
        result = await zap.baseline_scan(target="-config/api.key=x")
    m.assert_not_called()
    assert result["exit_code"] == -1
    assert "target" in result["stderr"]
    assert result["parsed"]["alerts"] == []


# ---------- report_path containment (#92) ----------


async def _assert_report_path_rejected(report_path: str) -> None:
    with (
        patch("kalimcp.tools.zap.run.run", new=AsyncMock()) as m,
        patch("kalimcp.tools.zap._parse_report") as parse,
    ):
        result = await zap.baseline_scan(target="https://example.com/", report_path=report_path)
    m.assert_not_called()  # ZAP would overwrite the file
    parse.assert_not_called()  # ... and we would read it
    assert result["exit_code"] == -1
    assert "report_path" in result["stderr"]
    assert result["parsed"]["alerts"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "report_path",
    [
        "/etc/passwd",
        "../secret.json",
        "sub/../../secret.json",
        "../reports-evil/r.json",  # sibling sharing the root's name prefix
        ".",
        "-r.json",
        "r.json\x00",
    ],
)
async def test_zap_report_path_outside_root_rejected(report_path):
    await _assert_report_path_rejected(report_path)


@pytest.mark.asyncio
async def test_zap_report_path_symlink_escape_rejected(reports_dir, tmp_path):
    secret = tmp_path / "secret.json"
    secret.write_text("{}")
    reports_dir.mkdir()
    (reports_dir / "file.json").symlink_to(secret)
    (reports_dir / "dir").symlink_to(tmp_path)
    await _assert_report_path_rejected("file.json")
    await _assert_report_path_rejected("dir/secret.json")


@pytest.mark.asyncio
async def test_zap_report_written_by_scan_is_parsed(reports_dir):
    async def fake_run(argv, **_):
        with open(argv[argv.index("-quickout") + 1], "w", encoding="utf-8") as fh:
            json.dump(_ZAP_REPORT_SAMPLE, fh)
        return _fake_result()

    with patch("kalimcp.tools.zap.run.run", new=fake_run):
        result = await zap.baseline_scan(target="https://example.com/", report_path="r.json")
    assert result["parsed"]["alert_count"] == 2
    assert result["parsed"]["report_path"] == str(reports_dir / "r.json")


# ---------- a scan only returns its own report (#94) ----------


@pytest.mark.asyncio
async def test_zap_failed_run_does_not_return_previous_report(reports_dir):
    reports_dir.mkdir()
    previous = reports_dir / "kalimcp_zap_report.json"
    previous.write_text(json.dumps(_ZAP_REPORT_SAMPLE))
    failed = {**_fake_result(), "exit_code": 1}
    with patch("kalimcp.tools.zap.run.run", new=AsyncMock(return_value=failed)):
        result = await zap.baseline_scan(target="https://other.example/")
    assert result["parsed"] == {"alerts": [], "alert_count": 0, "report_path": ""}
    assert json.loads(previous.read_text()) == _ZAP_REPORT_SAMPLE  # left intact


@pytest.mark.asyncio
async def test_zap_concurrent_scans_do_not_share_results(reports_dir):
    barrier = asyncio.Barrier(2)

    async def fake_run(argv, **_):
        url = argv[argv.index("-quickurl") + 1]
        report = {"site": [{"@name": url, "alerts": [{"name": url}]}]}
        Path(argv[argv.index("-quickout") + 1]).write_text(json.dumps(report))
        await barrier.wait()  # both reports are on disk before either is parsed
        return _fake_result()

    targets = ["https://a.example/", "https://b.example/"]
    with patch("kalimcp.tools.zap.run.run", new=fake_run):
        results = await asyncio.gather(*(zap.baseline_scan(target=t) for t in targets))
    assert [r["parsed"]["alerts"][0]["name"] for r in results] == targets
    assert [p.name for p in reports_dir.iterdir()] == ["kalimcp_zap_report.json"]


@pytest.mark.asyncio
async def test_zap_partial_report_cleaned_up_when_run_raises(reports_dir):
    async def fake_run(argv, **_):
        Path(argv[argv.index("-quickout") + 1]).write_text("{")
        raise RuntimeError("boom")

    with patch("kalimcp.tools.zap.run.run", new=fake_run):
        result = await zap.baseline_scan(target="https://example.com/")
    assert result["ok"] is False
    assert list(reports_dir.iterdir()) == []


@pytest.mark.asyncio
async def test_zap_directory_report_path_rejected(reports_dir):
    (reports_dir / "acme").mkdir(parents=True)
    await _assert_report_path_rejected("acme")


# ---------- _parse_report ----------

_ZAP_REPORT_SAMPLE = {
    "site": [
        {
            "@name": "https://example.com",
            "alerts": [
                {
                    "name": "Missing Anti-clickjacking Header",
                    "riskdesc": "Medium (Medium)",
                    "confidence": "Medium",
                    "instances": [{"uri": "https://example.com/login"}],
                },
                {
                    "alert": "X-Content-Type-Options Header Missing",
                    "risk": "Low",
                    "confidence": "High",
                    "instances": [],
                },
            ],
        }
    ]
}


def test_parse_report_parses_alerts(tmp_path):
    report = tmp_path / "zap.json"
    report.write_text(json.dumps(_ZAP_REPORT_SAMPLE))
    parsed = zap._parse_report(str(report))
    assert parsed["report_path"] == str(report)
    assert parsed["alert_count"] == 2
    by_name = {a["name"]: a for a in parsed["alerts"]}
    clickjack = by_name["Missing Anti-clickjacking Header"]
    assert clickjack["risk"] == "Medium (Medium)"
    assert clickjack["confidence"] == "Medium"
    assert clickjack["url"] == "https://example.com/login"
    # alert with no instances falls back to the site @name; "alert"/"risk" keys.
    xcto = by_name["X-Content-Type-Options Header Missing"]
    assert xcto["risk"] == "Low"
    assert xcto["url"] == "https://example.com"


def test_parse_report_missing_file_yields_empty_skeleton(tmp_path):
    missing = tmp_path / "nope.json"
    parsed = zap._parse_report(str(missing))
    assert parsed == {"alerts": [], "alert_count": 0, "report_path": str(missing)}


def test_parse_report_unparseable_file_yields_empty_skeleton(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("not actually json")
    parsed = zap._parse_report(str(bad))
    assert parsed == {"alerts": [], "alert_count": 0, "report_path": str(bad)}
