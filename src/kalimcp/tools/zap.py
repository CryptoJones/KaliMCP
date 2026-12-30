# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aaron K. Clark
"""OWASP ZAP wrapper — headless baseline / quick web scan.

ZAP runs headless via the ``zaproxy`` CLI in "quick scan" mode: it
spiders the target, runs the passive + a light active scan, and writes
the alerts to a report file (NOT stdout). The CLI is version-sensitive;
the ``-cmd -quickurl … -quickout … -quickprogress`` form below is the
assumed-stable invocation across recent Kali builds.

Because the alerts land in the report *file*, ``baseline_scan`` reads
and parses that file after the run (best-effort) rather than stdout.
``_parse_report`` flattens ZAP's ``site[].alerts[]`` into a flat
``alerts`` list; agents consume ``parsed``, operators read raw stdout
plus the on-disk report.

The report path is both written by ZAP and read back by us, so a
caller-supplied ``report_path`` is confined to ``REPORTS_DIR`` before
ZAP launches (#92) — otherwise it is an arbitrary file overwrite *and*
read on the KaliMCP host.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from .. import engagement, run
from ._active import active_tool

# The only directory ZAP reports may be written to or read from.
REPORTS_DIR = engagement.ROOT_DIR / "reports"
_DEFAULT_REPORT = "kalimcp_zap_report.json"


def _empty_parsed(report_path: str) -> dict[str, Any]:
    return {"alerts": [], "alert_count": 0, "report_path": report_path}


def _resolve_report_path(report_path: str) -> Path:
    """Resolve ``report_path`` to a canonical path inside ``REPORTS_DIR``.

    Relative paths are taken from ``REPORTS_DIR``; an absolute path is
    accepted only if it already lies within it. Symlinks and ``..`` are
    resolved *before* the containment check, so neither can escape.
    Raises ``ValueError`` when the path falls outside the directory.
    """
    root = REPORTS_DIR.resolve()
    resolved = (root / (report_path or _DEFAULT_REPORT)).resolve()
    if resolved == root or not resolved.is_relative_to(root):
        raise ValueError(f"report_path must name a file inside {root}: {report_path!r}")
    return resolved


def _parse_report(path: str) -> dict[str, Any]:
    """Best-effort parse of a ZAP quick-scan JSON report file.

    ZAP's JSON report nests alerts under ``site[].alerts[]``. We flatten
    them into ``{name, risk, confidence, url}`` records. A missing or
    unparseable file yields the empty skeleton — the file read is wholly
    wrapped in a try/except so a malformed report never raises.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return _empty_parsed(path)

    alerts: list[dict[str, Any]] = []
    sites = data.get("site") if isinstance(data, dict) else None
    if isinstance(sites, list):
        for site in sites:
            if not isinstance(site, dict):
                continue
            for alert in site.get("alerts") or []:
                if not isinstance(alert, dict):
                    continue
                url = ""
                instances = alert.get("instances")
                if isinstance(instances, list) and instances:
                    first = instances[0]
                    if isinstance(first, dict):
                        url = first.get("uri", "") or ""
                if not url:
                    url = site.get("@name", "") or ""
                alerts.append(
                    {
                        "name": alert.get("name", "") or alert.get("alert", ""),
                        "risk": alert.get("riskdesc", "") or alert.get("risk", ""),
                        "confidence": alert.get("confidence", ""),
                        "url": url,
                    }
                )
    return {"alerts": alerts, "alert_count": len(alerts), "report_path": path}


@active_tool(tool_name="zap")
async def baseline_scan(
    *,
    target: str,
    report_path: str = "",
    timeout_seconds: int = 900,
) -> dict[str, Any]:
    """Run an OWASP ZAP headless baseline/quick scan against `target`.

    Args:
      target: URL like ``https://example.com/``.
      report_path: where ZAP writes its JSON report — a filename or
        relative path under ``~/.kalimcp/reports`` (default
        ``kalimcp_zap_report.json``). A path that resolves outside that
        directory is rejected without running ZAP.
      timeout_seconds: hard wallclock cap (default 900 — ZAP is slow).

    Returns the structured ``kalimcp.run.run`` result dict augmented
    with ``parsed``: ``{alerts: [{name, risk, confidence, url}],
    alert_count, report_path}``. Empty skeleton if the report file is
    missing or unparseable; ``report_path`` is ``""`` when this run
    produced no report at all.
    """
    empty = _empty_parsed(report_path)
    bad = run.validate_arg(target, "target", parsed=empty) or run.validate_arg(
        report_path, "report_path", parsed=empty
    )
    if bad is not None:
        return bad

    try:
        report = _resolve_report_path(report_path)
        REPORTS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        report.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if report.is_dir():
            raise ValueError(f"report_path is a directory: {report_path!r}")
    except ValueError as exc:
        return run.error_result(str(exc), parsed=empty)
    except (OSError, RuntimeError) as exc:  # RuntimeError: symlink loop (<3.13)
        return run.error_result(f"report_path not usable: {exc}", parsed=empty)

    # ZAP writes to a per-run file, so a failed run can't be mistaken for an
    # earlier report at the same path and concurrent scans can't read each
    # other's. The name keeps its suffix: ZAP picks the format from it.
    pending = report.with_name(f".{uuid.uuid4().hex}.{report.name}")

    # Version-sensitive CLI: this is the assumed-stable quick-scan form.
    argv = ["zaproxy", "-cmd", "-quickurl", target, "-quickout", str(pending), "-quickprogress"]
    try:
        result = await run.run(argv, timeout=timeout_seconds)
        # Alerts are written to the report FILE, not stdout — parse it after.
        if pending.is_file():
            parsed = _parse_report(str(pending))
            pending.replace(report)
            result["parsed"] = {**parsed, "report_path": str(report)}
        else:
            result["parsed"] = _empty_parsed("")
    finally:
        pending.unlink(missing_ok=True)
    return result
