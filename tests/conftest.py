# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aaron K. Clark
"""Shared fixtures."""

from __future__ import annotations

import pytest

from kalimcp import audit


@pytest.fixture(autouse=True)
def isolated_redaction_key(tmp_path, monkeypatch):
    """Keep tests from creating or reading the operator's real key."""
    path = tmp_path / "redaction-key" / "redaction.key"
    monkeypatch.setattr(audit, "REDACTION_KEY_PATH", path)
    monkeypatch.setattr(audit, "_redaction_key", None)
    return path
