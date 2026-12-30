# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aaron K. Clark
"""JSONL audit log for every MCP tool invocation.

Every tool call lands in /var/log/kalimcp.log (default) or whatever
``KALIMCP_LOG_FILE`` points at. If the default path isn't writable
the writer falls back to ``~/.kalimcp/kalimcp.log`` with a one-time
stderr breadcrumb.

The audit log is the operator's primary forensic record — every
``tool_invoke`` event includes the tool name, the full argv that
ran, the target, the exit code, and the elapsed wall-clock time. A
separate ``out_of_scope_warning`` event fires when a target falls
outside the active engagement's declared scope. Tool stdout/stderr
are NOT logged, to keep the file small and avoid accidentally
recording credentials a scan returned. Operators who want full
output should redirect tool stdout themselves.
"""

from __future__ import annotations

import hmac
import json
import os
import secrets
import sys
import time
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DEFAULT_LOG_PATH = Path("/var/log/kalimcp.log")
FALLBACK_LOG_PATH = Path.home() / ".kalimcp" / "kalimcp.log"
REDACTION_KEY_PATH = Path.home() / ".kalimcp" / "redaction.key"

_resolved_path: Path | None = None
_disabled: bool = False
_redaction_key: bytes | None = None

# The audit log holds recon metadata and credential-flag usage — more
# sensitive than the engagement loot store, which is already 0600. Open
# (and create) it owner-only so a default umask of 022 can't leave it
# world-readable.
_LOG_MODE = 0o600


def _open_append(path: Path):
    """Open ``path`` for append, creating it 0600 if absent.

    ``os.open`` applies the mode only on creation, so a pre-existing
    file keeps its own mode (``configure`` tightens those separately).
    Returns a text file object; the caller closes it.
    """
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, _LOG_MODE)
    return os.fdopen(fd, "a", encoding="utf-8")


def _tighten_mode(path: Path) -> None:
    """Best-effort chmod to 0600 for a log file created before this
    discipline (or by another tool with a looser umask)."""
    try:
        if path.exists():
            path.chmod(_LOG_MODE)
    except OSError:
        pass  # not our file to chmod; logging still works


def _writable(path: Path) -> bool:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with _open_append(path):
            pass
        return True
    except (PermissionError, OSError):
        return False


def configure(path: str | os.PathLike | None = None, disabled: bool = False) -> Path | None:
    """Resolve the effective log path, or disable logging."""
    global _resolved_path, _disabled
    _resolved_path = None
    _disabled = False

    if disabled or os.environ.get("KALIMCP_NO_LOG"):
        _disabled = True
        return None

    if path is None:
        env_path = os.environ.get("KALIMCP_LOG_FILE")
        candidate = Path(env_path) if env_path else DEFAULT_LOG_PATH
    else:
        candidate = Path(path)

    if _writable(candidate):
        _resolved_path = candidate
        _tighten_mode(candidate)
        return candidate

    if path is not None or os.environ.get("KALIMCP_LOG_FILE"):
        print(
            f"kalimcp: audit log path {candidate} is not writable; disabling.",
            file=sys.stderr,
        )
        _disabled = True
        return None

    if _writable(FALLBACK_LOG_PATH):
        _resolved_path = FALLBACK_LOG_PATH
        _tighten_mode(FALLBACK_LOG_PATH)
        print(
            f"kalimcp: {DEFAULT_LOG_PATH} not writable; logging to "
            f"{FALLBACK_LOG_PATH} (`sudo touch {DEFAULT_LOG_PATH} && "
            f"sudo chown $USER {DEFAULT_LOG_PATH}` to use the system path).",
            file=sys.stderr,
        )
        return FALLBACK_LOG_PATH

    _disabled = True
    return None


def get_path() -> Path | None:
    if _resolved_path is None and not _disabled:
        configure()
    return _resolved_path


def log(event: str, **fields: Any) -> None:
    """Append a JSONL line. Side-channel — never raises."""
    path = get_path()
    if path is None:
        return
    entry = {
        "ts": datetime.now(UTC).isoformat(timespec="seconds"),
        "event": event,
    }
    for k, v in fields.items():
        if k in ("ts", "event"):
            continue
        entry[k] = v
    try:
        line = json.dumps(entry, sort_keys=True, default=str) + "\n"
        with _open_append(path) as fh:
            fh.write(line)
    except (OSError, TypeError, ValueError):
        return


def time_block():
    """Context manager that yields a function returning elapsed ms.

    Usage:
        with time_block() as elapsed:
            ...
        log("done", elapsed_ms=elapsed())
    """
    class _T:
        def __enter__(self):
            self._start = time.monotonic()
            return lambda: round((time.monotonic() - self._start) * 1000, 2)

        def __exit__(self, *_):
            return False

    return _T()


# A secret value shorter than this is not redacted by substring match:
# a 1-2 char password would match (and corrupt) nearly every token in
# argv, including flags and the binary name. Such values are degenerate
# anyway; the flag-based path still covers them when they follow a flag.
_MIN_REDACTABLE_VALUE = 3


_KEY_BYTES = 32


def _load_or_create_key(path: Path) -> bytes:
    """Read the redaction key, creating it owner-only on first use.

    The key is written to a private temp file and linked into place, so
    servers starting together agree on one key and never read a partial one.
    """
    try:
        key = path.read_bytes()
    except FileNotFoundError:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}")
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, _LOG_MODE)
            with os.fdopen(fd, "wb") as fh:
                fh.write(secrets.token_bytes(_KEY_BYTES))
            try:
                os.link(tmp, path)
            except FileExistsError:
                pass  # another server created it first; use theirs
        finally:
            tmp.unlink(missing_ok=True)
        key = path.read_bytes()
    if len(key) != _KEY_BYTES:
        raise ValueError(f"{path} is not a {_KEY_BYTES}-byte key")
    return key


def _get_redaction_key() -> bytes:
    """The per-install key, or a throwaway one if it can't be stored.

    Never raises: redaction must still happen. With a throwaway key the
    tokens only match within this process and can't be verified later.
    """
    global _redaction_key
    if _redaction_key is None:
        try:
            _redaction_key = _load_or_create_key(REDACTION_KEY_PATH)
        except (OSError, ValueError) as exc:
            print(
                f"kalimcp: redaction key unavailable ({exc}); audit-log tokens "
                "from this run can't be verified later.",
                file=sys.stderr,
            )
            _redaction_key = secrets.token_bytes(_KEY_BYTES)
    return _redaction_key


def redaction_token(value: str) -> str:
    """``hmac:<8hex>`` — the keyed token that stands in for ``value``.

    Keyed so that a leaked log can't be matched against a wordlist (#101):
    an unsalted digest of a weak password is as good as the password.
    """
    data = value.encode("utf-8", errors="replace")
    return f"hmac:{hmac.new(_get_redaction_key(), data, 'sha256').hexdigest()[:8]}"


def _redact_flag_value(value: str) -> str:
    """Redaction token for a secret flag's value, or the value unchanged
    when it is empty.

    The flag paths (``-flag value`` and ``--flag=value``) know the token
    *is* the secret, so — unlike the by-value path, which guards against
    substring over-matching with ``_MIN_REDACTABLE_VALUE`` — even a 1-2
    char secret following a flag is worth hashing here (the comment on
    that constant promises exactly this safety net). The lone value not
    worth hashing is the empty string: ``--password=`` (or ``-p ''``)
    carries no secret, and ``redaction_token("")`` would only stamp a
    meaningless token into the log — fabricating a "secret" that never
    existed and erasing the signal that a *blank* value was passed (#52).
    """
    return redaction_token(value) if value else value


def redact_text(text: str, secret_values: Iterable[str] | None) -> str:
    """Replace every secret-value substring in ``text`` with ``hmac:<8hex>``.

    The by-value sibling of :func:`redact_argv`, for the *string* sinks
    that also reach the client or the log: a ``tool_exception`` message
    (which may quote argv, a failing path, or a tool's own error text).
    #8 redacted the logged ``argv`` array; this closes the second sink
    so a credential kwarg can't surface in plaintext through an
    exception either. No-op when ``text`` or ``secret_values`` is empty.
    """
    if not text or not secret_values:
        return text
    values = sorted(
        {v for v in secret_values if v and len(v) >= _MIN_REDACTABLE_VALUE},
        key=len,
        reverse=True,
    )
    for v in values:
        text = text.replace(v, redaction_token(v))
    return text


def redact_argv(
    argv: list[str],
    secret_flags: Iterable[str] | None,
    secret_values: Iterable[str] | None = None,
) -> list[str]:
    """Return a copy of ``argv`` with secret material replaced by
    ``hmac:<8hex>``.

    Credential tools (hydra, medusa, netexec, impacket, ...) pass
    passwords or cred-bearing file paths on the command line. Logging
    argv verbatim would write those literals into the audit file,
    which defeats the file-mode-0600 discipline applied to the log.
    This helper rewrites just the secret values; the surrounding flag
    and structure stay so operators can still see *that* a credential
    was used, just not its content.

    Three shapes are redacted:

    1. ``-flag value`` — the standalone token after a secret flag.
    2. ``--flag=value`` — the value half of a fused token whose
       left side is a secret flag.
    3. **By value** — any ``secret_values`` substring found anywhere
       in a token (e.g. a password fused into a ``user:pass@host``
       positional). This is the fail-*closed* path: it redacts the
       secret even when a wrapper forgot to declare the right flag,
       and even when the secret never rides behind a flag at all.

    The replacement is :func:`redaction_token`. An operator with the
    suspected plaintext can verify a match by running
    ``python -m kalimcp.audit`` on this host; someone holding only the
    log can't, because the token is keyed.

    No-op (returns ``argv`` unchanged) when both ``secret_flags`` and
    ``secret_values`` are falsy.
    """
    flags = set(secret_flags or ())
    # Longest first so a value that is a substring of another doesn't
    # get partially rewritten by the shorter one.
    values = sorted(
        {v for v in (secret_values or []) if v and len(v) >= _MIN_REDACTABLE_VALUE},
        key=len,
        reverse=True,
    )
    if not flags and not values:
        return list(argv)

    def by_value(tok: str) -> str:
        for v in values:
            if v in tok:
                tok = tok.replace(v, redaction_token(v))
        return tok

    out: list[str] = []
    skip_next = False
    for tok in argv:
        if skip_next:
            # Whole token is the secret-flag's value.
            out.append(_redact_flag_value(tok))
            skip_next = False
            continue
        # `--flag=value` fused form: redact the value half only.
        name, sep, val = tok.partition("=")
        if sep and name in flags:
            out.append(f"{name}={_redact_flag_value(val)}")
            continue
        out.append(by_value(tok))
        if tok in flags:
            skip_next = True
    return out


def reset_for_test() -> None:
    global _resolved_path, _disabled
    _resolved_path = None
    _disabled = False


def main() -> int:
    """Print the token for a secret, to match against the audit log."""
    import getpass

    value = getpass.getpass("Secret to look up (not echoed): ")
    print(redaction_token(value))
    return 0


if __name__ == "__main__":
    sys.exit(main())
