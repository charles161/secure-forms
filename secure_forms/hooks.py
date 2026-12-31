"""Non-secret completion callback hooks for waking AI agents without polling."""

from __future__ import annotations

import copy
import functools
import json
import os
import ssl
import subprocess
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .store import SecurityError, open_secure_readonly, validate_metadata, validate_slot_id

ALLOWED_HOOK_KEYS = frozenset(
    {
        "event",
        "slot_id",
        "label",
        "byte_length",
        "value_path",
        "submitted_at_epoch",
        "metadata",
    }
)
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
MIN_HOOK_TIMEOUT = 0.1
MAX_HOOK_TIMEOUT = 30.0
MAX_BEARER_BYTES = 4096

# Strict environment allowlist for subprocess command hooks (never inherits secrets).
_SAFE_HOOK_ENV_KEYS = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TZ",
    "USER",
    "LOGNAME",
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url, code, "Redirects are disabled for security", headers, fp
        )


@functools.lru_cache(maxsize=1)
def _get_ssl_context() -> ssl.SSLContext:
    return ssl.create_default_context()


def _build_no_redirect_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        urllib.request.HTTPHandler(),
        urllib.request.HTTPSHandler(context=_get_ssl_context()),
        _NoRedirectHandler(),
    )


def _minimal_hook_env() -> dict[str, str]:
    """Return a minimal baseline environment excluding all credentials/tokens."""
    env: dict[str, str] = {}
    for key in _SAFE_HOOK_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    if "PATH" not in env:
        env["PATH"] = os.defpath
    return env


@dataclass(frozen=True)
class HookConfig:
    """Configuration for non-secret completion notifications.

    Supports any combination of:
      - Local HTTP/HTTPS webhook POST (with optional 0600 bearer token file)
      - Local command executed with shell=False, minimal env, and JSON payload on stdin
      - In-process Python callable bounded by timeout_seconds (for SDK usage & tests)
    """

    webhook_url: str | None = None
    webhook_bearer_file: str | Path | None = None
    webhook_allow_remote: bool = False
    command: tuple[str, ...] | list[str] | None = None
    callable_hook: Callable[[dict[str, Any]], Any] | None = None
    timeout_seconds: float = 5.0

    def __post_init__(self) -> None:
        if isinstance(self.timeout_seconds, bool) or not isinstance(
            self.timeout_seconds, (int, float)
        ):
            raise ValueError("timeout_seconds must be a number")
        if not (MIN_HOOK_TIMEOUT <= float(self.timeout_seconds) <= MAX_HOOK_TIMEOUT):
            raise ValueError(
                f"timeout_seconds must be between {MIN_HOOK_TIMEOUT} and {MAX_HOOK_TIMEOUT}"
            )
        if self.webhook_url is not None:
            validate_webhook_url(self.webhook_url, allow_remote=self.webhook_allow_remote)
        if self.command is not None:
            if isinstance(self.command, (str, bytes)) or not isinstance(
                self.command, (list, tuple)
            ):
                raise ValueError("command must be a sequence of argv strings, not a shell string")
            cmd_tuple = tuple(self.command)
            if not cmd_tuple or not all(isinstance(part, str) and part for part in cmd_tuple):
                raise ValueError("command must be a non-empty sequence of non-empty strings")
            object.__setattr__(self, "command", cmd_tuple)


@dataclass(frozen=True)
class HookResult:
    kind: str  # "webhook" | "command" | "callable"
    ok: bool
    status_code: int | None = None
    error: str | None = None


def validate_webhook_url(url: str, *, allow_remote: bool = False) -> urllib.parse.ParseResult:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("webhook_url must be a non-empty string")
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported webhook URL scheme {scheme!r}; only http/https allowed")
    if not parsed.hostname:
        raise ValueError("webhook_url must include a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("webhook_url must not embed credentials")

    host = parsed.hostname.lower()
    is_loopback = host in LOOPBACK_HOSTS
    if not is_loopback:
        if not allow_remote:
            raise ValueError(
                f"Refusing non-loopback webhook host {host!r} (set webhook_allow_remote=True with https)"
            )
        if scheme != "https":
            raise ValueError("Remote webhook URLs must use https")
    return parsed


def build_hook_payload(
    *,
    slot_id: str,
    label: str,
    byte_length: int,
    value_path: str | Path,
    submitted_at_epoch: int,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a strictly non-secret hook payload.

    By construction, this function never accepts secret bytes or URL tokens.
    """
    validate_slot_id(slot_id)
    if isinstance(byte_length, bool) or not isinstance(byte_length, int) or byte_length < 1:
        raise ValueError("byte_length must be a positive integer")
    clean_meta = validate_metadata(metadata)
    payload: dict[str, Any] = {
        "event": "secret_submitted",
        "slot_id": slot_id,
        "label": str(label),
        "byte_length": byte_length,
        "value_path": str(value_path),
        "submitted_at_epoch": int(submitted_at_epoch),
        "metadata": clean_meta,
    }
    assert set(payload.keys()) == ALLOWED_HOOK_KEYS
    return payload


def _validate_payload_keys(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("Hook payload must be a dict")
    extra = set(payload.keys()) - ALLOWED_HOOK_KEYS
    missing = ALLOWED_HOOK_KEYS - set(payload.keys())
    if extra:
        raise SecurityError(f"Refusing hook payload with disallowed keys: {sorted(extra)}")
    if missing:
        raise ValueError(f"Hook payload missing required keys: {sorted(missing)}")
    validate_slot_id(str(payload["slot_id"]))
    clean_meta = validate_metadata(payload.get("metadata"))
    safe = {k: copy.deepcopy(payload[k]) for k in ALLOWED_HOOK_KEYS}
    safe["metadata"] = clean_meta
    return safe


def _read_bearer_token(path: str | Path) -> str:
    raw = open_secure_readonly(Path(path), max_bytes=MAX_BEARER_BYTES, require_single_link=True)
    token = raw.decode("utf-8").strip()
    if not token or "\n" in token or "\r" in token:
        raise SecurityError("Invalid bearer token file content")
    return token


def validate_bearer_file(path: str | Path) -> None:
    """Validate that a webhook bearer file is 0600, single-link, and contains a valid token."""
    _read_bearer_token(path)


def _dispatch_webhook(config: HookConfig, payload_bytes: bytes) -> HookResult:
    assert config.webhook_url is not None
    try:
        validate_webhook_url(config.webhook_url, allow_remote=config.webhook_allow_remote)
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "secure-forms/1.0",
        }
        if config.webhook_bearer_file is not None:
            token = _read_bearer_token(config.webhook_bearer_file)
            headers["Authorization"] = f"Bearer {token}"

        req = urllib.request.Request(
            config.webhook_url,
            data=payload_bytes,
            headers=headers,
            method="POST",
        )
        opener = _build_no_redirect_opener()
        with opener.open(req, timeout=config.timeout_seconds) as resp:
            status = int(getattr(resp, "status", 200))
            return HookResult(kind="webhook", ok=200 <= status < 300, status_code=status)
    except urllib.error.HTTPError as exc:
        return HookResult(
            kind="webhook",
            ok=False,
            status_code=int(exc.code),
            error=f"HTTP {exc.code}",
        )
    except Exception as exc:  # noqa: BLE001
        return HookResult(kind="webhook", ok=False, error=type(exc).__name__)


def _dispatch_command(config: HookConfig, payload_bytes: bytes) -> HookResult:
    assert config.command is not None
    cmd = list(config.command)
    try:
        proc = subprocess.run(
            cmd,
            input=payload_bytes,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            shell=False,
            env=_minimal_hook_env(),
            timeout=config.timeout_seconds,
            check=False,
        )
        return HookResult(
            kind="command",
            ok=proc.returncode == 0,
            status_code=proc.returncode,
            error=None if proc.returncode == 0 else f"exit_{proc.returncode}",
        )
    except subprocess.TimeoutExpired:
        return HookResult(kind="command", ok=False, error="timeout")
    except Exception as exc:  # noqa: BLE001
        return HookResult(kind="command", ok=False, error=type(exc).__name__)


def _dispatch_callable(config: HookConfig, payload: dict[str, Any]) -> HookResult:
    """Invoke a Python callable hook with a bounded join timeout.

    Note: Python threads cannot be forcibly terminated; if the callable exceeds
    config.timeout_seconds, the caller stops waiting immediately and receives
    HookResult(kind='callable', ok=False, error='timeout').
    """
    assert config.callable_hook is not None
    outcome: dict[str, Any] = {"done": False, "error": None}
    payload_copy = copy.deepcopy(payload)

    def _target() -> None:
        try:
            config.callable_hook(payload_copy)  # type: ignore[misc]
        except Exception as exc:  # noqa: BLE001
            outcome["error"] = type(exc).__name__
        finally:
            outcome["done"] = True

    worker = threading.Thread(target=_target, daemon=True, name="secure-forms-callable-hook")
    worker.start()
    worker.join(timeout=float(config.timeout_seconds))
    if not outcome["done"]:
        return HookResult(kind="callable", ok=False, error="timeout")
    if outcome["error"] is not None:
        return HookResult(kind="callable", ok=False, error=str(outcome["error"]))
    return HookResult(kind="callable", ok=True)


def dispatch_hook(config: HookConfig | None, payload: dict[str, Any]) -> list[HookResult]:
    """Dispatch non-secret completion payload to all configured hooks."""
    if config is None:
        return []
    safe_payload = _validate_payload_keys(payload)
    payload_bytes = json.dumps(safe_payload, separators=(",", ":"), sort_keys=True).encode("utf-8")

    results: list[HookResult] = []
    if config.webhook_url is not None:
        results.append(_dispatch_webhook(config, payload_bytes))
    if config.command is not None:
        results.append(_dispatch_command(config, payload_bytes))
    if config.callable_hook is not None:
        results.append(_dispatch_callable(config, safe_payload))
    return results
