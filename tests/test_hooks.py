"""Tests for secure_forms.hooks: non-secret webhook, shell=False command, callable, timeouts."""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from secure_forms.hooks import (
    ALLOWED_HOOK_KEYS,
    HookConfig,
    build_hook_payload,
    dispatch_hook,
    validate_webhook_url,
)
from secure_forms.store import SecurityError

_SAMPLE_SLOT_ID = "0123456789abcdef01234567"


class _WebhookCatcher(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, *, delay_seconds: float = 0.0, redirect_to: str | None = None) -> None:
        self.delay_seconds = delay_seconds
        self.redirect_to = redirect_to
        self.received: list[tuple[dict[str, str], dict[str, Any]]] = []
        super().__init__(("127.0.0.1", 0), _WebhookHandler)


class _WebhookHandler(BaseHTTPRequestHandler):
    server: _WebhookCatcher  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        if self.server.delay_seconds > 0:
            time.sleep(self.server.delay_seconds)
        if self.server.redirect_to:
            self.send_response(302)
            self.send_header("Location", self.server.redirect_to)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        hdrs = {k.lower(): v for k, v in self.headers.items()}
        self.server.received.append((hdrs, json.loads(raw.decode("utf-8"))))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


def test_payload_schema_and_secret_rejection() -> None:
    payload = build_hook_payload(
        slot_id=_SAMPLE_SLOT_ID,
        label="2FA Code",
        byte_length=6,
        value_path="/tmp/example/values/0123456789abcdef01234567.val",
        submitted_at_epoch=1_700_000_000,
        metadata={"channel": "C0EXAMPLE1"},
    )
    assert set(payload.keys()) == ALLOWED_HOOK_KEYS

    # Attempting to sneak a secret key into dispatch_hook raises SecurityError.
    tampered = dict(payload)
    tampered["secret"] = "leaked"
    with pytest.raises(SecurityError):
        dispatch_hook(HookConfig(callable_hook=lambda _p: None), tampered)


def test_webhook_post_with_0600_bearer_and_security_guards(tmp_path: Path) -> None:
    catcher = _WebhookCatcher()
    t = threading.Thread(target=catcher.serve_forever, daemon=True)
    t.start()
    port = catcher.server_address[1]

    bearer_file = tmp_path / "bearer.tok"
    bearer_file.write_text("hook-bearer-token-123\n", encoding="utf-8")
    os.chmod(bearer_file, 0o600)

    payload = build_hook_payload(
        slot_id=_SAMPLE_SLOT_ID,
        label="Webhook Test",
        byte_length=12,
        value_path=tmp_path / f"{_SAMPLE_SLOT_ID}.val",
        submitted_at_epoch=1_700_000_000,
        metadata={"purpose": "notify"},
    )

    try:
        cfg = HookConfig(
            webhook_url=f"http://127.0.0.1:{port}/notify",
            webhook_bearer_file=bearer_file,
            timeout_seconds=2.0,
        )
        results = dispatch_hook(cfg, payload)
        assert len(results) == 1
        assert results[0].ok is True
        assert results[0].status_code == 200
        assert len(catcher.received) == 1
        hdrs, body = catcher.received[0]
        assert hdrs["authorization"] == "Bearer hook-bearer-token-123"
        assert body == payload

        # Group-readable bearer file fails closed (never dispatched).
        os.chmod(bearer_file, 0o644)
        res_bad_perm = dispatch_hook(cfg, payload)
        assert res_bad_perm[0].ok is False
        assert len(catcher.received) == 1
    finally:
        catcher.shutdown()
        catcher.server_close()

    # URL scheme & host guards.
    with pytest.raises(ValueError):
        validate_webhook_url("file:///etc/passwd")
    with pytest.raises(ValueError):
        validate_webhook_url("http://hooks.example.com/notify")
    with pytest.raises(ValueError):
        validate_webhook_url("http://hooks.example.com/notify", allow_remote=True)
    with pytest.raises(ValueError):
        validate_webhook_url("http://user:pass@127.0.0.1:9999/notify")
    validate_webhook_url("https://hooks.example.com/notify", allow_remote=True)


def test_webhook_blocks_redirects() -> None:
    catcher = _WebhookCatcher(redirect_to="http://127.0.0.1:9/steal")
    t = threading.Thread(target=catcher.serve_forever, daemon=True)
    t.start()
    port = catcher.server_address[1]
    payload = build_hook_payload(
        slot_id=_SAMPLE_SLOT_ID,
        label="Redirect Test",
        byte_length=8,
        value_path="/tmp/x.val",
        submitted_at_epoch=1_700_000_000,
    )
    try:
        res = dispatch_hook(
            HookConfig(webhook_url=f"http://127.0.0.1:{port}/redir", timeout_seconds=2.0),
            payload,
        )
        assert res[0].ok is False
        assert res[0].status_code == 302
    finally:
        catcher.shutdown()
        catcher.server_close()


def test_command_hook_shell_false_and_timeout_resilience(tmp_path: Path) -> None:
    # Plain shell string is rejected.
    with pytest.raises(ValueError):
        HookConfig(command="echo hi")  # type: ignore[arg-type]

    out_file = tmp_path / "hook_stdin.json"
    script = (
        "import sys, pathlib; "
        f"pathlib.Path({str(out_file)!r}).write_bytes(sys.stdin.buffer.read())"
    )
    payload = build_hook_payload(
        slot_id=_SAMPLE_SLOT_ID,
        label="Cmd Hook",
        byte_length=16,
        value_path=tmp_path / f"{_SAMPLE_SLOT_ID}.val",
        submitted_at_epoch=1_700_000_000,
        metadata={"tag": "wake"},
    )
    res = dispatch_hook(
        HookConfig(command=[sys.executable, "-c", script], timeout_seconds=3.0),
        payload,
    )
    assert res[0].ok is True
    assert json.loads(out_file.read_text(encoding="utf-8")) == payload

    # Command timeout returns ok=False gracefully.
    res_slow = dispatch_hook(
        HookConfig(
            command=[sys.executable, "-c", "import time; time.sleep(2)"],
            timeout_seconds=0.2,
        ),
        payload,
    )
    assert res_slow[0].ok is False
    assert res_slow[0].error == "timeout"

    # Webhook timeout returns ok=False gracefully.
    slow_srv = _WebhookCatcher(delay_seconds=1.0)
    t = threading.Thread(target=slow_srv.serve_forever, daemon=True)
    t.start()
    try:
        res_wh_slow = dispatch_hook(
            HookConfig(
                webhook_url=f"http://127.0.0.1:{slow_srv.server_address[1]}/slow",
                timeout_seconds=0.2,
            ),
            payload,
        )
        assert res_wh_slow[0].ok is False
    finally:
        slow_srv.shutdown()
        slow_srv.server_close()


def test_hook_env_scrubbing_nested_metadata_and_callable_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Nested secret metadata keys rejected recursively.
    with pytest.raises(SecurityError):
        build_hook_payload(
            slot_id=_SAMPLE_SLOT_ID,
            label="Nested",
            byte_length=6,
            value_path="/tmp/x.val",
            submitted_at_epoch=1_700_000_000,
            metadata={"tags": [{"password": "leaked"}]},
        )

    # Subprocess command hooks never inherit TURNSTILE_SECRET_KEY or secret env vars.
    monkeypatch.setenv("TURNSTILE_SECRET_KEY", "should-not-inherit")
    monkeypatch.setenv("CUSTOM_API_TOKEN", "should-not-inherit")
    payload = build_hook_payload(
        slot_id=_SAMPLE_SLOT_ID,
        label="EnvScrub",
        byte_length=6,
        value_path="/tmp/x.val",
        submitted_at_epoch=1_700_000_000,
    )
    check_env = (
        "import os, sys; "
        "sys.exit(int('TURNSTILE_SECRET_KEY' in os.environ or 'CUSTOM_API_TOKEN' in os.environ))"
    )
    res_env = dispatch_hook(
        HookConfig(command=[sys.executable, "-c", check_env], timeout_seconds=3.0),
        payload,
    )
    assert res_env[0].ok is True

    # Callable hook enforces timeout_seconds.
    res_to = dispatch_hook(
        HookConfig(callable_hook=lambda _p: time.sleep(0.35), timeout_seconds=0.1),
        payload,
    )
    assert res_to[0].ok is False
    assert res_to[0].error == "timeout"
