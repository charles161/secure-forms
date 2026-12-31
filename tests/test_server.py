"""Tests for secure_forms.server: loopback, fail-closed, headers/CSP, Turnstile, race, zero-log."""

from __future__ import annotations

import concurrent.futures
import http.client
import json
import os
import re
import secrets
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from secure_forms.hooks import HookConfig
from secure_forms.server import (
    CONTENT_SECURITY_POLICY,
    FormConfig,
    build_server,
    verify_turnstile,
)
from secure_forms.store import SlotStore

_CSRF_RE = re.compile(r'name="csrf_token"\s+value="([^"]+)"')


class _MockTurnstile(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.response_payload: dict[str, Any] = {
            "success": True,
            "hostname": "form.example.com",
            "action": "secret_submit",
            "challenge_ts": "2026-01-01T00:00:00.000Z",
            "error-codes": [],
        }
        self.seen_requests: list[dict[str, Any]] = []
        super().__init__(("127.0.0.1", 0), _MockTurnstileHandler)


class _MockTurnstileHandler(BaseHTTPRequestHandler):
    server: _MockTurnstile  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        req_json = json.loads(body.decode("utf-8"))
        with self.server.lock:
            self.server.seen_requests.append(req_json)
            resp_payload = dict(self.server.response_payload)
        encoded = json.dumps(resp_payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


def _req(
    port: int,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, data
    finally:
        conn.close()


def _assert_security_headers(headers: dict[str, str]) -> None:
    assert headers["cache-control"] == "no-store, no-cache, must-revalidate, max-age=0"
    assert headers["pragma"] == "no-cache"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["strict-transport-security"] == "max-age=31536000; includeSubDomains"
    csp = headers["content-security-policy"]
    assert csp == CONTENT_SECURITY_POLICY
    script_src = [part.strip() for part in csp.split(";") if part.strip().startswith("script-src")][0]
    assert "'unsafe-inline'" not in script_src
    assert "https://challenges.cloudflare.com" in script_src


@pytest.fixture()
def live_env(tmp_path: Path):
    turnstile = _MockTurnstile()
    ts_thread = threading.Thread(target=turnstile.serve_forever, daemon=True)
    ts_thread.start()

    clock_now = [time.time()]
    events: list[dict[str, Any]] = []
    hooks: list[dict[str, Any]] = []
    hook_flag = threading.Event()

    def _on_hook(payload: dict[str, Any]) -> None:
        hooks.append(payload)
        hook_flag.set()

    state_dir = tmp_path / "state"
    store = SlotStore(state_dir, clock=lambda: clock_now[0])
    cfg = FormConfig(
        state_dir=state_dir,
        host="127.0.0.1",
        port=0,
        turnstile_site_key="1x00000000000000000000AA",
        turnstile_secret_key="1x0000000000000000000000000000000AA",
        turnstile_expected_hostname="form.example.com",
        turnstile_verify_url=f"http://127.0.0.1:{turnstile.server_address[1]}/siteverify",
        hook=HookConfig(callable_hook=_on_hook),
        event_logger=events.append,
    )
    server = build_server(cfg, store=store)
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        yield {
            "server": server,
            "port": server.server_address[1],
            "store": store,
            "turnstile": turnstile,
            "clock_now": clock_now,
            "events": events,
            "hooks": hooks,
            "hook_flag": hook_flag,
        }
    finally:
        server.shutdown()
        server.server_close()
        turnstile.shutdown()
        turnstile.server_close()


@pytest.mark.parametrize(
    "bad_host", ["0.0.0.0", "::", "", "198.51.100.5", "example.com", "0:0:0:0:0:0:0:0"]
)
def test_loopback_enforcement_rejects_non_loopback(tmp_path: Path, bad_host: str) -> None:
    with pytest.raises(ValueError):
        FormConfig(state_dir=tmp_path / "s", host=bad_host, port=0)


@pytest.mark.parametrize("good_host", ["127.0.0.1", "localhost", "::1"])
def test_loopback_enforcement_allows_loopback(tmp_path: Path, good_host: str) -> None:
    cfg = FormConfig(state_dir=tmp_path / "s", host=good_host, port=0)
    assert cfg.host == good_host


def test_fail_closed_503_without_turnstile_keys(tmp_path: Path) -> None:
    cfg = FormConfig(
        state_dir=tmp_path / "state",
        host="127.0.0.1",
        port=0,
        turnstile_site_key=None,
        turnstile_secret_key=None,
        event_logger=lambda _e: None,
    )
    server = build_server(cfg)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    port = server.server_address[1]
    try:
        handle = server.slot_store.create_slot("NoKeys", ttl_seconds=60)
        st, hdrs, body = _req(port, "GET", "/healthz")
        assert st == 200
        _assert_security_headers(hdrs)
        assert json.loads(body) == {"ok": True, "turnstile_configured": False}

        st_g, hdrs_g, _ = _req(port, "GET", f"/f/{handle.url_token}")
        assert st_g == 503
        _assert_security_headers(hdrs_g)

        st_p, hdrs_p, _ = _req(
            port,
            "POST",
            f"/f/{handle.url_token}",
            body=b"secret=abc",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert st_p == 503
        _assert_security_headers(hdrs_p)
    finally:
        server.shutdown()
        server.server_close()


def test_full_submit_headers_csp_turnstile_forwarding_and_zero_logging(
    live_env: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    port = live_env["port"]
    store: SlotStore = live_env["store"]
    turnstile: _MockTurnstile = live_env["turnstile"]
    events: list[dict[str, Any]] = live_env["events"]
    hooks: list[dict[str, Any]] = live_env["hooks"]
    hook_flag: threading.Event = live_env["hook_flag"]

    st_hz, hdrs_hz, body_hz = _req(port, "GET", "/healthz")
    assert st_hz == 200
    _assert_security_headers(hdrs_hz)
    assert json.loads(body_hz) == {"ok": True, "turnstile_configured": True}

    handle = store.create_slot("API Key <test>", ttl_seconds=120, metadata={"purpose": "ci"})
    st_g, hdrs_g, html_body = _req(port, "GET", f"/f/{handle.url_token}")
    assert st_g == 200
    _assert_security_headers(hdrs_g)
    assert "API Key &lt;test&gt;" in html_body
    assert 'type="password"' in html_body
    assert 'autocomplete="off"' in html_body
    assert 'data-action="secret_submit"' in html_body
    # Strictly no inline scripts or inline event handlers.
    assert not re.search(r"<script(?![^>]*\bsrc=)", html_body, re.IGNORECASE)
    assert not re.search(r"\bon[a-z]+\s*=", html_body, re.IGNORECASE)

    csrf = _CSRF_RE.search(html_body).group(1)  # type: ignore[union-attr]
    canary = f"SUPER-SECRET-{secrets.token_hex(12)}"
    payload = urllib.parse.urlencode(
        {
            "csrf_token": csrf,
            "cf-turnstile-response": "cf-valid-response",
            "secret": canary,
        }
    ).encode("utf-8")

    st_p, hdrs_p, post_body = _req(
        port,
        "POST",
        f"/f/{handle.url_token}",
        body=payload,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "CF-Connecting-IP": "203.0.113.42",
        },
    )
    assert st_p == 200
    _assert_security_headers(hdrs_p)
    assert "Received and link burned" in post_body

    # Verify Turnstile request forwarded IP and fresh idempotency_key.
    assert len(turnstile.seen_requests) == 1
    ts_req = turnstile.seen_requests[0]
    assert ts_req["remoteip"] == "203.0.113.42"
    assert len(ts_req["idempotency_key"]) == 36

    # Replay GET and POST both return 410.
    st_rg, hdrs_rg, _ = _req(port, "GET", f"/f/{handle.url_token}")
    assert st_rg == 410
    _assert_security_headers(hdrs_rg)
    st_rp, hdrs_rp, _ = _req(
        port,
        "POST",
        f"/f/{handle.url_token}",
        body=payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert st_rp == 410
    _assert_security_headers(hdrs_rp)

    # Async non-secret hook fired with metadata and zero secret bytes.
    assert hook_flag.wait(timeout=3.0)
    assert len(hooks) == 1
    assert hooks[0]["slot_id"] == handle.slot_id
    assert hooks[0]["byte_length"] == len(canary.encode("utf-8"))
    assert hooks[0]["metadata"] == {"purpose": "ci"}

    # Consume value once.
    assert store.consume_value(handle.slot_id) == canary
    assert store.consume_value(handle.slot_id) is None

    # Zero secret/token/CSRF logging across stderr, structured events, hooks, and HTTP bodies.
    captured = capsys.readouterr()
    surface = "\n".join(
        [
            captured.out,
            captured.err,
            json.dumps(events),
            json.dumps(hooks),
            post_body,
        ]
    )
    assert canary not in surface
    assert handle.url_token not in surface
    assert csrf not in surface
    assert "1x0000000000000000000000000000000AA" not in surface


def test_csrf_turnstile_failures_and_5_attempt_burn(live_env: dict[str, Any]) -> None:
    port = live_env["port"]
    store: SlotStore = live_env["store"]
    turnstile: _MockTurnstile = live_env["turnstile"]

    handle = store.create_slot("AttemptBurn", ttl_seconds=120, max_attempts=5)
    _, _, html_body = _req(port, "GET", f"/f/{handle.url_token}")
    csrf = _CSRF_RE.search(html_body).group(1)  # type: ignore[union-attr]

    def _post(fields: dict[str, str]) -> int:
        encoded = urllib.parse.urlencode(fields).encode("utf-8")
        st, hdrs, _ = _req(
            port,
            "POST",
            f"/f/{handle.url_token}",
            body=encoded,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        _assert_security_headers(hdrs)
        return st

    # Attempt 1: missing CSRF -> 403
    assert _post({"cf-turnstile-response": "ok", "secret": "x"}) == 403
    # Attempt 2: wrong CSRF -> 403
    assert _post({"csrf_token": "wrong", "cf-turnstile-response": "ok", "secret": "x"}) == 403
    # Attempt 3: failed Turnstile -> 403
    turnstile.response_payload = {"success": False, "error-codes": ["invalid-input-response"]}
    assert _post({"csrf_token": csrf, "cf-turnstile-response": "bad", "secret": "x"}) == 403
    # Attempt 4: spoofed hostname -> 403
    turnstile.response_payload = {
        "success": True,
        "hostname": "attacker.example.com",
        "action": "secret_submit",
    }
    assert _post({"csrf_token": csrf, "cf-turnstile-response": "ok", "secret": "x"}) == 403
    # Attempt 5: spoofed action -> burns slot -> 410
    turnstile.response_payload = {
        "success": True,
        "hostname": "form.example.com",
        "action": "other_action",
    }
    assert _post({"csrf_token": csrf, "cf-turnstile-response": "ok", "secret": "x"}) == 410

    # Attempt 6: even with valid Turnstile + valid CSRF, slot is burned -> 410
    turnstile.response_payload = {
        "success": True,
        "hostname": "form.example.com",
        "action": "secret_submit",
    }
    assert _post({"csrf_token": csrf, "cf-turnstile-response": "ok", "secret": "real"}) == 410
    assert store.consume_value(handle.slot_id) is None


def test_expiry_oversized_chunked_and_method_not_allowed(live_env: dict[str, Any]) -> None:
    port = live_env["port"]
    store: SlotStore = live_env["store"]
    clock_now: list[float] = live_env["clock_now"]

    # Expiry -> 410
    h_exp = store.create_slot("ShortTTL", ttl_seconds=15)
    _, _, html_body = _req(port, "GET", f"/f/{h_exp.url_token}")
    csrf_exp = _CSRF_RE.search(html_body).group(1)  # type: ignore[union-attr]
    clock_now[0] += 20.0
    st_eg, _, _ = _req(port, "GET", f"/f/{h_exp.url_token}")
    assert st_eg == 410
    st_ep, _, _ = _req(
        port,
        "POST",
        f"/f/{h_exp.url_token}",
        body=urllib.parse.urlencode(
            {"csrf_token": csrf_exp, "cf-turnstile-response": "ok", "secret": "late"}
        ).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert st_ep == 410

    # Oversized body (> 8192) -> 413
    h_big = store.create_slot("Big", ttl_seconds=120)
    big_body = b"secret=" + (b"x" * 9000)
    st_big, hdrs_big, _ = _req(
        port,
        "POST",
        f"/f/{h_big.url_token}",
        body=big_body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert st_big == 413
    _assert_security_headers(hdrs_big)

    # Chunked transfer encoding -> 413
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        sock.sendall(
            (
                f"POST /f/{h_big.url_token} HTTP/1.1\r\n"
                "Host: 127.0.0.1\r\n"
                "Transfer-Encoding: chunked\r\n"
                "Content-Type: application/x-www-form-urlencoded\r\n"
                "\r\n"
                "4\r\na=12\r\n0\r\n\r\n"
            ).encode("ascii")
        )
        raw_resp = sock.recv(4096).decode("ascii", errors="replace")
    finally:
        sock.close()
    assert raw_resp.startswith("HTTP/1.1 413")

    # Unsupported HTTP method -> 405
    st_put, hdrs_put, _ = _req(port, "PUT", f"/f/{h_big.url_token}")
    assert st_put == 405
    _assert_security_headers(hdrs_put)

    # Unknown route -> 404
    st_404, hdrs_404, _ = _req(port, "GET", "/unknown")
    assert st_404 == 404
    _assert_security_headers(hdrs_404)


def test_concurrency_race_10_parallel_posts_exact_single_winner(live_env: dict[str, Any]) -> None:
    """10 parallel POSTs to the SAME valid single-use token -> EXACTLY 1 gets 200, 9 get 410."""
    port = live_env["port"]
    store: SlotStore = live_env["store"]

    handle = store.create_slot("ConcurrencyRace", ttl_seconds=120)
    st_g, _, html_body = _req(port, "GET", f"/f/{handle.url_token}")
    assert st_g == 200
    csrf = _CSRF_RE.search(html_body).group(1)  # type: ignore[union-attr]

    barrier = threading.Barrier(10)

    def _submit_worker(idx: int) -> tuple[int, str]:
        secret_val = f"winner-secret-{idx}"
        body = urllib.parse.urlencode(
            {
                "csrf_token": csrf,
                "cf-turnstile-response": f"tok-{idx}",
                "secret": secret_val,
            }
        ).encode("utf-8")
        barrier.wait()
        st, _, _ = _req(
            port,
            "POST",
            f"/f/{handle.url_token}",
            body=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        return st, secret_val

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        outcomes = list(pool.map(_submit_worker, range(10)))

    statuses = [st for st, _ in outcomes]
    assert statuses.count(200) == 1, f"Expected exactly 1 winner, got {statuses}"
    assert statuses.count(410) == 9, f"Expected exactly 9 replays (410), got {statuses}"

    winning_secret = [s for st, s in outcomes if st == 200][0]
    assert store.consume_value(handle.slot_id) == winning_secret
    assert store.consume_value(handle.slot_id) is None


def test_verify_turnstile_fails_closed_on_network_error() -> None:
    from secure_forms.server import SecureFormRequestHandler, _get_ssl_context

    assert _get_ssl_context() is _get_ssl_context()
    assert SecureFormRequestHandler.disable_nagle_algorithm is True

    res = verify_turnstile(
        secret_key="dummy-key",
        token="dummy-token",
        verify_url="http://127.0.0.1:1/unreachable",
        timeout_seconds=0.5,
    )
    assert res.ok is False
    assert res.reason == "verifier_error"

    with pytest.raises(ValueError):
        verify_turnstile(
            secret_key="dummy-key",
            token="dummy-token",
            verify_url="http://example.com/insecure-http",
        )


def test_direct_server_constructor_loopback_and_config_repr_redaction(tmp_path: Path) -> None:
    from unittest.mock import patch
    from secure_forms.server import SecureFormHTTPServer, SecureFormRequestHandler

    cfg = FormConfig(
        state_dir=tmp_path / "s",
        turnstile_secret_key="SUPER_SECRET_TURNSTILE_KEY",
    )
    assert "SUPER_SECRET_TURNSTILE_KEY" not in repr(cfg)

    store = SlotStore(tmp_path / "s")
    with patch.object(socket.socket, "bind", side_effect=AssertionError("reached bind")):
        with pytest.raises(ValueError):
            SecureFormHTTPServer(
                ("0.0.0.0", 0),
                SecureFormRequestHandler,
                config=cfg,
                store=store,
            )


def test_strict_content_length_non_ascii_csrf_utf8_and_error_headers(
    live_env: dict[str, Any],
) -> None:
    port = live_env["port"]
    store: SlotStore = live_env["store"]
    h = store.create_slot("HTTPContract", ttl_seconds=120)
    _, _, html_body = _req(port, "GET", f"/f/{h.url_token}")
    csrf = _CSRF_RE.search(html_body).group(1)  # type: ignore[union-attr]
    valid_body = urllib.parse.urlencode(
        {"csrf_token": csrf, "cf-turnstile-response": "ok", "secret": "value"}
    ).encode("utf-8")

    # Signed, underscore-separated, and duplicate Content-Length headers -> 400.
    for cl_headers in ([f"+{len(valid_body)}"], ["_".join(str(len(valid_body)))], [str(len(valid_body)), "0"]):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.putrequest("POST", f"/f/{h.url_token}")
            conn.putheader("Connection", "close")
            conn.putheader("Content-Type", "application/x-www-form-urlencoded")
            for v in cl_headers:
                conn.putheader("Content-Length", v)
            conn.endheaders(valid_body)
            resp = conn.getresponse()
            resp.read()
            _assert_security_headers({k.lower(): v for k, v in resp.getheaders()})
            assert resp.status == 400
        finally:
            conn.close()

    # Non-ASCII CSRF counts as failed attempt and returns 403 cleanly (no TypeError disconnect).
    bad_csrf_body = urllib.parse.urlencode(
        {"csrf_token": "é", "cf-turnstile-response": "ok", "secret": "value"}
    ).encode("utf-8")
    st_u, hdrs_u, _ = _req(
        port,
        "POST",
        f"/f/{h.url_token}",
        body=bad_csrf_body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert st_u == 403
    _assert_security_headers(hdrs_u)
    assert store.get_slot(h.slot_id).attempts == 1  # type: ignore[union-attr]

    # Invalid percent-encoded UTF-8 -> 400 (never silently replaced with U+FFFD).
    bad_utf8 = valid_body.replace(b"value", b"%FF")
    st_bad_utf8, hdrs_utf8, _ = _req(
        port,
        "POST",
        f"/f/{h.url_token}",
        body=bad_utf8,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert st_bad_utf8 == 400
    _assert_security_headers(hdrs_utf8)
    assert store.consume_value(h.slot_id) is None

    # 501 (TRACE) includes full security headers including CSP.
    st_trace, hdrs_trace, _ = _req(port, "TRACE", "/other")
    assert st_trace == 501
    _assert_security_headers(hdrs_trace)

    # HEAD sends zero body bytes.
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(b"HEAD /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        raw = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            raw += chunk
    hdr_part, body_part = raw.split(b"\r\n\r\n", 1)
    assert hdr_part.startswith(b"HTTP/1.1 ")
    assert body_part == b""


def test_post_hardlinked_slot_json_emits_security_error_event_without_nameerror(
    live_env: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    port = live_env["port"]
    store: SlotStore = live_env["store"]
    turnstile: _MockTurnstile = live_env["turnstile"]
    events: list[dict[str, Any]] = live_env["events"]
    hooks: list[dict[str, Any]] = live_env["hooks"]

    h = store.create_slot("Hardlink Audit", ttl_seconds=60)
    st_get, _, html_body = _req(port, "GET", f"/f/{h.url_token}")
    assert st_get == 200
    m = _CSRF_RE.search(html_body)
    assert m is not None
    csrf = m.group(1)
    capsys.readouterr()

    slot_path = store.slots_dir / f"{h.slot_id}.json"
    alias_path = tmp_path / "slot_hardlink_alias.json"
    os.link(slot_path, alias_path)
    try:
        body = urllib.parse.urlencode(
            {"csrf_token": csrf, "cf-turnstile-response": "ok", "secret": "never-stored"}
        ).encode("utf-8")
        st_post, hdrs_post, _ = _req(
            port,
            "POST",
            f"/f/{h.url_token}",
            body=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert st_post == 500
        _assert_security_headers(hdrs_post)
        assert turnstile.seen_requests == []
        assert hooks == []
        assert not list(store.values_dir.iterdir())
        sec_events = [e for e in events if e.get("event") == "security_error"]
        assert len(sec_events) == 1
        evt = sec_events[0]
        assert evt["method"] == "POST"
        assert evt["route"] == "/f/:token"
        assert evt["status"] == 500
        assert evt["slot_id"] == h.slot_id
        assert evt["reason"] == "store_security_error"
        assert isinstance(evt["ts"], int)
        assert set(evt.keys()) == {"event", "ts", "method", "route", "status", "slot_id", "reason"}
        captured = capsys.readouterr()
        assert captured.err == ""
        assert "never-stored" not in captured.out
    finally:
        alias_path.unlink(missing_ok=True)


def test_post_lookup_security_error_emits_event_before_response(
    live_env: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    port = live_env["port"]
    store: SlotStore = live_env["store"]
    turnstile: _MockTurnstile = live_env["turnstile"]
    events: list[dict[str, Any]] = live_env["events"]
    hooks: list[dict[str, Any]] = live_env["hooks"]

    h = store.create_slot("Lookup Tamper Audit", ttl_seconds=60)
    st_get, _, html_body = _req(port, "GET", f"/f/{h.url_token}")
    assert st_get == 200
    m = _CSRF_RE.search(html_body)
    assert m is not None
    csrf = m.group(1)
    capsys.readouterr()

    os.chmod(store.slots_dir, 0o755)
    try:
        body = urllib.parse.urlencode(
            {"csrf_token": csrf, "cf-turnstile-response": "ok", "secret": "never-stored-lookup"}
        ).encode("utf-8")
        st_post, hdrs_post, _ = _req(
            port,
            "POST",
            f"/f/{h.url_token}",
            body=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert st_post == 500
        _assert_security_headers(hdrs_post)
        assert turnstile.seen_requests == []
        assert hooks == []
        sec_events = [e for e in events if e.get("event") == "security_error"]
        assert len(sec_events) == 1
        evt = sec_events[0]
        assert evt["method"] == "POST"
        assert evt["route"] == "/f/:token"
        assert evt["status"] == 500
        assert evt["reason"] == "store_security_error"
        assert isinstance(evt["ts"], int)
        assert set(evt.keys()) == {"event", "ts", "method", "route", "status", "reason"}
        captured = capsys.readouterr()
        assert captured.err == ""
        assert "never-stored-lookup" not in captured.out
    finally:
        os.chmod(store.slots_dir, 0o700)
