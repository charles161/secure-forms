"""Reproducible lifecycle latency, throughput, and 14-scenario adversarial security suite.

Run:
    python3 -m bench.run_benchmarks --output /tmp/secure-forms-bench
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import http.client
import json
import os
import platform
import re
import resource
import secrets
import socket
import statistics
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from secure_forms.hooks import HookConfig
from secure_forms.server import FormConfig, build_server
from secure_forms.store import SecurityError, SlotStore

_CSRF_INPUT_RE = re.compile(r'name="csrf_token"\s+value="([^"]+)"')


class _MockTurnstileServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.mode = "ok"  # "ok" | "fail" | "bad_host" | "bad_action"
        self.expected_hostname = "form.example.com"
        self.requests_seen = 0
        super().__init__(("127.0.0.1", 0), _MockTurnstileHandler)


class _MockTurnstileHandler(BaseHTTPRequestHandler):
    server: _MockTurnstileServer  # type: ignore[assignment]
    disable_nagle_algorithm = True

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        with self.server.lock:
            self.server.requests_seen += 1
            mode = self.server.mode
            host = self.server.expected_hostname

        if mode == "ok":
            resp = {
                "success": True,
                "hostname": host,
                "action": "secret_submit",
                "challenge_ts": "2026-01-01T00:00:00.000Z",
                "error-codes": [],
            }
        elif mode == "fail":
            resp = {
                "success": False,
                "hostname": host,
                "action": "secret_submit",
                "error-codes": ["invalid-input-response"],
            }
        elif mode == "bad_host":
            resp = {
                "success": True,
                "hostname": "evil.example.com",
                "action": "secret_submit",
                "error-codes": [],
            }
        elif mode == "bad_action":
            resp = {
                "success": True,
                "hostname": host,
                "action": "wrong_action",
                "error-codes": [],
            }
        else:
            resp = {"success": False, "error-codes": ["unknown-mode"]}

        body = json.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _extract_csrf(html_body: str) -> str:
    match = _CSRF_INPUT_RE.search(html_body)
    if not match:
        raise RuntimeError("CSRF token not found in form HTML")
    return match.group(1)


def _http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], str]:
    conn = http.client.HTTPConnection(host, port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    lo = int(rank)
    hi = min(lo + 1, len(sorted_values) - 1)
    frac = rank - lo
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * frac


def _summarize_ms(samples_ns: list[int]) -> dict[str, float]:
    ms = sorted(v / 1_000_000.0 for v in samples_ns)
    return {
        "n": len(ms),
        "p50_ms": round(statistics.median(ms), 3),
        "p95_ms": round(_percentile(ms, 95.0), 3),
        "p99_ms": round(_percentile(ms, 99.0), 3),
        "mean_ms": round(statistics.fmean(ms), 3),
        "min_ms": round(ms[0], 3),
        "max_ms": round(ms[-1], 3),
    }


def _get_rss_mib() -> float:
    status_path = Path("/proc/self/status")
    if status_path.exists():
        for line in status_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2:
                    return round(int(parts[1]) / 1024.0, 2)
    usage = resource.getrusage(resource.RUSAGE_SELF)
    divisor = 1024.0 * 1024.0 if platform.system() == "Darwin" else 1024.0
    return round(usage.ru_maxrss / divisor, 2)


def _start_bench_server(
    state_dir: Path, ts_port: int, on_hook: Any, *, max_hook_queue: int
) -> tuple[Any, SlotStore, int]:
    store = SlotStore(state_dir)
    cfg = FormConfig(
        state_dir=state_dir,
        host="127.0.0.1",
        port=0,
        turnstile_site_key="1x00000000000000000000AA",
        turnstile_secret_key="1x0000000000000000000000000000000AA",
        turnstile_expected_hostname="form.example.com",
        turnstile_verify_url=f"http://127.0.0.1:{ts_port}/siteverify",
        hook=HookConfig(callable_hook=on_hook),
        max_hook_queue=max_hook_queue,
        event_logger=lambda _ev: None,
    )
    server = build_server(cfg, store=store)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, store, server.server_address[1]


def run_lifecycle_benchmark(iterations: int = 200, concurrency: int = 8) -> dict[str, Any]:
    """Benchmark 1: Equivalent sequential vs concurrent 4-step lifecycles on clean state dirs."""
    turnstile = _MockTurnstileServer()
    threading.Thread(target=turnstile.serve_forever, daemon=True).start()
    ts_port = turnstile.server_address[1]

    hook_events: list[dict[str, Any]] = []
    hook_lock = threading.Lock()
    expected_hooks = iterations * 2
    hook_done = threading.Event()
    max_q = min(1024, max(64, iterations + 16))

    def _on_hook(payload: dict[str, Any]) -> None:
        with hook_lock:
            hook_events.append(payload)
            if len(hook_events) >= expected_hooks:
                hook_done.set()

    with tempfile.TemporaryDirectory(prefix="sf-bench-perf-") as tmp:
        tmp_path = Path(tmp)
        try:
            # Warmup on disposable state dir (excluded from measurements and hook count).
            warm_server, warm_store, warm_port = _start_bench_server(
                tmp_path / "state_warm", ts_port, lambda _p: None, max_hook_queue=64
            )
            try:
                warm = warm_store.create_slot("Warmup", ttl_seconds=120)
                st, _, body = _http_request("127.0.0.1", warm_port, "GET", f"/f/{warm.url_token}")
                assert st == 200
                csrf = _extract_csrf(body)
                form_data = urllib.parse.urlencode(
                    {
                        "csrf_token": csrf,
                        "cf-turnstile-response": "mock-token",
                        "secret": "warmup-secret",
                    }
                ).encode("utf-8")
                st, _, _ = _http_request(
                    "127.0.0.1",
                    warm_port,
                    "POST",
                    f"/f/{warm.url_token}",
                    body=form_data,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                assert st == 200
                assert warm_store.consume_value(warm.slot_id) == "warmup-secret"
            finally:
                warm_server.shutdown()
                warm_server.server_close()

            # Phase A: Sequential 4-step lifecycle on a clean state directory.
            seq_server, seq_store, seq_port = _start_bench_server(
                tmp_path / "state_seq", ts_port, _on_hook, max_hook_queue=max_q
            )
            create_ns: list[int] = []
            get_ns: list[int] = []
            post_ns: list[int] = []
            consume_ns: list[int] = []
            replay_ns: list[int] = []
            e2e_ns: list[int] = []
            replay_targets: list[tuple[str, bytes]] = []

            try:
                seq_start = time.perf_counter_ns()
                for i in range(iterations):
                    secret_val = f"bench-secret-{i}-{secrets.token_hex(8)}"
                    cycle_t0 = time.perf_counter_ns()

                    t0 = time.perf_counter_ns()
                    handle = seq_store.create_slot(
                        f"Bench {i}", ttl_seconds=180, metadata={"run": "seq"}
                    )
                    t1 = time.perf_counter_ns()
                    create_ns.append(t1 - t0)

                    t0 = time.perf_counter_ns()
                    st_get, _, html_body = _http_request(
                        "127.0.0.1", seq_port, "GET", f"/f/{handle.url_token}"
                    )
                    t1 = time.perf_counter_ns()
                    assert st_get == 200, f"GET failed: {st_get}"
                    get_ns.append(t1 - t0)

                    csrf = _extract_csrf(html_body)
                    encoded = urllib.parse.urlencode(
                        {
                            "csrf_token": csrf,
                            "cf-turnstile-response": f"tok-{i}",
                            "secret": secret_val,
                        }
                    ).encode("utf-8")

                    t0 = time.perf_counter_ns()
                    st_post, _, _ = _http_request(
                        "127.0.0.1",
                        seq_port,
                        "POST",
                        f"/f/{handle.url_token}",
                        body=encoded,
                        headers={
                            "Content-Type": "application/x-www-form-urlencoded",
                            "CF-Connecting-IP": "198.51.100.10",
                        },
                    )
                    t1 = time.perf_counter_ns()
                    assert st_post == 200, f"POST failed: {st_post}"
                    post_ns.append(t1 - t0)

                    t0 = time.perf_counter_ns()
                    consumed = seq_store.consume_value(handle.slot_id)
                    t1 = time.perf_counter_ns()
                    assert consumed == secret_val
                    consume_ns.append(t1 - t0)
                    e2e_ns.append(t1 - cycle_t0)

                    replay_targets.append((handle.url_token, encoded))

                seq_elapsed_s = (time.perf_counter_ns() - seq_start) / 1e9
                seq_ops_per_sec = round(iterations / seq_elapsed_s, 1)

                # Separate pass: measure replay 410 rejection latency without inflating lifecycle throughput.
                for tok, enc_body in replay_targets:
                    t0 = time.perf_counter_ns()
                    st_replay, _, _ = _http_request(
                        "127.0.0.1",
                        seq_port,
                        "POST",
                        f"/f/{tok}",
                        body=enc_body,
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                    )
                    t1 = time.perf_counter_ns()
                    assert st_replay == 410, f"Replay expected 410, got {st_replay}"
                    replay_ns.append(t1 - t0)
            finally:
                seq_server.shutdown()
                seq_server.server_close()

            # Phase B: Concurrent 4-step lifecycle on its own fresh state directory.
            conc_server, conc_store, conc_port = _start_bench_server(
                tmp_path / "state_conc", ts_port, _on_hook, max_hook_queue=max_q
            )
            try:
                def _concurrent_cycle(idx: int) -> int:
                    sval = f"conc-secret-{idx}-{secrets.token_hex(8)}"
                    t_start = time.perf_counter_ns()
                    h = conc_store.create_slot(
                        f"Conc {idx}", ttl_seconds=180, metadata={"run": "conc"}
                    )
                    st_g, _, body_g = _http_request(
                        "127.0.0.1", conc_port, "GET", f"/f/{h.url_token}"
                    )
                    assert st_g == 200
                    c_csrf = _extract_csrf(body_g)
                    enc = urllib.parse.urlencode(
                        {
                            "csrf_token": c_csrf,
                            "cf-turnstile-response": f"ctok-{idx}",
                            "secret": sval,
                        }
                    ).encode("utf-8")
                    st_p, _, _ = _http_request(
                        "127.0.0.1",
                        conc_port,
                        "POST",
                        f"/f/{h.url_token}",
                        body=enc,
                        headers={
                            "Content-Type": "application/x-www-form-urlencoded",
                            "CF-Connecting-IP": "198.51.100.10",
                        },
                    )
                    assert st_p == 200
                    got = conc_store.consume_value(h.slot_id)
                    assert got == sval
                    return time.perf_counter_ns() - t_start

                conc_start = time.perf_counter_ns()
                with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
                    conc_e2e_ns = list(pool.map(_concurrent_cycle, range(iterations)))
                conc_elapsed_s = (time.perf_counter_ns() - conc_start) / 1e9
                conc_ops_per_sec = round(iterations / conc_elapsed_s, 1)
            finally:
                conc_server.shutdown()
                conc_server.server_close()

            hook_done.wait(timeout=5.0)
            rss_mib = _get_rss_mib()

            return {
                "iterations": iterations,
                "concurrency": concurrency,
                "operations": {
                    "create_slot": _summarize_ms(create_ns),
                    "get_form": _summarize_ms(get_ns),
                    "post_submit": _summarize_ms(post_ns),
                    "consume_value": _summarize_ms(consume_ns),
                    "replay_reject_410": _summarize_ms(replay_ns),
                    "e2e_sequential": _summarize_ms(e2e_ns),
                    "e2e_concurrent": _summarize_ms(conc_e2e_ns),
                },
                "throughput": {
                    "sequential_lifecycles_per_sec": seq_ops_per_sec,
                    "concurrent_lifecycles_per_sec": conc_ops_per_sec,
                    "sequential_elapsed_s": round(seq_elapsed_s, 3),
                    "concurrent_elapsed_s": round(conc_elapsed_s, 3),
                },
                "hooks_received": len(hook_events),
                "server_rss_mib": rss_mib,
            }
        finally:
            turnstile.shutdown()
            turnstile.server_close()


def run_security_matrix() -> dict[str, Any]:
    """Benchmark 2: 14 real adversarial security scenarios against a live loopback server."""
    turnstile = _MockTurnstileServer()
    threading.Thread(target=turnstile.serve_forever, daemon=True).start()
    ts_port = turnstile.server_address[1]

    captured_events: list[dict[str, Any]] = []
    captured_hooks: list[dict[str, Any]] = []
    hook_event_flag = threading.Event()

    def _on_event(ev: dict[str, Any]) -> None:
        captured_events.append(ev)

    def _on_hook(payload: dict[str, Any]) -> None:
        captured_hooks.append(payload)
        hook_event_flag.set()

    fake_now = [time.time()]

    def _clock() -> float:
        return fake_now[0]

    results: list[dict[str, Any]] = []

    def record(name: str, passed: bool, detail: str) -> None:
        results.append({"scenario": name, "status": "PASS" if passed else "FAIL", "detail": detail})

    with tempfile.TemporaryDirectory(prefix="sf-bench-sec-") as tmp:
        tmp_path = Path(tmp)
        state_dir = tmp_path / "state"
        store = SlotStore(state_dir, clock=_clock)
        cfg = FormConfig(
            state_dir=state_dir,
            host="127.0.0.1",
            port=0,
            turnstile_site_key="1x00000000000000000000AA",
            turnstile_secret_key="1x0000000000000000000000000000000AA",
            turnstile_expected_hostname="form.example.com",
            turnstile_verify_url=f"http://127.0.0.1:{ts_port}/siteverify",
            hook=HookConfig(callable_hook=_on_hook),
            event_logger=_on_event,
        )
        server = build_server(cfg, store=store)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        srv_port = server.server_address[1]

        try:
            def _fresh_slot_with_csrf(label: str = "Audit", ttl: int = 120) -> tuple[Any, str]:
                h = store.create_slot(label, ttl_seconds=ttl)
                st, _, body = _http_request("127.0.0.1", srv_port, "GET", f"/f/{h.url_token}")
                assert st == 200
                return h, _extract_csrf(body)

            def _submit(token: str, fields: dict[str, str]) -> tuple[int, dict[str, str], str]:
                body = urllib.parse.urlencode(fields).encode("utf-8")
                return _http_request(
                    "127.0.0.1",
                    srv_port,
                    "POST",
                    f"/f/{token}",
                    body=body,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )

            # 1 & 2: Replay GET and Replay POST after valid consume
            h_rep, csrf_rep = _fresh_slot_with_csrf("Replay Test")
            st_ok, _, _ = _submit(
                h_rep.url_token,
                {"csrf_token": csrf_rep, "cf-turnstile-response": "ok", "secret": "once-only"},
            )
            st_rep_get, _, _ = _http_request(
                "127.0.0.1", srv_port, "GET", f"/f/{h_rep.url_token}"
            )
            st_rep_post, _, _ = _submit(
                h_rep.url_token,
                {"csrf_token": csrf_rep, "cf-turnstile-response": "ok", "secret": "replay"},
            )
            consumed_rep = store.consume_value(h_rep.slot_id)
            record(
                "1. Replay GET after submit",
                st_ok == 200 and st_rep_get == 410 and consumed_rep == "once-only",
                f"initial={st_ok}, replay_get={st_rep_get}",
            )
            record(
                "2. Replay POST after submit",
                st_rep_post == 410 and store.consume_value(h_rep.slot_id) is None,
                f"replay_post={st_rep_post}, second_consume=None",
            )

            # 3: Expired token
            h_exp, csrf_exp = _fresh_slot_with_csrf("Expiry Test", ttl=15)
            fake_now[0] += 30.0
            st_exp_get, _, _ = _http_request(
                "127.0.0.1", srv_port, "GET", f"/f/{h_exp.url_token}"
            )
            st_exp_post, _, _ = _submit(
                h_exp.url_token,
                {"csrf_token": csrf_exp, "cf-turnstile-response": "ok", "secret": "late"},
            )
            record(
                "3. Expired token rejected",
                st_exp_get == 410 and st_exp_post == 410,
                f"expired_get={st_exp_get}, expired_post={st_exp_post}",
            )

            # 4: 5-attempt brute-force burn
            h_bf, csrf_bf = _fresh_slot_with_csrf("Brute Force")
            statuses_bf = []
            for _ in range(5):
                st_bad, _, _ = _submit(
                    h_bf.url_token,
                    {"csrf_token": "wrong", "cf-turnstile-response": "ok", "secret": "guess"},
                )
                statuses_bf.append(st_bad)
            st_after_burn, _, _ = _submit(
                h_bf.url_token,
                {
                    "csrf_token": csrf_bf,
                    "cf-turnstile-response": "ok",
                    "secret": "valid-after-burn",
                },
            )
            record(
                "4. 5-attempt brute-force burn",
                statuses_bf[:4] == [403, 403, 403, 403]
                and statuses_bf[4] == 410
                and st_after_burn == 410
                and store.consume_value(h_bf.slot_id) is None,
                f"attempts={statuses_bf}, 6th_valid={st_after_burn}",
            )

            # 5: Missing CSRF
            h_mcsrf, _ = _fresh_slot_with_csrf("Missing CSRF")
            st_mcsrf, _, _ = _submit(
                h_mcsrf.url_token,
                {"cf-turnstile-response": "ok", "secret": "no-csrf"},
            )
            record(
                "5. Missing CSRF blocked",
                st_mcsrf == 403 and store.consume_value(h_mcsrf.slot_id) is None,
                f"status={st_mcsrf}",
            )

            # 6: Wrong CSRF
            h_wcsrf, _ = _fresh_slot_with_csrf("Wrong CSRF")
            st_wcsrf, _, _ = _submit(
                h_wcsrf.url_token,
                {"csrf_token": "forged-token", "cf-turnstile-response": "ok", "secret": "bad-csrf"},
            )
            record(
                "6. Wrong CSRF blocked",
                st_wcsrf == 403 and store.consume_value(h_wcsrf.slot_id) is None,
                f"status={st_wcsrf}",
            )

            # 7: Failed Turnstile
            h_ft, csrf_ft = _fresh_slot_with_csrf("Failed Turnstile")
            with turnstile.lock:
                turnstile.mode = "fail"
            st_ft, _, _ = _submit(
                h_ft.url_token,
                {"csrf_token": csrf_ft, "cf-turnstile-response": "bot-token", "secret": "bot"},
            )
            with turnstile.lock:
                turnstile.mode = "ok"
            record(
                "7. Failed Turnstile blocked",
                st_ft == 403 and store.consume_value(h_ft.slot_id) is None,
                f"status={st_ft}",
            )

            # 8: Spoofed Turnstile hostname
            h_host, csrf_host = _fresh_slot_with_csrf("Spoofed Host")
            with turnstile.lock:
                turnstile.mode = "bad_host"
            st_host, _, _ = _submit(
                h_host.url_token,
                {"csrf_token": csrf_host, "cf-turnstile-response": "ok", "secret": "spoof-host"},
            )
            with turnstile.lock:
                turnstile.mode = "ok"
            record(
                "8. Spoofed Turnstile hostname blocked",
                st_host == 403 and store.consume_value(h_host.slot_id) is None,
                f"status={st_host}",
            )

            # 9: Spoofed Turnstile action
            h_act, csrf_act = _fresh_slot_with_csrf("Spoofed Action")
            with turnstile.lock:
                turnstile.mode = "bad_action"
            st_act, _, _ = _submit(
                h_act.url_token,
                {"csrf_token": csrf_act, "cf-turnstile-response": "ok", "secret": "spoof-act"},
            )
            with turnstile.lock:
                turnstile.mode = "ok"
            record(
                "9. Spoofed Turnstile action blocked",
                st_act == 403 and store.consume_value(h_act.slot_id) is None,
                f"status={st_act}",
            )

            # 10: Non-loopback 0.0.0.0 bind refusal
            refused_non_loopback = False
            try:
                build_server(FormConfig(state_dir=state_dir, host="0.0.0.0", port=0))
            except ValueError:
                refused_non_loopback = True
            record(
                "10. Non-loopback 0.0.0.0 bind refused",
                refused_non_loopback,
                "raised ValueError on host=0.0.0.0",
            )

            # 11: Fail-closed 503 without keys
            fc_state = tmp_path / "fc_state"
            fc_cfg = FormConfig(
                state_dir=fc_state,
                host="127.0.0.1",
                port=0,
                turnstile_site_key=None,
                turnstile_secret_key=None,
                event_logger=lambda _ev: None,
            )
            fc_srv = build_server(fc_cfg)
            threading.Thread(target=fc_srv.serve_forever, daemon=True).start()
            fc_port = fc_srv.server_address[1]
            try:
                fc_h = fc_srv.slot_store.create_slot("FailClosed", ttl_seconds=60)
                st_hz, _, body_hz = _http_request("127.0.0.1", fc_port, "GET", "/healthz")
                hz_data = json.loads(body_hz)
                st_fc_get, _, _ = _http_request(
                    "127.0.0.1", fc_port, "GET", f"/f/{fc_h.url_token}"
                )
                st_fc_post, _, _ = _http_request(
                    "127.0.0.1",
                    fc_port,
                    "POST",
                    f"/f/{fc_h.url_token}",
                    body=b"secret=x",
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                record(
                    "11. Fail-closed 503 without Turnstile keys",
                    st_hz == 200
                    and hz_data.get("turnstile_configured") is False
                    and st_fc_get == 503
                    and st_fc_post == 503,
                    f"healthz_configured={hz_data.get('turnstile_configured')}, get={st_fc_get}, post={st_fc_post}",
                )
            finally:
                fc_srv.shutdown()
                fc_srv.server_close()

            # 12: Oversized payload & chunked transfer encoding -> 413
            h_big, csrf_big = _fresh_slot_with_csrf("Oversized")
            huge_body = urllib.parse.urlencode(
                {
                    "csrf_token": csrf_big,
                    "cf-turnstile-response": "ok",
                    "secret": "A" * 10000,
                }
            ).encode("utf-8")
            st_big, _, _ = _http_request(
                "127.0.0.1",
                srv_port,
                "POST",
                f"/f/{h_big.url_token}",
                body=huge_body,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            sock = socket.create_connection(("127.0.0.1", srv_port), timeout=5)
            try:
                raw_req = (
                    f"POST /f/{h_big.url_token} HTTP/1.1\r\n"
                    "Host: 127.0.0.1\r\n"
                    "Transfer-Encoding: chunked\r\n"
                    "Content-Type: application/x-www-form-urlencoded\r\n"
                    "\r\n"
                    "5\r\na=123\r\n0\r\n\r\n"
                ).encode("ascii")
                sock.sendall(raw_req)
                chunked_resp = sock.recv(4096).decode("ascii", errors="replace")
            finally:
                sock.close()
            st_chunked_ok = chunked_resp.startswith("HTTP/1.1 413")
            record(
                "12. Oversized & chunked payload rejected (413)",
                st_big == 413 and st_chunked_ok,
                f"oversized={st_big}, chunked_413={st_chunked_ok}",
            )

            # 13: Symlink swap attack on state/value file
            decoy = tmp_path / "decoy.txt"
            decoy.write_text("DO_NOT_TOUCH", encoding="utf-8")
            os.chmod(decoy, 0o600)
            h_sym = store.create_slot("Symlink Swap", ttl_seconds=120)
            vpath = store.value_path(h_sym.slot_id)
            os.symlink(decoy, vpath)
            symlink_blocked = False
            try:
                store.consume_value(h_sym.slot_id)
            except SecurityError:
                symlink_blocked = True
            decoy_intact = decoy.exists() and decoy.read_text(encoding="utf-8") == "DO_NOT_TOUCH"
            os.unlink(vpath)
            record(
                "13. Symlink swap attack refused",
                symlink_blocked and decoy_intact,
                f"raised_SecurityError={symlink_blocked}, decoy_intact={decoy_intact}",
            )

            # 14: Hook / Log / Disk / HTTP Response canary-leak scan
            captured_events.clear()
            captured_hooks.clear()
            hook_event_flag.clear()

            canary_secret = f"CANARY-SECRET-{secrets.token_hex(16)}"
            h_leak, csrf_leak = _fresh_slot_with_csrf("Leak Scan")
            st_leak_get, _, body_leak_get = _http_request(
                "127.0.0.1", srv_port, "GET", f"/f/{h_leak.url_token}"
            )
            st_leak_post, _, body_leak_post = _submit(
                h_leak.url_token,
                {
                    "csrf_token": csrf_leak,
                    "cf-turnstile-response": "ok",
                    "secret": canary_secret,
                },
            )
            hook_event_flag.wait(timeout=3.0)

            meta_bytes = (store.slots_dir / f"{h_leak.slot_id}.json").read_text(encoding="utf-8")
            index_bytes = store.index_path.read_text(encoding="utf-8")
            consumed_canary = store.consume_value(h_leak.slot_id)
            disk_after_consume = ""
            for p in state_dir.rglob("*"):
                if p.is_file():
                    disk_after_consume += p.read_text(encoding="utf-8", errors="ignore")

            combined_surface = "\n".join(
                [
                    body_leak_get,
                    body_leak_post,
                    json.dumps(captured_events),
                    json.dumps(captured_hooks),
                    meta_bytes,
                    index_bytes,
                    disk_after_consume,
                ]
            )
            secret_matches = combined_surface.count(canary_secret)
            token_matches = combined_surface.count(h_leak.url_token)
            record(
                "14. Zero canary leak matches (HTTP/events/meta/hooks/state files)",
                st_leak_get == 200
                and st_leak_post == 200
                and consumed_canary == canary_secret
                and len(captured_hooks) >= 1
                and secret_matches == 0
                and token_matches == 0,
                f"secret_leak_matches={secret_matches}, token_leak_matches={token_matches}, hooks={len(captured_hooks)}",
            )

        finally:
            server.shutdown()
            server.server_close()
            turnstile.shutdown()
            turnstile.server_close()

    passed_count = sum(1 for r in results if r["status"] == "PASS")
    return {
        "total": len(results),
        "passed": passed_count,
        "failed": len(results) - passed_count,
        "scenarios": results,
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    env = report["environment"]
    perf = report["benchmark_1_lifecycle"]
    sec = report["benchmark_2_security_matrix"]
    ops = perf["operations"]
    tp = perf["throughput"]

    lines = [
        "# secure-forms Benchmark & Adversarial Security Audit Report",
        "",
        f"- **Timestamp (UTC):** `{env['timestamp_utc']}`",
        f"- **Python:** `{env['python_version']}`",
        f"- **Platform:** `{env['platform']}` ({env['cpu_count']} CPUs)",
        f"- **Lifecycle workload:** `{perf['iterations']}` sequential + `{perf['iterations']}` concurrent (`{perf['concurrency']}` threads), each running identical 4-step `create -> GET -> POST -> consume` lifecycles on separate clean state directories",
        f"- **Benchmark process RSS (server + mock verifier + client threads):** `{perf['server_rss_mib']} MiB`",
        "- **Scope note:** Synthetic loopback Turnstile verifier (excludes internet RTT); untrimmed `perf_counter_ns` samples; `POST` times async hook scheduling (not callback completion); durable `fsync` on slot writes, secret value writes, and NUL wipes (rebuildable `token_index.json` written atomically without `fsync`).",
        "",
        "## Benchmark 1: Single-Use Lifecycle Latency & Throughput",
        "",
        "| Operation | N | p50 (ms) | p95 (ms) | p99 (ms) | Mean (ms) |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    labels = [
        ("create_slot", "`create_slot` (256-bit token + SHA-256 + `0600` JSON)"),
        ("get_form", "`GET /f/<token>` (hash lookup + HTML render)"),
        ("post_submit", "`POST /f/<token>` (CSRF + Turnstile + `0600` write + burn + schedule hook)"),
        ("consume_value", "`consume_value` (atomic claim + NUL wipe + unlink)"),
        ("replay_reject_410", "Replay `POST /f/<token>` (`410 Gone`, separate pass)"),
        ("e2e_sequential", "Full 4-step lifecycle (sequential, clean state dir)"),
        ("e2e_concurrent", f"Full 4-step lifecycle ({perf['concurrency']} concurrent threads, clean state dir)"),
    ]
    for key, label in labels:
        row = ops[key]
        lines.append(
            f"| {label} | {row['n']} | {row['p50_ms']:.3f} | {row['p95_ms']:.3f} | "
            f"{row['p99_ms']:.3f} | {row['mean_ms']:.3f} |"
        )

    lines.extend(
        [
            "",
            f"- **Sequential 4-step throughput:** `{tp['sequential_lifecycles_per_sec']} lifecycles/sec` ({tp['sequential_elapsed_s']}s)",
            f"- **Concurrent 4-step throughput ({perf['concurrency']} threads):** `{tp['concurrent_lifecycles_per_sec']} lifecycles/sec` ({tp['concurrent_elapsed_s']}s)",
            f"- **Async hooks delivered:** `{perf['hooks_received']} / {perf['iterations'] * 2}`",
            "",
            f"## Benchmark 2: Adversarial Security Invariant Matrix ({sec['passed']}/{sec['total']} PASS)",
            "",
            "| Scenario | Result | Evidence |",
            "| --- | :---: | --- |",
        ]
    )
    for item in sec["scenarios"]:
        lines.append(f"| {item['scenario']} | **{item['status']}** | `{item['detail']}` |")
    lines.append("")
    return "\n".join(lines)


def run_all(
    *,
    iterations: int = 200,
    concurrency: int = 8,
    output_dir: str | Path | None = None,
) -> dict[str, Any]:
    report: dict[str, Any] = {
        "environment": {
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "python_version": platform.python_version(),
            "platform": f"{platform.system()} {platform.machine()}",
            "cpu_count": os.cpu_count() or 1,
        },
        "benchmark_1_lifecycle": run_lifecycle_benchmark(
            iterations=iterations, concurrency=concurrency
        ),
        "benchmark_2_security_matrix": run_security_matrix(),
    }

    if output_dir is not None:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "benchmark_report.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (out / "benchmark_report.md").write_text(
            render_markdown_report(report), encoding="utf-8"
        )
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run secure-forms benchmarks and security audit.")
    parser.add_argument("--iterations", type=int, default=200, help="Lifecycle iterations (default: 200)")
    parser.add_argument("--concurrency", type=int, default=8, help="Concurrent threads (default: 8)")
    parser.add_argument(
        "--output",
        default="/tmp/secure-forms-bench",
        help="Output directory for Markdown and JSON reports",
    )
    args = parser.parse_args(argv)
    report = run_all(
        iterations=args.iterations,
        concurrency=args.concurrency,
        output_dir=args.output,
    )
    md = render_markdown_report(report)
    print(md)
    sec = report["benchmark_2_security_matrix"]
    return 0 if sec["passed"] == sec["total"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
