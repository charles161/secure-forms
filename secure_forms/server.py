"""Loopback-only, fail-closed, Turnstile-verified single-use secret form HTTP server."""

from __future__ import annotations

import functools
import hmac
import html
import ipaddress
import json
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from .hooks import HookConfig, build_hook_payload, dispatch_hook
from .store import (
    ABSOLUTE_MAX_SECRET_BYTES,
    DEFAULT_MAX_SECRET_BYTES,
    SecurityError,
    SlotStore,
    StoreError,
    hash_url_token,
    validate_url_token_format,
)

ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
DEFAULT_TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
TURNSTILE_ACTION = "secret_submit"
DEFAULT_MAX_BODY_BYTES = 8192
MAX_TURNSTILE_RESPONSE_BYTES = 65536
MAX_TURNSTILE_TOKEN_CHARS = 4096
DEFAULT_MAX_HOOK_QUEUE = 64
DEFAULT_HOOK_SHUTDOWN_TIMEOUT = 5.0

_ASCII_DECIMAL_RE = re.compile(r"^[0-9]+$")

CONTENT_SECURITY_POLICY = (
    "default-src 'none'; "
    "script-src https://challenges.cloudflare.com; "
    "frame-src https://challenges.cloudflare.com; "
    "connect-src https://challenges.cloudflare.com; "
    "style-src 'unsafe-inline'; "
    "form-action 'self'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)

SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0"),
    ("Pragma", "no-cache"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", CONTENT_SECURITY_POLICY),
)

_SAFE_EVENT_KEYS = frozenset(
    {
        "event",
        "ts",
        "method",
        "route",
        "status",
        "slot_id",
        "reason",
        "byte_length",
        "attempts",
        "max_attempts",
        "hook_kind",
        "hook_ok",
        "hook_error",
    }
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


def validate_loopback_host(host: str) -> str:
    if not isinstance(host, str):
        raise ValueError("host must be a string")
    normalized = host.strip().lower()
    if normalized not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing non-loopback bind host {host!r}; allowed hosts are 127.0.0.1, ::1, localhost"
        )
    return normalized


def _validate_verify_url(url: str) -> str:
    if not isinstance(url, str):
        raise ValueError("turnstile_verify_url must be a string")
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https" and host:
        return url
    if scheme == "http" and host in ALLOWED_LOOPBACK_HOSTS:
        return url
    raise ValueError(
        "turnstile_verify_url must use https (or http strictly on loopback for local testing)"
    )


def _sanitize_remote_ip(raw_ip: str | None) -> str | None:
    if not raw_ip or not isinstance(raw_ip, str):
        return None
    candidate = raw_ip.strip()
    if not candidate or len(candidate) > 64:
        return None
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


@dataclass(frozen=True)
class TurnstileResult:
    ok: bool
    reason: str
    hostname: str | None = None
    action: str | None = None
    challenge_ts: str | None = None
    idempotency_key: str | None = None
    error_codes: tuple[str, ...] = ()


def verify_turnstile(
    *,
    secret_key: str,
    token: str,
    expected_hostname: str | None = None,
    expected_action: str = TURNSTILE_ACTION,
    remote_ip: str | None = None,
    idempotency_key: str | None = None,
    verify_url: str = DEFAULT_TURNSTILE_VERIFY_URL,
    timeout_seconds: float = 5.0,
) -> TurnstileResult:
    """Verify a Cloudflare Turnstile response token via siteverify."""
    if not secret_key or not isinstance(secret_key, str):
        return TurnstileResult(ok=False, reason="missing_secret_key")
    if (
        not token
        or not isinstance(token, str)
        or len(token) > MAX_TURNSTILE_TOKEN_CHARS
    ):
        return TurnstileResult(ok=False, reason="missing_turnstile_token")

    _validate_verify_url(verify_url)
    idem_key = idempotency_key or str(uuid.uuid4())

    body_dict: dict[str, Any] = {
        "secret": secret_key,
        "response": token,
        "idempotency_key": idem_key,
    }
    clean_ip = _sanitize_remote_ip(remote_ip)
    if clean_ip is not None:
        body_dict["remoteip"] = clean_ip

    payload = json.dumps(body_dict, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        verify_url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "secure-forms/1.0",
        },
        method="POST",
    )
    opener = _build_no_redirect_opener()
    try:
        with opener.open(req, timeout=timeout_seconds) as resp:
            raw = resp.read(MAX_TURNSTILE_RESPONSE_BYTES + 1)
            if len(raw) > MAX_TURNSTILE_RESPONSE_BYTES:
                return TurnstileResult(
                    ok=False, reason="verifier_response_too_large", idempotency_key=idem_key
                )
            data = json.loads(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return TurnstileResult(ok=False, reason="verifier_error", idempotency_key=idem_key)

    if not isinstance(data, dict):
        return TurnstileResult(
            ok=False, reason="verifier_invalid_payload", idempotency_key=idem_key
        )

    raw_codes = data.get("error-codes")
    error_codes = (
        tuple(str(c) for c in raw_codes)
        if isinstance(raw_codes, list)
        else ()
    )

    if data.get("success") is not True:
        return TurnstileResult(
            ok=False,
            reason="turnstile_rejected",
            hostname=data.get("hostname") if isinstance(data.get("hostname"), str) else None,
            action=data.get("action") if isinstance(data.get("action"), str) else None,
            challenge_ts=(
                data.get("challenge_ts") if isinstance(data.get("challenge_ts"), str) else None
            ),
            idempotency_key=idem_key,
            error_codes=error_codes,
        )

    actual_action = data.get("action") if isinstance(data.get("action"), str) else None
    if expected_action and actual_action != expected_action:
        return TurnstileResult(
            ok=False,
            reason="action_mismatch",
            hostname=data.get("hostname") if isinstance(data.get("hostname"), str) else None,
            action=actual_action,
            challenge_ts=(
                data.get("challenge_ts") if isinstance(data.get("challenge_ts"), str) else None
            ),
            idempotency_key=idem_key,
            error_codes=error_codes,
        )

    actual_hostname = data.get("hostname") if isinstance(data.get("hostname"), str) else None
    if expected_hostname:
        if not actual_hostname or actual_hostname.lower() != expected_hostname.strip().lower():
            return TurnstileResult(
                ok=False,
                reason="hostname_mismatch",
                hostname=actual_hostname,
                action=actual_action,
                challenge_ts=(
                    data.get("challenge_ts")
                    if isinstance(data.get("challenge_ts"), str)
                    else None
                ),
                idempotency_key=idem_key,
                error_codes=error_codes,
            )

    return TurnstileResult(
        ok=True,
        reason="ok",
        hostname=actual_hostname,
        action=actual_action,
        challenge_ts=(
            data.get("challenge_ts") if isinstance(data.get("challenge_ts"), str) else None
        ),
        idempotency_key=idem_key,
        error_codes=error_codes,
    )


@dataclass(frozen=True)
class FormConfig:
    """Configuration for the loopback single-use secret form server."""

    state_dir: Path | str
    host: str = "127.0.0.1"
    port: int = 8765
    turnstile_site_key: str | None = None
    turnstile_secret_key: str | None = field(default=None, repr=False)
    turnstile_expected_hostname: str | None = None
    turnstile_verify_url: str = DEFAULT_TURNSTILE_VERIFY_URL
    turnstile_timeout_seconds: float = 5.0
    turnstile_verifier: Callable[..., TurnstileResult] | None = None
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    max_secret_bytes: int = DEFAULT_MAX_SECRET_BYTES
    hook: HookConfig | None = None
    max_hook_queue: int = DEFAULT_MAX_HOOK_QUEUE
    hook_shutdown_timeout_seconds: float = DEFAULT_HOOK_SHUTDOWN_TIMEOUT
    public_base_url: str | None = None
    event_logger: Callable[[dict[str, Any]], None] | None = None

    def __post_init__(self) -> None:
        normalized_host = validate_loopback_host(self.host)
        object.__setattr__(self, "host", normalized_host)
        object.__setattr__(self, "state_dir", Path(self.state_dir))
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not (0 <= self.port <= 65535):
            raise ValueError("port must be an integer between 0 and 65535")
        if self.turnstile_site_key is not None and not isinstance(self.turnstile_site_key, str):
            raise ValueError("turnstile_site_key must be a string or None")
        if self.turnstile_secret_key is not None and not isinstance(
            self.turnstile_secret_key, str
        ):
            raise ValueError("turnstile_secret_key must be a string or None")
        if self.turnstile_expected_hostname is not None and not isinstance(
            self.turnstile_expected_hostname, str
        ):
            raise ValueError("turnstile_expected_hostname must be a string or None")
        if isinstance(self.max_body_bytes, bool) or not isinstance(self.max_body_bytes, int):
            raise ValueError("max_body_bytes must be an integer")
        if not (1 <= self.max_body_bytes <= 65536):
            raise ValueError("max_body_bytes must be between 1 and 65536")
        if isinstance(self.max_secret_bytes, bool) or not isinstance(self.max_secret_bytes, int):
            raise ValueError("max_secret_bytes must be an integer")
        if not (1 <= self.max_secret_bytes <= ABSOLUTE_MAX_SECRET_BYTES):
            raise ValueError(
                f"max_secret_bytes must be between 1 and {ABSOLUTE_MAX_SECRET_BYTES}"
            )
        if isinstance(self.max_hook_queue, bool) or not isinstance(self.max_hook_queue, int):
            raise ValueError("max_hook_queue must be an integer")
        if not (1 <= self.max_hook_queue <= 1024):
            raise ValueError("max_hook_queue must be between 1 and 1024")
        if isinstance(self.hook_shutdown_timeout_seconds, bool) or not isinstance(
            self.hook_shutdown_timeout_seconds, (int, float)
        ):
            raise ValueError("hook_shutdown_timeout_seconds must be a number")
        if not (0.1 <= float(self.hook_shutdown_timeout_seconds) <= 30.0):
            raise ValueError("hook_shutdown_timeout_seconds must be between 0.1 and 30.0")
        _validate_verify_url(self.turnstile_verify_url)

    @property
    def turnstile_configured(self) -> bool:
        return bool(
            isinstance(self.turnstile_site_key, str)
            and self.turnstile_site_key.strip()
            and isinstance(self.turnstile_secret_key, str)
            and self.turnstile_secret_key.strip()
        )


def _default_event_logger(event: dict[str, Any]) -> None:
    sys.stderr.write(json.dumps(event, separators=(",", ":"), sort_keys=True) + "\n")
    sys.stderr.flush()


def _render_form_html(
    *,
    label: str,
    prompt: str | None,
    csrf_token: str,
    site_key: str,
    max_secret_bytes: int,
    remaining_seconds: int,
) -> str:
    esc_label = html.escape(label, quote=True)
    esc_csrf = html.escape(csrf_token, quote=True)
    esc_site_key = html.escape(site_key, quote=True)
    prompt_block = ""
    if prompt:
        prompt_block = f'<p class="prompt">{html.escape(prompt, quote=True)}</p>'
    mins, secs = divmod(max(0, remaining_seconds), 60)
    ttl_text = f"{mins}m {secs:02d}s" if mins else f"{secs}s"

    return (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="referrer" content="no-referrer">\n'
        "<title>Secure Single-Use Handoff</title>\n"
        "<style>\n"
        ":root{color-scheme:dark;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;}\n"
        "*{box-sizing:border-box;}\n"
        "body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;"
        "padding:20px;background:#0b0f14;color:#e6edf3;}\n"
        "main{width:100%;max-width:420px;background:#131a22;border:1px solid #263241;"
        "border-radius:14px;padding:24px;box-shadow:0 16px 40px rgba(0,0,0,.45);}\n"
        ".badge{display:inline-block;font-size:12px;letter-spacing:.04em;text-transform:uppercase;"
        "color:#7dd3fc;background:#0c2231;border:1px solid #164e63;padding:4px 10px;"
        "border-radius:999px;margin-bottom:12px;}\n"
        "h1{margin:0 0 8px;font-size:20px;line-height:1.3;color:#f8fafc;}\n"
        ".prompt{margin:0 0 16px;font-size:14px;line-height:1.5;color:#9fb0c3;}\n"
        "label{display:block;font-size:13px;font-weight:600;color:#cbd5e1;margin-bottom:8px;}\n"
        "input[type=password]{width:100%;padding:12px 14px;font-size:16px;color:#f8fafc;"
        "background:#0b0f14;border:1px solid #334155;border-radius:10px;outline:none;}\n"
        "input[type=password]:focus{border-color:#38bdf8;box-shadow:0 0 0 3px rgba(56,189,248,.18);}\n"
        ".widget{margin:16px 0;min-height:65px;}\n"
        "button{width:100%;padding:12px 16px;font-size:15px;font-weight:600;color:#06121b;"
        "background:#38bdf8;border:0;border-radius:10px;cursor:pointer;}\n"
        "button:hover{background:#7dd3fc;}\n"
        ".meta{margin-top:14px;font-size:12px;color:#7b8da0;display:flex;justify-content:space-between;}\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        "<main>\n"
        '<div class="badge">Single-Use &bull; Zero-Log</div>\n'
        f"<h1>{esc_label}</h1>\n"
        f"{prompt_block}\n"
        '<form method="POST" action="" autocomplete="off">\n'
        f'<input type="hidden" name="csrf_token" value="{esc_csrf}">\n'
        '<label for="secret">Secret Value</label>\n'
        f'<input id="secret" name="secret" type="password" required '
        f'maxlength="{max_secret_bytes}" autocomplete="off" autocorrect="off" '
        f'autocapitalize="off" spellcheck="false" placeholder="Enter value">\n'
        '<div class="widget">\n'
        f'<div class="cf-turnstile" data-sitekey="{esc_site_key}" '
        f'data-action="{TURNSTILE_ACTION}" data-theme="dark"></div>\n'
        "</div>\n"
        '<button type="submit">Submit &amp; Burn Link</button>\n'
        "</form>\n"
        f'<div class="meta"><span>Expires in {ttl_text}</span><span>Link burns on submit</span></div>\n'
        "</main>\n"
        '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>\n'
        "</body>\n"
        "</html>\n"
    )


def _render_status_html(title: str, message: str) -> str:
    esc_title = html.escape(title, quote=True)
    esc_msg = html.escape(message, quote=True)
    return (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="referrer" content="no-referrer">\n'
        f"<title>{esc_title}</title>\n"
        "<style>\n"
        ":root{color-scheme:dark;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;}\n"
        "body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;"
        "padding:20px;background:#0b0f14;color:#e6edf3;}\n"
        "main{width:100%;max-width:420px;background:#131a22;border:1px solid #263241;"
        "border-radius:14px;padding:24px;text-align:center;}\n"
        "h1{margin:0 0 10px;font-size:20px;color:#f8fafc;}\n"
        "p{margin:0;font-size:14px;line-height:1.5;color:#9fb0c3;}\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        "<main>\n"
        f"<h1>{esc_title}</h1>\n"
        f"<p>{esc_msg}</p>\n"
        "</main>\n"
        "</body>\n"
        "</html>\n"
    )


class SecureFormHTTPServer(ThreadingHTTPServer):
    """Loopback-only ThreadingHTTPServer with bounded async hook pool and backlog."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        *,
        config: FormConfig,
        store: SlotStore,
    ) -> None:
        if not isinstance(server_address, tuple) or len(server_address) < 2:
            raise ValueError("server_address must be a (host, port) tuple")
        validated_host = validate_loopback_host(str(server_address[0]))
        validate_loopback_host(config.host)
        self.form_config = config
        self.slot_store = store
        self.hook_executor = ThreadPoolExecutor(
            max_workers=4, thread_name_prefix="secure-forms-hook"
        )
        self._hook_sem = threading.BoundedSemaphore(config.max_hook_queue)
        self._hook_cond = threading.Condition()
        self._hook_pending = 0
        self._event_logger = config.event_logger or _default_event_logger
        super().__init__((validated_host, int(server_address[1])), handler_class)

    def emit_event(self, event: str, **fields: Any) -> None:
        payload: dict[str, Any] = {
            "event": event,
            "ts": int(time.time()),
        }
        for k, v in fields.items():
            if k in _SAFE_EVENT_KEYS and v is not None:
                payload[k] = v
        try:
            self._event_logger(payload)
        except Exception:  # noqa: BLE001
            pass

    def submit_hook_async(self, payload: dict[str, Any]) -> bool:
        hook_cfg = self.form_config.hook
        if hook_cfg is None:
            return False
        if not self._hook_sem.acquire(blocking=False):
            self.emit_event(
                "hook_dropped",
                slot_id=payload.get("slot_id"),
                reason="hook_queue_full",
            )
            return False

        with self._hook_cond:
            self._hook_pending += 1

        def _run() -> None:
            try:
                results = dispatch_hook(hook_cfg, payload)
                for res in results:
                    self.emit_event(
                        "hook_dispatched",
                        slot_id=payload.get("slot_id"),
                        hook_kind=res.kind,
                        hook_ok=res.ok,
                        hook_error=res.error,
                    )
            finally:
                self._hook_sem.release()
                with self._hook_cond:
                    self._hook_pending -= 1
                    if self._hook_pending == 0:
                        self._hook_cond.notify_all()

        try:
            self.hook_executor.submit(_run)
            return True
        except RuntimeError:
            self._hook_sem.release()
            with self._hook_cond:
                self._hook_pending -= 1
                if self._hook_pending == 0:
                    self._hook_cond.notify_all()
            return False

    def server_close(self) -> None:
        try:
            deadline = time.monotonic() + float(self.form_config.hook_shutdown_timeout_seconds)
            with self._hook_cond:
                while self._hook_pending > 0:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    self._hook_cond.wait(timeout=remaining)
            self.hook_executor.shutdown(wait=False, cancel_futures=True)
        finally:
            super().server_close()


class _SecureFormHTTPServerV6(SecureFormHTTPServer):
    address_family = socket.AF_INET6


def _extract_form_token(raw_path: str) -> str | None:
    parsed = urllib.parse.urlsplit(raw_path)
    path = parsed.path
    if not path.startswith("/f/"):
        return None
    token = path[3:]
    if "/" in token or not token:
        return None
    return token


def _first_field(form: dict[str, list[str]], key: str) -> str:
    vals = form.get(key)
    if not vals:
        return ""
    return vals[0]


class SecureFormRequestHandler(BaseHTTPRequestHandler):
    """Zero-token-logging request handler with strict security headers."""

    server_version = "secure-forms"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    server: SecureFormHTTPServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Suppress stdlib request logging completely (prevents token/path leakage).
        return

    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        return

    def log_error(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
        *,
        close_connection: bool = False,
        head_only: bool = False,
    ) -> None:
        if close_connection:
            self.close_connection = True
        omit_body = head_only or (getattr(self, "command", "") == "HEAD")
        self.send_response(status)
        for header_name, header_val in SECURITY_HEADERS:
            self.send_header(header_name, header_val)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if not omit_body:
            self.wfile.write(body)
        if close_connection:
            self.wfile.flush()

    def _send_html(
        self,
        status: int,
        html_body: str,
        *,
        close_connection: bool = False,
        head_only: bool = False,
    ) -> None:
        self._send_bytes(
            status,
            "text/html; charset=utf-8",
            html_body.encode("utf-8"),
            close_connection=close_connection,
            head_only=head_only,
        )

    def _send_json(
        self,
        status: int,
        data: dict[str, Any],
        *,
        close_connection: bool = False,
        head_only: bool = False,
    ) -> None:
        body = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
        self._send_bytes(
            status,
            "application/json; charset=utf-8",
            body,
            close_connection=close_connection,
            head_only=head_only,
        )

    def send_error(
        self, code: int, message: str | None = None, explain: str | None = None
    ) -> None:
        try:
            short = HTTPStatus(code).phrase
        except ValueError:
            short = "Error"
        self._send_html(
            code,
            _render_status_html(short, f"{short}."),
            close_connection=(code >= 400),
            head_only=(getattr(self, "command", "") == "HEAD"),
        )

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/healthz":
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "turnstile_configured": self.server.form_config.turnstile_configured,
                },
            )
            return

        token = _extract_form_token(self.path)
        if token is None:
            self._send_html(
                HTTPStatus.NOT_FOUND,
                _render_status_html("Not Found", "The requested resource does not exist."),
            )
            self.server.emit_event("http_request", method="GET", route="/other", status=404)
            return

        cfg = self.server.form_config
        if not cfg.turnstile_configured:
            self._send_html(
                HTTPStatus.SERVICE_UNAVAILABLE,
                _render_status_html(
                    "Service Unavailable",
                    "Bot protection is not configured. Refusing to accept secrets.",
                ),
            )
            self.server.emit_event(
                "http_request",
                method="GET",
                route="/f/:token",
                status=503,
                reason="turnstile_unconfigured",
            )
            return

        if not validate_url_token_format(token):
            self._send_html(
                HTTPStatus.GONE,
                _render_status_html(
                    "Link Unavailable",
                    "This link is invalid, expired, or has already been used.",
                ),
            )
            self.server.emit_event(
                "http_request",
                method="GET",
                route="/f/:token",
                status=410,
                reason="invalid_token_format",
            )
            return

        store = self.server.slot_store
        try:
            record = store.find_slot_by_token(token)
        except SecurityError:
            self.server.emit_event(
                "security_error",
                method="GET",
                route="/f/:token",
                status=500,
                reason="store_security_error",
            )
            self._send_html(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                _render_status_html("Storage Error", "Unable to access secure store."),
            )
            return

        now = store._clock()
        if record is None or not record.is_usable(now):
            self._send_html(
                HTTPStatus.GONE,
                _render_status_html(
                    "Link Unavailable",
                    "This link is invalid, expired, or has already been used.",
                ),
            )
            self.server.emit_event(
                "http_request",
                method="GET",
                route="/f/:token",
                status=410,
                slot_id=record.slot_id if record else None,
                reason="slot_unavailable",
            )
            return

        remaining = max(0, int(record.expires_at_epoch - now))
        page = _render_form_html(
            label=record.label,
            prompt=record.prompt,
            csrf_token=record.csrf_token,
            site_key=cfg.turnstile_site_key or "",
            max_secret_bytes=min(record.max_secret_bytes, cfg.max_secret_bytes),
            remaining_seconds=remaining,
        )
        self._send_html(HTTPStatus.OK, page)
        self.server.emit_event(
            "form_rendered",
            method="GET",
            route="/f/:token",
            status=200,
            slot_id=record.slot_id,
        )

    def do_POST(self) -> None:  # noqa: N802
        token = _extract_form_token(self.path)
        if token is None:
            self._send_html(
                HTTPStatus.NOT_FOUND,
                _render_status_html("Not Found", "The requested resource does not exist."),
                close_connection=True,
            )
            self.server.emit_event("http_request", method="POST", route="/other", status=404)
            return

        cfg = self.server.form_config
        if not cfg.turnstile_configured:
            self._send_html(
                HTTPStatus.SERVICE_UNAVAILABLE,
                _render_status_html(
                    "Service Unavailable",
                    "Bot protection is not configured. Refusing to accept secrets.",
                ),
                close_connection=True,
            )
            self.server.emit_event(
                "http_request",
                method="POST",
                route="/f/:token",
                status=503,
                reason="turnstile_unconfigured",
            )
            return

        # Reject chunked / any Transfer-Encoding outright.
        if self.headers.get_all("Transfer-Encoding"):
            self._send_html(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                _render_status_html("Payload Rejected", "Chunked transfer encoding is not permitted."),
                close_connection=True,
            )
            self.server.emit_event(
                "http_request",
                method="POST",
                route="/f/:token",
                status=413,
                reason="chunked_rejected",
            )
            return

        # RFC 9110 §8.6 / RFC 9112 §6.3: require a single pure ASCII decimal Content-Length.
        cl_headers = self.headers.get_all("Content-Length")
        if not cl_headers:
            self._send_html(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                _render_status_html("Payload Rejected", "Content-Length header is required."),
                close_connection=True,
            )
            self.server.emit_event(
                "http_request",
                method="POST",
                route="/f/:token",
                status=413,
                reason="missing_content_length",
            )
            return

        if len(cl_headers) != 1:
            self._send_html(
                HTTPStatus.BAD_REQUEST,
                _render_status_html("Bad Request", "Multiple Content-Length headers are not permitted."),
                close_connection=True,
            )
            self.server.emit_event(
                "http_request",
                method="POST",
                route="/f/:token",
                status=400,
                reason="duplicate_content_length",
            )
            return

        raw_cl = cl_headers[0].strip(" \t")
        if not _ASCII_DECIMAL_RE.fullmatch(raw_cl):
            self._send_html(
                HTTPStatus.BAD_REQUEST,
                _render_status_html("Bad Request", "Invalid Content-Length header."),
                close_connection=True,
            )
            self.server.emit_event(
                "http_request",
                method="POST",
                route="/f/:token",
                status=400,
                reason="invalid_content_length",
            )
            return

        content_length = int(raw_cl)
        if content_length < 1:
            self._send_html(
                HTTPStatus.BAD_REQUEST,
                _render_status_html("Bad Request", "Request body must not be empty."),
                close_connection=True,
            )
            return

        if content_length > cfg.max_body_bytes:
            self._send_html(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                _render_status_html("Payload Too Large", "Request body exceeds maximum allowed size."),
                close_connection=True,
            )
            self.server.emit_event(
                "http_request",
                method="POST",
                route="/f/:token",
                status=413,
                reason="payload_too_large",
            )
            return

        raw_body = self.rfile.read(content_length)
        if len(raw_body) != content_length:
            self._send_html(
                HTTPStatus.BAD_REQUEST,
                _render_status_html("Bad Request", "Incomplete request body."),
                close_connection=True,
            )
            return

        if not validate_url_token_format(token):
            self._send_html(
                HTTPStatus.GONE,
                _render_status_html(
                    "Link Unavailable",
                    "This link is invalid, expired, or has already been used.",
                ),
            )
            self.server.emit_event(
                "http_request",
                method="POST",
                route="/f/:token",
                status=410,
                reason="invalid_token_format",
            )
            return

        store = self.server.slot_store
        candidate_hash = hash_url_token(token)
        try:
            matched_slot_id = store.find_slot_id_by_token(token)
        except SecurityError:
            self.server.emit_event(
                "security_error",
                method="POST",
                route="/f/:token",
                status=500,
                reason="store_security_error",
            )
            self._send_html(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                _render_status_html("Storage Error", "Unable to access secure store."),
            )
            return

        if matched_slot_id is None:
            self._send_html(
                HTTPStatus.GONE,
                _render_status_html(
                    "Link Unavailable",
                    "This link is invalid, expired, or has already been used.",
                ),
            )
            self.server.emit_event(
                "http_request",
                method="POST",
                route="/f/:token",
                status=410,
                reason="unknown_token",
            )
            return

        hook_payload: dict[str, Any] | None = None
        response_status: int = HTTPStatus.OK
        response_title = "Received and link burned"
        response_msg = (
            "Received and link burned. Your secret has been stored for single-use local handoff."
        )

        try:
            with store.slot_lock(matched_slot_id):
                record = store.get_slot(matched_slot_id)
                now = store._clock()
                if (
                    record is None
                    or not hmac.compare_digest(record.token_hash, candidate_hash)
                    or not record.is_usable(now)
                ):
                    self._send_html(
                        HTTPStatus.GONE,
                        _render_status_html(
                            "Link Unavailable",
                            "This link is invalid, expired, or has already been used.",
                        ),
                    )
                    self.server.emit_event(
                        "http_request",
                        method="POST",
                        route="/f/:token",
                        status=410,
                        slot_id=matched_slot_id,
                        reason="slot_unavailable",
                    )
                    return

                content_type = (
                    (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
                )
                if content_type != "application/x-www-form-urlencoded":
                    updated = store.record_failed_attempt(record.slot_id)
                    status_code = (
                        HTTPStatus.GONE
                        if updated.status == "burned"
                        else HTTPStatus.UNSUPPORTED_MEDIA_TYPE
                    )
                    self._send_html(
                        status_code,
                        _render_status_html(
                            "Link Burned" if updated.status == "burned" else "Unsupported Media Type",
                            "Form submissions must use application/x-www-form-urlencoded.",
                        ),
                    )
                    self.server.emit_event(
                        "submit_rejected",
                        method="POST",
                        route="/f/:token",
                        status=int(status_code),
                        slot_id=record.slot_id,
                        reason="bad_content_type",
                        attempts=updated.attempts,
                        max_attempts=updated.max_attempts,
                    )
                    return

                try:
                    decoded_body = raw_body.decode("utf-8", errors="strict")
                    form = urllib.parse.parse_qs(
                        decoded_body,
                        keep_blank_values=True,
                        max_num_fields=32,
                        encoding="utf-8",
                        errors="strict",
                    )
                except (UnicodeDecodeError, ValueError):
                    updated = store.record_failed_attempt(record.slot_id)
                    status_code = (
                        HTTPStatus.GONE if updated.status == "burned" else HTTPStatus.BAD_REQUEST
                    )
                    self._send_html(
                        status_code,
                        _render_status_html("Bad Request", "Malformed form submission."),
                    )
                    self.server.emit_event(
                        "submit_rejected",
                        method="POST",
                        route="/f/:token",
                        status=int(status_code),
                        slot_id=record.slot_id,
                        reason="malformed_form",
                        attempts=updated.attempts,
                        max_attempts=updated.max_attempts,
                    )
                    return

                # 1. Constant-time CSRF check (UTF-8 bytes avoid TypeError on non-ASCII inputs)
                submitted_csrf = _first_field(form, "csrf_token")
                if not submitted_csrf or not hmac.compare_digest(
                    submitted_csrf.encode("utf-8"),
                    record.csrf_token.encode("utf-8"),
                ):
                    updated = store.record_failed_attempt(record.slot_id)
                    status_code = (
                        HTTPStatus.GONE if updated.status == "burned" else HTTPStatus.FORBIDDEN
                    )
                    self._send_html(
                        status_code,
                        _render_status_html(
                            "Link Burned" if updated.status == "burned" else "Forbidden",
                            "CSRF verification failed.",
                        ),
                    )
                    self.server.emit_event(
                        "submit_rejected",
                        method="POST",
                        route="/f/:token",
                        status=int(status_code),
                        slot_id=record.slot_id,
                        reason="csrf_failed",
                        attempts=updated.attempts,
                        max_attempts=updated.max_attempts,
                    )
                    return

                # 2. Cloudflare Turnstile verification
                cf_token = _first_field(form, "cf-turnstile-response")
                remote_ip = _sanitize_remote_ip(self.headers.get("CF-Connecting-IP"))
                verifier = cfg.turnstile_verifier or verify_turnstile
                verify_result = verifier(
                    secret_key=cfg.turnstile_secret_key or "",
                    token=cf_token,
                    expected_hostname=cfg.turnstile_expected_hostname,
                    expected_action=TURNSTILE_ACTION,
                    remote_ip=remote_ip,
                    idempotency_key=str(uuid.uuid4()),
                    verify_url=cfg.turnstile_verify_url,
                    timeout_seconds=cfg.turnstile_timeout_seconds,
                )
                if not verify_result.ok:
                    updated = store.record_failed_attempt(record.slot_id)
                    status_code = (
                        HTTPStatus.GONE if updated.status == "burned" else HTTPStatus.FORBIDDEN
                    )
                    self._send_html(
                        status_code,
                        _render_status_html(
                            "Link Burned" if updated.status == "burned" else "Verification Failed",
                            "Bot protection verification failed.",
                        ),
                    )
                    self.server.emit_event(
                        "submit_rejected",
                        method="POST",
                        route="/f/:token",
                        status=int(status_code),
                        slot_id=record.slot_id,
                        reason=verify_result.reason,
                        attempts=updated.attempts,
                        max_attempts=updated.max_attempts,
                    )
                    return

                # 3. Secret byte-length validation
                secret_value = _first_field(form, "secret")
                secret_bytes = secret_value.encode("utf-8")
                effective_max = min(record.max_secret_bytes, cfg.max_secret_bytes)
                if len(secret_bytes) < 1:
                    updated = store.record_failed_attempt(record.slot_id)
                    status_code = (
                        HTTPStatus.GONE if updated.status == "burned" else HTTPStatus.BAD_REQUEST
                    )
                    self._send_html(
                        status_code,
                        _render_status_html("Bad Request", "Secret value must not be empty."),
                    )
                    self.server.emit_event(
                        "submit_rejected",
                        method="POST",
                        route="/f/:token",
                        status=int(status_code),
                        slot_id=record.slot_id,
                        reason="empty_secret",
                        attempts=updated.attempts,
                        max_attempts=updated.max_attempts,
                    )
                    return
                if len(secret_bytes) > effective_max:
                    updated = store.record_failed_attempt(record.slot_id)
                    status_code = (
                        HTTPStatus.GONE
                        if updated.status == "burned"
                        else HTTPStatus.REQUEST_ENTITY_TOO_LARGE
                    )
                    self._send_html(
                        status_code,
                        _render_status_html(
                            "Payload Too Large", "Secret exceeds maximum allowed length."
                        ),
                    )
                    self.server.emit_event(
                        "submit_rejected",
                        method="POST",
                        route="/f/:token",
                        status=int(status_code),
                        slot_id=record.slot_id,
                        reason="secret_too_large",
                        attempts=updated.attempts,
                        max_attempts=updated.max_attempts,
                    )
                    return

                # 4. Atomic 0600 write & consume slot
                updated, value_path, byte_length = store.submit_secret(
                    record.slot_id, secret_value
                )
                del secret_value
                del secret_bytes

                hook_payload = build_hook_payload(
                    slot_id=updated.slot_id,
                    label=updated.label,
                    byte_length=byte_length,
                    value_path=value_path,
                    submitted_at_epoch=updated.consumed_at_epoch or int(now),
                    metadata=updated.metadata,
                )
        except SecurityError:
            self.server.emit_event(
                "security_error",
                method="POST",
                route="/f/:token",
                status=500,
                slot_id=matched_slot_id,
                reason="store_security_error",
            )
            self._send_html(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                _render_status_html("Storage Error", "Unable to store value securely."),
            )
            return
        except StoreError:
            self._send_html(
                HTTPStatus.GONE,
                _render_status_html(
                    "Link Unavailable",
                    "This link is invalid, expired, or has already been used.",
                ),
            )
            return

        # 5. Fire non-secret completion hook asynchronously (never blocks HTTP 200)
        if hook_payload is not None:
            self.server.submit_hook_async(hook_payload)
            self.server.emit_event(
                "secret_submitted",
                method="POST",
                route="/f/:token",
                status=200,
                slot_id=hook_payload["slot_id"],
                byte_length=hook_payload["byte_length"],
            )

        self._send_html(
            response_status,
            _render_status_html(response_title, response_msg),
        )

    def _method_not_allowed(self) -> None:
        self._send_html(
            HTTPStatus.METHOD_NOT_ALLOWED,
            _render_status_html("Method Not Allowed", "Only GET and POST are supported."),
            head_only=(getattr(self, "command", "") == "HEAD"),
        )

    do_PUT = _method_not_allowed  # noqa: N815
    do_DELETE = _method_not_allowed  # noqa: N815
    do_PATCH = _method_not_allowed  # noqa: N815
    do_HEAD = _method_not_allowed  # noqa: N815
    do_OPTIONS = _method_not_allowed  # noqa: N815


def build_server(
    config: FormConfig,
    *,
    store: SlotStore | None = None,
) -> SecureFormHTTPServer:
    """Build a loopback-only SecureFormHTTPServer from FormConfig."""
    host = validate_loopback_host(config.host)
    slot_store = store or SlotStore(config.state_dir, max_secret_bytes=config.max_secret_bytes)
    server_cls: type[SecureFormHTTPServer] = (
        _SecureFormHTTPServerV6 if host == "::1" else SecureFormHTTPServer
    )
    return server_cls(
        (host, config.port),
        SecureFormRequestHandler,
        config=config,
        store=slot_store,
    )
