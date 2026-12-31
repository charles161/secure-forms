"""Command-line interface for secure-forms (`secure-form` / `python -m secure_forms`)."""

from __future__ import annotations

import argparse
import json
import os
import signal
import stat
import sys
from pathlib import Path
from typing import Any, Sequence

from .hooks import HookConfig, validate_bearer_file, validate_webhook_url
from .server import ALLOWED_LOOPBACK_HOSTS, FormConfig, build_server, validate_loopback_host
from .store import (
    ABSOLUTE_MAX_SECRET_BYTES,
    DEFAULT_MAX_ATTEMPTS,
    DEFAULT_MAX_SECRET_BYTES,
    DEFAULT_TTL_SECONDS,
    SecurityError,
    SlotStore,
    consume_value,
    create_slot,
    open_secure_readonly,
    purge_expired,
    verify_secure_file_path,
)

MAX_CONFIG_BYTES = 65536


def _default_state_dir() -> Path:
    env_dir = os.environ.get("SECURE_FORMS_STATE_DIR")
    if env_dir:
        return Path(env_dir)
    xdg = os.environ.get("XDG_STATE_HOME")
    if xdg:
        return Path(xdg) / "secure-forms"
    return Path.home() / ".local" / "state" / "secure-forms"


def _load_secure_config_file(path: Path) -> dict[str, Any]:
    raw = open_secure_readonly(path, max_bytes=MAX_CONFIG_BYTES, require_single_link=True)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Config file must contain a JSON object")
    return data


def _read_secret_file(path: Path) -> str:
    raw = open_secure_readonly(path, max_bytes=4096, require_single_link=True)
    secret = raw.decode("utf-8").strip()
    if not secret or "\n" in secret or "\r" in secret:
        raise SecurityError("Secret file must contain a single non-empty line")
    return secret


def _parse_int_setting(name: str, raw: Any, *, min_val: int, max_val: int) -> tuple[int | None, str | None]:
    if isinstance(raw, bool):
        return None, f"{name} must be an integer between {min_val} and {max_val}"
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, str) and raw.strip():
        try:
            val = int(raw.strip())
        except ValueError:
            return None, f"{name} must be an integer between {min_val} and {max_val}"
    else:
        return None, f"{name} must be an integer between {min_val} and {max_val}"
    if not (min_val <= val <= max_val):
        return None, f"{name} must be between {min_val} and {max_val}"
    return val, None


def _resolve_server_settings(args: argparse.Namespace) -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    file_cfg: dict[str, Any] = {}
    config_path = getattr(args, "config", None) or os.environ.get("SECURE_FORMS_CONFIG")
    if config_path:
        try:
            file_cfg = _load_secure_config_file(Path(config_path))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"config: {exc}")

    def pick(arg_name: str, env_name: str, cfg_key: str, default: Any = None) -> Any:
        arg_val = getattr(args, arg_name, None)
        if arg_val is not None:
            return arg_val
        env_val = os.environ.get(env_name)
        if env_val is not None and env_val != "":
            return env_val
        if cfg_key in file_cfg and file_cfg[cfg_key] is not None:
            return file_cfg[cfg_key]
        return default

    raw_state_dir = pick(
        "state_dir", "SECURE_FORMS_STATE_DIR", "state_dir", str(_default_state_dir())
    )
    if not isinstance(raw_state_dir, (str, Path)) or not str(raw_state_dir).strip():
        errors.append("state_dir must be a non-empty path string")
        state_dir = _default_state_dir()
    else:
        state_dir = Path(raw_state_dir)

    raw_host = pick("host", "SECURE_FORMS_HOST", "host", "127.0.0.1")
    host = raw_host if isinstance(raw_host, str) else ""
    if not isinstance(raw_host, str):
        errors.append("host must be a string")

    port_raw = pick("port", "SECURE_FORMS_PORT", "port", 8765)
    port, port_err = _parse_int_setting("port", port_raw, min_val=0, max_val=65535)
    if port_err:
        errors.append(port_err)

    max_secret_raw = pick(
        "max_secret_bytes",
        "SECURE_FORMS_MAX_SECRET_BYTES",
        "max_secret_bytes",
        DEFAULT_MAX_SECRET_BYTES,
    )
    max_secret_bytes, msb_err = _parse_int_setting(
        "max_secret_bytes", max_secret_raw, min_val=1, max_val=ABSOLUTE_MAX_SECRET_BYTES
    )
    if msb_err:
        errors.append(msb_err)

    # Site key: CLI > env > config
    site_key = pick("turnstile_site_key", "TURNSTILE_SITE_KEY", "turnstile_site_key")
    if site_key is not None and not isinstance(site_key, str):
        errors.append("turnstile_site_key must be a string")
        site_key = None

    # Secret key precedence: explicit CLI --turnstile-secret-file > env key/file > config key/file
    secret_key: str | None = None
    cli_secret_file = getattr(args, "turnstile_secret_file", None)
    env_secret_key = os.environ.get("TURNSTILE_SECRET_KEY")
    env_secret_file = os.environ.get("TURNSTILE_SECRET_FILE")

    if cli_secret_file is not None:
        try:
            secret_key = _read_secret_file(Path(cli_secret_file))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"turnstile_secret_file: {exc}")
    elif env_secret_key is not None and env_secret_key != "":
        secret_key = env_secret_key
    elif env_secret_file is not None and env_secret_file != "":
        try:
            secret_key = _read_secret_file(Path(env_secret_file))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"turnstile_secret_file: {exc}")
    elif "turnstile_secret_key" in file_cfg and file_cfg["turnstile_secret_key"] is not None:
        raw_sk = file_cfg["turnstile_secret_key"]
        if not isinstance(raw_sk, str):
            errors.append("turnstile_secret_key must be a string")
        else:
            secret_key = raw_sk
    elif "turnstile_secret_file" in file_cfg and file_cfg["turnstile_secret_file"] is not None:
        raw_sf = file_cfg["turnstile_secret_file"]
        if not isinstance(raw_sf, str):
            errors.append("turnstile_secret_file must be a path string")
        else:
            try:
                secret_key = _read_secret_file(Path(raw_sf))
            except Exception as exc:  # noqa: BLE001
                errors.append(f"turnstile_secret_file: {exc}")

    expected_hostname = pick(
        "expected_hostname", "TURNSTILE_EXPECTED_HOSTNAME", "turnstile_expected_hostname"
    )
    if expected_hostname is not None and not isinstance(expected_hostname, str):
        errors.append("turnstile_expected_hostname must be a string")
        expected_hostname = None

    hook_url = pick("hook_url", "SECURE_FORMS_HOOK_URL", "hook_url")
    if hook_url is not None and not isinstance(hook_url, str):
        errors.append("hook_url must be a string")
        hook_url = None

    hook_bearer_file = pick(
        "hook_bearer_file", "SECURE_FORMS_HOOK_BEARER_FILE", "hook_bearer_file"
    )
    if hook_bearer_file is not None and not isinstance(hook_bearer_file, str):
        errors.append("hook_bearer_file must be a path string")
        hook_bearer_file = None

    cli_hook_cmd = getattr(args, "hook_cmd", None)
    if cli_hook_cmd is not None:
        hook_cmd: Any = cli_hook_cmd
    elif "hook_command" in file_cfg and file_cfg["hook_command"] is not None:
        hook_cmd = file_cfg["hook_command"]
    else:
        hook_cmd = None
    if isinstance(hook_cmd, list) and not hook_cmd:
        hook_cmd = None

    public_base_url = pick("public_url", "SECURE_FORMS_PUBLIC_URL", "public_base_url")
    if public_base_url is not None and not isinstance(public_base_url, str):
        errors.append("public_base_url must be a string")
        public_base_url = None

    settings = {
        "config_path": config_path,
        "state_dir": state_dir,
        "host": host,
        "port": port,
        "turnstile_site_key": site_key,
        "turnstile_secret_key": secret_key,
        "turnstile_expected_hostname": expected_hostname,
        "hook_url": hook_url,
        "hook_bearer_file": hook_bearer_file,
        "hook_command": hook_cmd,
        "public_base_url": public_base_url,
        "max_secret_bytes": max_secret_bytes,
    }
    return settings, errors


def _validate_hook_settings(settings: dict[str, Any]) -> tuple[HookConfig | None, list[str]]:
    errors: list[str] = []
    hook_url = settings["hook_url"]
    hook_bearer = settings["hook_bearer_file"]
    hook_cmd = settings["hook_command"]

    if hook_bearer is not None:
        try:
            validate_bearer_file(Path(hook_bearer))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"hook_bearer_file: {exc}")

    if hook_url is None and hook_cmd is None:
        return None, errors

    try:
        hook_cfg = HookConfig(
            webhook_url=hook_url,
            webhook_bearer_file=hook_bearer,
            command=hook_cmd,
        )
        return hook_cfg, errors
    except ValueError as exc:
        errors.append(f"hook: {exc}")
        return None, errors


def _cmd_serve(args: argparse.Namespace) -> int:
    settings, errors = _resolve_server_settings(args)
    hook_cfg, hook_errors = _validate_hook_settings(settings)
    errors.extend(hook_errors)
    if errors:
        for err in errors:
            sys.stderr.write(f"error: {err}\n")
        return 2

    try:
        config = FormConfig(
            state_dir=settings["state_dir"],
            host=settings["host"],
            port=int(settings["port"]),
            turnstile_site_key=settings["turnstile_site_key"],
            turnstile_secret_key=settings["turnstile_secret_key"],
            turnstile_expected_hostname=settings["turnstile_expected_hostname"],
            max_secret_bytes=int(settings["max_secret_bytes"]),
            hook=hook_cfg,
            public_base_url=settings["public_base_url"],
        )
        server = build_server(config)
    except (ValueError, SecurityError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
    except OSError as exc:
        reason = exc.strerror or str(exc)
        sys.stderr.write(f"error: unable to start server: {reason}\n")
        return 2

    addr = server.server_address
    server.emit_event(
        "server_started",
        reason=(
            "turnstile_configured"
            if config.turnstile_configured
            else "turnstile_unconfigured_fail_closed"
        ),
    )
    sys.stderr.write(
        f"secure-forms listening on http://{addr[0]}:{addr[1]} "
        f"(turnstile_configured={str(config.turnstile_configured).lower()})\n"
    )
    sys.stderr.flush()

    def _handle_sig(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt

    prev_term = signal.signal(signal.SIGTERM, _handle_sig)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        server.server_close()
    return 0


def _parse_meta_pairs(pairs: Sequence[str] | None) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in pairs or ():
        if "=" not in item:
            raise ValueError(f"Metadata entry must be KEY=VALUE, got {item!r}")
        key, val = item.split("=", 1)
        result[key.strip()] = val.strip()
    return result


def _cmd_create_slot(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir) if args.state_dir else _default_state_dir()
    metadata = _parse_meta_pairs(args.meta)
    handle = create_slot(
        state_dir,
        label=args.label,
        ttl_seconds=args.ttl,
        max_attempts=args.max_attempts,
        metadata=metadata or None,
        prompt=args.prompt,
        max_secret_bytes=args.max_secret_bytes,
    )
    base_url = args.base_url or os.environ.get("SECURE_FORMS_PUBLIC_URL")
    path_part = f"/f/{handle.url_token}"
    full_url = f"{base_url.rstrip('/')}{path_part}" if base_url else path_part

    if args.json:
        output = {
            "slot_id": handle.slot_id,
            "url_token": handle.url_token,
            "url": full_url,
            "expires_at_epoch": handle.expires_at_epoch,
            "label": handle.label,
        }
        sys.stdout.write(json.dumps(output, separators=(",", ":"), sort_keys=True) + "\n")
    else:
        sys.stdout.write(
            f"slot_id: {handle.slot_id}\n"
            f"url: {full_url}\n"
            f"expires_at_epoch: {handle.expires_at_epoch}\n"
        )
    return 0


def _cmd_consume(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir) if args.state_dir else _default_state_dir()
    val = consume_value(state_dir, args.slot_id)
    if val is None:
        sys.stderr.write("error: no unconsumed secret value found for slot\n")
        return 1
    sys.stdout.write(val)
    if args.newline:
        sys.stdout.write("\n")
    return 0


def _cmd_purge(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir) if args.state_dir else _default_state_dir()
    count = purge_expired(state_dir)
    if args.json:
        sys.stdout.write(json.dumps({"purged": count}, separators=(",", ":")) + "\n")
    else:
        sys.stdout.write(f"purged: {count}\n")
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    settings, load_errors = _resolve_server_settings(args)
    checks: list[dict[str, Any]] = []

    # 1. Config file check (if specified)
    cfg_path_raw = settings["config_path"]
    if cfg_path_raw:
        cfg_path = Path(cfg_path_raw)
        try:
            st = verify_secure_file_path(cfg_path, must_exist=True, require_single_link=True)
            mode = stat.S_IMODE(st.st_mode) if st else 0
            checks.append(
                {
                    "check": "config_permissions",
                    "ok": True,
                    "detail": f"0{mode:o} single-link owner-only regular file",
                }
            )
        except Exception as exc:  # noqa: BLE001
            checks.append(
                {
                    "check": "config_permissions",
                    "ok": False,
                    "detail": str(exc),
                }
            )

    # 2. Loopback bind check
    host = settings["host"]
    try:
        validate_loopback_host(host)
        checks.append(
            {
                "check": "loopback_bind",
                "ok": True,
                "detail": f"host={host} is loopback ({', '.join(sorted(ALLOWED_LOOPBACK_HOSTS))})",
            }
        )
    except ValueError as exc:
        checks.append({"check": "loopback_bind", "ok": False, "detail": str(exc)})

    # 3. Port & secret size bounds
    checks.append(
        {
            "check": "port",
            "ok": settings["port"] is not None,
            "detail": (
                f"port={settings['port']} within 0..65535"
                if settings["port"] is not None
                else "invalid port (must be integer 0..65535)"
            ),
        }
    )
    checks.append(
        {
            "check": "max_secret_bytes",
            "ok": settings["max_secret_bytes"] is not None,
            "detail": (
                f"max_secret_bytes={settings['max_secret_bytes']}"
                if settings["max_secret_bytes"] is not None
                else f"invalid max_secret_bytes (must be integer 1..{ABSOLUTE_MAX_SECRET_BYTES})"
            ),
        }
    )

    # 4. State directory check
    state_dir: Path = settings["state_dir"]
    if state_dir.exists() or state_dir.is_symlink():
        try:
            SlotStore(state_dir)
            checks.append(
                {
                    "check": "state_dir_permissions",
                    "ok": True,
                    "detail": "0700 owner-only non-symlink directory",
                }
            )
        except Exception as exc:  # noqa: BLE001
            checks.append(
                {"check": "state_dir_permissions", "ok": False, "detail": str(exc)}
            )
    else:
        checks.append(
            {
                "check": "state_dir_permissions",
                "ok": True,
                "detail": "not yet created (will initialize as 0700)",
            }
        )

    # 5. Turnstile key presence check (NEVER prints key values or prefixes!)
    has_site = bool(
        isinstance(settings["turnstile_site_key"], str)
        and settings["turnstile_site_key"].strip()
    )
    has_secret = bool(
        isinstance(settings["turnstile_secret_key"], str)
        and settings["turnstile_secret_key"].strip()
    )
    checks.append(
        {
            "check": "turnstile_site_key",
            "ok": has_site,
            "detail": "configured" if has_site else "missing (server will fail closed with 503)",
        }
    )
    checks.append(
        {
            "check": "turnstile_secret_key",
            "ok": has_secret,
            "detail": "configured" if has_secret else "missing (server will fail closed with 503)",
        }
    )

    # 6. Optional hook checks (shared validation with serve)
    if settings["hook_url"] is not None:
        try:
            validate_webhook_url(settings["hook_url"])
            checks.append({"check": "hook_url", "ok": True, "detail": "valid loopback webhook URL"})
        except ValueError as exc:
            checks.append({"check": "hook_url", "ok": False, "detail": str(exc)})
    if settings["hook_bearer_file"] is not None:
        try:
            validate_bearer_file(Path(settings["hook_bearer_file"]))
            checks.append(
                {
                    "check": "hook_bearer_file",
                    "ok": True,
                    "detail": "0600 single-link owner-only non-empty bearer file",
                }
            )
        except Exception as exc:  # noqa: BLE001
            checks.append({"check": "hook_bearer_file", "ok": False, "detail": str(exc)})
    if settings["hook_command"] is not None:
        try:
            HookConfig(command=settings["hook_command"])
            checks.append({"check": "hook_command", "ok": True, "detail": "valid argv list"})
        except ValueError as exc:
            checks.append({"check": "hook_command", "ok": False, "detail": str(exc)})

    for err in load_errors:
        checks.append({"check": "config_validation", "ok": False, "detail": err})

    # Dry-validate FormConfig when basic checks pass so serve and doctor never disagree.
    if all(item["ok"] for item in checks):
        hook_cfg, hook_errs = _validate_hook_settings(settings)
        if hook_errs:
            for herr in hook_errs:
                checks.append({"check": "hook_config", "ok": False, "detail": herr})
        else:
            try:
                FormConfig(
                    state_dir=settings["state_dir"],
                    host=settings["host"],
                    port=int(settings["port"]),
                    turnstile_site_key=settings["turnstile_site_key"],
                    turnstile_secret_key=settings["turnstile_secret_key"],
                    turnstile_expected_hostname=settings["turnstile_expected_hostname"],
                    max_secret_bytes=int(settings["max_secret_bytes"]),
                    hook=hook_cfg,
                    public_base_url=settings["public_base_url"],
                )
            except ValueError as exc:
                checks.append({"check": "form_config", "ok": False, "detail": str(exc)})

    all_ok = all(item["ok"] for item in checks)
    if args.json:
        sys.stdout.write(
            json.dumps({"ok": all_ok, "checks": checks}, separators=(",", ":")) + "\n"
        )
    else:
        for item in checks:
            badge = "PASS" if item["ok"] else "FAIL"
            sys.stdout.write(f"[{badge}] {item['check']}: {item['detail']}\n")
    return 0 if all_ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secure-form",
        description="Single-use, bot-proof, zero-LLM-exposure secret & OTP handoff for AI agents.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Run the loopback single-use secret form server")
    p_serve.add_argument("--config", help="Path to 0600 JSON configuration file")
    p_serve.add_argument("--state-dir", help="Path to 0700 state directory")
    p_serve.add_argument("--host", help="Loopback bind host (127.0.0.1, ::1, localhost)")
    p_serve.add_argument("--port", type=int, help="Loopback TCP port (default: 8765)")
    p_serve.add_argument("--turnstile-site-key", help="Cloudflare Turnstile site key")
    p_serve.add_argument(
        "--turnstile-secret-file",
        help="Path to 0600 file containing Cloudflare Turnstile secret key",
    )
    p_serve.add_argument("--expected-hostname", help="Expected Turnstile hostname")
    p_serve.add_argument("--hook-url", help="Non-secret completion webhook URL")
    p_serve.add_argument("--hook-bearer-file", help="Path to 0600 bearer token file for webhook")
    p_serve.add_argument(
        "--hook-cmd",
        nargs="+",
        help="Non-secret completion command argv (shell=False, JSON on stdin)",
    )
    p_serve.add_argument("--public-url", help="Public base URL (e.g. https://form.example.com)")
    p_serve.add_argument(
        "--max-secret-bytes",
        type=int,
        help=f"Maximum secret UTF-8 byte length (default: {DEFAULT_MAX_SECRET_BYTES})",
    )
    p_serve.set_defaults(func=_cmd_serve)

    p_create = sub.add_parser("create-slot", help="Create a single-use secret handoff slot")
    p_create.add_argument("--state-dir", help="Path to 0700 state directory")
    p_create.add_argument("--label", default="Secret", help="Human-readable label shown on form")
    p_create.add_argument("--prompt", help="Optional guidance shown on form")
    p_create.add_argument(
        "--ttl",
        type=int,
        default=DEFAULT_TTL_SECONDS,
        help=f"Link TTL in seconds (15..600, default: {DEFAULT_TTL_SECONDS})",
    )
    p_create.add_argument(
        "--max-attempts",
        type=int,
        default=DEFAULT_MAX_ATTEMPTS,
        help=f"Max failed attempts before burning slot (default: {DEFAULT_MAX_ATTEMPTS})",
    )
    p_create.add_argument(
        "--max-secret-bytes",
        type=int,
        default=DEFAULT_MAX_SECRET_BYTES,
        help=f"Max secret byte length (default: {DEFAULT_MAX_SECRET_BYTES})",
    )
    p_create.add_argument("--base-url", help="Public base URL to construct full link")
    p_create.add_argument(
        "--meta",
        action="append",
        help="Non-secret metadata tag in KEY=VALUE form (repeatable)",
    )
    p_create.add_argument("--json", action="store_true", help="Output JSON")
    p_create.set_defaults(func=_cmd_create_slot)

    p_consume = sub.add_parser(
        "consume", help="Atomically read once, wipe, and unlink a submitted secret"
    )
    p_consume.add_argument("slot_id", help="Slot ID to consume")
    p_consume.add_argument("--state-dir", help="Path to 0700 state directory")
    p_consume.add_argument("--newline", action="store_true", help="Append trailing newline")
    p_consume.set_defaults(func=_cmd_consume)

    p_purge = sub.add_parser("purge", help="Purge expired/burned slots and stale value files")
    p_purge.add_argument("--state-dir", help="Path to 0700 state directory")
    p_purge.add_argument("--json", action="store_true", help="Output JSON")
    p_purge.set_defaults(func=_cmd_purge)

    p_doctor = sub.add_parser(
        "doctor", help="Audit permissions, loopback bind, and Turnstile config without leaking keys"
    )
    p_doctor.add_argument("--config", help="Path to 0600 JSON configuration file")
    p_doctor.add_argument("--state-dir", help="Path to 0700 state directory")
    p_doctor.add_argument("--host", help="Bind host to verify")
    p_doctor.add_argument("--port", type=int, help="Port to verify")
    p_doctor.add_argument("--turnstile-site-key", help="Cloudflare Turnstile site key")
    p_doctor.add_argument(
        "--turnstile-secret-file",
        help="Path to 0600 file containing Cloudflare Turnstile secret key",
    )
    p_doctor.add_argument("--hook-url", help="Webhook URL to verify")
    p_doctor.add_argument("--hook-bearer-file", help="Webhook bearer file to verify")
    p_doctor.add_argument(
        "--hook-cmd",
        nargs="+",
        help="Non-secret completion command argv to verify",
    )
    p_doctor.add_argument("--json", action="store_true", help="Output JSON")
    p_doctor.set_defaults(func=_cmd_doctor)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (ValueError, SecurityError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
    except OSError as exc:
        reason = exc.strerror or str(exc)
        sys.stderr.write(f"error: {reason}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
