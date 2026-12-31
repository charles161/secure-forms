"""Tests for secure_forms.cli: create-slot, consume, purge, doctor, and module entry."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from secure_forms.cli import main
from secure_forms.store import SlotStore


def test_cli_create_consume_purge_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state_dir = tmp_path / "state"

    # 1. create-slot --json
    rc = main(
        [
            "create-slot",
            "--state-dir",
            str(state_dir),
            "--label",
            "DB Password",
            "--ttl",
            "60",
            "--base-url",
            "https://form.example.com",
            "--meta",
            "purpose=migration",
            "--json",
        ]
    )
    assert rc == 0
    created = json.loads(capsys.readouterr().out)
    slot_id = created["slot_id"]
    assert created["url"].startswith("https://form.example.com/f/")
    assert created["label"] == "DB Password"

    # Simulate submission directly in store.
    store = SlotStore(state_dir)
    with store.slot_lock(slot_id):
        store.submit_secret(slot_id, "cli-secret-value-42")

    # 2. consume <slot_id> (first time succeeds, second fails)
    rc = main(["consume", slot_id, "--state-dir", str(state_dir)])
    assert rc == 0
    assert capsys.readouterr().out == "cli-secret-value-42"

    rc2 = main(["consume", slot_id, "--state-dir", str(state_dir)])
    assert rc2 == 1
    assert "no unconsumed secret" in capsys.readouterr().err

    # 3. Create a burned slot and purge it via CLI
    h_burn = store.create_slot("BurnMe", ttl_seconds=60, max_attempts=1)
    store.record_failed_attempt(h_burn.slot_id)

    rc_purge = main(["purge", "--state-dir", str(state_dir), "--json"])
    assert rc_purge == 0
    purged = json.loads(capsys.readouterr().out)
    assert purged["purged"] == 1


def test_cli_doctor_checks_perms_loopback_and_hides_keys(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("TURNSTILE_SITE_KEY", raising=False)
    monkeypatch.delenv("TURNSTILE_SECRET_KEY", raising=False)
    monkeypatch.delenv("SECURE_FORMS_CONFIG", raising=False)

    state_dir = tmp_path / "state"
    cfg_file = tmp_path / "config.json"
    secret_canary = "CANARY_TURNSTILE_SECRET_999"
    site_canary = "CANARY_TURNSTILE_SITE_888"
    cfg_file.write_text(
        json.dumps(
            {
                "state_dir": str(state_dir),
                "host": "127.0.0.1",
                "port": 8765,
                "turnstile_site_key": site_canary,
                "turnstile_secret_key": secret_canary,
            }
        ),
        encoding="utf-8",
    )

    # 0600 valid config -> PASS and NEVER leaks key values!
    os.chmod(cfg_file, 0o600)
    rc_ok = main(["doctor", "--config", str(cfg_file), "--json"])
    out_ok = capsys.readouterr().out
    assert rc_ok == 0
    assert secret_canary not in out_ok
    assert site_canary not in out_ok
    parsed = json.loads(out_ok)
    assert parsed["ok"] is True

    # 0644 config -> FAIL
    os.chmod(cfg_file, 0o644)
    rc_bad_perm = main(["doctor", "--config", str(cfg_file), "--json"])
    out_bad_perm = capsys.readouterr().out
    assert rc_bad_perm == 1
    assert secret_canary not in out_bad_perm
    assert json.loads(out_bad_perm)["ok"] is False

    # Non-loopback host -> FAIL
    os.chmod(cfg_file, 0o600)
    rc_bad_host = main(["doctor", "--config", str(cfg_file), "--host", "0.0.0.0", "--json"])
    out_bad_host = capsys.readouterr().out
    assert rc_bad_host == 1
    assert any(
        c["check"] == "loopback_bind" and c["ok"] is False
        for c in json.loads(out_bad_host)["checks"]
    )

    # Missing keys -> FAIL
    rc_no_keys = main(["doctor", "--state-dir", str(state_dir)])
    out_no_keys = capsys.readouterr().out
    assert rc_no_keys == 1
    assert "[FAIL] turnstile_secret_key" in out_no_keys


def test_python_module_entrypoint() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "secure_forms", "--help"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert proc.returncode == 0
    assert "create-slot" in proc.stdout
    assert "doctor" in proc.stdout


def test_cli_validation_precedence_0700_and_occupied_port(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import socket
    from secure_forms import cli as cli_mod

    monkeypatch.delenv("TURNSTILE_SECRET_KEY", raising=False)
    monkeypatch.delenv("TURNSTILE_SITE_KEY", raising=False)
    monkeypatch.delenv("SECURE_FORMS_CONFIG", raising=False)

    cfg_path = tmp_path / "cfg.json"
    state_dir = tmp_path / "state"
    base_cfg = {
        "state_dir": str(state_dir),
        "port": 0,
        "turnstile_site_key": "site-key-test",
        "turnstile_secret_key": "secret-key-test",
    }

    # 0700 config rejected by doctor.
    cfg_path.write_text(json.dumps(base_cfg), encoding="utf-8")
    os.chmod(cfg_path, 0o700)
    assert main(["doctor", "--config", str(cfg_path), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False

    # Invalid port, max_secret_bytes, key type, command type, empty bearer fail doctor.
    empty_bearer = tmp_path / "empty.tok"
    empty_bearer.write_text("", encoding="utf-8")
    os.chmod(empty_bearer, 0o600)
    for bad_override in (
        {"port": 70000},
        {"max_secret_bytes": 0},
        {"turnstile_secret_key": 123},
        {"hook_command": "echo hi"},
        {"hook_url": "http://127.0.0.1:9000/notify", "hook_bearer_file": str(empty_bearer)},
    ):
        cfg_path.write_text(json.dumps(base_cfg | bad_override), encoding="utf-8")
        os.chmod(cfg_path, 0o600)
        rc = main(["doctor", "--config", str(cfg_path), "--json"])
        out = capsys.readouterr().out
        assert rc == 1
        assert json.loads(out)["ok"] is False

    # Explicit --turnstile-secret-file takes precedence over inline config key.
    cfg_path.write_text(json.dumps(base_cfg), encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    args = cli_mod.build_parser().parse_args(
        ["serve", "--config", str(cfg_path), "--turnstile-secret-file", str(tmp_path / "missing")]
    )
    settings, errors = cli_mod._resolve_server_settings(args)
    assert errors and settings["turnstile_secret_key"] is None

    # Occupied port exits cleanly with code 2 and no Traceback.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        occupied_port = sock.getsockname()[1]
        rc_occ = main(["serve", "--config", str(cfg_path), "--port", str(occupied_port)])
        captured = capsys.readouterr()
        assert rc_occ == 2
        assert "Traceback" not in captured.err
        assert "secret-key-test" not in captured.err
