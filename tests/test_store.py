"""Tests for secure_forms.store: 0600/0700 perms, SHA-256-only tokens, symlinks, wipe, purge."""

from __future__ import annotations

import concurrent.futures
import os
import stat
import threading
import time
from pathlib import Path

import pytest

from secure_forms.store import (
    SecurityError,
    SlotStore,
    consume_value,
    create_slot,
    find_slot_by_token,
    purge_expired,
)


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def test_atomic_permissions_and_sha256_only_storage(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    store = SlotStore(state_dir)

    assert _mode(state_dir) == 0o700
    assert _mode(store.slots_dir) == 0o700
    assert _mode(store.values_dir) == 0o700
    assert _mode(store.locks_dir) == 0o700

    handle = store.create_slot(
        "Deploy Token",
        ttl_seconds=120,
        metadata={"channel": "C0EXAMPLE1", "purpose": "deploy"},
        prompt="Paste the one-time token",
    )
    assert "<redacted>" in repr(handle)
    assert handle.url_token not in repr(handle)

    slot_file = store.slots_dir / f"{handle.slot_id}.json"
    assert _mode(slot_file) == 0o600
    assert _mode(store.index_path) == 0o600

    # Raw URL token must NEVER appear anywhere on disk.
    for file_path in state_dir.rglob("*"):
        if file_path.is_file():
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            assert handle.url_token not in content

    # Lookup via SHA-256 constant-time helper works.
    found = store.find_slot_by_token(handle.url_token)
    assert found is not None
    assert found.slot_id == handle.slot_id
    assert found.label == "Deploy Token"
    assert found.metadata == {"channel": "C0EXAMPLE1", "purpose": "deploy"}

    # Fallback lookup still works if index is absent.
    os.unlink(store.index_path)
    found_fallback = find_slot_by_token(state_dir, handle.url_token)
    assert found_fallback is not None
    assert found_fallback.slot_id == handle.slot_id

    # Unknown and malformed tokens return None.
    assert store.find_slot_by_token("not-a-valid-token!") is None
    assert store.find_slot_by_token("A" * 43) is None


def test_submit_and_consume_once_wipe_and_unlink(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    store = SlotStore(state_dir)
    handle = store.create_slot("OTP", ttl_seconds=60)

    secret_val = "s3cr3t-OTP-987654-unicode-\u2713\nline2"
    with store.slot_lock(handle.slot_id):
        updated, vpath, byte_len = store.submit_secret(handle.slot_id, secret_val)

    assert updated.status == "consumed"
    assert byte_len == len(secret_val.encode("utf-8"))
    assert _mode(vpath) == 0o600
    assert vpath.exists()

    # First consume returns exact secret and removes file.
    got = consume_value(state_dir, handle.slot_id)
    assert got == secret_val
    assert not vpath.exists()

    # Second consume returns None.
    assert consume_value(state_dir, handle.slot_id) is None

    # Secret never appears in any remaining file on disk.
    for file_path in state_dir.rglob("*"):
        if file_path.is_file():
            assert secret_val not in file_path.read_text(encoding="utf-8", errors="ignore")


def test_concurrent_consume_once_race(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    store = SlotStore(state_dir)
    handle = store.create_slot("Race", ttl_seconds=60)
    with store.slot_lock(handle.slot_id):
        store.submit_secret(handle.slot_id, "only-one-winner")

    barrier = threading.Barrier(10)

    def _worker(_i: int) -> str | None:
        barrier.wait()
        return store.consume_value(handle.slot_id)

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(_worker, range(10)))

    winners = [r for r in results if r is not None]
    assert winners == ["only-one-winner"]
    assert results.count(None) == 9


def test_symlink_and_hardlink_refusals(tmp_path: Path) -> None:
    decoy = tmp_path / "decoy.txt"
    decoy.write_text("KEEP_ME_SAFE", encoding="utf-8")

    # 1. Symlink state_dir refused.
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir(mode=0o700)
    sym_state = tmp_path / "sym_state"
    os.symlink(real_dir, sym_state)
    with pytest.raises(SecurityError):
        SlotStore(sym_state)

    # 2. Symlink value file refused on consume and decoy untouched.
    state_dir = tmp_path / "state"
    store = SlotStore(state_dir)
    h1 = store.create_slot("SymValue", ttl_seconds=60)
    vpath = store.value_path(h1.slot_id)
    os.symlink(decoy, vpath)
    with pytest.raises(SecurityError):
        store.consume_value(h1.slot_id)
    assert decoy.read_text(encoding="utf-8") == "KEEP_ME_SAFE"
    os.unlink(vpath)

    # 3. Symlink value file refused on write (submit_secret).
    h2 = store.create_slot("SymWrite", ttl_seconds=60)
    vpath2 = store.value_path(h2.slot_id)
    os.symlink(decoy, vpath2)
    with store.slot_lock(h2.slot_id):
        with pytest.raises(SecurityError):
            store.submit_secret(h2.slot_id, "attempted-overwrite")
    assert decoy.read_text(encoding="utf-8") == "KEEP_ME_SAFE"
    os.unlink(vpath2)

    # 4. Symlink slot JSON refused on read.
    h3 = store.create_slot("SymSlot", ttl_seconds=60)
    slot_file = store.slots_dir / f"{h3.slot_id}.json"
    os.unlink(slot_file)
    os.symlink(decoy, slot_file)
    with pytest.raises(SecurityError):
        store.get_slot(h3.slot_id)
    os.unlink(slot_file)

    # 5. Hardlinked value file refused on consume.
    h4 = store.create_slot("Hardlink", ttl_seconds=60)
    with store.slot_lock(h4.slot_id):
        store.submit_secret(h4.slot_id, "hardlink-secret")
    hard_alias = tmp_path / "hard_alias.val"
    os.link(store.value_path(h4.slot_id), hard_alias)
    with pytest.raises(SecurityError):
        store.consume_value(h4.slot_id)
    os.unlink(hard_alias)

    # 6. Group-readable state directory refused.
    loose_dir = tmp_path / "loose_state"
    loose_dir.mkdir(mode=0o755)
    os.chmod(loose_dir, 0o755)
    with pytest.raises(SecurityError):
        SlotStore(loose_dir)


def test_purge_expired_and_burned_and_orphan_values(tmp_path: Path) -> None:
    now = [1_700_000_000.0]
    state_dir = tmp_path / "state"
    store = SlotStore(state_dir, clock=lambda: now[0])

    h_exp = store.create_slot("WillExpire", ttl_seconds=15)
    with store.slot_lock(h_exp.slot_id):
        store.submit_secret(h_exp.slot_id, "stale-unconsumed-secret")

    h_burn = store.create_slot("WillBurn", ttl_seconds=300, max_attempts=2)
    store.record_failed_attempt(h_burn.slot_id)
    burned = store.record_failed_attempt(h_burn.slot_id)
    assert burned.status == "burned"

    h_live = store.create_slot("StillLive", ttl_seconds=300)

    # Plant an orphan value file with no slot record.
    orphan_val = store.values_dir / f"{'a' * 24}.val"
    orphan_val.write_bytes(b"orphan-secret")
    os.chmod(orphan_val, 0o600)

    # Advance clock past h_exp's 15s TTL but before h_live's 300s TTL.
    now[0] += 20.0
    purged = store.purge_expired()
    assert purged == 3  # expired + burned + orphan

    assert store.get_slot(h_exp.slot_id) is None
    assert not store.value_path(h_exp.slot_id).exists()
    assert store.get_slot(h_burn.slot_id) is None
    assert not orphan_val.exists()
    assert store.get_slot(h_live.slot_id) is not None
    assert store.find_slot_by_token(h_live.url_token) is not None
    assert store.find_slot_by_token(h_exp.url_token) is None

    # Top-level purge_expired helper works too.
    assert purge_expired(state_dir, now=now[0] + 500.0) == 1


def test_validation_bounds_and_forbidden_metadata(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    with pytest.raises(ValueError):
        create_slot(state_dir, ttl_seconds=14)
    with pytest.raises(ValueError):
        create_slot(state_dir, ttl_seconds=601)
    with pytest.raises(ValueError):
        create_slot(state_dir, max_attempts=0)
    with pytest.raises(ValueError):
        create_slot(state_dir, max_attempts=21)
    with pytest.raises(SecurityError):
        create_slot(state_dir, metadata={"secret": "nope"})
    with pytest.raises(SecurityError):
        create_slot(state_dir, metadata={"url_token": "nope"})

    # Normal valid boundary values work.
    h_min = create_slot(state_dir, ttl_seconds=15, max_attempts=1)
    h_max = create_slot(state_dir, ttl_seconds=600, max_attempts=20)
    assert h_min.expires_at_epoch >= int(time.time()) + 14
    assert h_max.expires_at_epoch >= int(time.time()) + 599


def test_recursive_metadata_rejection(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    with pytest.raises(SecurityError):
        create_slot(state_dir, metadata={"nested": {"tags": [{"password": "leaked"}]}})
    with pytest.raises(SecurityError):
        create_slot(state_dir, metadata={"outer": {"CSRF_TOKEN": "leaked"}})


def test_purge_hardlink_refusal_and_slot_lock_serialization(tmp_path: Path) -> None:
    from secure_forms import store as store_mod

    state_dir = tmp_path / "state"
    store = SlotStore(state_dir)
    h = store.create_slot("PurgeGuard", ttl_seconds=15)
    with store.slot_lock(h.slot_id):
        store.submit_secret(h.slot_id, "protect-hardlink")

    # 1. Hardlinked value file must NOT be zeroed or truncated by purge_expired.
    alias = tmp_path / "hard_copy"
    os.link(store.value_path(h.slot_id), alias)
    with pytest.raises(SecurityError):
        store.purge_expired(now=h.expires_at_epoch)
    assert alias.read_text(encoding="utf-8") == "protect-hardlink"
    os.unlink(alias)

    # 2. purge_expired serializes with slot_lock and retires idle lock entry afterwards.
    started = threading.Event()
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        with store.slot_lock(h.slot_id):
            fut = pool.submit(
                lambda: (started.set(), store.purge_expired(now=h.expires_at_epoch))[1]
            )
            assert started.wait(timeout=2.0)
            with pytest.raises(concurrent.futures.TimeoutError):
                fut.result(timeout=0.15)
            assert store.value_path(h.slot_id).exists()
        assert fut.result(timeout=3.0) == 1

    assert str(store.locks_dir / f"{h.slot_id}.lock") not in store_mod._PROCESS_LOCKS


def test_commit_rollback_bookkeeping_resilience_and_claim_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_dir = tmp_path / "state"
    store = SlotStore(state_dir)

    # 1. Metadata write failure during submit_secret rolls back & wipes value file.
    h1 = store.create_slot("Rollback", ttl_seconds=60)
    orig_write = store._write_slot_unlocked
    monkeypatch.setattr(store, "_write_slot_unlocked", lambda _r: (_ for _ in ()).throw(OSError("disk")))
    with store.slot_lock(h1.slot_id), pytest.raises(OSError):
        store.submit_secret(h1.slot_id, "never-stranded")
    monkeypatch.setattr(store, "_write_slot_unlocked", orig_write)
    assert not store.value_path(h1.slot_id).exists()
    assert store.consume_value(h1.slot_id) is None

    # 2. Post-consume metadata bookkeeping failure never discards delivered secret.
    h2 = store.create_slot("Bookkeeping", ttl_seconds=60)
    with store.slot_lock(h2.slot_id):
        store.submit_secret(h2.slot_id, "deliver-anyway")
    monkeypatch.setattr(store, "_write_slot_unlocked", lambda _r: (_ for _ in ()).throw(OSError("disk")))
    assert store.consume_value(h2.slot_id) == "deliver-anyway"
    monkeypatch.setattr(store, "_write_slot_unlocked", orig_write)

    # 3. Abandoned .claim. file after interrupted consume is cleaned on purge_expired.
    h3 = store.create_slot("ClaimCleanup", ttl_seconds=15)
    with store.slot_lock(h3.slot_id):
        store.submit_secret(h3.slot_id, "claim-secret")
    real_open = os.open

    def _fail_claim_open(p, *a, **kw):
        if ".claim." in Path(p).name:
            raise OSError("interrupted open")
        return real_open(p, *a, **kw)

    monkeypatch.setattr(os, "open", _fail_claim_open)
    with pytest.raises(OSError):
        store.consume_value(h3.slot_id)
    monkeypatch.setattr(os, "open", real_open)
    assert list(store.values_dir.iterdir())
    store.purge_expired(now=h3.expires_at_epoch)
    assert not list(store.values_dir.iterdir())


def test_index_recovery_and_write_bound(tmp_path: Path) -> None:
    import json
    from secure_forms import store as store_mod

    state_dir = tmp_path / "state"
    store = SlotStore(state_dir)
    h1 = store.create_slot("First", ttl_seconds=120)
    os.unlink(store.index_path)
    # Creating a second slot after missing index rebuilds index instead of hiding h1.
    h2 = store.create_slot("Second", ttl_seconds=120)
    assert store.find_slot_by_token(h1.url_token) is not None
    assert store.find_slot_by_token(h2.url_token) is not None

    # Oversized index compacts cleanly and never writes beyond MAX_INDEX_JSON_BYTES.
    idx = json.loads(store.index_path.read_text(encoding="utf-8"))
    fill_count = (store_mod.MAX_INDEX_JSON_BYTES - 1) // 94
    idx.update({f"{i:064x}": f"{i:024x}" for i in range(fill_count - 2)})
    store.index_path.write_text(json.dumps(idx, separators=(",", ":")), encoding="utf-8")
    os.chmod(store.index_path, 0o600)
    store.create_slot("Third", ttl_seconds=120)
    assert store.index_path.stat().st_size <= store_mod.MAX_INDEX_JSON_BYTES
    assert store.find_slot_by_token(h1.url_token) is not None


def test_open_secure_readonly_retries_on_concurrent_replace_nlink_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace
    from secure_forms import store as store_mod

    target = tmp_path / "slot.json"
    target.write_bytes(b'{"ok":true}')
    os.chmod(target, 0o600)

    # Real hardlink (nlink == 2) must still be rejected with SecurityError.
    alias = tmp_path / "slot_alias.json"
    os.link(target, alias)
    with pytest.raises(SecurityError, match="hardlinked"):
        store_mod.open_secure_readonly(target, max_bytes=1024, require_single_link=True)
    os.unlink(alias)

    # Simulated concurrent atomic os.replace() leaving opened fd with st_nlink == 0 retries cleanly.
    real_fstat = os.fstat
    calls = {"n": 0}

    def _fstat_once_zero(fd: int):
        st = real_fstat(fd)
        calls["n"] += 1
        if calls["n"] == 1:
            return SimpleNamespace(
                st_mode=st.st_mode,
                st_uid=st.st_uid,
                st_nlink=0,
                st_size=st.st_size,
            )
        return st

    monkeypatch.setattr(os, "fstat", _fstat_once_zero)
    assert store_mod.open_secure_readonly(target, max_bytes=1024, require_single_link=True) == b'{"ok":true}'
    assert calls["n"] == 2
