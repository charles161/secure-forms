"""Symlink-proof, atomic 0600 single-use slot and secret storage."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

MIN_TTL_SECONDS = 15
MAX_TTL_SECONDS = 600
MIN_MAX_ATTEMPTS = 1
MAX_MAX_ATTEMPTS = 20
DEFAULT_TTL_SECONDS = 180
DEFAULT_MAX_ATTEMPTS = 5
DEFAULT_MAX_SECRET_BYTES = 4096
ABSOLUTE_MAX_SECRET_BYTES = 8192
MAX_META_JSON_BYTES = 16384
MAX_INDEX_JSON_BYTES = 2 * 1024 * 1024
MAX_USER_METADATA_BYTES = 2048
MAX_METADATA_DEPTH = 8
MAX_LABEL_LENGTH = 120
MAX_PROMPT_LENGTH = 500

_SLOT_ID_RE = re.compile(r"^[a-f0-9]{24}$")
_CLAIM_FILE_RE = re.compile(r"^\.([a-f0-9]{24})\.claim\.[0-9]+\.[a-f0-9]{16}$")
_URL_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
_FORBIDDEN_METADATA_KEYS = frozenset(
    {
        "secret",
        "secret_value",
        "raw_secret",
        "password",
        "passwd",
        "passphrase",
        "url_token",
        "token",
        "csrf_token",
        "turnstile_secret_key",
        "private_key",
        "access_token",
        "refresh_token",
        "authorization",
    }
)

_PROCESS_LOCKS_GUARD = threading.Lock()
_PROCESS_LOCKS: dict[str, threading.Lock] = {}


class StoreError(Exception):
    """Base error for secure_forms storage operations."""


class SecurityError(StoreError, ValueError):
    """Raised when a filesystem or cryptographic security invariant is violated."""


@dataclass(frozen=True)
class SlotHandle:
    """Returned to the caller creating a slot. Raw url_token is never persisted."""

    slot_id: str
    url_token: str
    expires_at_epoch: int
    label: str = "Secret"

    def __repr__(self) -> str:
        return (
            f"SlotHandle(slot_id={self.slot_id!r}, url_token='<redacted>', "
            f"expires_at_epoch={self.expires_at_epoch!r}, label={self.label!r})"
        )


@dataclass(frozen=True)
class SlotRecord:
    """Non-secret persisted metadata for a single-use slot."""

    slot_id: str
    token_hash: str
    csrf_token: str
    label: str
    prompt: str | None
    created_at_epoch: int
    expires_at_epoch: int
    status: str  # "pending" | "consumed" | "burned"
    attempts: int
    max_attempts: int
    max_secret_bytes: int
    metadata: dict[str, Any] = field(default_factory=dict)
    consumed_at_epoch: int | None = None
    burned_at_epoch: int | None = None
    value_consumed_at_epoch: int | None = None
    byte_length: int | None = None

    def is_expired(self, now: float | None = None) -> bool:
        current = time.time() if now is None else now
        return current >= self.expires_at_epoch

    def is_usable(self, now: float | None = None) -> bool:
        return (
            self.status == "pending"
            and self.attempts < self.max_attempts
            and not self.is_expired(now)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "slot_id": self.slot_id,
            "token_hash": self.token_hash,
            "csrf_token": self.csrf_token,
            "label": self.label,
            "prompt": self.prompt,
            "created_at_epoch": self.created_at_epoch,
            "expires_at_epoch": self.expires_at_epoch,
            "status": self.status,
            "attempts": self.attempts,
            "max_attempts": self.max_attempts,
            "max_secret_bytes": self.max_secret_bytes,
            "metadata": dict(self.metadata),
            "consumed_at_epoch": self.consumed_at_epoch,
            "burned_at_epoch": self.burned_at_epoch,
            "value_consumed_at_epoch": self.value_consumed_at_epoch,
            "byte_length": self.byte_length,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SlotRecord:
        if not isinstance(data, dict):
            raise StoreError("Invalid slot record payload")
        slot_id = str(data["slot_id"])
        validate_slot_id(slot_id)
        return cls(
            slot_id=slot_id,
            token_hash=str(data["token_hash"]),
            csrf_token=str(data["csrf_token"]),
            label=str(data["label"]),
            prompt=None if data.get("prompt") is None else str(data["prompt"]),
            created_at_epoch=int(data["created_at_epoch"]),
            expires_at_epoch=int(data["expires_at_epoch"]),
            status=str(data["status"]),
            attempts=int(data["attempts"]),
            max_attempts=int(data["max_attempts"]),
            max_secret_bytes=int(data.get("max_secret_bytes", DEFAULT_MAX_SECRET_BYTES)),
            metadata=dict(data.get("metadata") or {}),
            consumed_at_epoch=(
                None
                if data.get("consumed_at_epoch") is None
                else int(data["consumed_at_epoch"])
            ),
            burned_at_epoch=(
                None
                if data.get("burned_at_epoch") is None
                else int(data["burned_at_epoch"])
            ),
            value_consumed_at_epoch=(
                None
                if data.get("value_consumed_at_epoch") is None
                else int(data["value_consumed_at_epoch"])
            ),
            byte_length=(
                None
                if data.get("byte_length") is None
                else int(data["byte_length"])
            ),
        )


def _get_process_lock(key: str) -> threading.Lock:
    with _PROCESS_LOCKS_GUARD:
        lock = _PROCESS_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _PROCESS_LOCKS[key] = lock
        return lock


def hash_url_token(url_token: str) -> str:
    return hashlib.sha256(url_token.encode("ascii")).hexdigest()


def validate_url_token_format(url_token: str) -> bool:
    return isinstance(url_token, str) and bool(_URL_TOKEN_RE.fullmatch(url_token))


def validate_slot_id(slot_id: str) -> None:
    if not isinstance(slot_id, str) or not _SLOT_ID_RE.fullmatch(slot_id):
        raise ValueError("Invalid slot_id format")


def _validate_metadata_value(value: Any, *, depth: int) -> Any:
    if depth > MAX_METADATA_DEPTH:
        raise ValueError(f"metadata nesting exceeds {MAX_METADATA_DEPTH} levels")
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (list, tuple)):
        return [_validate_metadata_value(item, depth=depth + 1) for item in value]
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str) or not k or len(k) > 64:
                raise ValueError("metadata keys must be non-empty strings <= 64 chars")
            if k.lower() in _FORBIDDEN_METADATA_KEYS:
                raise SecurityError(f"metadata key {k!r} is forbidden (non-secret tags only)")
            cleaned[k] = _validate_metadata_value(v, depth=depth + 1)
        return cleaned
    raise ValueError("metadata must contain only JSON-compatible primitives, lists, and dicts")


def validate_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    if metadata is None:
        return {}
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be a dict")
    cleaned = _validate_metadata_value(metadata, depth=0)
    assert isinstance(cleaned, dict)
    try:
        encoded = json.dumps(cleaned, separators=(",", ":"), sort_keys=True).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("metadata must be JSON-serializable") from exc
    if len(encoded) > MAX_USER_METADATA_BYTES:
        raise ValueError(f"metadata exceeds {MAX_USER_METADATA_BYTES} bytes")
    return cleaned


def ensure_secure_dir(path: Path, *, create: bool = True) -> Path:
    """Ensure directory exists, is not a symlink, is owned by current UID, and is 0700."""
    uid = os.getuid()
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        if not create:
            raise
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
        st = os.lstat(path)

    if stat.S_ISLNK(st.st_mode):
        raise SecurityError(f"Refusing symlink directory: {path}")
    if not stat.S_ISDIR(st.st_mode):
        raise SecurityError(f"Expected directory, found non-directory: {path}")
    if st.st_uid != uid:
        raise SecurityError(f"Directory owner UID mismatch for {path}")
    if stat.S_IMODE(st.st_mode) != 0o700:
        raise SecurityError(
            f"Directory {path} has insecure permissions {oct(stat.S_IMODE(st.st_mode))}; expected 0700"
        )
    return path


def verify_secure_file_path(
    path: Path,
    *,
    must_exist: bool = True,
    require_single_link: bool = True,
) -> os.stat_result | None:
    """Verify via lstat that a path is a regular, 0600, single-link file owned by current UID."""
    uid = os.getuid()
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        if must_exist:
            raise
        return None

    if stat.S_ISLNK(st.st_mode):
        raise SecurityError(f"Refusing symlink file: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise SecurityError(f"Refusing non-regular file: {path}")
    if st.st_uid != uid:
        raise SecurityError(f"File owner UID mismatch: {path}")
    if stat.S_IMODE(st.st_mode) != 0o600:
        raise SecurityError(
            f"File {path} has insecure permissions {oct(stat.S_IMODE(st.st_mode))}; expected 0600"
        )
    if require_single_link and st.st_nlink != 1:
        raise SecurityError(f"Refusing hardlinked file (nlink={st.st_nlink}): {path}")
    return st


def open_secure_readonly(
    path: Path,
    *,
    max_bytes: int,
    require_single_link: bool = True,
) -> bytes:
    """Open file with O_NOFOLLOW, verify owner/0600/nlink/size via fstat, and return bytes.

    If a concurrent atomic os.replace() unlinks the opened inode between open() and fstat()
    (yielding st_nlink == 0), retry opening the current path cleanly while strictly refusing
    real hardlinks (st_nlink > 1).
    """
    uid = os.getuid()
    flags = os.O_RDONLY | os.O_NOFOLLOW
    for _attempt in range(4):
        try:
            fd = os.open(path, flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise SecurityError(f"Refusing symlink on open: {path}") from exc
            raise

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise SecurityError(f"Refusing non-regular file: {path}")
            if st.st_uid != uid:
                raise SecurityError(f"File owner UID mismatch: {path}")
            if stat.S_IMODE(st.st_mode) != 0o600:
                raise SecurityError(
                    f"File {path} has insecure permissions {oct(stat.S_IMODE(st.st_mode))}; expected 0600"
                )
            if require_single_link:
                if st.st_nlink > 1:
                    raise SecurityError(f"Refusing hardlinked file (nlink={st.st_nlink}): {path}")
                if st.st_nlink == 0:
                    continue
            if st.st_size > max_bytes:
                raise SecurityError(f"File {path} exceeds size cap ({st.st_size} > {max_bytes})")

            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, min(65536, max_bytes - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise SecurityError(f"File {path} exceeded size cap during read")
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            os.close(fd)
    raise SecurityError(f"File replaced concurrently too many times during read: {path}")


def atomic_write_0600(
    path: Path,
    content: bytes,
    *,
    fsync_file: bool = True,
    refuse_existing: bool = False,
) -> None:
    """Atomically write a 0600 file, refusing symlinks/hardlinks at target or parent."""
    parent = path.parent
    ensure_secure_dir(parent, create=False)

    existing = verify_secure_file_path(path, must_exist=False)
    if existing is not None and refuse_existing:
        raise FileExistsError(f"Target file already exists: {path}")

    tmp_name = f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    tmp_path = parent / tmp_name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(tmp_path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(content)
        written_total = 0
        while written_total < len(view):
            n = os.write(fd, view[written_total:])
            if n <= 0:
                raise OSError("Short write")
            written_total += n
        if fsync_file:
            os.fsync(fd)
    except BaseException:
        os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise
    else:
        os.close(fd)

    try:
        verify_secure_file_path(path, must_exist=False)
        os.replace(tmp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise


def _secure_wipe_and_unlink_fd(fd: int, path: Path, size: int) -> None:
    try:
        if size > 0:
            os.lseek(fd, 0, os.SEEK_SET)
            zeros = b"\x00" * min(size, 65536)
            remaining = size
            while remaining > 0:
                chunk = zeros if remaining >= len(zeros) else b"\x00" * remaining
                written = os.write(fd, chunk)
                if written <= 0:
                    break
                remaining -= written
            os.fsync(fd)
        os.ftruncate(fd, 0)
        os.fsync(fd)
    finally:
        os.close(fd)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)


def _secure_wipe_and_unlink_path(
    path: Path,
    *,
    max_bytes: int = ABSOLUTE_MAX_SECRET_BYTES,
) -> bool:
    """Open file with O_NOFOLLOW, verify regular/UID/0600/nlink==1 on fd, wipe NULs, and unlink."""
    uid = os.getuid()
    verify_secure_file_path(path, must_exist=False, require_single_link=True)
    try:
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    except FileNotFoundError:
        return False
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SecurityError(f"Refusing symlink wipe: {path}") from exc
        raise

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecurityError(f"Refusing to wipe non-regular file: {path}")
        if st.st_uid != uid:
            raise SecurityError(f"Refusing to wipe file with wrong UID: {path}")
        if stat.S_IMODE(st.st_mode) != 0o600:
            raise SecurityError(
                f"Refusing to wipe file with insecure permissions {oct(stat.S_IMODE(st.st_mode))}: {path}"
            )
        if st.st_nlink != 1:
            raise SecurityError(
                f"Refusing to wipe hardlinked file (nlink={st.st_nlink}): {path}"
            )
    except BaseException:
        os.close(fd)
        raise

    wipe_size = min(st.st_size, max_bytes)
    _secure_wipe_and_unlink_fd(fd, path, wipe_size)
    return True


class SlotStore:
    """Symlink-proof 0700/0600 filesystem store for single-use secret slots."""

    def __init__(
        self,
        state_dir: str | Path,
        *,
        max_secret_bytes: int = DEFAULT_MAX_SECRET_BYTES,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if isinstance(max_secret_bytes, bool) or not isinstance(max_secret_bytes, int):
            raise ValueError("max_secret_bytes must be an integer")
        if not (1 <= max_secret_bytes <= ABSOLUTE_MAX_SECRET_BYTES):
            raise ValueError(
                f"max_secret_bytes must be between 1 and {ABSOLUTE_MAX_SECRET_BYTES}"
            )
        self.state_dir = Path(state_dir)
        self.max_secret_bytes = max_secret_bytes
        self._clock = clock
        self._ensure_layout()

    @property
    def slots_dir(self) -> Path:
        return self.state_dir / "slots"

    @property
    def values_dir(self) -> Path:
        return self.state_dir / "values"

    @property
    def locks_dir(self) -> Path:
        return self.state_dir / "locks"

    @property
    def index_path(self) -> Path:
        return self.state_dir / "token_index.json"

    def _ensure_layout(self) -> None:
        ensure_secure_dir(self.state_dir, create=True)
        ensure_secure_dir(self.slots_dir, create=True)
        ensure_secure_dir(self.values_dir, create=True)
        ensure_secure_dir(self.locks_dir, create=True)

    def _verify_layout(self) -> None:
        ensure_secure_dir(self.state_dir, create=False)
        ensure_secure_dir(self.slots_dir, create=False)
        ensure_secure_dir(self.values_dir, create=False)
        ensure_secure_dir(self.locks_dir, create=False)

    def _slot_path(self, slot_id: str) -> Path:
        validate_slot_id(slot_id)
        return self.slots_dir / f"{slot_id}.json"

    def value_path(self, slot_id: str) -> Path:
        validate_slot_id(slot_id)
        return self.values_dir / f"{slot_id}.val"

    def _find_claim_paths(self, slot_id: str) -> list[Path]:
        prefix = f".{slot_id}.claim."
        matches: list[Path] = []
        for entry in sorted(self.values_dir.iterdir()):
            if entry.name.startswith(prefix) and _CLAIM_FILE_RE.fullmatch(entry.name):
                matches.append(entry)
        return matches

    @contextlib.contextmanager
    def _file_lock(self, lock_path: Path) -> Iterator[None]:
        self._verify_layout()
        key = str(lock_path)
        proc_lock = _get_process_lock(key)
        with proc_lock:
            verify_secure_file_path(lock_path, must_exist=False, require_single_link=True)
            flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW
            try:
                fd = os.open(lock_path, flags, 0o600)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise SecurityError(f"Refusing symlink lock file: {lock_path}") from exc
                raise
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
                    raise SecurityError(f"Untrusted lock file: {lock_path}")
                if st.st_nlink != 1:
                    raise SecurityError(
                        f"Refusing hardlinked lock file (nlink={st.st_nlink}): {lock_path}"
                    )
                if (st.st_mode & 0o177) != 0:
                    raise SecurityError(
                        f"Lock file {lock_path} has insecure permissions {oct(stat.S_IMODE(st.st_mode))}"
                    )
                if stat.S_IMODE(st.st_mode) != 0o600:
                    os.fchmod(fd, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _retire_slot_lock(self, slot_id: str) -> None:
        lock_path = self.locks_dir / f"{slot_id}.lock"
        key = str(lock_path)
        with _PROCESS_LOCKS_GUARD:
            proc_lock = _PROCESS_LOCKS.get(key)
            if proc_lock is None:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(lock_path)
                return
            if proc_lock.acquire(blocking=False):
                try:
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(lock_path)
                    _PROCESS_LOCKS.pop(key, None)
                finally:
                    proc_lock.release()

    @contextlib.contextmanager
    def _index_lock(self) -> Iterator[None]:
        with self._file_lock(self.locks_dir / "_index.lock"):
            yield

    @contextlib.contextmanager
    def slot_lock(self, slot_id: str) -> Iterator[None]:
        """Acquire an exclusive thread + cross-process lock for a single slot."""
        validate_slot_id(slot_id)
        with self._file_lock(self.locks_dir / f"{slot_id}.lock"):
            yield

    def _rebuild_index_from_slots_unlocked(self) -> dict[str, str]:
        rebuilt: dict[str, str] = {}
        for entry in sorted(self.slots_dir.iterdir()):
            if not entry.name.endswith(".json") or entry.name.startswith("."):
                continue
            try:
                raw = open_secure_readonly(
                    entry, max_bytes=MAX_META_JSON_BYTES, require_single_link=True
                )
            except FileNotFoundError:
                continue
            rec = SlotRecord.from_dict(json.loads(raw.decode("utf-8")))
            rebuilt[rec.token_hash] = rec.slot_id
        return rebuilt

    def _load_index_unlocked(self) -> dict[str, str] | None:
        if not self.index_path.exists():
            verify_secure_file_path(self.index_path, must_exist=False, require_single_link=True)
            return None
        raw = open_secure_readonly(
            self.index_path, max_bytes=MAX_INDEX_JSON_BYTES, require_single_link=True
        )
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise StoreError("Corrupted token index")
        return {str(k): str(v) for k, v in data.items()}

    def _save_index_unlocked(self, index: dict[str, str]) -> None:
        payload = json.dumps(index, separators=(",", ":"), sort_keys=True).encode("utf-8")
        if len(payload) > MAX_INDEX_JSON_BYTES:
            # Compact by rebuilding from existing slot files before failing closed.
            compacted = self._rebuild_index_from_slots_unlocked()
            payload = json.dumps(compacted, separators=(",", ":"), sort_keys=True).encode(
                "utf-8"
            )
            if len(payload) > MAX_INDEX_JSON_BYTES:
                raise StoreError(
                    f"Token index exceeds maximum size ({MAX_INDEX_JSON_BYTES} bytes); "
                    "purge expired slots before creating more"
                )
        atomic_write_0600(self.index_path, payload, fsync_file=False)

    def _write_slot_unlocked(self, record: SlotRecord) -> None:
        payload = json.dumps(record.to_dict(), separators=(",", ":"), sort_keys=True).encode(
            "utf-8"
        )
        atomic_write_0600(self._slot_path(record.slot_id), payload, fsync_file=True)

    def create_slot(
        self,
        label: str = "Secret",
        *,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        metadata: dict[str, Any] | None = None,
        prompt: str | None = None,
        max_secret_bytes: int | None = None,
    ) -> SlotHandle:
        self._verify_layout()
        if not isinstance(label, str) or not label.strip():
            raise ValueError("label must be a non-empty string")
        clean_label = label.strip()
        if len(clean_label) > MAX_LABEL_LENGTH:
            raise ValueError(f"label exceeds {MAX_LABEL_LENGTH} characters")

        clean_prompt: str | None = None
        if prompt is not None:
            if not isinstance(prompt, str):
                raise ValueError("prompt must be a string or None")
            stripped = prompt.strip()
            if len(stripped) > MAX_PROMPT_LENGTH:
                raise ValueError(f"prompt exceeds {MAX_PROMPT_LENGTH} characters")
            clean_prompt = stripped or None

        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
            raise ValueError("ttl_seconds must be an integer")
        if not (MIN_TTL_SECONDS <= ttl_seconds <= MAX_TTL_SECONDS):
            raise ValueError(
                f"ttl_seconds must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS}"
            )

        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int):
            raise ValueError("max_attempts must be an integer")
        if not (MIN_MAX_ATTEMPTS <= max_attempts <= MAX_MAX_ATTEMPTS):
            raise ValueError(
                f"max_attempts must be between {MIN_MAX_ATTEMPTS} and {MAX_MAX_ATTEMPTS}"
            )

        effective_max_secret = (
            self.max_secret_bytes if max_secret_bytes is None else max_secret_bytes
        )
        if isinstance(effective_max_secret, bool) or not isinstance(effective_max_secret, int):
            raise ValueError("max_secret_bytes must be an integer")
        if not (1 <= effective_max_secret <= ABSOLUTE_MAX_SECRET_BYTES):
            raise ValueError(
                f"max_secret_bytes must be between 1 and {ABSOLUTE_MAX_SECRET_BYTES}"
            )

        clean_metadata = validate_metadata(metadata)

        now = int(self._clock())
        expires_at = now + ttl_seconds
        slot_id = secrets.token_hex(12)
        url_token = secrets.token_urlsafe(32)  # 256 bits
        token_hash = hash_url_token(url_token)
        csrf_token = secrets.token_urlsafe(16)  # 128 bits

        record = SlotRecord(
            slot_id=slot_id,
            token_hash=token_hash,
            csrf_token=csrf_token,
            label=clean_label,
            prompt=clean_prompt,
            created_at_epoch=now,
            expires_at_epoch=expires_at,
            status="pending",
            attempts=0,
            max_attempts=max_attempts,
            max_secret_bytes=effective_max_secret,
            metadata=clean_metadata,
        )

        with self._index_lock():
            index = self._load_index_unlocked()
            if index is None:
                index = self._rebuild_index_from_slots_unlocked()
            self._write_slot_unlocked(record)
            index[token_hash] = slot_id
            try:
                self._save_index_unlocked(index)
            except BaseException:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(self._slot_path(slot_id))
                raise

        return SlotHandle(
            slot_id=slot_id,
            url_token=url_token,
            expires_at_epoch=expires_at,
            label=clean_label,
        )

    def get_slot(self, slot_id: str) -> SlotRecord | None:
        self._verify_layout()
        validate_slot_id(slot_id)
        path = self._slot_path(slot_id)
        try:
            raw = open_secure_readonly(
                path, max_bytes=MAX_META_JSON_BYTES, require_single_link=True
            )
        except FileNotFoundError:
            return None
        return SlotRecord.from_dict(json.loads(raw.decode("utf-8")))

    def find_slot_id_by_token(self, url_token: str) -> str | None:
        """Constant-time SHA-256 index lookup returning only the candidate slot_id."""
        self._verify_layout()
        if not validate_url_token_format(url_token):
            return None
        candidate_hash = hash_url_token(url_token)

        matched_slot_id: str | None = None
        with self._index_lock():
            index = self._load_index_unlocked()
            if index is None:
                index = self._rebuild_index_from_slots_unlocked()
                if index:
                    with contextlib.suppress(StoreError):
                        self._save_index_unlocked(index)

        if index is not None:
            for stored_hash, slot_id in index.items():
                if hmac.compare_digest(stored_hash, candidate_hash):
                    matched_slot_id = slot_id
            return matched_slot_id

        for entry in sorted(self.slots_dir.iterdir()):
            if not entry.name.endswith(".json") or entry.name.startswith("."):
                continue
            slot_id = entry.stem
            if not _SLOT_ID_RE.fullmatch(slot_id):
                continue
            with self.slot_lock(slot_id):
                rec = self.get_slot(slot_id)
                if rec is not None and hmac.compare_digest(rec.token_hash, candidate_hash):
                    matched_slot_id = rec.slot_id
        return matched_slot_id

    def find_slot_by_token(self, url_token: str) -> SlotRecord | None:
        """Constant-time SHA-256 hash lookup reading authoritative metadata under slot lock."""
        self._verify_layout()
        if not validate_url_token_format(url_token):
            return None
        candidate_hash = hash_url_token(url_token)
        matched_slot_id = self.find_slot_id_by_token(url_token)
        if matched_slot_id is None:
            return None
        with self.slot_lock(matched_slot_id):
            record = self.get_slot(matched_slot_id)
            if record is None:
                return None
            if not hmac.compare_digest(record.token_hash, candidate_hash):
                return None
            return record

    def record_failed_attempt(self, slot_id: str) -> SlotRecord:
        """Increment failed attempts; burn slot when attempts reach max_attempts.

        Caller should hold slot_lock(slot_id) when part of a multi-step check.
        """
        self._verify_layout()
        record = self.get_slot(slot_id)
        if record is None:
            raise StoreError("Slot not found")
        if record.status != "pending":
            return record

        new_attempts = record.attempts + 1
        burned = new_attempts >= record.max_attempts
        now = int(self._clock())
        updated = SlotRecord(
            slot_id=record.slot_id,
            token_hash=record.token_hash,
            csrf_token=record.csrf_token,
            label=record.label,
            prompt=record.prompt,
            created_at_epoch=record.created_at_epoch,
            expires_at_epoch=record.expires_at_epoch,
            status="burned" if burned else "pending",
            attempts=new_attempts,
            max_attempts=record.max_attempts,
            max_secret_bytes=record.max_secret_bytes,
            metadata=record.metadata,
            consumed_at_epoch=record.consumed_at_epoch,
            burned_at_epoch=now if burned else None,
            value_consumed_at_epoch=record.value_consumed_at_epoch,
            byte_length=record.byte_length,
        )
        self._write_slot_unlocked(updated)
        return updated

    def submit_secret(self, slot_id: str, secret_value: str) -> tuple[SlotRecord, Path, int]:
        """Atomically persist 0600 secret value and mark slot consumed.

        Caller must hold slot_lock(slot_id). If the metadata commit fails,
        the written value file is immediately wiped and unlinked so a pending
        slot can never coexist with a readable secret file.
        """
        self._verify_layout()
        record = self.get_slot(slot_id)
        if record is None or not record.is_usable(self._clock()):
            raise StoreError("Slot is not available")

        if not isinstance(secret_value, str):
            raise ValueError("secret_value must be a string")
        secret_bytes = secret_value.encode("utf-8")
        byte_length = len(secret_bytes)
        if byte_length < 1 or byte_length > record.max_secret_bytes:
            raise ValueError(
                f"Secret byte length must be between 1 and {record.max_secret_bytes}"
            )

        vpath = self.value_path(slot_id)
        atomic_write_0600(vpath, secret_bytes, fsync_file=True, refuse_existing=True)

        now = int(self._clock())
        updated = SlotRecord(
            slot_id=record.slot_id,
            token_hash=record.token_hash,
            csrf_token=record.csrf_token,
            label=record.label,
            prompt=record.prompt,
            created_at_epoch=record.created_at_epoch,
            expires_at_epoch=record.expires_at_epoch,
            status="consumed",
            attempts=record.attempts,
            max_attempts=record.max_attempts,
            max_secret_bytes=record.max_secret_bytes,
            metadata=record.metadata,
            consumed_at_epoch=now,
            burned_at_epoch=None,
            value_consumed_at_epoch=None,
            byte_length=byte_length,
        )
        try:
            self._write_slot_unlocked(updated)
        except BaseException:
            with contextlib.suppress(Exception):
                _secure_wipe_and_unlink_path(vpath)
            raise
        return updated, vpath, byte_length

    def consume_value(self, slot_id: str) -> str | None:
        """Atomically read-once, overwrite with NUL bytes, and unlink a submitted secret."""
        self._verify_layout()
        validate_slot_id(slot_id)

        with self.slot_lock(slot_id):
            vpath = self.value_path(slot_id)
            st = verify_secure_file_path(vpath, must_exist=False, require_single_link=True)
            claim_path: Path | None = None

            if st is not None:
                if st.st_size > ABSOLUTE_MAX_SECRET_BYTES:
                    raise SecurityError(
                        f"Value file exceeds size cap ({st.st_size} > {ABSOLUTE_MAX_SECRET_BYTES})"
                    )
                claim_path = self.values_dir / (
                    f".{slot_id}.claim.{os.getpid()}.{secrets.token_hex(8)}"
                )
                try:
                    os.rename(vpath, claim_path)
                except FileNotFoundError:
                    return None
            else:
                # Recover an abandoned claim file from an interrupted prior consume under lock.
                abandoned = self._find_claim_paths(slot_id)
                if not abandoned:
                    return None
                claim_path = abandoned[0]
                verify_secure_file_path(claim_path, must_exist=True, require_single_link=True)

            assert claim_path is not None
            uid = os.getuid()
            try:
                fd = os.open(claim_path, os.O_RDWR | os.O_NOFOLLOW)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise SecurityError(f"Refusing symlink on consume: {vpath}") from exc
                raise

            handed_to_wipe = False
            try:
                cst = os.fstat(fd)
                if (
                    not stat.S_ISREG(cst.st_mode)
                    or cst.st_uid != uid
                    or stat.S_IMODE(cst.st_mode) != 0o600
                    or cst.st_nlink != 1
                    or cst.st_size > ABSOLUTE_MAX_SECRET_BYTES
                ):
                    raise SecurityError(f"Untrusted claimed value file: {vpath}")

                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > ABSOLUTE_MAX_SECRET_BYTES:
                        handed_to_wipe = True
                        _secure_wipe_and_unlink_fd(fd, claim_path, cst.st_size)
                        raise SecurityError("Value file exceeded size cap during read")
                    chunks.append(chunk)

                handed_to_wipe = True
                _secure_wipe_and_unlink_fd(fd, claim_path, max(cst.st_size, total))
            finally:
                if not handed_to_wipe:
                    os.close(fd)

            raw_bytes = b"".join(chunks)
            value = raw_bytes.decode("utf-8")

            # Optional post-delivery bookkeeping: never discard a delivered secret if this fails.
            with contextlib.suppress(OSError, StoreError):
                record = self.get_slot(slot_id)
                if record is not None:
                    updated = SlotRecord(
                        slot_id=record.slot_id,
                        token_hash=record.token_hash,
                        csrf_token=record.csrf_token,
                        label=record.label,
                        prompt=record.prompt,
                        created_at_epoch=record.created_at_epoch,
                        expires_at_epoch=record.expires_at_epoch,
                        status=record.status,
                        attempts=record.attempts,
                        max_attempts=record.max_attempts,
                        max_secret_bytes=record.max_secret_bytes,
                        metadata=record.metadata,
                        consumed_at_epoch=record.consumed_at_epoch,
                        burned_at_epoch=record.burned_at_epoch,
                        value_consumed_at_epoch=int(self._clock()),
                        byte_length=record.byte_length,
                    )
                    self._write_slot_unlocked(updated)

            return value

    def purge_expired(self, *, now: float | None = None) -> int:
        """Delete expired or burned slot metadata and securely wipe stale value/claim files."""
        self._verify_layout()
        current = self._clock() if now is None else now
        purged = 0
        retired_slots: set[str] = set()

        # Phase 1: Inspect slots and purge expired/burned ones under per-slot lock.
        slot_entries = [
            e
            for e in sorted(self.slots_dir.iterdir())
            if e.name.endswith(".json") and not e.name.startswith(".")
        ]
        for entry in slot_entries:
            slot_id = entry.name[:-5]
            if not _SLOT_ID_RE.fullmatch(slot_id):
                continue
            did_purge = False
            with self.slot_lock(slot_id):
                rec = self.get_slot(slot_id)
                if rec is None:
                    continue
                if rec.is_expired(current) or rec.status == "burned":
                    _secure_wipe_and_unlink_path(self.value_path(slot_id))
                    for claim in self._find_claim_paths(slot_id):
                        _secure_wipe_and_unlink_path(claim)
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(entry)
                    purged += 1
                    did_purge = True
            if did_purge:
                retired_slots.add(slot_id)

        # Phase 2: Clean up orphan .val files and abandoned .claim. files in values_dir.
        for ventry in sorted(self.values_dir.iterdir()):
            name = ventry.name
            claim_match = _CLAIM_FILE_RE.fullmatch(name)
            if claim_match:
                slot_id = claim_match.group(1)
                with self.slot_lock(slot_id):
                    rec = self.get_slot(slot_id)
                    if rec is None or rec.is_expired(current) or rec.status == "burned":
                        if _secure_wipe_and_unlink_path(ventry):
                            purged += 1
                            if rec is None:
                                retired_slots.add(slot_id)
                continue

            if name.startswith("."):
                continue

            if name.endswith(".val"):
                slot_id = name[:-4]
                if _SLOT_ID_RE.fullmatch(slot_id):
                    with self.slot_lock(slot_id):
                        if self.get_slot(slot_id) is None:
                            if _secure_wipe_and_unlink_path(ventry):
                                purged += 1
                                retired_slots.add(slot_id)
                else:
                    if _secure_wipe_and_unlink_path(ventry):
                        purged += 1

        # Phase 3: Retire idle lock files and in-memory lock entries for purged slots.
        for slot_id in retired_slots:
            self._retire_slot_lock(slot_id)

        # Phase 4: Rebuild and save token index strictly from remaining live slots.
        with self._index_lock():
            rebuilt = self._rebuild_index_from_slots_unlocked()
            self._save_index_unlocked(rebuilt)

        return purged


def create_slot(
    state_dir: str | Path,
    label: str = "Secret",
    *,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    metadata: dict[str, Any] | None = None,
    prompt: str | None = None,
    max_secret_bytes: int = DEFAULT_MAX_SECRET_BYTES,
) -> SlotHandle:
    store = SlotStore(state_dir, max_secret_bytes=max_secret_bytes)
    return store.create_slot(
        label=label,
        ttl_seconds=ttl_seconds,
        max_attempts=max_attempts,
        metadata=metadata,
        prompt=prompt,
        max_secret_bytes=max_secret_bytes,
    )


def find_slot_by_token(state_dir: str | Path, url_token: str) -> SlotRecord | None:
    store = SlotStore(state_dir)
    return store.find_slot_by_token(url_token)


def consume_value(state_dir: str | Path, slot_id: str) -> str | None:
    store = SlotStore(state_dir)
    return store.consume_value(slot_id)


def purge_expired(state_dir: str | Path, *, now: float | None = None) -> int:
    store = SlotStore(state_dir)
    return store.purge_expired(now=now)
