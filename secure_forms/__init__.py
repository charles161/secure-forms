"""Single-use, bot-proof, zero-LLM-exposure secret & OTP handoff for AI agents."""

from .hooks import ALLOWED_HOOK_KEYS, HookConfig, HookResult, build_hook_payload, dispatch_hook
from .server import (
    CONTENT_SECURITY_POLICY,
    SECURITY_HEADERS,
    TURNSTILE_ACTION,
    FormConfig,
    SecureFormHTTPServer,
    TurnstileResult,
    build_server,
    validate_loopback_host,
    verify_turnstile,
)
from .store import (
    DEFAULT_MAX_ATTEMPTS,
    DEFAULT_MAX_SECRET_BYTES,
    DEFAULT_TTL_SECONDS,
    MAX_TTL_SECONDS,
    MIN_TTL_SECONDS,
    SecurityError,
    SlotHandle,
    SlotRecord,
    SlotStore,
    StoreError,
    consume_value,
    create_slot,
    find_slot_by_token,
    purge_expired,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "ALLOWED_HOOK_KEYS",
    "CONTENT_SECURITY_POLICY",
    "DEFAULT_MAX_ATTEMPTS",
    "DEFAULT_MAX_SECRET_BYTES",
    "DEFAULT_TTL_SECONDS",
    "MAX_TTL_SECONDS",
    "MIN_TTL_SECONDS",
    "SECURITY_HEADERS",
    "TURNSTILE_ACTION",
    "FormConfig",
    "HookConfig",
    "HookResult",
    "SecureFormHTTPServer",
    "SecurityError",
    "SlotHandle",
    "SlotRecord",
    "SlotStore",
    "StoreError",
    "TurnstileResult",
    "build_hook_payload",
    "build_server",
    "consume_value",
    "create_slot",
    "dispatch_hook",
    "find_slot_by_token",
    "purge_expired",
    "validate_loopback_host",
    "verify_turnstile",
]
