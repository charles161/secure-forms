# Architecture

`secure-forms` isolates human-entered secrets (OTPs, API keys, passphrases, recovery codes) from chat transcripts, LLM context windows, HTTP logs, and persistent disk storage using four zero-dependency Python 3.10+ stdlib modules.

## Data Flow & Trust Boundaries

```text
+---------------+        HTTPS + Turnstile         +----------------------------+
| Human Browser | -------------------------------> | Cloudflare Edge + Tunnel   |
| (password UI) | <------------------------------- | (TLS + CF-Connecting-IP)   |
+---------------+    strict CSP / no-store HTML    +-------------+--------------+
                                                                 |
                                                  loopback only  |  127.0.0.1 / ::1
                                                                 v
                                                   +----------------------------+
                                                   | secure_forms.server        |
                                                   | - fail-closed 503 w/o keys |
                                                   | - strict RFC Content-Length|
                                                   | - strict UTF-8 form decode |
                                                   | - constant-time CSRF check |
                                                   | - Turnstile siteverify     |
                                                   | - 5-attempt auto-burn      |
                                                   | - zero token/secret logs   |
                                                   +------+--------------+------+
                                                          |              |
                           atomic 0600 write + burn       |              | async non-secret metadata
                           (per-slot flock + lock)        |              | (zero secret / URL token)
                                                          v              v
                                            +------------------+   +--------------------+
                                            | secure_forms.store|  | secure_forms.hooks |
                                            | 0700 state dir   |   | webhook / argv cmd |
                                            | - slots/*.json   |   | minimal env        |
                                            | - values/*.val   |   | wakes local agent  |
                                            +--------+---------+   +---------+----------+
                                                     ^                       |
                                                     |  consume_value()      |
                                                     |  atomic rename-claim  |
                                                     |  + NUL overwrite      |
                                                     |  + unlink             |
                                            +--------+-----------------------+--+
                                            | Trusted Local Consumer / Worker   |
                                            | (receives secret once; never LLM) |
                                            +-----------------------------------+
```

## Module Responsibilities

### 1. `secure_forms/store.py`
- **Directory layout (`0700`):**
  - `<state_dir>/slots/<slot_id>.json` (`0600`): non-secret slot metadata (`slot_id`, `token_hash`, `csrf_token`, `label`, `prompt`, `created_at_epoch`, `expires_at_epoch`, `status`, `attempts`, `max_attempts`, `max_secret_bytes`, `metadata`).
  - `<state_dir>/values/<slot_id>.val` (`0600`): temporary UTF-8 secret file created only after CSRF + Turnstile verification succeeds.
  - `<state_dir>/locks/` (`0700`): per-slot and index `flock` lockfiles (`0600`), automatically retired when slots are purged.
  - `<state_dir>/token_index.json` (`0600`): rebuildable cache mapping `SHA-256(url_token) -> slot_id` (raw `url_token` is **never** written to disk; auto-rebuilt from `slots/*.json` if missing and bounded to `MAX_INDEX_JSON_BYTES`).
- **Cryptographic properties:**
  - `url_token`: 256-bit `secrets.token_urlsafe(32)`. Only `SHA-256(url_token)` is persisted.
  - `csrf_token`: 128-bit `secrets.token_urlsafe(16)` per slot, verified in constant time as UTF-8 bytes via `hmac.compare_digest`.
  - Constant-time hash scan across indexed token hashes (no early exit).
  - Recursive metadata key validation blocks secret-like keys (`secret`, `password`, `token`, `url_token`, `csrf_token`, etc.) at any nesting depth.
- **Filesystem hardening & failure recovery:**
  - Every directory enforces exact `0700`, UID ownership, and non-symlink status.
  - Every security-sensitive file (slot metadata, token index, lockfiles, secret values, config files, webhook bearer files) enforces exact `0600`, UID ownership, `O_NOFOLLOW`, `st_nlink == 1` (single-link, refusing hardlinks), and bounded byte reads.
  - Atomic writes create a unique `O_CREAT | O_EXCL | O_NOFOLLOW` temporary file (`0600`), `fsync` slot metadata and value files (index is rebuildable and written atomically without `fsync`), re-verify target via `lstat`, and `os.replace`.
  - **Commit boundary:** If metadata persistence fails after writing a value file in `submit_secret`, the value file is immediately wiped and unlinked so a pending slot can never coexist with a readable secret file.
  - **Consume boundary:** `consume_value` acquires `slot_lock(slot_id)`, claims the value via atomic `os.rename` (or recovers an abandoned `.claim.` file from an interrupted prior run), reads under `O_NOFOLLOW` + `fstat` (`0600`, `st_nlink == 1`), closes descriptors on any read error, overwrites with NUL bytes + `fsync` + `ftruncate(0)` + `fsync`, unlinks, and isolates optional post-delivery timestamp bookkeeping so a bookkeeping failure never discards an already-wiped secret.
  - **Destructive cleanup (`purge_expired`):** Serializes with `slot_lock(slot_id)` before wiping/deleting expired or burned slots, verifies `st_nlink == 1` on the open descriptor before writing NULs or truncating, cleans up abandoned `.claim.` files and orphan `.val` files, retires idle slot locks from disk and memory, and rebuilds `token_index.json` strictly from remaining live slots.

### 2. `secure_forms/server.py`
- **Loopback-only binding:** `FormConfig`, `build_server`, and `SecureFormHTTPServer.__init__` all validate the bind host strictly against `127.0.0.1`, `::1`, and `localhost` before any socket bind. Any wildcard or external bind (`0.0.0.0`, `::`, LAN IP, hostname) raises `ValueError`.
- **Fail-closed bot protection:** Missing or blank Turnstile `site_key` or `secret_key` causes `GET /f/<token>` and `POST /f/<token>` to return `503 Service Unavailable`. `FormConfig.turnstile_secret_key` is excluded from `repr()`.
- **Turnstile verification (`verify_turnstile`):**
  - Sends a fresh UUIDv4 `idempotency_key`, forwards sanitized `CF-Connecting-IP` when present, reuses a cached `ssl.SSLContext`, and disables HTTP redirects (301/302/303/307/308).
  - Enforces strict boolean `success is True`, `action == "secret_submit"`, and case-insensitive `hostname == expected_hostname` when configured. Fails closed on any network/timeout/JSON error.
- **Strict HTTP parsing & responses:**
  - Enforces RFC 9110 §8.6 / RFC 9112 §6.3 `Content-Length`: rejects `Transfer-Encoding` (`413`), missing `Content-Length` (`413`), duplicate/conflicting `Content-Length` headers (`400`), non-ASCII-decimal values (`+`, `-`, `_`, non-digits -> `400`), empty bodies (`400`), and oversized bodies > `max_body_bytes` (`413`).
  - Parses form payloads with strict UTF-8 (`errors="strict"`), rejecting invalid percent-encoded byte sequences (`400`) instead of substituting `U+FFFD`.
  - Emits all security headers (including strict CSP without `'unsafe-inline'` in `script-src`) on every response including `send_error` (`501`, `400`, etc.), emits zero body bytes on `HEAD` (RFC 9110 §9.3.2), sets `disable_nagle_algorithm = True`, and uses `request_queue_size = 128`.
  - Suppresses stdlib request/error logging completely; structured events allowlist only normalized routes (`/f/:token`) and non-secret metadata.

### 3. `secure_forms/hooks.py`
- **Structural non-secret guarantee:** `build_hook_payload` accepts no secret bytes or URL tokens and enforces an exact 7-key allowlist (`event`, `slot_id`, `label`, `byte_length`, `value_path`, `submitted_at_epoch`, `metadata`), with recursive metadata validation.
- **Delivery modes:**
  1. Local HTTP/HTTPS webhook `POST` with optional `0600` single-link bearer token file, redirect blocking, scheme/loopback checks, cached `SSLContext`, and bounded timeout.
  2. Local subprocess command executed with `shell=False`, a minimal allowlisted environment (`PATH`, `HOME`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TMPDIR`, `TZ`, `USER`, `LOGNAME` — stripping `TURNSTILE_*` and all credential env vars), JSON payload on `stdin` only, and bounded timeout.
  3. In-process Python callable bounded by a daemon-thread join timeout (`timeout_seconds`). Note: Python cannot forcibly kill a hung thread; on timeout the caller stops waiting immediately and receives `HookResult(kind="callable", ok=False, error="timeout")`.
- **Bounded async queue & shutdown:** `SecureFormHTTPServer` caps pending hooks via a semaphore (`max_hook_queue`, default `64`) and bounds `server_close()` drain waiting to `hook_shutdown_timeout_seconds` (default `5.0s`) before cancelling remaining queued hooks.

### 4. `secure_forms/cli.py`
- Exposes `secure-form` (and `python3 -m secure_forms`) with `serve`, `create-slot`, `consume`, `purge`, and `doctor`.
- Precedence is strictly **explicit CLI flags > environment variables > config file > defaults** (e.g. an explicit `--turnstile-secret-file` never silently falls back to an inline config key).
- `doctor` and `serve` share full validation (loopback host, port range, `max_secret_bytes`, string key types, strict `0600` single-link config/bearer files, non-empty bearer token, argv command lists) without ever printing keys or raw tracebacks on startup errors.

## Threat Model & Non-Goals

- **In scope:** Preventing secret exposure in chat histories, LLM context windows/tool traces, server HTTP logs, hook payloads/environments, browser caches/referrers, replay attacks, CSRF, automated bot probes, symlink/hardlink local file swaps, and accidental wildcard network binding.
- **Out of scope / operational assumptions:**
  - TLS termination and public ingress are delegated to Cloudflare Tunnel or a local TLS reverse proxy pointing to the loopback listener.
  - Because local handoff relies on POSIX `0600` file ownership, host root compromise or a malicious process running under the same UID is outside the trust boundary.
  - Application-level NUL overwrites before unlink provide defense-in-depth at the filesystem layer, not physical flash/wear-leveling or OS swap erasure guarantees.
  - `secure-forms` deliberately stops at atomic local secret delivery (`consume_value`) and includes zero external runtime dependencies.
