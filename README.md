# secure-forms

**Single-use, bot-proof, zero-LLM-exposure secret & OTP handoff for AI agents.**

Zero external runtime dependencies (Python 3.10+ standard library only). Loopback-only HTTP server, Cloudflare Turnstile verification, atomic `0600` consume-once storage with NUL-wipe before unlink, and non-secret completion hooks so agents wake immediately without polling — keeping secrets out of chat transcripts, LLM context windows, server logs, and hook payloads.

## Threat-Model Data Flow

```text
Human Browser (password-masked form, strict CSP, no-store)
      │  HTTPS + Cloudflare Turnstile challenge (data-action="secret_submit")
      ▼
Cloudflare Edge / Tunnel (TLS termination + CF-Connecting-IP)
      │  Loopback ONLY (127.0.0.1 / ::1 / localhost)
      ▼
secure-form server (fail-closed 503 w/o keys, strict Content-Length, CSRF, 5-attempt burn)
      ├──► 0700/0600 symlink/hardlink-proof store (SHA-256 token hash only; atomic .val write)
      │          │
      │          ▼  consume_value(state_dir, slot_id) -> atomic claim + NUL wipe + unlink
      │    Trusted local consumer / script (secret read ONCE, never sent to LLM)
      │
      └──► Async non-secret hook (webhook / shell=False minimal-env command / callable)
                 payload: {event, slot_id, label, byte_length, value_path, submitted_at_epoch, metadata}
                 no secret value · no URL token · no inherited secret env vars
```

## Why Not Chat or a Polling Form?

| Property | Plaintext Chat (Slack / Telegram / Discord) | Polling Web Form | `secure-forms` |
| --- | :---: | :---: | :---: |
| Secret exposed in chat history & backups | Yes | No | **No (out-of-band browser form)** |
| Secret enters LLM context / tool traces | Yes | Often | **No (local `0600` file handoff)** |
| Bot / scanner / replay protection | None | Basic | **Turnstile + CSRF + 5-attempt burn + `410` replay** |
| Raw URL token stored on disk | N/A | Often | **Never (`SHA-256` hash only, constant-time lookup)** |
| Secret wiped on first local read | No | Rarely | **Atomic claim + NUL overwrite + unlink** |
| Agent wakeup without polling loops | N/A | Polling loop | **Bounded async non-secret webhook / command hook** |
| Runtime dependencies | SDKs | Framework stack | **0 (Python 3.10+ stdlib only)** |

## Reproducible Benchmarks & Adversarial Security Audit

Measured on `Linux x86_64` (8 CPUs, Python `3.12.3`) via `python3 -m bench.run_benchmarks --output /tmp/sf-bench-r2`.

> **Measurement scope:** Uses a synthetic loopback Turnstile `siteverify` server (isolating internet RTT) and untrimmed `perf_counter_ns` samples. Sequential and concurrent phases execute identical 4-step `create -> GET -> POST -> consume` lifecycles on separate clean state directories; replay `410` rejection is timed in a separate pass. `POST` times async hook scheduling (not callback completion). Slot metadata writes, secret value writes, and NUL wipes call `fsync`; the rebuildable `token_index.json` is written atomically at `0600` without `fsync`. Process RSS reflects the full benchmark process (servers, mock verifier, and client threads).

### Benchmark 1: Full 4-Step Lifecycle Latency & Throughput (`N=200` seq + `N=200` concurrent)

| Operation | N | p50 (ms) | p95 (ms) | p99 (ms) | Mean (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `create_slot` (256-bit token + SHA-256 + `0600` JSON) | 200 | 1.504 | 1.991 | 2.267 | 1.553 |
| `GET /f/<token>` (hash lookup + HTML render) | 200 | 1.629 | 2.177 | 2.636 | 1.690 |
| `POST /f/<token>` (CSRF + Turnstile + `0600` write + burn + schedule hook) | 200 | 5.714 | 7.370 | 8.589 | 5.938 |
| `consume_value` (atomic claim + NUL wipe + unlink) | 200 | 2.186 | 2.819 | 3.629 | 2.551 |
| Replay `POST /f/<token>` (`410 Gone`, separate pass) | 200 | 2.111 | 2.842 | 3.655 | 2.202 |
| Full 4-step lifecycle (sequential, clean state dir) | 200 | 11.221 | 13.693 | 15.271 | 11.761 |
| Full 4-step lifecycle (8 concurrent threads, clean state dir) | 200 | 96.901 | 118.131 | 129.389 | 95.982 |

- **Sequential 4-step throughput:** `85.0 lifecycles/sec` (`2.354s`)
- **Concurrent 4-step throughput (8 threads):** `82.5 lifecycles/sec` (`2.424s`)
- **Async non-secret hooks delivered:** `400 / 400`
- **Benchmark process RSS:** `31.45 MiB`

### Benchmark 2: Adversarial Security Invariant Matrix (`14/14 PASS`)

| Scenario | Result | Evidence |
| --- | :---: | --- |
| 1. Replay GET after submit | **PASS** | `initial=200, replay_get=410` |
| 2. Replay POST after submit | **PASS** | `replay_post=410, second_consume=None` |
| 3. Expired token rejected | **PASS** | `expired_get=410, expired_post=410` |
| 4. 5-attempt brute-force burn | **PASS** | `attempts=[403, 403, 403, 403, 410], 6th_valid=410` |
| 5. Missing CSRF blocked | **PASS** | `status=403` |
| 6. Wrong CSRF blocked | **PASS** | `status=403` |
| 7. Failed Turnstile blocked | **PASS** | `status=403` |
| 8. Spoofed Turnstile hostname blocked | **PASS** | `status=403` |
| 9. Spoofed Turnstile action blocked | **PASS** | `status=403` |
| 10. Non-loopback `0.0.0.0` bind refused | **PASS** | `raised ValueError on host=0.0.0.0` |
| 11. Fail-closed `503` without Turnstile keys | **PASS** | `healthz_configured=False, get=503, post=503` |
| 12. Oversized & chunked payload rejected (`413`) | **PASS** | `oversized=413, chunked_413=True` |
| 13. Symlink swap attack refused | **PASS** | `raised_SecurityError=True, decoy_intact=True` |
| 14. Zero canary leak matches (HTTP/events/meta/hooks/state files) | **PASS** | `secret_leak_matches=0, token_leak_matches=0, hooks=1` |

Reproduce locally:

```bash
python3 -m bench.run_benchmarks --output /tmp/secure-forms-bench
```

## Quickstart

### 1. Install

```bash
pip install .
```

### 2. Configure Cloudflare Turnstile + Tunnel

1. Create a Cloudflare Turnstile widget in the [Cloudflare Dashboard](https://dash.cloudflare.com/) for your public hostname (e.g. `form.example.com`) and copy your real **Site Key** and **Secret Key**.
   > **Important:** The keys shown in the examples below (`1x00000000000000000000AA` / `1x0000000000000000000000000000000AA`) are [Cloudflare's published dummy test keys](https://developers.cloudflare.com/turnstile/troubleshooting/testing/). Cloudflare's test verifier returns hostname `example.com` without a custom `action`, so `secure-forms` intentionally rejects them with `403` when hostname and `action="secret_submit"` checks are enforced. **Always replace them with real widget keys for live deployments.**

2. Create a private `0700` directory and write your `0600` config file directly under `umask 077` so keys are **never** written to a world-readable file or `/tmp`:

```bash
install -d -m 700 ~/.config/secure-forms
(
  umask 077
  cat <<'EOF' > ~/.config/secure-forms/config.json
{
  "state_dir": "/var/lib/secure-forms",
  "host": "127.0.0.1",
  "port": 8765,
  "turnstile_site_key": "REPLACE_WITH_YOUR_TURNSTILE_SITE_KEY",
  "turnstile_secret_key": "REPLACE_WITH_YOUR_TURNSTILE_SECRET_KEY",
  "turnstile_expected_hostname": "form.example.com",
  "public_base_url": "https://form.example.com",
  "hook_url": "http://127.0.0.1:9000/agent-wake"
}
EOF
)
```

3. Route `https://form.example.com` to `http://127.0.0.1:8765` via Cloudflare Tunnel (`cloudflared`) or a local TLS reverse proxy. `secure-form` refuses to bind to `0.0.0.0`, `::`, or any non-loopback address.

4. Audit configuration (verifies `0600`/`0700` single-link permissions, loopback bind, bounds, hook validity, and key presence without ever printing keys):

```bash
secure-form doctor --config ~/.config/secure-forms/config.json
```

5. Start the loopback server:

```bash
secure-form serve --config ~/.config/secure-forms/config.json
```

### 3. CLI Handoff Lifecycle

```bash
# 1. Agent creates a short-lived single-use link (TTL 15..600s) and sends ONLY the URL to the human
secure-form create-slot \
  --state-dir /var/lib/secure-forms \
  --label "Production API Key" \
  --prompt "Paste the temporary deployment token" \
  --ttl 180 \
  --base-url https://form.example.com \
  --meta channel=C0EXAMPLE1 \
  --json

# 2. Human opens the link, solves Turnstile, submits secret -> link burns immediately (410 on replay)
#    Non-secret hook wakes the agent with {"event": "secret_submitted", "slot_id": "...", ...}

# 3. Trusted local worker consumes the value ONCE (atomic claim + NUL wipe + unlink)
SECRET_VAL="$(secure-form consume <slot_id> --state-dir /var/lib/secure-forms)"

# 4. Periodically purge expired/burned metadata and stale files
secure-form purge --state-dir /var/lib/secure-forms --json
```

### 4. Python SDK & Agent Hook Integration

```python
from pathlib import Path
from secure_forms import (
    FormConfig,
    HookConfig,
    build_server,
    consume_value,
    create_slot,
)

state_dir = Path("/var/lib/secure-forms")

def on_secret_submitted(event: dict) -> None:
    # event contains ONLY non-secret metadata (slot_id, label, byte_length, value_path, metadata).
    # Wake a local trusted worker to consume the secret directly without passing it to an LLM.
    secret = consume_value(state_dir, event["slot_id"])
    if secret is not None:
        pass  # use secret in trusted local operation, then drop reference

# Replace these Cloudflare published dummy test keys with real widget keys before deploying live.
config = FormConfig(
    state_dir=state_dir,
    host="127.0.0.1",
    port=8765,
    turnstile_site_key="1x00000000000000000000AA",
    turnstile_secret_key="1x0000000000000000000000000000000AA",
    turnstile_expected_hostname="form.example.com",
    hook=HookConfig(
        webhook_url="http://127.0.0.1:9000/wake",
        # Or run a local command with shell=False, scrubbed minimal env, and JSON on stdin:
        # command=["/usr/local/bin/notify-agent", "--event", "secret-ready"],
        callable_hook=on_secret_submitted,
    ),
)

handle = create_slot(state_dir, label="2FA Code", ttl_seconds=180, metadata={"user": "U0EXAMPLE1"})
print(f"Send human to: https://form.example.com/f/{handle.url_token}")

server = build_server(config)
# server.serve_forever()
```

## Security Guarantees

- **Loopback-only binding:** `FormConfig`, `build_server`, and `SecureFormHTTPServer` all raise `ValueError` on `0.0.0.0`, `::`, or any non-loopback host before touching `socket.bind`.
- **Fail-closed:** Missing or blank Turnstile site/secret keys return `503 Service Unavailable` on `/f/<token>`.
- **Zero raw token storage:** Only `SHA-256(url_token)` is stored on disk; lookups use constant-time `hmac.compare_digest`.
- **Symlink, hardlink & permission defense:** Enforces `0700` state dirs, exact `0600` files, UID ownership, `O_NOFOLLOW`, `st_nlink == 1`, and strict size caps across metadata, index, locks, values, config, and bearer files.
- **Strict HTTP parsing & headers:** RFC-strict single ASCII-decimal `Content-Length`, strict UTF-8 form decoding, `no-store`, `no-referrer`, `nosniff`, `DENY`, HSTS, and strict CSP with **no** `'unsafe-inline'` in `script-src` on every response (including `501` and `HEAD` with 0 body bytes).
- **Hook confidentiality:** Recursive secret-key rejection in `metadata`, minimal allowlisted subprocess environment (`TURNSTILE_*` and credential env vars stripped), redirect refusal, and bounded queue/timeout isolation.
- **Zero secret/token logging:** Suppresses stdlib request logging; structured events record normalized routes (`/f/:token`) and non-secret fields only; `FormConfig` redacts `turnstile_secret_key` from `repr()`.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design and threat model.

## License

[MIT](LICENSE)
