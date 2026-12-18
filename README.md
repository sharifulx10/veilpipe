# veilpipe

**Stunt doubles for your secrets.**

Offline, single-binary Rust CLI that replaces API keys, database URLs, IBANs, and custom `.env` passwords with **syntax-safe decoys** before logs reach Claude Code, ChatGPT, GitHub Issues, or Slack — then restores the original values byte-for-byte locally.

- **Website & Live Browser Sandbox:** https://sharifulx10.github.io/veilpipe/
- **Business Model (Lean Canvas):** https://sharifulx10.github.io/veilpipe/canvas.html
- **Latest Release (`v0.1.1`):** https://github.com/sharifulx10/veilpipe/releases/latest

---

## Install

### Quick install (Linux x86_64, Linux ARM64 & macOS Apple Silicon)

```sh
curl -fsSL https://sharifulx10.github.io/veilpipe/install.sh | sh
```

### Build from source (macOS / Linux / Windows)

```sh
cargo install --git https://github.com/sharifulx10/veilpipe
```

### Prebuilt `v0.1.1` archives

| Platform | Target | Archive | Notes |
| --- | --- | --- | --- |
| Linux x86_64 | `x86_64-unknown-linux-musl` | [x86_64-unknown-linux-musl.tar.gz](https://github.com/sharifulx10/veilpipe/releases/latest/download/x86_64-unknown-linux-musl.tar.gz) | Static musl (~1.0 MB) |
| Linux ARM64 | `aarch64-unknown-linux-musl` | [aarch64-unknown-linux-musl.tar.gz](https://github.com/sharifulx10/veilpipe/releases/latest/download/aarch64-unknown-linux-musl.tar.gz) | Static musl (~940 KB) |
| macOS Apple Silicon | `aarch64-apple-darwin` | [aarch64-apple-darwin.tar.gz](https://github.com/sharifulx10/veilpipe/releases/latest/download/aarch64-apple-darwin.tar.gz) | Native ARM64 |
| Windows x64 | `x86_64-pc-windows-msvc` | [x86_64-pc-windows-msvc.zip](https://github.com/sharifulx10/veilpipe/releases/latest/download/x86_64-pc-windows-msvc.zip) | MSVC (~1.0 MB) |

---

## Before & After

```sh
veilpipe mask tests/inputs/sample_error.log --env tests/inputs/sample.env --words AcmeCorp
```

```diff
- ERROR Failed to connect to postgres://admin:S3cr3tPass@10.0.4.12:5432/prod_db
+ ERROR Failed to connect to postgres://user01:DECOY_PW_01@db01.decoy.invalid:5432/prod_db

- ERROR Auth check failed for user rahim@acme-corp.de from 10.0.4.99
+ ERROR Auth check failed for user user01@decoy.invalid from 192.0.2.1

- ERROR Stripe request rejected using sk-live-98a7f6e5d4c3b2a10099 (expected test key!)
+ ERROR Stripe request rejected using sk-live-DECOY000001 (expected test key!)

- DEBUG Custom JWT secret leaked raw=banana_tiger!2026 url=banana_tiger%212026 b64=YmFuYW5hX3RpZ2VyITIwMjY=
+ DEBUG Custom JWT secret leaked raw=DECOY_ENV_01 url=DECOY_ENV_URL_01 b64=DECOY_ENV_B64_01

- INFO Refund requested for client AcmeCorp IBAN DE89 3704 0044 0532 0130 00 on localhost 127.0.0.1:3000
+ INFO Refund requested for client DECOY_WORD_01 IBAN DE00DECOY0000000000001 on localhost 127.0.0.1:3000
```

Pipe the AI response into `veilpipe restore` to recover every original value intact:

```sh
cat ai_reply.txt | veilpipe restore
```

- **Syntax-safe decoys:** Uses reserved RFC 2606 domains (`decoy.invalid`), RFC 5737 IPs (`192.0.2.x`), valid database URLs, and preserved key prefixes (`sk-live-` vs `sk-test-`), while keeping `127.0.0.1` intact.
- **`.env` + encoding hunting:** `--env .env` skips non-secret noise (`PORT=3000`, `DEBUG=true`) and detects raw, URL-encoded, and Base64-encoded variants in one pass.
- **Checksum validation:** IBANs (ISO 7064 Mod-97) and payment cards (Luhn) are mathematically validated to avoid false positives.

---

## Core Commands

| Command | Purpose | Example |
| --- | --- | --- |
| `mask` | Mask file or `STDIN`; save mapping to external TTL vault | `cat err.log \| veilpipe mask --env .env --words "AcmeCorp"` |
| `restore` | Restore decoys back to original values from local session | `cat reply.txt \| veilpipe restore` |
| `run` | Wrap any command, mask `stdout` + `stderr`, keep exit code | `veilpipe run --env .env -- cargo test` |
| `check` | Scan file or `STDIN` for leaks (CI / pre-commit gate) | `veilpipe check draft.md --env .env` |
| `sessions` | List active non-expired sessions (never prints secrets) | `veilpipe sessions` |
| `clear` | Delete one session or all local session vaults | `veilpipe clear --all` |

Useful flags on `mask`: `--dry-run` (preview to `stderr` without writing a vault), `--no-vault` (one-way masking), `--style bracket` (`<EMAIL_01>`), `--ttl <minutes>` (default `60`), `--session <name>`, and `--json` (agent-safe JSON output with zero raw secrets).

---

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (`mask`, `restore`, `sessions`, `clear`, or `check` with zero leaks) |
| `1` | `check` detected one or more unmasked secrets or PII items |
| `2` | Invalid CLI usage/arguments, missing input file, or missing/expired session vault |
| `N` | `run -- <cmd>` returns the exact exit code of the wrapped child process |

---

## Security Boundaries

- **Zero network dependencies:** `Cargo.toml` links no HTTP client or telemetry crate. Audit the entire engine across [`Cargo.toml`](Cargo.toml), [`src/main.rs`](src/main.rs), and [`src/lib.rs`](src/lib.rs).
- **External `0600` TTL vaults:** Session maps never enter your repository. They are stored in `~/.cache/veilpipe/sessions/` on Linux/macOS (`0700` dir, `0600` file) or `%LOCALAPPDATA%\veilpipe\sessions\` on Windows, auto-expire after `--ttl` minutes, and can be wiped anytime via `veilpipe clear --all`.
- **Deterministic scope:** `veilpipe` uses deterministic regexes, `.env` value matching, and checksum validators (Mod-97 IBAN, Luhn cards) rather than heavy ML models. Pass arbitrary person/company names explicitly via `--words`. It is a technical safeguard, not a legal GDPR certification.

---

## Development & Tests

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

MIT — see [LICENSE](LICENSE).
