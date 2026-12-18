# veilpipe

**Stunt doubles for your secrets.**

`veilpipe` is a fast, 100% offline, single-binary Rust CLI that replaces sensitive credentials and PII with **syntax-safe decoys** before text hits AI coding agents (Claude Code, ChatGPT, Gemini, Cursor), GitHub Issues, or Slack — and restores the real values locally in one command.

> Built in Rust for the **Digital Business Skills** course (*The Agentic OS* challenge) at TH Deggendorf.

---

## Why `veilpipe`?

Existing secret scanners (`gitleaks`, `trufflehog`) only alert — they don't help you restore AI replies. Generic redactors replace secrets with `[EMAIL_1]` or `[IP_1]`, breaking URLs, code syntax, and validators, or leave plaintext `mapping.json` files sitting inside your Git repository. Enterprise platforms (like RTK Pro) require cloud accounts and send telemetry off your machine.

**`veilpipe` fixes all four problems in one ~2 MB offline binary:**

1. **Syntax-Safe "Stunt Double" Decoys**
   - `postgres://admin:S3cr3tPass@10.0.4.12:5432/prod_db` → `postgres://user01:DECOY_PW_01@db01.decoy.invalid:5432/prod_db` (still a valid URL!)
   - `rahim@acme-corp.de` → `user01@decoy.invalid` (RFC 2606 reserved domain)
   - `sk-live-98a7f...` → `sk-live-DECOY000001` (keeps `sk-live-` vs `sk-test-` prefix so AI still spots misconfigurations!)
   - `10.0.4.99` → `192.0.2.1` (RFC 5737 documentation IP, while preserving `127.0.0.1` localhost!)
   - Validated **IBAN** (ISO 7064 Mod-97) and **Credit Card** (Luhn checksum) detection to prevent false positives.
2. **`.env`-Aware Secret Hunting (Raw + URL-Encoded + Base64)**
   - Regex tools cannot catch custom passwords like `JWT_SECRET=banana_tiger!2026`.
   - Passing `--env .env` finds the raw value **plus** its URL-encoded (`banana_tiger%212026`) and Base64-encoded (`YmFuYW5hX3RpZ2VyITIwMjY=`) forms automatically — while ignoring noise like `PORT=3000` or `DEBUG=true`.
   - Use `--words "AcmeCorp,Hans"` to mask client/company names with zero heavy ML models.
3. **External Auto-Expiring Vault (`0600`)**
   - Session mappings are stored **outside your repository** (`~/.cache/veilpipe/sessions/` on Linux/macOS with `0600` permissions; `%LOCALAPPDATA%\veilpipe\sessions\` on Windows), never in `mapping.json` inside your project.
   - Auto-expires after `--ttl 60` minutes, or wipe immediately with `veilpipe clear`.
4. **Built for Unix Pipes & AI Agents**
   - Works with any tool via `STDIN`/`STDOUT`, `--json` (never prints raw secrets), `--dry-run`, `check` (exit code `1` on leaks), and `run -- <cmd>` (live command wrapper preserving exit codes).

---

## Quick Start

```bash
# 1. Mask a log file using your .env secrets and custom client names
veilpipe mask tests/inputs/sample_error.log --env tests/inputs/sample.env --words "AcmeCorp"

# 2. Preview replacements safely without saving a vault
veilpipe mask tests/inputs/sample_error.log --env tests/inputs/sample.env --dry-run

# 3. Restore placeholders in an AI response back to original values
cat ai_reply.txt | veilpipe restore

# 4. Wrap any command directly (masks stdout & stderr, preserves exit code)
veilpipe run --env .env -- cargo test

# 5. Pre-commit / CI / paste leak check (exits 0 if clean, 1 if secrets found)
cat issue_draft.md | veilpipe check --env .env

# 6. Structured JSON output for Claude Code / AI agents (never leaks raw secrets)
cat error.log | veilpipe mask --env .env --json

# 7. Manage and clear local sessions
veilpipe sessions
veilpipe clear --all
```

---

## Before & After Example

**Input (`sample_error.log`):**
```text
ERROR Failed to connect to postgres://admin:S3cr3tPass@10.0.4.12:5432/prod_db
ERROR Auth check failed for user rahim@acme-corp.de from 10.0.4.99
ERROR Stripe request rejected using sk-live-98a7f6e5d4c3b2a10099 (expected test key!)
DEBUG Custom JWT secret leaked raw=banana_tiger!2026 url=banana_tiger%212026 b64=YmFuYW5hX3RpZ2VyITIwMjY=
INFO Refund requested for client AcmeCorp IBAN DE89 3704 0044 0532 0130 00 on localhost 127.0.0.1:3000
```

**Output (`veilpipe mask ... --env sample.env --words AcmeCorp`):**
```text
ERROR Failed to connect to postgres://user01:DECOY_PW_01@db01.decoy.invalid:5432/prod_db
ERROR Auth check failed for user user01@decoy.invalid from 192.0.2.1
ERROR Stripe request rejected using sk-live-DECOY000001 (expected test key!)
DEBUG Custom JWT secret leaked raw=DECOY_ENV_01 url=DECOY_ENV_URL_01 b64=DECOY_ENV_B64_01
INFO Refund requested for client DECOY_WORD_01 IBAN DE00DECOY0000000000001 on localhost 127.0.0.1:3000
```

Pipe the AI's reply into `veilpipe restore`, and every single original value returns intact.

---

## Build from Source

```bash
cargo build --release
cargo test
```

## Security Note

`veilpipe` is a deterministic, offline safety layer — not a formal compliance certification. Pattern-based detection can miss unstructured free-text personal data (such as arbitrary human names unless passed via `--words`). Always treat your local vault directory as private and clear sessions when done.

## License

MIT — see [LICENSE](LICENSE).
