# veilpipe

**Stunt doubles for your secrets.**  
Offline, syntax-safe, reversible secret & PII masking for AI coding agents, Unix pipes, and developer workflows — built in pure Rust.

---

## Problem Statement

> **As a** developer, student, or freelancer using AI coding tools (Claude Code, ChatGPT, Gemini, Cursor) and sharing logs on GitHub Issues or Slack,  
> **I want to** mask API keys, database URLs, IBANs, emails, and custom `.env` passwords **without breaking syntax** — and restore the real values in one command once I get an answer.

### Constraints — What I do *not* want:
- **No cloud accounts or telemetry:** Zero bytes should ever leave my laptop.
- **No broken code or URLs:** Generic `[EMAIL_1]` / `[IP_1]` tags break URL parsers, JSON, and hide `sk-live-` vs `sk-test-` bugs.
- **No `mapping.json` left inside my Git repo:** Storing plaintext restore maps in the working directory risks accidentally committing or exposing them to AI agents.
- **No heavy runtimes or ML downloads:** Must run as a single, instant, statically linked binary (`< 20 ms`).

---

## Solution

`veilpipe` acts like a **stunt double** for sensitive values:

| Original | Generic Redactor | `veilpipe` (Stunt Double) |
|---|---|---|
| `postgres://admin:S3cr3t@10.0.4.12:5432/prod` | `postgres://admin:[PW]@[IP]:5432/prod` (broken) | `postgres://user01:DECOY_PW_01@db01.decoy.invalid:5432/prod` (valid URL!) |
| `rahim@acme-corp.de` | `[EMAIL_1]` | `user01@decoy.invalid` (RFC 2606) |
| `sk-live-98a7f6e5...` | `[API_KEY_1]` | `sk-live-DECOY000001` (keeps `sk-live-` prefix!) |
| `JWT_SECRET=banana_tiger!2026` (raw, URL, Base64) | **Missed completely!** | `DECOY_ENV_01` / `DECOY_ENV_URL_01` / `DECOY_ENV_B64_01` |
| `DE89 3704 0044 0532 0130 00` | Missed or noisy | `DE00DECOY0000000000001` (Mod-97 validated) |

### How it works in 3 commands

```bash
# 1. Mask a log file using .env secrets + custom client names
cat error.log | veilpipe mask --env .env --words "AcmeCorp"

# 2. Ask Claude / ChatGPT / post to GitHub Issue safely, then restore locally
cat ai_reply.txt | veilpipe restore

# 3. Or wrap any command directly (live stdout/stderr masking + exit code)
veilpipe run --env .env -- cargo test
```

---

## Competitive Landscape

| Tool | Language | Cloud / Account? | Custom `.env` + Base64? | Syntax-Safe Decoys? | External TTL Vault? |
|---|---|---|---|---|---|
| **`veilpipe`** | **Rust (static)** | **No (100% offline)** | **Yes** | **Yes (RFC 2606/5737)** | **Yes (`0600` + TTL)** |
| `cloakrs` | Rust | No | No | No (`[EMAIL_1]`) | Manual `mapping.json` |
| `RTK Pro` | Rust | Yes (cloud tenant) | Pattern-based only | Partial (`<RTK_SEC:...>`) | Enterprise gateway |
| `gitleaks` / `trufflehog` | Go | No | Scan only (no restore) | No | No |
| `Microsoft Presidio` | Python | No | Requires custom code | Requires custom code | No |

---

## Implementation & Downloads

Pre-compiled statically linked binaries are automatically built via GitHub Actions on every release tag:

- **Linux ARM64 (`aarch64-unknown-linux-musl`)** — [Download latest release](https://github.com/YOUR_GITHUB_USERNAME/veilpipe/releases/latest/download/aarch64-unknown-linux-musl.tar.gz)
- **Linux x86_64 (`x86_64-unknown-linux-musl`)** — [Download latest release](https://github.com/YOUR_GITHUB_USERNAME/veilpipe/releases/latest/download/x86_64-unknown-linux-musl.tar.gz)
- **Windows x86_64 (`x86_64-pc-windows-msvc`)** *(Bonus)* — [Download latest release](https://github.com/YOUR_GITHUB_USERNAME/veilpipe/releases/latest/download/x86_64-pc-windows-msvc.zip)
- **macOS Apple Silicon (`aarch64-apple-darwin`)** *(Bonus)* — [Download latest release](https://github.com/YOUR_GITHUB_USERNAME/veilpipe/releases/latest/download/aarch64-apple-darwin.tar.gz)

Source code & issues: [GitHub Repository](https://github.com/YOUR_GITHUB_USERNAME/veilpipe)

---

## Business Model (Open-Core & Lean Canvas)

### Pricing

| Tier | Target User | Price | Included |
|---|---|---|---|
| **Core (Open Source)** | All developers & students | **€0 (MIT)** | `mask`, `restore`, `run`, `check`, `.env` raw/URL/Base64 hunting, RFC decoys, `--json`, external TTL vault |
| **Pro** *(Waitlist)* | Solo devs & freelancers | **€9 one-time** | Encrypted vault (`ChaCha20-Poly1305`), `--clip` clipboard mode, Claude Code hook auto-installer, EU/DE PII pack (Steuer-ID, phone) |
| **Small Team** *(Waitlist)* | Startups & agencies (2–15 devs) | **€39 / team / month** | Shared `.veilpipe.toml` policy pack, offline GDPR audit report, CI/pre-commit leak gate |

> **Interested in Pro or Team?** Join the free waitlist via [GitHub Discussions / Issues](https://github.com/YOUR_GITHUB_USERNAME/veilpipe/issues) (no payment collected yet).

### Lean Canvas Summary

- **Problem:** Developers leak API keys, `.env` secrets, and GDPR PII when pasting logs into AI tools or issue trackers; existing tools either break syntax, require heavy runtimes/cloud accounts, or leave plaintext mapping files in repos.
- **Customer Segments:** Early adopters are solo developers, freelancers, students, and small European startups (1–15 devs) on consumer AI Pro plans (not Enterprise).
- **Unique Value Proposition:** *"Stunt doubles for your secrets"* — 100% offline pure-Rust binary with `.env` encoded hunting, syntax-safe decoys, and zero-friction external TTL vaults.
- **Channels:** GitHub Pages & Releases, LinkedIn (EU/GDPR developer angle), Reddit (`r/ClaudeCode`, `r/rust`, `r/commandline`, `r/de_EDV`), Dev.to build-in-public article, Show HN.
- **Cost Structure:** €0 hosting (GitHub Pages/Releases), €0 server/API cost (100% local execution), optional custom domain (~€10/year). Break-even at **2 Pro licenses**.
- **Key Metrics:** GitHub stars, release binary downloads, article/post reach, Pro waitlist signups, qualitative tester feedback.

---

See [Roadmap (`todo.md`)](todo.md) for upcoming milestones.
