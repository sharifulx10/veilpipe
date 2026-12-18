# ROADMAP for veilpipe (TODO)

## Phase 1 — Core MVP (v0.1.0, Feedback Presentation Dec 23)
- [x] Decoupled Rust architecture (`src/main.rs` CLI + `src/lib.rs` engine)
- [x] Single-pass non-overlapping span detector (prevents double-masking)
- [x] Syntax-safe "Stunt Double" decoys (RFC 2606 emails, RFC 5737 IPs, valid DB URLs, preserved API key prefixes)
- [x] `.env`-aware secret hunting (raw, URL-encoded, and Base64-encoded values)
- [x] Custom `--words` masking (zero-ML client/company name redaction)
- [x] Checksum-validated IBAN (ISO 7064 Mod-97) & Credit Card (Luhn) detectors
- [x] External auto-expiring session vault (`~/.cache/veilpipe/sessions/`, `0600` on Unix)
- [x] Subcommands: `mask`, `restore`, `run`, `check`, `clear`, `sessions`
- [x] Agent-friendly `--json` and human-friendly `--dry-run` modes
- [x] Automated unit + CLI integration test suite (`tests/cli.rs`)
- [x] Cross-compilation GitHub Action (`x86_64` + `aarch64` static Linux musl + Windows/macOS bonus)
- [x] GitHub Pages landing page with Lean Canvas & Pricing

## Phase 2 — Agent Polish & Launch (v0.2.0, Jan 2027)
- [ ] `veilpipe hook claude` — auto-install Claude Code `PostToolUse` hook
- [ ] `--clip` flag — 1-second clipboard mask & restore workflow
- [ ] Encrypted local vault (`chacha20poly1305` + passphrase option)
- [ ] Expanded EU/German PII pack (German phone formats, Steuer-ID checksum)
- [ ] Terminal demo GIF (`vhs` / `asciinema`) embedded in README & GitHub Pages
- [ ] Marketing launch posts (LinkedIn, Dev.to, Reddit, Show HN) & metrics tracking
