use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Output placeholder style.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MaskStyle {
    /// Syntax-valid "stunt double" decoys (RFC 2606 emails, RFC 5737 IPs, valid URLs & prefixes).
    Decoy,
    /// Classic bracket placeholders like `<EMAIL_01>` and `<API_KEY_01>`.
    Bracket,
}

/// Categories of secrets and PII detected by veilpipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    PrivateKey,
    DbUrl,
    ApiKey,
    Jwt,
    AuthToken,
    EnvSecret,
    EnvSecretUrl,
    EnvSecretB64,
    CustomWord,
    Email,
    Iban,
    CreditCard,
    IpAddress,
}

impl SecretKind {
    pub fn label(self) -> &'static str {
        match self {
            SecretKind::PrivateKey => "PRIVATE_KEY",
            SecretKind::DbUrl => "DB_URL",
            SecretKind::ApiKey => "API_KEY",
            SecretKind::Jwt => "JWT",
            SecretKind::AuthToken => "AUTH_TOKEN",
            SecretKind::EnvSecret => "ENV_SECRET",
            SecretKind::EnvSecretUrl => "ENV_SECRET_URL",
            SecretKind::EnvSecretB64 => "ENV_SECRET_B64",
            SecretKind::CustomWord => "CUSTOM_WORD",
            SecretKind::Email => "EMAIL",
            SecretKind::Iban => "IBAN",
            SecretKind::CreditCard => "CREDIT_CARD",
            SecretKind::IpAddress => "IP_ADDRESS",
        }
    }

    fn priority(self) -> u8 {
        match self {
            SecretKind::PrivateKey => 1,
            SecretKind::DbUrl => 2,
            SecretKind::ApiKey => 3,
            SecretKind::Jwt => 4,
            SecretKind::AuthToken => 5,
            SecretKind::EnvSecret => 6,
            SecretKind::EnvSecretUrl => 7,
            SecretKind::EnvSecretB64 => 8,
            SecretKind::CustomWord => 9,
            SecretKind::Email => 10,
            SecretKind::Iban => 11,
            SecretKind::CreditCard => 12,
            SecretKind::IpAddress => 13,
        }
    }
}

/// A safe summary of a detected secret (never stores or prints the raw secret value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub kind: SecretKind,
    pub placeholder: String,
    pub preview: String,
    pub line: usize,
    pub count: usize,
}

/// Result returned from masking text.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaskOutput {
    pub session: String,
    pub style: MaskStyle,
    pub masked_text: String,
    pub findings: Vec<Finding>,
    pub total_replacements: usize,
}

/// Configuration for a masking or checking pass.
#[derive(Debug, Clone)]
pub struct MaskConfig {
    pub style: MaskStyle,
    pub env_secrets: Vec<String>,
    pub custom_words: Vec<String>,
}

impl Default for MaskConfig {
    fn default() -> Self {
        Self {
            style: MaskStyle::Decoy,
            env_secrets: Vec::new(),
            custom_words: Vec::new(),
        }
    }
}

/// Persistent session vault stored OUTSIDE the project repository.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionVault {
    pub session: String,
    pub style: MaskStyle,
    pub created_at: u64,
    pub expires_at: u64,
    pub counters: BTreeMap<String, usize>,
    pub original_to_placeholder: HashMap<String, String>,
    pub placeholder_to_original: HashMap<String, String>,
}

impl SessionVault {
    pub fn new(session: &str, style: MaskStyle, ttl_minutes: u64) -> Self {
        let now = now_unix_secs();
        let ttl_secs = ttl_minutes.saturating_mul(60);
        Self {
            session: session.to_string(),
            style,
            created_at: now,
            expires_at: now.saturating_add(ttl_secs),
            counters: BTreeMap::new(),
            original_to_placeholder: HashMap::new(),
            placeholder_to_original: HashMap::new(),
        }
    }

    pub fn is_expired(&self) -> bool {
        now_unix_secs() >= self.expires_at
    }

    pub fn minutes_remaining(&self) -> u64 {
        let now = now_unix_secs();
        if now >= self.expires_at {
            0
        } else {
            (self.expires_at - now).div_ceil(60)
        }
    }

    fn next_index(&mut self, bucket: &str) -> usize {
        let entry = self.counters.entry(bucket.to_string()).or_insert(0);
        *entry += 1;
        *entry
    }

    /// Returns a deterministic placeholder for `(kind, original)`, creating one if unseen.
    pub fn get_or_create_placeholder(&mut self, kind: SecretKind, original: &str) -> String {
        if let Some(existing) = self.original_to_placeholder.get(original) {
            return existing.clone();
        }

        let idx = self.next_index(kind.label());
        let placeholder = match self.style {
            MaskStyle::Bracket => format!("<{}_{:02}>", kind.label(), idx),
            MaskStyle::Decoy => generate_decoy(kind, original, idx),
        };

        self.original_to_placeholder
            .insert(original.to_string(), placeholder.clone());
        self.placeholder_to_original
            .insert(placeholder.clone(), original.to_string());
        placeholder
    }
}

/// Metadata summary returned by `list_sessions` (never exposes secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    pub session: String,
    pub style: MaskStyle,
    pub entries: usize,
    pub minutes_remaining: u64,
}

#[derive(Debug, Clone)]
struct Span {
    start: usize,
    end: usize,
    kind: SecretKind,
}

/// Mask all detected secrets/PII in `input` in a single non-overlapping pass.
pub fn mask_text(input: &str, config: &MaskConfig, vault: &mut SessionVault) -> MaskOutput {
    let mut spans = Vec::new();
    collect_builtin_spans(input, &mut spans);
    collect_env_spans(input, &config.env_secrets, &mut spans);
    collect_custom_word_spans(input, &config.custom_words, &mut spans);

    let resolved = resolve_overlaps(spans);

    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    let mut finding_index: HashMap<String, usize> = HashMap::new();
    let mut findings: Vec<Finding> = Vec::new();

    for span in &resolved {
        out.push_str(&input[cursor..span.start]);
        let original = &input[span.start..span.end];
        let placeholder = vault.get_or_create_placeholder(span.kind, original);
        out.push_str(&placeholder);
        cursor = span.end;

        if let Some(&idx) = finding_index.get(&placeholder) {
            findings[idx].count += 1;
        } else {
            let line = line_number_at(input, span.start);
            let idx = findings.len();
            finding_index.insert(placeholder.clone(), idx);
            findings.push(Finding {
                kind: span.kind,
                placeholder,
                preview: safe_preview(original),
                line,
                count: 1,
            });
        }
    }
    out.push_str(&input[cursor..]);

    MaskOutput {
        session: vault.session.clone(),
        style: vault.style,
        masked_text: out,
        findings,
        total_replacements: resolved.len(),
    }
}

/// Restore all placeholders in `input` back to their original values in a single pass.
/// Longest placeholders are matched first so `_01` never collides with `_010`.
pub fn restore_text(input: &str, vault: &SessionVault) -> (String, usize) {
    if vault.placeholder_to_original.is_empty() {
        return (input.to_string(), 0);
    }

    let mut pairs: Vec<(&str, &str)> = vault
        .placeholder_to_original
        .iter()
        .map(|(p, o)| (p.as_str(), o.as_str()))
        .collect();
    pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(b.0)));

    let mut out = String::with_capacity(input.len());
    let mut pos = 0;
    let mut restored_count = 0;
    let bytes = input.as_bytes();

    while pos < bytes.len() {
        let rest = &input[pos..];
        let mut matched = None;
        for &(placeholder, original) in &pairs {
            if !placeholder.is_empty() && rest.starts_with(placeholder) {
                matched = Some((placeholder.len(), original));
                break;
            }
        }

        if let Some((len, original)) = matched {
            out.push_str(original);
            pos += len;
            restored_count += 1;
        } else {
            let ch = rest.chars().next().expect("pos < bytes.len()");
            out.push(ch);
            pos += ch.len_utf8();
        }
    }

    (out, restored_count)
}

/// Load secret values from a `.env` file while filtering out benign values (ports, booleans, etc.).
pub fn load_env_secrets(path: &Path) -> Result<Vec<String>> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("Failed to read .env file: {}", path.display()))?;
    Ok(parse_env_secrets(&raw))
}

/// Parse `.env` contents into candidate secret values.
pub fn parse_env_secrets(contents: &str) -> Vec<String> {
    let mut secrets = Vec::new();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let line_no_export = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let Some((key_raw, val_raw)) = line_no_export.split_once('=') else {
            continue;
        };

        let key = key_raw.trim().to_ascii_uppercase();
        let val = unquote_env_value(val_raw.trim());
        if val.is_empty() || is_benign_env_value(&val) {
            continue;
        }

        let key_looks_secret = [
            "KEY", "SECRET", "TOKEN", "PASS", "PWD", "AUTH", "CRED", "PRIVATE", "SIGNING", "DSN",
            "URL", "URI", "API", "JWT", "SALT", "COOKIE", "WEBHOOK",
        ]
        .iter()
        .any(|kw| key.contains(kw));

        let min_len = if key_looks_secret { 4 } else { 8 };
        if val.len() >= min_len && !secrets.contains(&val) {
            secrets.push(val);
        }
    }
    secrets
}

fn unquote_env_value(raw: &str) -> String {
    if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\'')))
    {
        return raw[1..raw.len() - 1].to_string();
    }
    // Strip unquoted trailing inline comment like `value # comment`
    if let Some((before, _)) = raw.split_once(" #") {
        return before.trim().to_string();
    }
    raw.to_string()
}

fn is_benign_env_value(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "true"
            | "false"
            | "yes"
            | "no"
            | "on"
            | "off"
            | "null"
            | "none"
            | "dev"
            | "development"
            | "prod"
            | "production"
            | "staging"
            | "test"
            | "local"
            | "localhost"
            | "127.0.0.1"
            | "0.0.0.0"
            | "info"
            | "debug"
            | "warn"
            | "error"
            | "trace"
            | "utf-8"
            | "utf8"
    ) {
        return true;
    }
    // Skip short pure numbers (like PORT=3000 or TIMEOUT=60)
    val.len() <= 6 && val.chars().all(|c| c.is_ascii_digit())
}

// ---------------------------------------------------------------------------
// Pattern Detectors
// ---------------------------------------------------------------------------

struct CompiledPatterns {
    pem_key: Regex,
    db_url: Regex,
    api_key: Regex,
    jwt: Regex,
    auth_token: Regex,
    email: Regex,
    iban: Regex,
    credit_card: Regex,
    ipv4: Regex,
}

fn patterns() -> &'static CompiledPatterns {
    static PATTERNS: OnceLock<CompiledPatterns> = OnceLock::new();
    PATTERNS.get_or_init(|| CompiledPatterns {
        pem_key: Regex::new(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .unwrap(),
        db_url: Regex::new(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|https?)://[^\s\x22'<>@]+:[^\s\x22'<>@]+@[^\s\x22'<>]+",
        )
        .unwrap(),
        api_key: Regex::new(
            r"\b(?:sk-(?:live|test|proj|ant-api\d+)-[A-Za-z0-9_-]{10,}|sk-[A-Za-z0-9_-]{20,}|(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{14,})\b",
        )
        .unwrap(),
        jwt: Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
            .unwrap(),
        auth_token: Regex::new(r"\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}").unwrap(),
        email: Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap(),
        iban: Regex::new(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?\b").unwrap(),
        credit_card: Regex::new(r"\b[3-6](?:\d[ -]?){12,18}\d\b").unwrap(),
        ipv4: Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap(),
    })
}

fn collect_builtin_spans(input: &str, spans: &mut Vec<Span>) {
    let p = patterns();

    for m in p.pem_key.find_iter(input) {
        if !m.as_str().contains("DECOY_PRIVATE_KEY_") {
            spans.push(Span {
                start: m.start(),
                end: m.end(),
                kind: SecretKind::PrivateKey,
            });
        }
    }

    for m in p.db_url.find_iter(input) {
        let trimmed = trim_trailing_url_punct(m.as_str());
        if !trimmed.contains("DECOY_PW_") && !trimmed.contains(".decoy.invalid") {
            spans.push(Span {
                start: m.start(),
                end: m.start() + trimmed.len(),
                kind: SecretKind::DbUrl,
            });
        }
    }

    for m in p.api_key.find_iter(input) {
        if !m.as_str().contains("DECOY") {
            spans.push(Span {
                start: m.start(),
                end: m.end(),
                kind: SecretKind::ApiKey,
            });
        }
    }

    for m in p.jwt.find_iter(input) {
        if !m.as_str().contains("DECOY_SIG_") {
            spans.push(Span {
                start: m.start(),
                end: m.end(),
                kind: SecretKind::Jwt,
            });
        }
    }

    for m in p.auth_token.find_iter(input) {
        if !m.as_str().contains("DECOY_") {
            spans.push(Span {
                start: m.start(),
                end: m.end(),
                kind: SecretKind::AuthToken,
            });
        }
    }

    for m in p.email.find_iter(input) {
        if !m.as_str().ends_with("@decoy.invalid") {
            spans.push(Span {
                start: m.start(),
                end: m.end(),
                kind: SecretKind::Email,
            });
        }
    }

    for m in p.iban.find_iter(input) {
        let s = m.as_str();
        if !s.contains("DECOY") && is_valid_iban(s) {
            spans.push(Span {
                start: m.start(),
                end: m.end(),
                kind: SecretKind::Iban,
            });
        }
    }

    for m in p.credit_card.find_iter(input) {
        let s = m.as_str();
        if !s.starts_with("4000-0000-0000-") && is_valid_luhn_card(s) {
            spans.push(Span {
                start: m.start(),
                end: m.end(),
                kind: SecretKind::CreditCard,
            });
        }
    }

    for m in p.ipv4.find_iter(input) {
        let s = m.as_str();
        if is_maskable_ipv4(input, m.start(), s) {
            spans.push(Span {
                start: m.start(),
                end: m.end(),
                kind: SecretKind::IpAddress,
            });
        }
    }
}

fn collect_env_spans(input: &str, env_secrets: &[String], spans: &mut Vec<Span>) {
    for secret in env_secrets {
        if secret.is_empty() {
            continue;
        }
        // 1. Raw literal match
        push_literal_spans(input, secret, SecretKind::EnvSecret, spans);

        // 2. URL-encoded form (e.g. `S3cr3t!@` -> `S3cr3t%21%40`)
        let url_enc = urlencoding::encode(secret);
        if url_enc.as_ref() != secret.as_str() {
            push_literal_spans(input, url_enc.as_ref(), SecretKind::EnvSecretUrl, spans);
        }

        // 3. Base64-encoded form (only for secrets >= 6 chars to avoid noisy short base64)
        if secret.len() >= 6 {
            let b64 = BASE64_STANDARD.encode(secret.as_bytes());
            if b64 != *secret {
                push_literal_spans(input, &b64, SecretKind::EnvSecretB64, spans);
            }
        }
    }
}

fn collect_custom_word_spans(input: &str, words: &[String], spans: &mut Vec<Span>) {
    for word in words {
        let trimmed = word.trim();
        if !trimmed.is_empty() {
            push_literal_spans(input, trimmed, SecretKind::CustomWord, spans);
        }
    }
}

fn push_literal_spans(input: &str, needle: &str, kind: SecretKind, spans: &mut Vec<Span>) {
    let mut start_from = 0;
    while let Some(rel) = input[start_from..].find(needle) {
        let start = start_from + rel;
        let end = start + needle.len();
        spans.push(Span { start, end, kind });
        start_from = end;
    }
}

/// Resolve overlapping spans by keeping earliest start, then highest priority, then longest match.
fn resolve_overlaps(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| a.kind.priority().cmp(&b.kind.priority()))
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
    });

    let mut chosen: Vec<Span> = Vec::with_capacity(spans.len());
    for span in spans {
        if let Some(last) = chosen.last() {
            if span.start < last.end {
                // If an inner span has strictly higher priority AND covers same/larger? No, outer started earlier.
                // Skip overlapped span.
                continue;
            }
        }
        chosen.push(span);
    }
    chosen
}

// ---------------------------------------------------------------------------
// Syntax-Safe "Stunt Double" Generators
// ---------------------------------------------------------------------------

fn generate_decoy(kind: SecretKind, original: &str, idx: usize) -> String {
    match kind {
        SecretKind::PrivateKey => format!(
            "-----BEGIN PRIVATE KEY-----\nDECOY_PRIVATE_KEY_{idx:02}\n-----END PRIVATE KEY-----"
        ),
        SecretKind::DbUrl => decoy_url(original, idx),
        SecretKind::ApiKey => decoy_api_key(original, idx),
        SecretKind::Jwt => format!("eyJhbGciOiJub25lIn0.eyJkZWNveSI6{idx}}}.DECOY_SIG_{idx:02}"),
        SecretKind::AuthToken => {
            if original.starts_with("Basic ") {
                format!("Basic DECOY_BASIC_{idx:02}")
            } else {
                format!("Bearer DECOY_BEARER_{idx:02}")
            }
        }
        SecretKind::EnvSecret => format!("DECOY_ENV_{idx:02}"),
        SecretKind::EnvSecretUrl => format!("DECOY_ENV_URL_{idx:02}"),
        SecretKind::EnvSecretB64 => format!("DECOY_ENV_B64_{idx:02}"),
        SecretKind::CustomWord => format!("DECOY_WORD_{idx:02}"),
        SecretKind::Email => format!("user{idx:02}@decoy.invalid"),
        SecretKind::Iban => {
            let cc = original.get(0..2).unwrap_or("DE");
            format!("{cc}00DECOY{idx:013}")
        }
        SecretKind::CreditCard => format!("4000-0000-0000-{idx:04}"),
        SecretKind::IpAddress => rfc5737_ip(idx),
    }
}

/// Preserves scheme, port, and path while replacing credentials & host with RFC 2606 decoys.
fn decoy_url(original: &str, idx: usize) -> String {
    let Some((scheme, rest)) = original.split_once("://") else {
        return format!("https://user{idx:02}:DECOY_PW_{idx:02}@db{idx:02}.decoy.invalid");
    };
    let Some((_, after_at)) = rest.rsplit_once('@') else {
        return format!("{scheme}://user{idx:02}:DECOY_PW_{idx:02}@db{idx:02}.decoy.invalid");
    };

    // Split host[:port] from /path?query
    let (host_port, path_part) = match after_at.find(['/', '?']) {
        Some(pos) => (&after_at[..pos], &after_at[pos..]),
        None => (after_at, ""),
    };

    let port_suffix = match host_port.rsplit_once(':') {
        Some((_, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
            format!(":{port}")
        }
        _ => String::new(),
    };

    format!("{scheme}://user{idx:02}:DECOY_PW_{idx:02}@db{idx:02}.decoy.invalid{port_suffix}{path_part}")
}

/// Preserves key type/environment prefix (e.g. `sk-live-` vs `sk-test-`) so AI still sees misconfigs.
fn decoy_api_key(original: &str, idx: usize) -> String {
    let known_prefixes = [
        "sk-ant-api03-",
        "sk-live-",
        "sk-test-",
        "sk-proj-",
        "sk_live_",
        "sk_test_",
        "pk_live_",
        "pk_test_",
        "rk_live_",
        "rk_test_",
        "github_pat_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "AKIA",
        "AIza",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "sk-",
    ];
    for prefix in known_prefixes {
        if original.starts_with(prefix) {
            return format!("{prefix}DECOY{idx:06}");
        }
    }
    format!("DECOY_API_KEY_{idx:04}")
}

/// Maps index into RFC 5737 documentation IPv4 ranges (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`).
fn rfc5737_ip(idx: usize) -> String {
    let zero_based = idx.saturating_sub(1);
    let block = (zero_based / 254) % 3;
    let last_octet = (zero_based % 254) + 1;
    match block {
        0 => format!("192.0.2.{last_octet}"),
        1 => format!("198.51.100.{last_octet}"),
        _ => format!("203.0.113.{last_octet}"),
    }
}

// ---------------------------------------------------------------------------
// Validators (minimize false positives)
// ---------------------------------------------------------------------------

fn trim_trailing_url_punct(s: &str) -> &str {
    s.trim_end_matches(['.', ',', ';', ')', ']', '}'])
}

fn is_maskable_ipv4(full_text: &str, start: usize, ip: &str) -> bool {
    // Skip version strings like `v1.2.3.4`
    if start > 0 {
        let prev = full_text.as_bytes()[start - 1];
        if prev == b'v' || prev == b'V' {
            return false;
        }
    }

    let mut octets = [0u8; 4];
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    for (i, part) in parts.iter().enumerate() {
        if part.len() > 1 && part.starts_with('0') {
            return false;
        }
        let Ok(val) = part.parse::<u8>() else {
            return false;
        };
        octets[i] = val;
    }

    // Keep loopback, unspecified, and RFC 5737 documentation IPs untouched
    if octets == [127, 0, 0, 1] || octets == [0, 0, 0, 0] {
        return false;
    }
    if (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
    {
        return false;
    }
    true
}

/// Validates an IBAN using ISO 7064 Mod-97-10.
fn is_valid_iban(raw: &str) -> bool {
    let cleaned: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if !(15..=34).contains(&cleaned.len()) {
        return false;
    }
    let bytes = cleaned.as_bytes();
    if !bytes[0].is_ascii_uppercase()
        || !bytes[1].is_ascii_uppercase()
        || !bytes[2].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
    {
        return false;
    }

    let rearranged = format!("{}{}", &cleaned[4..], &cleaned[..4]);
    let mut remainder: u32 = 0;
    for ch in rearranged.chars() {
        if let Some(d) = ch.to_digit(10) {
            remainder = (remainder * 10 + d) % 97;
        } else if ch.is_ascii_uppercase() {
            let val = (ch as u32) - ('A' as u32) + 10;
            remainder = (remainder * 100 + val) % 97;
        } else {
            return false;
        }
    }
    remainder == 1
}

/// Validates a credit card candidate using the Luhn checksum.
fn is_valid_luhn_card(raw: &str) -> bool {
    let digits: Vec<u32> = raw.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }

    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut v = d;
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum.is_multiple_of(10)
}

/// Returns a redacted safe preview (e.g. `sk-l***`) so raw secrets are never printed in reports.
pub fn safe_preview(secret: &str) -> String {
    let first_line = secret.lines().next().unwrap_or(secret);
    let chars: Vec<char> = first_line.chars().collect();
    if chars.len() <= 4 {
        return "***".to_string();
    }
    let head: String = chars.iter().take(4).collect();
    format!("{head}*** ({} chars)", secret.chars().count())
}

fn line_number_at(text: &str, byte_offset: usize) -> usize {
    text[..byte_offset].bytes().filter(|&b| b == b'\n').count() + 1
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// External Auto-Expiring Session Vault (never stored in the project folder!)
// ---------------------------------------------------------------------------

/// Resolves the vault directory outside any repository.
pub fn vault_dir() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("VEILPIPE_VAULT_DIR") {
        if !custom.trim().is_empty() {
            return Ok(PathBuf::from(custom));
        }
    }

    #[cfg(windows)]
    {
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            return Ok(PathBuf::from(local_app).join("veilpipe").join("sessions"));
        }
    }

    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        if !xdg.trim().is_empty() {
            return Ok(PathBuf::from(xdg).join("veilpipe").join("sessions"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return Ok(PathBuf::from(home)
            .join(".cache")
            .join("veilpipe")
            .join("sessions"));
    }

    Ok(std::env::temp_dir().join("veilpipe-sessions"))
}

pub fn validate_session_name(name: &str) -> Result<&str> {
    if name.is_empty() || name.len() > 64 {
        bail!("Session name must be between 1 and 64 characters.");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("Session name may only contain letters, digits, '-' and '_'.");
    }
    Ok(name)
}

pub fn session_file_path(session: &str) -> Result<PathBuf> {
    let valid = validate_session_name(session)?;
    Ok(vault_dir()?.join(format!("{valid}.json")))
}

/// Loads an active session if present and unexpired, or creates a fresh one.
pub fn load_or_create_session(
    session: &str,
    style: MaskStyle,
    ttl_minutes: u64,
) -> Result<SessionVault> {
    let path = session_file_path(session)?;
    if path.exists() {
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("Failed to read session vault: {}", path.display()))?;
        if let Ok(mut vault) = serde_json::from_str::<SessionVault>(&raw) {
            if !vault.is_expired() && vault.style == style {
                // Extend TTL on active use
                vault.expires_at = now_unix_secs().saturating_add(ttl_minutes.saturating_mul(60));
                return Ok(vault);
            }
        }
        // Expired or incompatible style -> remove stale file
        let _ = fs::remove_file(&path);
    }
    Ok(SessionVault::new(session, style, ttl_minutes))
}

/// Loads an existing, non-expired session strictly for restoring.
pub fn load_existing_session(session: &str) -> Result<SessionVault> {
    let path = session_file_path(session)?;
    if !path.exists() {
        return Err(anyhow!(
            "No active session '{session}'. Run `veilpipe mask` first."
        ));
    }
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("Failed to read session vault: {}", path.display()))?;
    let vault: SessionVault = serde_json::from_str(&raw)
        .with_context(|| format!("Corrupted session vault: {}", path.display()))?;

    if vault.is_expired() {
        let _ = fs::remove_file(&path);
        bail!("Session '{session}' expired and was automatically cleared.");
    }
    Ok(vault)
}

/// Saves the session vault with restricted permissions (`0700` dir, `0600` file on Unix).
pub fn save_session(vault: &SessionVault) -> Result<PathBuf> {
    let dir = vault_dir()?;
    fs::create_dir_all(&dir)
        .with_context(|| format!("Failed to create vault directory: {}", dir.display()))?;
    set_dir_private_permissions(&dir)?;

    let path = session_file_path(&vault.session)?;
    let json = serde_json::to_string_pretty(vault)?;
    fs::write(&path, json)
        .with_context(|| format!("Failed to write session vault: {}", path.display()))?;
    set_file_private_permissions(&path)?;
    Ok(path)
}

/// Deletes a single session vault or all vaults if `all` is true. Returns count removed.
pub fn clear_sessions(session: &str, all: bool) -> Result<usize> {
    if all {
        let dir = vault_dir()?;
        if !dir.exists() {
            return Ok(0);
        }
        let mut count = 0;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json")
                && fs::remove_file(&path).is_ok()
            {
                count += 1;
            }
        }
        return Ok(count);
    }

    let path = session_file_path(session)?;
    if path.exists() {
        fs::remove_file(&path)?;
        Ok(1)
    } else {
        Ok(0)
    }
}

/// Lists active (non-expired) sessions and automatically prunes expired ones.
pub fn list_sessions() -> Result<Vec<SessionInfo>> {
    let dir = vault_dir()?;
    if !dir.exists() {
        return Ok(Vec::new());
    }

    let mut infos = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(vault) = serde_json::from_str::<SessionVault>(&raw) else {
            continue;
        };
        if vault.is_expired() {
            let _ = fs::remove_file(&path);
            continue;
        }
        infos.push(SessionInfo {
            session: vault.session.clone(),
            style: vault.style,
            entries: vault.original_to_placeholder.len(),
            minutes_remaining: vault.minutes_remaining(),
        });
    }
    infos.sort_by(|a, b| a.session.cmp(&b.session));
    Ok(infos)
}

#[cfg(unix)]
fn set_dir_private_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_dir_private_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_file_private_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_file_private_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_stunt_doubles_preserves_syntax() {
        let input = "DB=postgres://admin:S3cr3t!@10.0.4.12:5432/prod\nEmail: rahim@corp.de\nKey: sk-live-98a7f6e5d4c3b2a100\n";
        let mut vault = SessionVault::new("test", MaskStyle::Decoy, 60);
        let res = mask_text(input, &MaskConfig::default(), &mut vault);

        assert!(res
            .masked_text
            .contains("postgres://user01:DECOY_PW_01@db01.decoy.invalid:5432/prod"));
        assert!(res.masked_text.contains("user01@decoy.invalid"));
        assert!(res.masked_text.contains("sk-live-DECOY000001"));
        assert!(!res.masked_text.contains("S3cr3t!"));
        assert!(!res.masked_text.contains("rahim@corp.de"));

        let (restored, count) = restore_text(&res.masked_text, &vault);
        assert_eq!(restored, input);
        assert_eq!(count, 3);
    }

    #[test]
    fn env_hunting_catches_raw_url_and_base64() {
        let env_content = r#"
PORT=3000
NODE_ENV=development
JWT_SECRET=banana_tiger!2026
"#;
        let secrets = parse_env_secrets(env_content);
        assert_eq!(secrets, vec!["banana_tiger!2026".to_string()]);

        let url_encoded = urlencoding::encode("banana_tiger!2026");
        let b64_encoded = BASE64_STANDARD.encode("banana_tiger!2026");
        let log = format!(
            "port=3000 raw=banana_tiger!2026 url={url_encoded} b64={b64_encoded} env=development"
        );

        let cfg = MaskConfig {
            style: MaskStyle::Decoy,
            env_secrets: secrets,
            custom_words: vec![],
        };
        let mut vault = SessionVault::new("env", MaskStyle::Decoy, 60);
        let res = mask_text(&log, &cfg, &mut vault);

        assert!(res.masked_text.contains("port=3000"));
        assert!(res.masked_text.contains("env=development"));
        assert!(!res.masked_text.contains("banana_tiger!2026"));
        assert!(!res.masked_text.contains(url_encoded.as_ref()));
        assert!(!res.masked_text.contains(&b64_encoded));

        let (restored, _) = restore_text(&res.masked_text, &vault);
        assert_eq!(restored, log);
    }

    #[test]
    fn iban_and_luhn_validators_reject_noise() {
        assert!(is_valid_iban("DE89 3704 0044 0532 0130 00"));
        assert!(!is_valid_iban("DE00 3704 0044 0532 0130 00"));
        assert!(is_valid_luhn_card("4532-0151-1283-0366"));
        assert!(!is_valid_luhn_card("4532-0151-1283-0367"));
    }

    #[test]
    fn restore_handles_overlapping_prefix_placeholders() {
        let mut vault = SessionVault::new("col", MaskStyle::Bracket, 60);
        vault
            .placeholder_to_original
            .insert("<EMAIL_1>".into(), "first@corp.de".into());
        vault
            .placeholder_to_original
            .insert("<EMAIL_10>".into(), "tenth@corp.de".into());

        let (restored, count) = restore_text("to <EMAIL_10> and <EMAIL_1>", &vault);
        assert_eq!(restored, "to tenth@corp.de and first@corp.de");
        assert_eq!(count, 2);
    }

    #[test]
    fn masking_is_idempotent() {
        let input = "email=alice@example.org ip=10.0.4.12 key=sk-test-1234567890abcdef";
        let mut vault = SessionVault::new("idem", MaskStyle::Decoy, 60);
        let first = mask_text(input, &MaskConfig::default(), &mut vault);
        let second = mask_text(&first.masked_text, &MaskConfig::default(), &mut vault);
        assert_eq!(first.masked_text, second.masked_text);
        assert_eq!(second.total_replacements, 0);
    }
}
