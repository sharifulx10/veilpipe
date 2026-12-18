use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use colored::Colorize;
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use veilpipe::{
    clear_sessions, list_sessions, load_env_secrets, load_existing_session, load_or_create_session,
    mask_text, restore_text, save_session, MaskConfig, MaskStyle, SessionVault,
};

#[derive(Parser, Debug)]
#[command(
    name = "veilpipe",
    version,
    about = "Stunt doubles for your secrets — offline, syntax-safe reversible secret & PII masking for AI agents and Unix pipes."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum StyleArg {
    Decoy,
    Bracket,
}

impl From<StyleArg> for MaskStyle {
    fn from(value: StyleArg) -> Self {
        match value {
            StyleArg::Decoy => MaskStyle::Decoy,
            StyleArg::Bracket => MaskStyle::Bracket,
        }
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Mask secrets and PII from a file or STDIN using syntax-safe decoys.
    Mask {
        /// Input file path (reads from STDIN if omitted or `-`).
        file: Option<PathBuf>,

        /// Path to a .env file whose secret values (including URL/Base64 forms) will also be masked.
        #[arg(long = "env", value_name = "PATH")]
        env_files: Vec<PathBuf>,

        /// Comma-separated custom words/names to mask without needing ML models (e.g. "AcmeCorp,Hans").
        #[arg(long, value_delimiter = ',')]
        words: Vec<String>,

        /// Placeholder style: `decoy` (RFC-safe stunt doubles) or `bracket` (`<EMAIL_01>`).
        #[arg(long, value_enum, default_value_t = StyleArg::Decoy)]
        style: StyleArg,

        /// Named session for reversible restore (stored outside your repo).
        #[arg(long, default_value = "default")]
        session: String,

        /// Session expiration time in minutes (auto-cleaned after expiry).
        #[arg(long, default_value_t = 60)]
        ttl: u64,

        /// Preview detected items and replacements to STDERR without saving a session vault.
        #[arg(long)]
        dry_run: bool,

        /// One-way masking: do not write any mapping to the session vault.
        #[arg(long)]
        no_vault: bool,

        /// Output structured JSON (safe for AI agents; never includes original secret values).
        #[arg(long)]
        json: bool,
    },

    /// Restore masked decoys/placeholders back to original values from the local session vault.
    Restore {
        /// Input file path (reads from STDIN if omitted or `-`).
        file: Option<PathBuf>,

        /// Named session to restore from.
        #[arg(long, default_value = "default")]
        session: String,
    },

    /// Run any command and mask its STDOUT and STDERR live while preserving its exit code.
    Run {
        /// Path to a .env file whose secrets will also be masked.
        #[arg(long = "env", value_name = "PATH")]
        env_files: Vec<PathBuf>,

        /// Comma-separated custom words/names to mask.
        #[arg(long, value_delimiter = ',')]
        words: Vec<String>,

        /// Placeholder style.
        #[arg(long, value_enum, default_value_t = StyleArg::Decoy)]
        style: StyleArg,

        /// Named session for reversible restore.
        #[arg(long, default_value = "default")]
        session: String,

        /// Session TTL in minutes.
        #[arg(long, default_value_t = 60)]
        ttl: u64,

        /// One-way masking without saving a session vault.
        #[arg(long)]
        no_vault: bool,

        /// Command and arguments to execute (place after `--`).
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },

    /// Scan a file or STDIN for secrets/PII. Exits 0 if clean, 1 if leaks are detected.
    Check {
        /// Input file path (reads from STDIN if omitted or `-`).
        file: Option<PathBuf>,

        /// Path to a .env file whose secrets will also be checked.
        #[arg(long = "env", value_name = "PATH")]
        env_files: Vec<PathBuf>,

        /// Comma-separated custom words/names to check for.
        #[arg(long, value_delimiter = ',')]
        words: Vec<String>,

        /// Output findings as JSON (never prints raw secret values).
        #[arg(long)]
        json: bool,
    },

    /// Delete one or all local session vaults immediately.
    Clear {
        /// Named session to delete.
        #[arg(long, default_value = "default")]
        session: String,

        /// Delete all active session vaults.
        #[arg(long)]
        all: bool,
    },

    /// List active non-expired sessions (never prints secret values).
    Sessions {
        /// Output as JSON.
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    match run_cli() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{} {err:#}", "veilpipe error:".red().bold());
            ExitCode::from(2)
        }
    }
}

fn run_cli() -> Result<ExitCode> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Mask {
            file,
            env_files,
            words,
            style,
            session,
            ttl,
            dry_run,
            no_vault,
            json,
        } => {
            let input = read_input(file.as_ref())?;
            let config = build_config(style.into(), &env_files, words)?;
            let mut vault = if dry_run || no_vault {
                SessionVault::new(&session, config.style, ttl)
            } else {
                load_or_create_session(&session, config.style, ttl)?
            };

            let result = mask_text(&input, &config, &mut vault);

            if dry_run {
                print_dry_run_report(&result);
                return Ok(ExitCode::SUCCESS);
            }

            if !no_vault && result.total_replacements > 0 {
                save_session(&vault)?;
            }

            if json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                io::stdout().write_all(result.masked_text.as_bytes())?;
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Restore { file, session } => {
            let input = read_input(file.as_ref())?;
            let vault = load_existing_session(&session)?;
            let (restored, _count) = restore_text(&input, &vault);
            io::stdout().write_all(restored.as_bytes())?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Run {
            env_files,
            words,
            style,
            session,
            ttl,
            no_vault,
            cmd,
        } => {
            let program = &cmd[0];
            let args = &cmd[1..];
            let output = Command::new(program)
                .args(args)
                .output()
                .with_context(|| format!("Failed to execute command: {program}"))?;

            let config = build_config(style.into(), &env_files, words)?;
            let mut vault = if no_vault {
                SessionVault::new(&session, config.style, ttl)
            } else {
                load_or_create_session(&session, config.style, ttl)?
            };

            let stdout_str = String::from_utf8_lossy(&output.stdout);
            let stderr_str = String::from_utf8_lossy(&output.stderr);

            let masked_out = mask_text(&stdout_str, &config, &mut vault);
            let masked_err = mask_text(&stderr_str, &config, &mut vault);

            if !no_vault && (masked_out.total_replacements + masked_err.total_replacements > 0) {
                save_session(&vault)?;
            }

            io::stdout().write_all(masked_out.masked_text.as_bytes())?;
            io::stderr().write_all(masked_err.masked_text.as_bytes())?;

            let exit_code = output.status.code().unwrap_or(1) as u8;
            Ok(ExitCode::from(exit_code))
        }

        Commands::Check {
            file,
            env_files,
            words,
            json,
        } => {
            let input = read_input(file.as_ref())?;
            let config = build_config(MaskStyle::Decoy, &env_files, words)?;
            let mut temp_vault = SessionVault::new("check", MaskStyle::Decoy, 1);
            let result = mask_text(&input, &config, &mut temp_vault);

            if json {
                let report = serde_json::json!({
                    "clean": result.total_replacements == 0,
                    "total_findings": result.total_replacements,
                    "findings": result.findings,
                });
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if result.total_replacements == 0 {
                eprintln!("{} No secrets or PII detected.", "OK".green().bold());
            } else {
                eprintln!(
                    "{} Found {} sensitive item(s):",
                    "LEAK DETECTED:".red().bold(),
                    result.total_replacements
                );
                for f in &result.findings {
                    eprintln!(
                        "  {} line {:<4} [{}] {} -> {} (x{})",
                        "-".red(),
                        f.line,
                        f.kind.label().yellow(),
                        f.preview.dimmed(),
                        f.placeholder.cyan(),
                        f.count
                    );
                }
            }

            if result.total_replacements == 0 {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }

        Commands::Clear { session, all } => {
            let removed = clear_sessions(&session, all)?;
            if all {
                eprintln!(
                    "{} Cleared {} session vault(s).",
                    "OK".green().bold(),
                    removed
                );
            } else if removed > 0 {
                eprintln!("{} Cleared session '{session}'.", "OK".green().bold());
            } else {
                eprintln!(
                    "{} No active session named '{session}'.",
                    "INFO".yellow().bold()
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Sessions { json } => {
            let sessions = list_sessions()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&sessions)?);
            } else if sessions.is_empty() {
                eprintln!("No active sessions.");
            } else {
                for s in &sessions {
                    println!(
                        "{:<16} style={:<7} entries={:<4} expires_in={}m",
                        s.session.cyan(),
                        format!("{:?}", s.style).to_lowercase(),
                        s.entries,
                        s.minutes_remaining
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn build_config(style: MaskStyle, env_files: &[PathBuf], words: Vec<String>) -> Result<MaskConfig> {
    let mut env_secrets = Vec::new();
    for path in env_files {
        for secret in load_env_secrets(path)? {
            if !env_secrets.contains(&secret) {
                env_secrets.push(secret);
            }
        }
    }
    Ok(MaskConfig {
        style,
        env_secrets,
        custom_words: words,
    })
}

fn read_input(file: Option<&PathBuf>) -> Result<String> {
    match file {
        Some(path) if path.as_os_str() != "-" => fs::read_to_string(path)
            .with_context(|| format!("Failed to read input file: {}", path.display())),
        _ => {
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .context("Failed to read from STDIN")?;
            Ok(buf)
        }
    }
}

fn print_dry_run_report(result: &veilpipe::MaskOutput) {
    eprintln!(
        "{} ({} replacement(s), session '{}' NOT saved)",
        "DRY RUN".yellow().bold(),
        result.total_replacements,
        result.session
    );
    if result.findings.is_empty() {
        eprintln!("  {} No secrets or PII found.", "OK".green());
    } else {
        for f in &result.findings {
            eprintln!(
                "  line {:<4} {:<14} {}  {}  {} (x{})",
                f.line,
                f.kind.label().yellow(),
                f.preview.red(),
                "->".dimmed(),
                f.placeholder.green(),
                f.count
            );
        }
    }
    eprintln!("\n{}", "--- Masked Preview ---".dimmed());
    eprint!("{}", result.masked_text);
}
