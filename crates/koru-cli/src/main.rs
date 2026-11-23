//! The `koru` binary.

mod bench;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use koru_engine::Engine;
use koru_engine::raw::RawRequest;
use koru_proxy::config::Config;

#[derive(Parser)]
#[command(name = "koru", version, about = "Koru web application firewall")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the reverse proxy.
    Run {
        #[arg(short, long, default_value = "koru.toml")]
        config: PathBuf,
    },
    /// Validate a configuration file and exit.
    Check {
        #[arg(short, long, default_value = "koru.toml")]
        config: PathBuf,
    },
    /// Run the engine on raw HTTP request files and print the verdicts.
    Inspect {
        /// Files containing one raw HTTP request each.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        #[arg(long, default_value_t = 5)]
        threshold: u32,
        /// Also print every extracted value and its decodings.
        #[arg(long)]
        values: bool,
        /// Also print the time spent in each stage.
        #[arg(long)]
        timing: bool,
    },
    /// Replay a labelled corpus (*.black = attack, *.white = normal) through
    /// the engine in-process and report detection and false-positive rates.
    Bench(bench::Args),
    /// Manage the admin interface (needs an [admin] section in the configuration).
    Admin {
        #[arg(short, long, default_value = "koru.toml", global = true)]
        config: PathBuf,
        #[command(subcommand)]
        command: AdminCommand,
    },
    /// Run the engine over payload list files (one URL-encoded value per
    /// line, `#` comments) and report how many lines are flagged.
    Lines {
        #[arg(required = true)]
        files: Vec<PathBuf>,
        #[arg(long, default_value_t = 5)]
        threshold: u32,
        /// Print up to N lines that were not flagged.
        #[arg(long, default_value_t = 0)]
        show_missed: usize,
        /// Print up to N lines that were flagged, with the reason.
        #[arg(long, default_value_t = 0)]
        show_flagged: usize,
    },
}

#[derive(Subcommand)]
enum AdminCommand {
    /// Admin interface accounts. Passwords are read from the terminal, or
    /// from KORU_PASSWORD when set.
    User {
        #[command(subcommand)]
        command: UserCommand,
    },
}

#[derive(Subcommand)]
enum UserCommand {
    /// Create a user.
    Add { name: String },
    /// Set a user's password; their sessions end.
    Passwd { name: String },
    /// Delete a user.
    Remove { name: String },
    /// List users.
    List,
}

/// A new password: from KORU_PASSWORD, or typed twice.
fn new_password() -> Result<String> {
    if let Ok(p) = std::env::var("KORU_PASSWORD") {
        return Ok(p);
    }
    let first = rpassword::prompt_password(format!("password (at least {} characters): ", koru_admin::db::MIN_PASSWORD))?;
    koru_admin::db::check_password(&first).map_err(anyhow::Error::msg)?;
    if rpassword::prompt_password("again: ")? != first {
        anyhow::bail!("the passwords differ");
    }
    Ok(first)
}

fn admin(config: &std::path::Path, command: AdminCommand) -> Result<ExitCode> {
    let cfg = Config::load(config)?;
    let settings = cfg.admin.with_context(|| format!("{} has no [admin] section", config.display()))?;
    let conn = koru_admin::db::open(&settings.db).map_err(anyhow::Error::msg)?;
    let AdminCommand::User { command } = command;
    match command {
        UserCommand::Add { name } => {
            koru_admin::db::check_name(&name).map_err(anyhow::Error::msg)?;
            let password = new_password()?;
            koru_admin::db::add_user(&conn, &name, &password).map_err(anyhow::Error::msg)?;
            koru_admin::db::audit(&conn, "(cli)", None, "user added", &name).map_err(anyhow::Error::msg)?;
            println!("user {name} added; sign in at http://{}/", settings.listen);
        }
        UserCommand::Passwd { name } => {
            let password = new_password()?;
            koru_admin::db::set_password(&conn, &name, &password).map_err(anyhow::Error::msg)?;
            koru_admin::db::audit(&conn, "(cli)", None, "password set", &name).map_err(anyhow::Error::msg)?;
            println!("password for {name} changed");
        }
        UserCommand::Remove { name } => {
            koru_admin::db::delete_user(&conn, &name).map_err(anyhow::Error::msg)?;
            koru_admin::db::audit(&conn, "(cli)", None, "user removed", &name).map_err(anyhow::Error::msg)?;
            println!("user {name} removed");
        }
        UserCommand::List => {
            for u in koru_admin::db::list_users(&conn).map_err(anyhow::Error::msg)? {
                println!("{}\tcreated {}", u.name, koru_proxy::events::rfc3339(std::time::UNIX_EPOCH + std::time::Duration::from_secs(u.created as u64)));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Command::Run { config } => {
            let cfg = Config::load(&config)?;
            let mut extensions = Vec::new();
            if let Some(settings) = &cfg.admin {
                extensions.push(koru_admin::extension(koru_admin::prepare(settings).map_err(anyhow::Error::msg)?));
            }
            match koru_proxy::run(cfg, Some(config), extensions) {
                Ok(never) => match never {},
                Err(e) => anyhow::bail!(e),
            }
        }
        Command::Check { config } => {
            let cfg = Config::load(&config)?;
            koru_proxy::tls::CertTable::load(&cfg.tls).map_err(anyhow::Error::msg)?;
            println!(
                "{}: ok ({} host entries, {} listener(s), {} thread(s))",
                config.display(),
                cfg.sites.len(),
                cfg.listen_http.len(),
                cfg.threads
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Inspect { files, threshold, values, timing } => {
            let engine = Engine::new();
            let mut any_attack = false;
            for path in &files {
                let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
                let req = RawRequest::parse(&data).with_context(|| format!("parsing {}", path.display()))?;
                let verdict = engine.inspect(&req.view());
                let attack = verdict.is_attack(threshold);
                any_attack |= attack;
                println!(
                    "{}: {} (score {}, threshold {threshold})",
                    path.display(),
                    if attack { "ATTACK" } else { "pass" },
                    verdict.score()
                );
                println!("  {} {}", req.method, String::from_utf8_lossy(&req.target));
                if timing {
                    for (stage, dt) in engine.profile(&req.view()) {
                        println!("    {stage:<16} {:>9.2} ms", dt.as_secs_f64() * 1e3);
                    }
                }
                if values {
                    let extracted = engine.extract(&req.view());
                    for v in &extracted.values {
                        for (i, var) in v.variants.iter().enumerate() {
                            let text = String::from_utf8_lossy(&var.bytes);
                            let shown: String = text.chars().take(300).flat_map(char::escape_debug).collect();
                            let label = if i == 0 { v.location() } else { format!("  via {}", var.chain.join(">")) };
                            println!("    {label} = {shown}");
                        }
                    }
                    if extracted.truncated {
                        println!("    (value limit reached; rest of request skipped)");
                    }
                    if let Some(kind) = extracted.malformed_body {
                        println!("    (body is not valid {kind})");
                    }
                }
                for f in &verdict.findings {
                    let via = if f.decoded_via.is_empty() {
                        String::new()
                    } else {
                        format!(" via {}", f.decoded_via.join(">"))
                    };
                    println!(
                        "  +{} {} [{}] at {}{via}: {}",
                        f.severity.score(),
                        f.category,
                        f.source,
                        f.location,
                        f.message
                    );
                    if !f.evidence.is_empty() {
                        let shown: String = f.evidence.chars().flat_map(char::escape_debug).collect();
                        println!("      {shown}");
                    }
                }
            }
            // Exit status 3 marks "at least one attack", for use in scripts.
            Ok(if any_attack { ExitCode::from(3) } else { ExitCode::SUCCESS })
        }
        Command::Bench(args) => bench::run(&args),
        Command::Admin { config, command } => admin(&config, command),
        Command::Lines { files, threshold, show_missed, show_flagged } => {
            let engine = Engine::new();
            let (mut total, mut flagged_total) = (0usize, 0usize);
            for path in &files {
                let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
                let (mut n, mut flagged, mut missed_shown, mut flagged_shown) = (0usize, 0usize, 0usize, 0usize);
                for line in data.split(|&b| b == b'\n') {
                    let line = line.strip_suffix(b"\r").unwrap_or(line);
                    if line.is_empty() || line[0] == b'#' {
                        continue;
                    }
                    n += 1;
                    // The line is already URL-encoded: use it as a query value.
                    let mut target = b"/?v=".to_vec();
                    target.extend(line.iter().flat_map(|&b| {
                        match b { b'&' => b"%26".to_vec(), b' ' => b"+".to_vec(), b'#' => b"%23".to_vec(), _ => vec![b] }
                    }));
                    let req = koru_engine::Request { method: "GET", target: &target, headers: vec![], body: b"" };
                    let verdict = engine.inspect(&req);
                    if verdict.is_attack(threshold) {
                        flagged += 1;
                        if flagged_shown < show_flagged {
                            flagged_shown += 1;
                            let f = &verdict.findings[0];
                            println!("flagged [{}] {}: {}", f.source, f.message, String::from_utf8_lossy(line));
                        }
                    } else if missed_shown < show_missed {
                        missed_shown += 1;
                        println!("missed  {}", String::from_utf8_lossy(line));
                    }
                }
                println!("{:>7} / {:<7} {:>6.2}%  {}", flagged, n, flagged as f64 * 100.0 / n.max(1) as f64, path.display());
                total += n;
                flagged_total += flagged;
            }
            if files.len() > 1 {
                println!("{:>7} / {:<7} {:>6.2}%  total", flagged_total, total, flagged_total as f64 * 100.0 / total.max(1) as f64);
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
