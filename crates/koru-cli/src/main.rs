//! The `koru` binary.

#[cfg(feature = "admin")]
mod admin;
mod bench;
mod ca;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use koru_engine::Engine;
use koru_engine::raw::RawRequest;
use koru_proxy::config::Config;

#[cfg(feature = "admin")]
const VERSION: &str = env!("CARGO_PKG_VERSION");
#[cfg(not(feature = "admin"))]
const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (lite: no admin interface)");

/// A lite build cannot serve `[admin]`; say so rather than ignore it.
fn admin_available(cfg: &Config, path: &std::path::Path) -> Result<()> {
    if cfg!(not(feature = "admin")) && cfg.admin.is_some() {
        anyhow::bail!("{} has an [admin] section, but this koru is the lite build without the admin interface; remove the section or use the full build", path.display());
    }
    Ok(())
}

#[derive(Parser)]
#[command(name = "koru", version = VERSION, about = "Koru web application firewall")]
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
        /// Take over from the koru already running (its listening sockets,
        /// through server.upgrade_socket); it finishes its connections and
        /// exits. For replacing the binary without dropping connections.
        #[arg(long)]
        upgrade: bool,
    },
    /// Validate a configuration file and exit.
    Check {
        #[arg(short, long, default_value = "koru.toml")]
        config: PathBuf,
    },
    /// Ask the running koru whether it is serving: a GET to
    /// server.health_path on its first listener. Exit status 0 when it
    /// answers 200. For container health checks.
    Health {
        #[arg(short, long, default_value = "koru.toml")]
        config: PathBuf,
        /// Seconds to wait for the answer.
        #[arg(long, default_value_t = 3)]
        timeout: u64,
    },
    /// Try out the DNS provider of [server.acme]: publish two TXT records
    /// at the host's `_acme-challenge` name (what a wildcard certificate
    /// needs), wait until they are visible, and remove them. Exit status 0
    /// when all of it worked; run it before relying on DNS for certificates.
    DnsTest {
        #[arg(short, long, default_value = "koru.toml")]
        config: PathBuf,
        /// A host name the certificates are for, such as example.com.
        host: String,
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
    /// A certificate authority for client certificates (mTLS).
    Ca {
        #[command(subcommand)]
        command: ca::CaCommand,
    },
    /// Hash a password for a site's `[site.basic_auth]` users. The password
    /// is read from the terminal, or from KORU_PASSWORD when set.
    HashPassword,
    /// Manage the admin interface (needs an [admin] section in the configuration).
    #[cfg(feature = "admin")]
    Admin {
        #[arg(short, long, default_value = "koru.toml", global = true)]
        config: PathBuf,
        #[command(subcommand)]
        command: admin::AdminCommand,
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

fn main() -> ExitCode {
    // Started by a running koru to replace it (SIGUSR2): see `detach`.
    match koru_proxy::net::upgrade::detach() {
        Some(Ok(())) => return ExitCode::SUCCESS,
        Some(Err(e)) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
        None => {}
    }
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
        Command::Run { config, upgrade } => {
            let cfg = Config::load(&config)?;
            admin_available(&cfg, &config)?;
            #[cfg_attr(not(feature = "admin"), allow(unused_mut))]
            let mut inherited = match (upgrade, &cfg.upgrade_socket) {
                (false, _) => None,
                (true, Some(path)) => Some(koru_proxy::net::upgrade::take(path).map_err(anyhow::Error::msg)?),
                (true, None) => anyhow::bail!("--upgrade needs server.upgrade_socket in {}: the socket the running koru listens on", config.display()),
            };
            #[cfg_attr(not(feature = "admin"), allow(unused_mut))]
            let mut extensions = Vec::new();
            #[cfg(feature = "admin")]
            if let Some(settings) = &cfg.admin {
                let listener = inherited.as_mut().and_then(|i| i.admin.remove(&settings.listen));
                extensions.push(koru_admin::extension(koru_admin::prepare_with(settings, listener).map_err(anyhow::Error::msg)?));
            }
            match koru_proxy::run_with(cfg, Some(config), extensions, inherited) {
                Ok(never) => match never {},
                Err(e) => anyhow::bail!(e),
            }
        }
        Command::Health { config, timeout } => {
            let cfg = Config::load(&config)?;
            match koru_proxy::net::health::probe(&cfg, std::time::Duration::from_secs(timeout.max(1))) {
                Ok(url) => {
                    println!("ok ({url})");
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    eprintln!("unhealthy: {e}");
                    Ok(ExitCode::FAILURE)
                }
            }
        }
        Command::DnsTest { config, host } => {
            let cfg = Config::load(&config)?;
            match koru_proxy::certs::dns01::try_out(&cfg, &host) {
                Ok(()) => {
                    println!("ok: the DNS provider can publish and remove challenge records for {host}");
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    eprintln!("failed: {e}");
                    Ok(ExitCode::FAILURE)
                }
            }
        }
        Command::Check { config } => {
            let cfg = Config::load(&config)?;
            admin_available(&cfg, &config)?;
            koru_proxy::certs::tls::CertTable::load(&cfg.tls).map_err(anyhow::Error::msg)?;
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
        Command::Ca { command } => ca::run(command),
        Command::HashPassword => {
            let password = match std::env::var("KORU_PASSWORD") {
                Ok(p) => p,
                Err(_) => {
                    let first = rpassword::prompt_password("password: ")?;
                    if rpassword::prompt_password("again: ")? != first {
                        anyhow::bail!("the passwords differ");
                    }
                    first
                }
            };
            if password.is_empty() {
                anyhow::bail!("the password is empty");
            }
            println!("{}", koru_proxy::access::auth::hash_password(&password).map_err(anyhow::Error::msg)?);
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(feature = "admin")]
        Command::Admin { config, command } => admin::run(&config, command),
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
