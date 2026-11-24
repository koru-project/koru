//! `koru ca`: a certificate authority for client certificates (mTLS).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Result, bail};
use clap::Subcommand;
use koru_ca::{Ca, P12Format};

#[derive(Subcommand)]
pub enum CaCommand {
    /// Create an authority in DIR. Point a site's (or [admin]'s) client_ca
    /// at DIR/ca.crt and client_crl at DIR/crl.pem.
    Init {
        dir: PathBuf,
        /// The authority's name, shown to users when their browser asks
        /// which certificate to present.
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = 10)]
        years: u32,
    },
    /// Issue a client certificate and write it, with its private key, as a
    /// password-protected .p12 for the user to import. The password is read
    /// from KORU_P12_PASSWORD, typed twice, or generated with --generate.
    Issue {
        dir: PathBuf,
        /// Who the certificate is for (its common name).
        name: String,
        #[arg(long)]
        email: Option<String>,
        #[arg(long, default_value_t = 365)]
        days: u32,
        /// Where to write the .p12 (default: NAME.p12).
        #[arg(long, short)]
        out: Option<PathBuf>,
        /// Generate a password and print it.
        #[arg(long)]
        generate: bool,
        /// 3DES encryption, for older macOS and Windows that cannot open the
        /// default AES-256 files.
        #[arg(long)]
        legacy: bool,
    },
    /// List what the authority issued.
    List { dir: PathBuf },
    /// Revoke a certificate by its serial (or its first 8 or more digits)
    /// and rewrite the revocation list. Apply it to running sites with a
    /// reload (SIGHUP); the admin listener notices on its own.
    Revoke { dir: PathBuf, serial: String },
    /// Rewrite the revocation list if it expires within 10 days (it is
    /// valid for 30); run it from a daily timer.
    Crl {
        dir: PathBuf,
        /// Rewrite it even if it is still fresh.
        #[arg(long)]
        force: bool,
    },
}

fn date(secs: i64) -> String {
    koru_proxy::observe::events::rfc3339(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs.max(0) as u64))[..10].to_string()
}

fn password(generate: bool) -> Result<(String, bool)> {
    if generate {
        return Ok((koru_ca::generate_password().map_err(anyhow::Error::msg)?, true));
    }
    if let Ok(p) = std::env::var("KORU_P12_PASSWORD") {
        return Ok((p, false));
    }
    let first = rpassword::prompt_password(format!(".p12 password (at least {} characters): ", koru_ca::MIN_P12_PASSWORD))?;
    if rpassword::prompt_password("again: ")? != first {
        bail!("the passwords differ");
    }
    Ok((first, false))
}

fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|e| anyhow::anyhow!("cannot create {}: {e}", path.display()))?;
    f.write_all(data)?;
    Ok(())
}

pub fn run(command: CaCommand) -> Result<ExitCode> {
    let msg = anyhow::Error::msg;
    match command {
        CaCommand::Init { dir, name, years } => {
            let ca = Ca::init(&dir, &name, years).map_err(msg)?;
            println!("authority {:?} created, valid until {}", ca.name(), date(ca.not_after()));
            println!("use it in koru.toml:\n  client_ca = {:?}\n  client_crl = [{:?}]", ca.ca_file().display().to_string(), ca.crl_file().display().to_string());
        }
        CaCommand::Issue { dir, name, email, days, out, generate, legacy } => {
            let out = out.unwrap_or_else(|| PathBuf::from(format!("{}.p12", name.replace(['/', '\\', ' '], "_"))));
            if out.exists() {
                bail!("{} already exists", out.display());
            }
            let (pw, generated) = password(generate)?;
            let mut ca = Ca::open(&dir).map_err(msg)?;
            let format = if legacy { P12Format::Legacy } else { P12Format::Modern };
            let issued = ca.issue(&name, email.as_deref(), days, &pw, format).map_err(msg)?;
            write_new(&out, &issued.p12)?;
            let r = &issued.record;
            println!("issued {} until {}\n  serial      {}\n  fingerprint {}\n  file        {}", r.name, date(r.not_after), r.serial, r.fingerprint, out.display());
            if generated {
                println!("  password    {pw}\nGive the file and the password to the user separately.");
            }
        }
        CaCommand::List { dir } => {
            let ca = Ca::open(&dir).map_err(msg)?;
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
            println!("{} (until {})", ca.name(), date(ca.not_after()));
            for r in ca.certs() {
                println!("{:<8} {}  {}  until {}  {}", r.status(now), &r.serial[..16], date(r.issued), date(r.not_after), r.name);
            }
        }
        CaCommand::Revoke { dir, serial } => {
            let mut ca = Ca::open(&dir).map_err(msg)?;
            let r = ca.revoke(&serial).map_err(msg)?;
            println!("revoked {} ({}); {} rewritten", r.name, r.serial, ca.crl_file().display());
            println!("sites use it after a reload: kill -HUP <koru pid>, or Configuration → Apply in the admin interface");
        }
        CaCommand::Crl { dir, force } => {
            let mut ca = Ca::open(&dir).map_err(msg)?;
            let wrote = if force { ca.write_crl().map(|()| true) } else { ca.refresh_crl() }.map_err(msg)?;
            println!("{}", if wrote { "revocation list rewritten" } else { "revocation list is fresh" });
        }
    }
    Ok(ExitCode::SUCCESS)
}
