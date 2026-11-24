//! `koru admin`: accounts for the admin interface.

use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::Subcommand;
use koru_proxy::config::Config;

#[derive(Subcommand)]
pub enum AdminCommand {
    /// Admin interface accounts. Passwords are read from the terminal, or
    /// from KORU_PASSWORD when set.
    User {
        #[command(subcommand)]
        command: UserCommand,
    },
}

#[derive(Subcommand)]
pub enum UserCommand {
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

pub fn run(config: &std::path::Path, command: AdminCommand) -> Result<ExitCode> {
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
                println!("{}\tcreated {}", u.name, koru_proxy::observe::events::rfc3339(std::time::UNIX_EPOCH + std::time::Duration::from_secs(u.created as u64)));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
