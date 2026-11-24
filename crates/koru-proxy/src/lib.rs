//! Koru's reverse proxy: Pingora integration, configuration, certificates
//! and logging.
//!
//! The crate by area; `docs/design.md` says how they work together.
//!
//! - `config`: reading `koru.toml` into what the rest runs on.
//! - `net`: connections, before there is a request.
//! - `certs`: certificates.
//! - `web`: requests and answers.
//! - `access`: who may come in.
//! - `upstreams`: where requests go.
//! - `observe`: logs and metrics.
//! - `data`: built-in lists, kept in `data/*.ron`.
//! - `server`: starting all of it, and reloading.

pub mod access;
pub mod certs;
pub mod config;
pub mod data;
pub mod net;
pub mod observe;
pub mod upstreams;
pub mod web;

mod server;

pub use server::{Applied, Extension, Handles, ReloadStatus, describe, run, run_with};
