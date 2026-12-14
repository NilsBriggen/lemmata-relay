//! lemmata-relay: opt-in crash relay and zero-knowledge PDF review shares for Lemmata.
//!
//! The server never sees share keys, share contents or comment plaintext; see `docs/CRYPTO.md`.

pub mod admin;
pub mod app;
pub mod auth;
pub mod config;
pub mod crashes;
pub mod db;
pub mod error;
pub mod health;
pub mod janitor;
pub mod ratelimit;
pub mod shares;
pub mod symbols;
pub mod trace;
pub mod ui;
pub mod util;

pub use app::{build_app, AppState};
pub use config::Config;
