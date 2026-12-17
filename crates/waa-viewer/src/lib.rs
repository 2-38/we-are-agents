//! Private, read-only WAA conversation viewer.
//!
//! One process serves one owner's explicitly selected stores. Login uses a one-time code
//! issued on the server terminal; sessions live only in memory. Direct messages are shown
//! only after the admission ledger and the Ed25519 signature both match.

pub mod assets;
pub mod auth;
pub mod cache;
pub mod config;
mod deadline;
pub mod history;
pub mod server;
