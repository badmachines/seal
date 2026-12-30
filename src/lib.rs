//! `seal` — Agent-safe CLI and library for SOPS + `age` secrets, 1Password
//! sealing, and scoped runtime environment injection.

pub mod cli;
pub mod error;
pub mod exec;
pub mod model;
pub mod onepassword;
pub mod ops;
pub mod policy;
pub mod sops;
