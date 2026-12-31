//! `seal` — Agent-safe CLI and library for SOPS + `age` secrets, 1Password
//! sealing, and scoped runtime environment injection.

pub(crate) mod age_keys;
pub(crate) mod atomic_fs;
pub mod broker;
pub mod config;
pub mod error;
pub mod exec;
pub mod model;
pub mod onepassword;
pub mod ops;
pub mod policy;
pub(crate) mod process;
pub mod repo_init;
pub mod sops;
pub mod update;

/// Embedded Agent Skill (`SKILL.md`) documenting safe `seal` workflows and invariants.
pub const SKILL_MD: &str = include_str!("../SKILL.md");
