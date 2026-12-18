//! Fleet manager agent library. The binary in `main.rs` is a thin wrapper around [`agent::Agent`].

pub mod agent;
pub mod checks;
pub mod client;
pub mod config;
pub mod exec;
pub mod facts;
pub mod jobs;
pub mod patch;
pub mod pkg;
pub mod sys;
