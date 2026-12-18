//! Types shared by the fleet agent, the control-plane server and `fleetctl`.

pub mod alert;
pub mod api;
pub mod check;
pub mod host;
pub mod job;
pub mod os;
pub mod patch;
pub mod rollout;
pub mod selector;

/// Version of this build, reported by agents and shown by the CLI.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
