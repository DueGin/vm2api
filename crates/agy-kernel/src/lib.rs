//! Open-source agy CLI ACP kernel adapted for vm2api.
//!
//! Security-sensitive boundaries are split into small modules so configuration,
//! filesystem access, protocol parsing and process management can be tested independently.

pub mod acp;
pub mod config;
pub mod error;
pub mod fifo_diag;
pub mod fingerprint;
pub mod history;
pub mod isolation;
pub mod lineage;
pub mod mcp_bridge;
pub mod pool;
pub mod protocol;
pub mod server;
pub mod session_disk;

pub const KERNEL_VERSION: &str = env!("CARGO_PKG_VERSION");
