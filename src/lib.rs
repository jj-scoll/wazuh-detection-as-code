//! Sigma detection-as-code tooling for Wazuh 5.0.

pub mod catalog;
pub mod convert;
pub mod schema;
pub mod wazuh;

pub use sigma_eval::{evaluate, sigma};
