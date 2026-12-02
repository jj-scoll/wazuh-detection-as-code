//! Sigma rule parsing and evaluation with Wazuh 5.0 matching semantics.
//!
//! The library half of `wazuh-dac`, split out so other programs can
//! evaluate the same rules. It reads nothing under `schema/`.

pub mod evaluate;
pub mod sigma;

pub use evaluate::{Lookup, matches_lookup};
pub use sigma::{Error, FieldUse, Logsource, Rule};
