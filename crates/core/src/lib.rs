//! ctfa-core: the parts both editions share. It contains no network client.
//!
//! - [`executor`]: the interface for running commands, plus the timeout runner.
//! - [`scope`]: tool-layer allowlist that blocks commands aimed outside permitted targets.
//! - [`verifier`]: deterministic flag checking, so success never depends on the model's opinion.
//! - [`trajectory`]: JSONL log of every step.
//! - [`finding`]: the common finding record.

pub mod executor;
pub mod finding;
pub mod scope;
pub mod trajectory;
pub mod verifier;
