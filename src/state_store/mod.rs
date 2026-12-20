//! Local state-store skeletons.
//!
//! LEFTOVER: these helpers still surface raw `std::io::Error` via `io::Result`.
//! The runtime layer (exec / reporting / scheduler / daemon / telemetry) converts
//! them with `source_err(RuntimeReason::Io, ...)` at its own boundary. Convert this
//! module to a dedicated `StateStoreReason` once the upper layers are fully migrated.

pub mod agent_runtime;
pub mod auth_terminal;
pub mod client_identity;
pub mod commands;
pub mod execution_queue;
pub mod fact_report;
pub mod flows;
pub mod history;
pub(crate) mod log_checkpoint_state;
pub mod log_checkpoints;
pub(crate) mod log_seq_state;
pub mod planner_candidates;
pub mod reporting;
pub mod running;
/// Sysmon 流采集的每单元游标（Windows）。
pub(crate) mod sysmon_flow;
pub mod work;
