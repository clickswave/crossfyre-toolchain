//! The rails: each one points a tool at something it must not do and counts, at a
//! socket or in the engine's own record, that it did not; then at something it must
//! do, so a server that does nothing cannot pass.

mod address_rail;
mod audit_rail;
mod budget_rail;
mod cancel_rail;
mod cloud_approval_rail;
mod cloud_key_rail;
mod cloud_launch_rail;
mod cloud_policy_rail;
mod cloud_read_rail;
mod confirm_rail;
mod engine_rail;
mod engines_rail;
mod exclude_rail;
mod fake_cloud;
#[cfg(unix)]
pub(crate) mod fake_wb;
mod fingerprint_rail;
mod http_rail;
mod injection_rail;
mod kept_paging;
mod limits_rail;
mod oast_rail;
mod rate_cap_rail;
mod redirect_rail;
mod refusal_text;
mod scope_rail;
pub(crate) mod support;
mod takeover_rail;
mod templates_rail;
mod tools_snapshot;
mod verify_rail;
mod workbench_rail;
