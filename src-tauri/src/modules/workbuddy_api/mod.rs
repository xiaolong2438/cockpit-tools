//! Native, opt-in loopback WorkBuddy local API. Secrets never enter ordinary state.
mod protocol;
mod runtime;
#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct WorkbuddyApiConfig {
    pub enabled: bool,
    pub port: u16,
    pub account_ids: Vec<String>,
}
impl Default for WorkbuddyApiConfig {
    fn default() -> Self { Self { enabled: false, port: 18089, account_ids: Vec::new() } }
}
#[derive(Debug, Clone, Serialize)]
pub struct WorkbuddyApiAccountState {
    pub account_id: String,
    pub email: String,
    pub available: bool,
    pub reason: Option<String>,
}
#[derive(Debug, Clone, Serialize)]
pub struct WorkbuddyApiRequestLog {
    pub at: i64,
    pub account_id: Option<String>,
    pub model: Option<String>,
    pub status: u16,
    pub duration_ms: u64,
    pub error_code: Option<String>,
}
#[derive(Debug, Clone, Serialize)]
pub struct WorkbuddyApiState {
    pub config: WorkbuddyApiConfig,
    pub running: bool,
    pub base_url: Option<String>,
    pub api_key_masked: Option<String>,
    pub last_error: Option<String>,
    pub active_requests: usize,
    pub accounts: Vec<WorkbuddyApiAccountState>,
    pub recent_requests: Vec<WorkbuddyApiRequestLog>,
    pub models: Vec<String>,
}
pub async fn get_state() -> Result<WorkbuddyApiState, String> { runtime::global().state().await }
pub async fn save_config(config: WorkbuddyApiConfig) -> Result<WorkbuddyApiState, String> { runtime::global().save_config(config).await }
pub async fn set_enabled(enabled: bool) -> Result<WorkbuddyApiState, String> {
    runtime::global().set_enabled(enabled).await
}
pub async fn rotate_key() -> Result<String, String> { runtime::global().key(true).await }
pub async fn get_key() -> Result<String, String> { runtime::global().key(false).await }
pub async fn get_models() -> Result<Vec<String>, String> { runtime::global().fetch_models().await.map_err(|e| e.code.to_string()) }
pub async fn restore() -> Result<(), String> { runtime::global().restore().await }
pub async fn shutdown() -> Result<(), String> { runtime::global().shutdown().await }
pub fn is_running() -> bool { runtime::global().running.load(std::sync::atomic::Ordering::Acquire) }
