use crate::modules::workbuddy_api::{self, WorkbuddyApiConfig, WorkbuddyApiState};

#[tauri::command]
pub async fn get_workbuddy_api_state() -> Result<WorkbuddyApiState, String> {
    workbuddy_api::get_state().await
}
#[tauri::command]
pub async fn save_workbuddy_api_config(config: WorkbuddyApiConfig) -> Result<WorkbuddyApiState, String> {
    workbuddy_api::save_config(config).await
}
#[tauri::command]
pub async fn set_workbuddy_api_enabled(enabled: bool) -> Result<WorkbuddyApiState, String> {
    workbuddy_api::set_enabled(enabled).await
}
#[tauri::command]
pub async fn rotate_workbuddy_api_key() -> Result<String, String> {
    workbuddy_api::rotate_key().await
}
#[tauri::command]
pub async fn get_workbuddy_api_key() -> Result<String, String> {
    workbuddy_api::get_key().await
}
#[tauri::command]
pub async fn get_workbuddy_api_models() -> Result<Vec<String>, String> {
    workbuddy_api::get_models().await
}
