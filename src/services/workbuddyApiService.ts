import { invoke } from '@tauri-apps/api/core';
import type { WorkbuddyApiConfig, WorkbuddyApiState } from '../types/workbuddyApi';

export function getWorkbuddyApiState(): Promise<WorkbuddyApiState> {
  return invoke('get_workbuddy_api_state');
}

export function saveWorkbuddyApiConfig(config: WorkbuddyApiConfig): Promise<WorkbuddyApiState> {
  return invoke('save_workbuddy_api_config', { config });
}

export function setWorkbuddyApiEnabled(enabled: boolean): Promise<WorkbuddyApiState> {
  return invoke('set_workbuddy_api_enabled', { enabled });
}

/** Plaintext keys are retrieved only by explicit clipboard actions; never cache them. */
export function getWorkbuddyApiKey(): Promise<string> {
  return invoke('get_workbuddy_api_key');
}

export function rotateWorkbuddyApiKey(): Promise<string> {
  return invoke('rotate_workbuddy_api_key');
}

/** Manual catalog refresh only. This is not a chat/inference request. */
export function getWorkbuddyApiModels(): Promise<string[]> {
  return invoke('get_workbuddy_api_models');
}
