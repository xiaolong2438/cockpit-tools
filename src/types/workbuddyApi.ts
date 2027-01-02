export interface WorkbuddyApiConfig {
  enabled: boolean;
  port: number;
  account_ids: string[];
}

export interface WorkbuddyApiAccount {
  account_id: string;
  email: string;
  available: boolean;
  reason: string | null;
}

export interface WorkbuddyApiRequest {
  at: number;
  account_id: string | null;
  model: string | null;
  status: number;
  duration_ms: number;
  error_code: string | null;
}

export interface WorkbuddyApiState {
  config: WorkbuddyApiConfig;
  running: boolean;
  base_url: string | null;
  api_key_masked: string | null;
  last_error: string | null;
  active_requests: number;
  accounts: WorkbuddyApiAccount[];
  recent_requests: WorkbuddyApiRequest[];
  models: string[];
}

export const WORKBUDDY_API_DEFAULT_PORT = 18089;

/** Reject empty, fractional, exponential and out-of-range input rather than silently coercing it. */
export function parseWorkbuddyApiPort(value: string): number | null {
  if (!/^\d+$/.test(value.trim())) return null;
  const port = Number(value);
  return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null;
}

export function workbuddyApiClientBaseUrl(baseUrl: string): string {
  return `${baseUrl.replace(/\/+$/, '')}/v1`;
}
