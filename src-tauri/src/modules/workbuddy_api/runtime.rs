use super::{protocol::*, *};
use axum::{body::{Body, Bytes}, extract::{DefaultBodyLimit, Request, State}, http::{HeaderMap, StatusCode}, response::{IntoResponse, Response}, routing::{get, post}, Router};
use futures::{future::BoxFuture, stream::BoxStream, StreamExt};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::VecDeque, path::PathBuf, sync::{atomic::{AtomicBool, Ordering}, Arc, LazyLock, Mutex}, time::{Duration, Instant}};
use tokio::{net::TcpListener, sync::{watch, OwnedSemaphorePermit, Semaphore}, task::JoinHandle};
use crate::models::workbuddy::WorkbuddyAccount;

const CONCURRENCY: usize = 4;
const LOG_LIMIT: usize = 100;
const TOTAL_TIMEOUT: Duration = Duration::from_secs(120);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const VAULT_KIND: &str = "workbuddy-local-api-v1";

pub(super) struct Lease { pub account: WorkbuddyAccount, pub _guard: Box<dyn Send + Sync> }
pub(super) trait Backend: Send + Sync {
    fn accounts(&self) -> Result<Vec<WorkbuddyAccount>, String>;
    fn unavailable(&self, account: &WorkbuddyAccount) -> Option<String>;
    fn acquire(&self, id: String) -> BoxFuture<'_, Result<Lease, String>>;
    fn rejected(&self, account: WorkbuddyAccount) -> BoxFuture<'_, Result<(), String>>;
    fn chat_url(&self) -> String { "https://copilot.tencent.com/v2/chat/completions".into() }
    fn models_url(&self, scope: &str) -> String { format!("https://www.workbuddy.cn/console/enterprises/{}/models", urlencoding::encode(scope)) }
}
struct NativeBackend;
impl Backend for NativeBackend {
    fn accounts(&self) -> Result<Vec<WorkbuddyAccount>, String> { crate::modules::workbuddy_account::list_accounts_checked() }
    fn unavailable(&self, account: &WorkbuddyAccount) -> Option<String> { crate::modules::workbuddy_session_authority::api_account_unavailable_reason(account) }
    fn acquire(&self, id: String) -> BoxFuture<'_, Result<Lease, String>> {
        Box::pin(async move {
            let lease = crate::modules::workbuddy_session_authority::acquire_api_account(&id).await?;
            Ok(Lease { account: lease.account.clone(), _guard: Box::new(lease) })
        })
    }
    fn rejected(&self, account: WorkbuddyAccount) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move { crate::modules::workbuddy_session_authority::mark_api_auth_rejected(&account) })
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored { config: WorkbuddyApiConfig, key: String }
struct Data {
    loaded: bool, stored: Stored, last_error: Option<String>, models: Vec<String>, models_at: Option<Instant>, account_models: std::collections::HashMap<String, Vec<String>>, account_generations: std::collections::HashMap<String, u64>, logs: VecDeque<WorkbuddyApiRequestLog>, active: usize,
}
struct Server { cancel: watch::Sender<bool>, join: JoinHandle<()> }
pub(super) struct Runtime {
    data: Mutex<Data>, management: tokio::sync::Mutex<()>, catalog: tokio::sync::Mutex<()>, server: tokio::sync::Mutex<Option<Server>>,
    pub running: AtomicBool, semaphore: Arc<Semaphore>, backend: Arc<dyn Backend>, root: Option<PathBuf>, client: reqwest::Client,
    cancel: Mutex<watch::Sender<bool>>,
}
static GLOBAL: LazyLock<Arc<Runtime>> = LazyLock::new(|| Runtime::new(Arc::new(NativeBackend), None));
pub(super) fn global() -> &'static Arc<Runtime> { &GLOBAL }
fn generated_key() -> String {
    use base64::Engine;
    let mut bytes = [0u8; 32]; rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("wb-local-{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}
pub(super) fn validate_config(config: &WorkbuddyApiConfig) -> Result<(), String> {
    if config.port == 0 || config.account_ids.len() > 64 || (config.enabled && config.account_ids.is_empty()) { return Err("invalid_api_config".into()); }
    let mut seen = std::collections::HashSet::new();
    if config.account_ids.iter().any(|id| id.is_empty() || id.len() > 256 || id.chars().any(char::is_control) || !seen.insert(id)) { return Err("invalid_api_config".into()); }
    Ok(())
}
fn domain_reason(account: &WorkbuddyAccount) -> Option<String> {
    if account.domain.as_deref() != Some("www.workbuddy.cn") { Some("unsupported_domain".into()) } else { None }
}
impl Runtime {
    pub(super) fn new(backend: Arc<dyn Backend>, root: Option<PathBuf>) -> Arc<Self> {
        Arc::new(Self {
            data: Mutex::new(Data { loaded: false, stored: Stored { config: Default::default(), key: String::new() }, last_error: None, models: Vec::new(), models_at: None, account_models: std::collections::HashMap::new(), account_generations: std::collections::HashMap::new(), logs: VecDeque::new(), active: 0 }),
            management: tokio::sync::Mutex::new(()), catalog: tokio::sync::Mutex::new(()), server: tokio::sync::Mutex::new(None), running: AtomicBool::new(false), semaphore: Arc::new(Semaphore::new(CONCURRENCY)), backend, root,
            client: reqwest::Client::builder().user_agent("Cockpit-Tools/WorkBuddy-Local-API").redirect(reqwest::redirect::Policy::none()).no_proxy().connect_timeout(Duration::from_secs(10)).timeout(TOTAL_TIMEOUT).build().expect("native HTTP client"),
            cancel: Mutex::new(watch::channel(false).0),
        })
    }
    fn data(&self) -> std::sync::MutexGuard<'_, Data> { self.data.lock().unwrap_or_else(|e| e.into_inner()) }
    fn root(&self) -> Result<PathBuf, String> { self.root.clone().map(Ok).unwrap_or_else(crate::modules::account::get_data_dir) }
    fn load(&self) -> Result<(), String> {
        let mut data = self.data();
        if data.loaded { return Ok(()); }
        let root = self.root().map_err(|_| "api_storage_unavailable")?;
        let path = root.join("workbuddy_api.vault.json");
        match std::fs::read_to_string(&path) {
            Ok(raw) => {
                if raw.len() > 64 * 1024 { return Err("invalid_api_vault".into()); }
                let cipher = crate::modules::secure_account_storage::LocalVaultCipher::open(&root, false).map_err(|_| "api_vault_unavailable")?;
                let stored: Stored = cipher.unseal(VAULT_KIND, &raw).map_err(|_| "invalid_api_vault")?;
                validate_config(&stored.config)?;
                if !stored.key.starts_with("wb-local-") || stored.key.len() != 52 { return Err("invalid_api_vault".into()); }
                data.stored = stored;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err("api_storage_unavailable".into()),
        }
        data.loaded = true; Ok(())
    }
    fn persist(&self, stored: &Stored) -> Result<(), String> {
        let root = self.root().map_err(|_| "api_storage_unavailable")?;
        std::fs::create_dir_all(&root).map_err(|_| "api_storage_unavailable")?;
        let cipher = crate::modules::secure_account_storage::LocalVaultCipher::open(&root, true).map_err(|_| "api_vault_unavailable")?;
        let raw = cipher.seal(VAULT_KIND, stored).map_err(|_| "api_vault_unavailable")?;
        crate::modules::atomic_write::write_secret_string_atomic(&root.join("workbuddy_api.vault.json"), &raw).map_err(|_| "api_storage_unavailable".into())
    }
    pub async fn state(&self) -> Result<WorkbuddyApiState, String> {
        self.load()?;
        let accounts = self.backend.accounts().map_err(|_| "api_accounts_unavailable")?;
        let data = self.data();
        let mut account_states: Vec<_> = accounts.iter().map(|account| {
            let reason = domain_reason(account).or_else(|| self.backend.unavailable(account));
            WorkbuddyApiAccountState { account_id: account.id.clone(), email: account.email.clone(), available: reason.is_none(), reason: reason.map(|r| safe_reason(&r)) }
        }).collect();
        for id in &data.stored.config.account_ids {
            if !accounts.iter().any(|a| &a.id == id) {
                account_states.push(WorkbuddyApiAccountState { account_id: id.clone(), email: String::new(), available: false, reason: Some("account_not_found".into()) });
            }
        }
        let running = self.running.load(Ordering::Acquire);
        Ok(WorkbuddyApiState { config: data.stored.config.clone(), running, base_url: running.then(|| format!("http://127.0.0.1:{}", data.stored.config.port)), api_key_masked: (!data.stored.key.is_empty()).then(|| "wb-local-********************************".into()), last_error: data.last_error.clone(), active_requests: data.active, accounts: account_states, recent_requests: data.logs.iter().rev().cloned().collect(), models: data.models.clone() })
    }
    pub async fn key(&self, rotate: bool) -> Result<String, String> {
        let _management = self.management.lock().await;
        self.load()?;
        let mut stored = self.data().stored.clone();
        if rotate || stored.key.is_empty() {
            stored.key = generated_key(); self.persist(&stored)?; self.data().stored = stored.clone();
        }
        Ok(stored.key)
    }
    pub async fn save_config(self: &Arc<Self>, config: WorkbuddyApiConfig) -> Result<WorkbuddyApiState, String> {
        let runtime = self.clone();
        tokio::spawn(async move {
            let _management = runtime.management.lock().await;
            runtime.save_locked(config).await?;
            runtime.state().await
        }).await.map_err(|_| "api_config_worker_failed".to_string())?
    }
    pub async fn set_enabled(self: &Arc<Self>, enabled: bool) -> Result<WorkbuddyApiState, String> {
        let runtime = self.clone();
        tokio::spawn(async move {
            let _management = runtime.management.lock().await;
            runtime.load()?;
            let mut config = runtime.data().stored.config.clone(); config.enabled = enabled;
            runtime.save_locked(config).await?;
            runtime.state().await
        }).await.map_err(|_| "api_config_worker_failed".to_string())?
    }
    async fn save_locked(self: &Arc<Self>, config: WorkbuddyApiConfig) -> Result<(), String> {
        validate_config(&config)?;
        if config.enabled && crate::modules::app_lifecycle::is_shutdown_started() { return Err("api_shutdown".into()); }
        self.load()?;
        let accounts = self.backend.accounts().map_err(|_| "api_accounts_unavailable")?;
        if config.account_ids.iter().any(|id| !accounts.iter().any(|a| &a.id == id)) { return Err("account_not_found".into()); }
        let old = self.data().stored.clone();
        let mut next = old.clone(); next.config = config.clone();
        if next.key.is_empty() { next.key = generated_key(); }
        let restart = old.config.port != config.port || old.config.enabled != config.enabled || !self.running.load(Ordering::Acquire);
        // Prebind before replacing a running service or persisting an enabled config.
        let listener = if config.enabled && restart { Some(TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, config.port)).await.map_err(|_| { self.data().last_error = Some("api_bind_failed".into()); "api_bind_failed" })?) } else { None };
        self.persist(&next)?;
        if restart { self.stop_locked().await; }
        { let mut data = self.data(); data.stored = next; data.models.clear(); data.models_at = None; data.account_models.clear(); data.account_generations.clear(); data.last_error = None; }
        if let Some(listener) = listener { self.start(listener).await; }
        Ok(())
    }
    pub async fn restore(self: &Arc<Self>) -> Result<(), String> {
        let _management = self.management.lock().await;
        if crate::modules::app_lifecycle::is_shutdown_started() { return Ok(()); }
        self.load()?;
        let stored = self.data().stored.clone();
        if stored.config.enabled && !self.running.load(Ordering::Acquire) {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, stored.config.port)).await.map_err(|_| { self.data().last_error = Some("api_bind_failed".into()); "api_bind_failed" })?;
            self.start(listener).await;
        }
        Ok(())
    }
    async fn start(self: &Arc<Self>, listener: TcpListener) {
        if crate::modules::app_lifecycle::is_shutdown_started() { return; }
        let (cancel, mut receiver) = watch::channel(false);
        *self.cancel.lock().unwrap_or_else(|e| e.into_inner()) = cancel.clone();
        let runtime = self.clone(); let router = self.router();
        self.running.store(true, Ordering::Release);
        let join = tokio::spawn(async move {
            let result = axum::serve(listener, router).with_graceful_shutdown(async move { let _ = receiver.changed().await; }).await;
            runtime.running.store(false, Ordering::Release);
            if result.is_err() { runtime.data().last_error = Some("api_server_failed".into()); }
        });
        *self.server.lock().await = Some(Server { cancel, join });
    }
    async fn stop_locked(&self) {
        self.running.store(false, Ordering::Release);
        self.cancel.lock().unwrap_or_else(|e| e.into_inner()).send_replace(true);
        if let Some(mut server) = self.server.lock().await.take() {
            let _ = server.cancel.send(true);
            if tokio::time::timeout(Duration::from_secs(3), &mut server.join).await.is_err() { server.join.abort(); let _ = server.join.await; }
        }
    }
    pub async fn shutdown(&self) -> Result<(), String> { let _management = self.management.lock().await; self.stop_locked().await; Ok(()) }
    pub(super) fn router(self: &Arc<Self>) -> Router {
        Router::new().route("/healthz", get(|| async { axum::Json(json!({"status":"ok"})) }))
            .route("/v1/models", get(models)).route("/v1/chat/completions", post(chat))
            .fallback(|| async { error_response(ApiError::new(404, "unsupported_endpoint")) })
            .layer(DefaultBodyLimit::max(MAX_BODY)).with_state(self.clone())
    }
    fn authorize(&self, headers: &HeaderMap) -> Result<(), ApiError> {
        if crate::modules::app_lifecycle::is_shutdown_started() { return Err(ApiError::new(503, "api_shutdown")); }
        if headers.contains_key("origin") { return Err(ApiError::new(403, "browser_origin_not_allowed")); }
        let data = self.data();
        if !data.stored.config.enabled { return Err(ApiError::new(503, "api_disabled")); }
        let expected = &data.stored.key;
        let header = headers.get("authorization").and_then(|h| h.to_str().ok()).and_then(|s| s.strip_prefix("Bearer "));
        let valid = header.is_some_and(|s| !expected.is_empty() && constant_equal(s.as_bytes(), expected.as_bytes()));
        if !valid { return Err(ApiError::new(401, "invalid_api_key")); }
        Ok(())
    }
    async fn select(&self, model: &str) -> Result<Lease, ApiError> {
        let ids = { let data = self.data(); data.stored.config.account_ids.iter().filter(|id| data.account_models.get(*id).is_some_and(|models| models.iter().any(|m| m == model))).cloned().collect::<Vec<_>>() };
        for id in ids {
            if let Ok(lease) = self.backend.acquire(id.clone()).await {
                let generation_matches = self.data().account_generations.get(&id).copied() == Some(lease.account.credential_generation);
                if !generation_matches {
                    let mut data = self.data(); data.account_models.remove(&id); data.account_generations.remove(&id); data.models_at = None;
                    let mut union = Vec::new(); for models in data.account_models.values() { for model in models { if !union.contains(model) { union.push(model.clone()); } } } data.models = union;
                    continue;
                }
                if domain_reason(&lease.account).is_none() { return Ok(lease); }
            }
        }
        Err(ApiError::new(503, "no_available_account"))
    }
    pub async fn fetch_models(self: &Arc<Self>) -> Result<Vec<String>, ApiError> {
        self.load().map_err(|_| ApiError::new(500, "api_storage_unavailable"))?;
        if crate::modules::app_lifecycle::is_shutdown_started() { return Err(ApiError::new(503, "api_shutdown")); }
        let mut cancel = self.cancel.lock().unwrap_or_else(|e| e.into_inner()).subscribe();
        tokio::select! {
            _ = cancel.changed() => Err(ApiError::new(503, "api_shutdown")),
            result = tokio::time::timeout(TOTAL_TIMEOUT, self.fetch_models_inner()) => result.map_err(|_| ApiError::new(504, "catalog_timeout"))?,
        }
    }
    async fn fetch_models_inner(self: &Arc<Self>) -> Result<Vec<String>, ApiError> {
        let _catalog = self.catalog.lock().await;
        let _permit = self.semaphore.clone().try_acquire_owned().map_err(|_| ApiError::new(429, "api_busy"))?;
        let config = self.data().stored.config.clone();
        let ids = config.account_ids.clone();
        let mut by_account = std::collections::HashMap::new();
        let mut generations = std::collections::HashMap::new();
        let mut union = Vec::new();
        let mut last_error = ApiError::new(503, "no_available_account");
        for id in ids {
            let lease = match tokio::time::timeout(Duration::from_secs(15), self.backend.acquire(id.clone())).await {
                Ok(Ok(lease)) if domain_reason(&lease.account).is_none() => lease,
                _ => continue,
            };
            match self.fetch_account_models(&lease.account).await {
                Ok(models) => { for model in &models { if !union.contains(model) { union.push(model.clone()); } } generations.insert(id.clone(), lease.account.credential_generation); by_account.insert(id, models); }
                Err(error) => last_error = error,
            }
        }
        if by_account.is_empty() {
            let mut data = self.data(); data.models.clear(); data.account_models.clear(); data.account_generations.clear(); data.models_at = None;
            return Err(last_error);
        }
        { let mut data = self.data();
            if data.stored.config != config { return Err(ApiError::new(503, "api_config_changed")); }
            data.models = union.clone(); data.models_at = Some(Instant::now()); data.account_models = by_account; data.account_generations = generations;
        }
        Ok(union)
    }
    async fn fetch_account_models(&self, account: &WorkbuddyAccount) -> Result<Vec<String>, ApiError> {
        let scope = account.enterprise_id.as_deref().filter(|s| !s.is_empty()).unwrap_or("personal");
        let request = account_headers(self.client.get(self.backend.models_url(scope)), account)?;
        let response = request.timeout(Duration::from_secs(15)).send().await.map_err(|_| ApiError::new(502, "upstream_transport_error"))?;
        if let Some(error) = status_error(&response) { if error.status == 401 { let _ = self.backend.rejected(account.clone()).await; } return Err(error); }
        let mut stream = response.bytes_stream(); let mut raw = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| ApiError::new(502, "upstream_transport_error"))?;
            if raw.len() + chunk.len() > MAX_BODY { return Err(ApiError::new(502, "catalog_too_large")); } raw.extend_from_slice(&chunk);
        }
        let parsed: Value = serde_json::from_slice(&raw).map_err(|_| ApiError::new(502, "invalid_model_catalog"))?;
        if parsed.get("code").is_some_and(|c| c != 0 && c != "0") || parsed.get("error").is_some() { return Err(ApiError::new(502, "invalid_model_catalog")); }
        let payload = parsed.get("data").filter(|d| d.is_object()).unwrap_or(&parsed);
        let entries = payload["models"].as_array().filter(|a| a.len() <= 2048).ok_or_else(|| ApiError::new(502, "invalid_model_catalog"))?;
        let mut ids = Vec::new();
        for entry in entries {
            let id = entry["id"].as_str().filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)).ok_or_else(|| ApiError::new(502, "invalid_model_catalog"))?;
            if !ids.iter().any(|s| s == id) { ids.push(id.to_string()); }
        }
        Ok(ids)
    }
}
fn safe_reason(reason: &str) -> String {
    if reason.len() <= 96 && reason.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') { reason.into() } else { "account_unavailable".into() }
}
pub(super) fn constant_equal(a: &[u8], b: &[u8]) -> bool { if a.len() != b.len() { return false; } a.iter().zip(b).fold(0u8, |d, (a,b)| d | (a ^ b)) == 0 }
fn account_headers(request: reqwest::RequestBuilder, account: &WorkbuddyAccount) -> Result<reqwest::RequestBuilder, ApiError> {
    if domain_reason(account).is_some() { return Err(ApiError::new(400, "unsupported_account_domain")); }
    let mut headers = reqwest::header::HeaderMap::new();
    for (key, value) in [("authorization", format!("Bearer {}", account.access_token)), ("x-user-id", account.uid.clone().unwrap_or_default()), ("x-domain", account.domain.clone().unwrap_or_default())] {
        if value.is_empty() || (key == "authorization" && account.access_token.is_empty()) { return Err(ApiError::new(503, "invalid_account_credentials")); }
        headers.insert(reqwest::header::HeaderName::from_static(key), reqwest::header::HeaderValue::from_str(&value).map_err(|_| ApiError::new(503, "invalid_account_credentials"))?);
    }
    if let Some(enterprise) = account.enterprise_id.as_deref().filter(|s| !s.is_empty()) { headers.insert("x-enterprise-id", reqwest::header::HeaderValue::from_str(enterprise).map_err(|_| ApiError::new(503, "invalid_account_credentials"))?); }
    else { headers.insert("x-no-enterprise-id", reqwest::header::HeaderValue::from_static("1")); }
    Ok(request.headers(headers))
}
fn status_error(response: &reqwest::Response) -> Option<ApiError> {
    let status = response.status().as_u16();
    if (200..300).contains(&status) { return None; }
    let mut error = match status { 401 => ApiError::new(401, "upstream_auth_rejected"), 403 => ApiError::new(403, "upstream_access_denied"), 429 => ApiError::new(429, "upstream_rate_limited"), 300..=399 => ApiError::new(502, "upstream_redirect_rejected"), _ => ApiError::new(502, "upstream_http_error") };
    error.retry_after = retry_after(response.headers()); Some(error)
}
fn retry_after(headers: &HeaderMap) -> Option<String> {
    let s = headers.get("retry-after")?.to_str().ok()?;
    if let Ok(n) = s.parse::<u64>() { return (n <= 86400).then(|| n.to_string()); }
    let at = chrono::DateTime::parse_from_rfc2822(s).ok()?.timestamp();
    let wait = at - chrono::Utc::now().timestamp(); (0..=86400).contains(&wait).then(|| wait.to_string())
}
fn error_response(error: ApiError) -> Response {
    let mut response = (StatusCode::from_u16(error.status).unwrap_or(StatusCode::BAD_GATEWAY), axum::Json(error.body())).into_response();
    if let Some(wait) = error.retry_after.and_then(|s| s.parse::<axum::http::HeaderValue>().ok()) { response.headers_mut().insert("retry-after", wait); }
    response
}
async fn models(State(runtime): State<Arc<Runtime>>, headers: HeaderMap) -> Response {
    if let Err(error) = runtime.authorize(&headers) { return error_response(error); }
    // An authorized model request is explicit; ordinary state reads never fetch.
    let cached = { let data = runtime.data(); data.models_at.filter(|at| at.elapsed() < Duration::from_secs(60)).map(|_| data.models.clone()) };
    let ids = match cached { Some(ids) => ids, None => match runtime.fetch_models().await { Ok(ids) => ids, Err(error) => return error_response(error) } };
    axum::Json(json!({"object":"list","data":ids.iter().map(|id| json!({"id":id,"object":"model","owned_by":"workbuddy"})).collect::<Vec<_>>()})).into_response()
}
struct Trace { runtime: Arc<Runtime>, started: Instant, account: Option<String>, model: Option<String>, status: u16, code: Option<String>, tracked: bool }
impl Trace {
    fn new(runtime: Arc<Runtime>) -> Self { runtime.data().active += 1; Self { runtime, started: Instant::now(), account: None, model: None, status: 499, code: Some("client_disconnected".into()), tracked: true } }
    fn error(&mut self, error: &ApiError) { self.status = error.status; self.code = Some(error.code.into()); }
    fn success(&mut self) { self.status = 200; self.code = None; }
}
impl Drop for Trace {
    fn drop(&mut self) {
        if !self.tracked { return; }
        let mut data = self.runtime.data(); data.active = data.active.saturating_sub(1);
        if data.logs.len() == LOG_LIMIT { data.logs.pop_front(); }
        data.logs.push_back(WorkbuddyApiRequestLog { at: chrono::Utc::now().timestamp_millis(), account_id: self.account.clone(), model: self.model.clone(), status: self.status, duration_ms: self.started.elapsed().as_millis().min(u64::MAX as u128) as u64, error_code: self.code.clone() });
    }
}
struct ChatStream {
    upstream: BoxStream<'static, Result<Bytes, reqwest::Error>>, decoder: Decoder, aggregate: Aggregate,
    lease: Lease, _permit: OwnedSemaphorePermit, trace: Trace, deadline: tokio::time::Instant,
    cancel: watch::Receiver<bool>, ended: bool, include_usage: bool, retry: Option<String>,
}
impl ChatStream {
    async fn next(&mut self) -> Result<Option<Value>, ApiError> {
        loop {
            if self.aggregate.is_done() { self.ended = true; return Ok(None); }
            if let Some((event, data)) = self.decoder.next()? {
                if let Some(chunk) = self.aggregate.accept(&event, &data)? { return Ok(Some(chunk)); }
                continue;
            }
            let next = tokio::select! {
                _ = self.cancel.changed() => return Err(ApiError::new(503, "api_shutdown")),
                _ = tokio::time::sleep_until(self.deadline) => return Err(ApiError::new(504, "upstream_total_timeout")),
                chunk = tokio::time::timeout(IDLE_TIMEOUT, self.upstream.next()) => chunk.map_err(|_| ApiError::new(504, "upstream_idle_timeout"))?,
            };
            match next {
                Some(Ok(bytes)) => self.decoder.push(&bytes)?,
                Some(Err(_)) => return Err(ApiError::new(502, "upstream_transport_error")),
                None => {
                    if self.decoder.has_partial() { return Err(ApiError::new(502, "truncated_upstream_frame")); }
                    self.aggregate.validate_complete()?; self.ended = true; return Ok(None);
                }
            }
        }
    }
    async fn failure(&mut self, mut error: ApiError) -> ApiError {
        if error.status == 401 { let _ = self.trace.runtime.backend.rejected(self.lease.account.clone()).await; }
        if error.status == 429 { error.retry_after = self.retry.clone(); }
        self.trace.error(&error); self.ended = true; error
    }
}
async fn chat(State(runtime): State<Arc<Runtime>>, request: Request) -> Response {
    let mut trace = Trace::new(runtime.clone());
    let outcome = prepare_chat(runtime, request, &mut trace).await;
    match outcome {
        Err(error) => { trace.error(&error); error_response(error) }
        Ok((mut stream, streaming)) => {
            // Transfer trace to response lifetime (the placeholder never logs).
            stream.trace = trace;
            let first = match stream.next().await {
                Ok(Some(first)) => first,
                Ok(None) => { let e = ApiError::new(502, "empty_upstream_stream"); stream.trace.error(&e); return error_response(e); }
                Err(error) => return error_response(stream.failure(error).await),
            };
            if !streaming {
                loop { match stream.next().await { Ok(Some(_)) => (), Ok(None) => break, Err(error) => return error_response(stream.failure(error).await) } }
                match stream.aggregate.response() { Ok(body) => { stream.trace.success(); axum::Json(body).into_response() }, Err(error) => { stream.trace.error(&error); error_response(error) } }
            } else {
                let body = futures::stream::unfold((Some(first), Some(stream)), |(first, mut state)| async move {
                    let mut stream = state.take()?;
                    if let Some(chunk) = first { let bytes = sse_chunk(chunk, stream.include_usage); return Some((Ok::<Bytes, std::io::Error>(bytes), (None, Some(stream)))); }
                    if stream.ended { return None; }
                    match stream.next().await {
                        Ok(Some(chunk)) => { let bytes = sse_chunk(chunk, stream.include_usage); Some((Ok(bytes), (None, Some(stream)))) }
                        Ok(None) => { stream.trace.success(); Some((Ok(Bytes::from_static(b"data: [DONE]\n\n")), (None, Some(stream)))) }
                        Err(error) => { let error = stream.failure(error).await; Some((Ok(Bytes::from(format!("event: error\ndata: {}\n\n", error.body()))), (None, Some(stream)))) }
                    }
                });
                let mut response = Body::from_stream(body).into_response();
                response.headers_mut().insert("content-type", axum::http::HeaderValue::from_static("text/event-stream"));
                response.headers_mut().insert("cache-control", axum::http::HeaderValue::from_static("no-cache"));
                response
            }
        }
    }
}
fn sse_chunk(mut chunk: Value, include_usage: bool) -> Bytes {
    if !include_usage { chunk.as_object_mut().unwrap().remove("usage"); }
    Bytes::from(format!("data: {chunk}\n\n"))
}
async fn prepare_chat(runtime: Arc<Runtime>, request: Request, trace: &mut Trace) -> Result<(ChatStream, bool), ApiError> {
    runtime.authorize(request.headers())?;
    if !request.headers().get("content-type").and_then(|s| s.to_str().ok()).is_some_and(|s| s.split(';').next().unwrap_or("").trim() == "application/json") { return Err(ApiError::new(400, "json_content_type_required")); }
    let permit = runtime.semaphore.clone().try_acquire_owned().map_err(|_| ApiError::new(429, "api_busy"))?;
    let raw = tokio::time::timeout(Duration::from_secs(10), axum::body::to_bytes(request.into_body(), MAX_BODY)).await.map_err(|_| ApiError::new(408, "request_body_timeout"))?.map_err(|_| ApiError::new(413, "invalid_or_oversized_body"))?;
    let parsed = parse_request(&raw)?; trace.model = Some(parsed.model.clone());
    let models = runtime.data().models.clone();
    if models.is_empty() { return Err(ApiError::new(503, "model_catalog_not_loaded")); }
    if !models.contains(&parsed.model) { return Err(ApiError::new(400, "unknown_model")); }
    let lease = tokio::time::timeout(Duration::from_secs(15), runtime.select(&parsed.model)).await.map_err(|_| ApiError::new(504, "account_lease_timeout"))??;
    trace.account = Some(lease.account.id.clone());
    let request = account_headers(runtime.client.post(runtime.backend.chat_url()), &lease.account)?.header("accept", "text/event-stream").json(&parsed.body);
    let response = request.send().await.map_err(|_| ApiError::new(502, "upstream_transport_error"))?;
    if let Some(error) = status_error(&response) { if error.status == 401 { let _ = runtime.backend.rejected(lease.account.clone()).await; } return Err(error); }
    if !response.headers().get("content-type").and_then(|s| s.to_str().ok()).is_some_and(|s| s.split(';').next().unwrap_or("").trim() == "text/event-stream") { return Err(ApiError::new(502, "upstream_sse_required")); }
    let retry = retry_after(response.headers());
    let cancel = runtime.cancel.lock().unwrap_or_else(|e| e.into_inner()).subscribe();
    // A placeholder trace is immediately replaced by the caller, without metadata.
    let placeholder = Trace { runtime: runtime.clone(), started: Instant::now(), account: None, model: None, status: 499, code: None, tracked: false };
    Ok((ChatStream { upstream: response.bytes_stream().boxed(), decoder: Decoder::default(), aggregate: Aggregate::new(&parsed.model), lease, _permit: permit, trace: placeholder, deadline: tokio::time::Instant::now() + TOTAL_TIMEOUT, cancel, ended: false, include_usage: parsed.include_usage, retry }, parsed.stream))
}
