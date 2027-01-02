use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

use crate::models::workbuddy::{WorkbuddyOAuthCompletePayload, WorkbuddyOAuthStartResponse};
use crate::modules::logger;

pub(super) const WORKBUDDY_API_ENDPOINT: &str = "https://copilot.tencent.com";
const WORKBUDDY_API_PREFIX: &str = "/v2/plugin";
const WORKBUDDY_PLATFORM: &str = "workbuddy";
// WorkBuddy 与 CodeBuddy 共用同一网关校验，缺少 User-Agent 会返回 403 / code=10085。
const WORKBUDDY_HTTP_USER_AGENT: &str =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const OAUTH_TIMEOUT_SECONDS: u64 = 600;
const OAUTH_POLL_INTERVAL_MS: u64 = 1500;
/// 企业版套餐代码（本地标识，用于前端识别企业用量资源）
const ENTERPRISE_PACKAGE_CODE: &str = "TCACA_code_enterprise";

#[derive(Clone)]
struct PendingOAuthState {
    login_id: String,
    expires_at: i64,
    state: String,
    cancelled: bool,
}

lazy_static::lazy_static! {
    static ref PENDING_OAUTH_STATE: Arc<Mutex<Option<PendingOAuthState>>> = Arc::new(Mutex::new(None));
}

fn now_timestamp() -> i64 {
    chrono::Utc::now().timestamp()
}

fn generate_login_id() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let bytes: Vec<u8> = (0..16).map(|_| rng.gen::<u8>()).collect();
    format!(
        "wb_{}",
        bytes
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>()
    )
}

const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
                  (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36";

fn build_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .user_agent(UA)
        .timeout(std::time::Duration::from_secs(30))
        .user_agent(WORKBUDDY_HTTP_USER_AGENT)
        .build()
        .map_err(|e| format!("创建 HTTP 客户端失败:{}", e))
}

fn decorate_workbuddy_auth_url(
    raw_url: &str,
    version: Option<&str>,
    login_session_id: &str,
) -> String {
    let Ok(mut url) = url::Url::parse(raw_url) else {
        return raw_url.to_string();
    };
    {
        let mut query = url.query_pairs_mut();
        if let Some(version) = version.map(str::trim).filter(|value| !value.is_empty()) {
            query.append_pair("version", version);
        }
        query.append_pair("loginSessionId", login_session_id);
    }
    url.to_string()
}

/// WorkBuddy 桌面端的登录页在官网域名下，完成的是 workbuddy 身份域的会话
/// （token `iss` 与 `auth.domain` 为 `www.workbuddy.cn`）。网关对 `/auth/state`
/// 默认返回的 `copilot.tencent.com/login` 走的是 CodeBuddy 身份域，这类 token
/// 注入桌面端后业务接口会返回 401 并触发登出，因此与官方客户端保持一致。
fn to_workbuddy_login_url(raw_url: &str) -> String {
    let Ok(mut url) = url::Url::parse(raw_url) else {
        return raw_url.to_string();
    };
    let _ = url.set_scheme("https");
    let _ = url.set_host(Some("www.workbuddy.cn"));
    let _ = url.set_port(None);
    url.to_string()
}

/// 提前多久轮换 access token。官方签发的 access token 有效期约 28 天，而每次
/// 刷新都会轮换 refresh token 并吊销旧值，所以不能跟着配额刷新的节奏轮换。
const ACCESS_TOKEN_REFRESH_LEAD_SECONDS: i64 = 24 * 60 * 60;

/// 读取 JWT 载荷中的数值声明（不校验签名，只用于判断到期时间）。
pub(crate) fn jwt_claim(token: &str, claim: &str) -> Option<i64> {
    let payload_base64 = token.split('.').nth(1)?;
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_base64)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(payload_base64))
        .ok()?;
    let payload: Value = serde_json::from_slice(&payload_bytes).ok()?;
    payload.get(claim).and_then(Value::as_i64)
}

/// access token 是否需要轮换：先看 JWT 自身的过期声明，再看服务端返回的到期
/// 时间（秒或毫秒）；无法判断时按需要轮换处理。
pub(crate) fn access_token_needs_refresh(
    access_token: &str,
    expires_at: Option<i64>,
    now: i64,
) -> bool {
    if let Some(exp) = jwt_claim(access_token, "exp") {
        return exp <= now + ACCESS_TOKEN_REFRESH_LEAD_SECONDS;
    }
    expires_at
        .map(|value| {
            let seconds = if value > 100_000_000_000 {
                value / 1000
            } else {
                value
            };
            seconds <= now + ACCESS_TOKEN_REFRESH_LEAD_SECONDS
        })
        .unwrap_or(true)
}

/// 服务端已拒绝该 refresh token：被轮换后旧值复用、会话被登出或重新登录。
pub(crate) fn is_token_rejected_error(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    message.contains("invalid_grant")
        || message.contains("revoked")
        || message.contains("http=401")
        || message.contains("http 401")
        || message.contains("unauthor")
}

/// 请求被鉴权拒绝（仅用于决定是否轮换后重试，网络错误不算）。
fn is_auth_rejected_error(message: &str) -> bool {
    is_token_rejected_error(message) || message.contains(" 401")
}

fn normalize_non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .map(|v| v.to_string())
}

fn user_resource_items(body: &Value) -> Option<&Vec<Value>> {
    [
        "/data/resources",
        "/data/data/resources",
        "/data/Response/Data/Accounts",
        "/data/data/Response/Data/Accounts",
        "/Response/Data/Accounts",
    ]
    .into_iter()
    .find_map(|path| body.pointer(path).and_then(Value::as_array))
}

#[cfg(test)]
fn user_resource_has_payload(body: &Value) -> bool {
    user_resource_items(body).is_some_and(|items| !items.is_empty())
}

fn user_resource_has_shape(body: &Value) -> bool {
    user_resource_items(body).is_some()
}

fn enterprise_usage_data(body: &Value) -> Option<&Value> {
    body.pointer("/data/data")
        .or_else(|| body.get("data"))
        .or(Some(body))
}

fn token_expiry_at(data: &Value) -> Option<i64> {
    let parse = |value: Option<&Value>| {
        value.and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str()?.trim().parse::<i64>().ok())
        })
    };
    parse(data.get("expiresAt").or_else(|| data.get("expires_at")))
        .map(|value| {
            if value > 0 && value < 100_000_000_000 {
                value.saturating_mul(1000)
            } else {
                value
            }
        })
        .or_else(|| {
            parse(data.get("expiresIn").or_else(|| data.get("expires_in")))
                .map(|seconds| chrono::Utc::now().timestamp_millis() + seconds.saturating_mul(1000))
        })
}
fn json_f64(value: Option<&Value>) -> Option<f64> {
    value.and_then(|v| {
        v.as_f64()
            .or_else(|| v.as_str()?.trim().parse::<f64>().ok())
    })
}
fn json_scalar_string(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn clear_pending_login(login_id: &str) -> Result<(), String> {
    let mut pending = PENDING_OAUTH_STATE
        .lock()
        .map_err(|_| "获取锁失败".to_string())?;
    if pending
        .as_ref()
        .map(|s| s.login_id == login_id)
        .unwrap_or(false)
    {
        *pending = None;
    }
    Ok(())
}

pub fn clear_pending_oauth_login(login_id: &str) -> Result<(), String> {
    clear_pending_login(login_id)
}

async fn start_login_with_platform(platform: &str) -> Result<WorkbuddyOAuthStartResponse, String> {
    let client = build_client()?;
    let url = format!(
        "{}{}/auth/state?platform={}",
        WORKBUDDY_API_ENDPOINT, WORKBUDDY_API_PREFIX, platform
    );

    logger::log_info(&format!("[WorkBuddy OAuth] 请求 auth/state: {}", url));

    let resp = client
        .post(&url)
        .header("X-No-Authorization", "true")
        .header("X-No-User-Id", "true")
        .header("X-No-Enterprise-Id", "true")
        .header("X-No-Department-Info", "true")
        .json(&json!({}))
        .send()
        .await
        .map_err(|e| format!("请求 auth/state 失败:{}", e))?;

    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("解析 auth/state 响应失败:{}", e))?;

    let data = body.get("data").ok_or_else(|| {
        let mut keys = body
            .as_object()
            .map(|obj| obj.keys().cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        keys.sort();
        format!("auth/state 响应缺少 data 字段: body_keys={:?}", keys)
    })?;

    let state = data
        .get("state")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "auth/state 响应缺少 state".to_string())?
        .to_string();

    let auth_url = data
        .get("authUrl")
        .or_else(|| data.get("auth_url"))
        .or_else(|| data.get("url"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let login_id = generate_login_id();
    let login_session_id = uuid::Uuid::new_v4().to_string();
    let configured_path = crate::modules::config::get_user_config().workbuddy_app_path;
    let version = tokio::task::spawn_blocking(move || {
        crate::modules::client_version::detect_client_version("WorkBuddy", Some(&configured_path))
    })
    .await
    .ok()
    .flatten();

    let base_verification_uri = if auth_url.is_empty() {
        format!("{}/login?state={}", WORKBUDDY_API_ENDPOINT, state)
    } else {
        auth_url.clone()
    };
    // 与官方桌面端一致：登录页在官网域名下，签发的是 workbuddy 身份域的会话。
    let base_verification_uri = if platform == WORKBUDDY_PLATFORM {
        to_workbuddy_login_url(&base_verification_uri)
    } else {
        base_verification_uri
    };
    let verification_uri = decorate_workbuddy_auth_url(
        &base_verification_uri,
        version.as_deref(),
        &login_session_id,
    );

    {
        let mut pending = PENDING_OAUTH_STATE
            .lock()
            .map_err(|_| "获取锁失败".to_string())?;
        *pending = Some(PendingOAuthState {
            login_id: login_id.clone(),
            expires_at: now_timestamp() + OAUTH_TIMEOUT_SECONDS as i64,
            state: state.clone(),
            cancelled: false,
        });
    }

    logger::log_info(&format!(
        "[WorkBuddy OAuth] 登录已启动: login_id={}, state={}",
        login_id, state
    ));

    Ok(WorkbuddyOAuthStartResponse {
        login_id,
        verification_uri: verification_uri.clone(),
        verification_uri_complete: Some(verification_uri),
        expires_in: OAUTH_TIMEOUT_SECONDS,
        interval_seconds: OAUTH_POLL_INTERVAL_MS / 1000 + 1,
    })
}

pub async fn start_login() -> Result<WorkbuddyOAuthStartResponse, String> {
    start_login_with_platform(WORKBUDDY_PLATFORM).await
}

pub async fn complete_login(login_id: &str) -> Result<WorkbuddyOAuthCompletePayload, String> {
    let client = build_client()?;
    let start = now_timestamp();

    loop {
        let state_info = {
            let pending = PENDING_OAUTH_STATE
                .lock()
                .map_err(|_| "获取锁失败".to_string())?;
            match pending.as_ref() {
                None => return Err("没有待处理的登录请求".to_string()),
                Some(s) => {
                    if s.login_id != login_id {
                        return Err("login_id 不匹配".to_string());
                    }
                    if s.cancelled {
                        return Err("登录已取消".to_string());
                    }
                    if now_timestamp() > s.expires_at {
                        return Err("登录超时".to_string());
                    }
                    s.clone()
                }
            }
        };

        let url = format!(
            "{}{}/auth/token?state={}",
            WORKBUDDY_API_ENDPOINT, WORKBUDDY_API_PREFIX, state_info.state
        );

        match client
            .get(&url)
            .header("X-No-Authorization", "true")
            .header("X-No-User-Id", "true")
            .header("X-No-Enterprise-Id", "true")
            .header("X-No-Department-Info", "true")
            .send()
            .await
        {
            Ok(resp) => {
                if let Ok(body) = resp.json::<Value>().await {
                    let code = body.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);

                    if code == 0 || code == 200 {
                        if let Some(data) = body.get("data") {
                            let access_token = data
                                .get("accessToken")
                                .or_else(|| data.get("access_token"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();

                            if !access_token.is_empty() {
                                logger::log_info("[WorkBuddy OAuth] 获取 token 成功");

                                let refresh_token = data
                                    .get("refreshToken")
                                    .or_else(|| data.get("refresh_token"))
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string());

                                let expires_at = token_expiry_at(data);

                                let domain = data
                                    .get("domain")
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string());

                                let token_type = data
                                    .get("tokenType")
                                    .or_else(|| data.get("token_type"))
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string());

                                let auth_raw = Some(data.clone());

                                let account_info = fetch_account_info(
                                    &client,
                                    &access_token,
                                    &state_info.state,
                                    domain.as_deref(),
                                )
                                .await;

                                let (
                                    uid,
                                    nickname,
                                    email,
                                    enterprise_id,
                                    enterprise_name,
                                    profile_raw,
                                ) = match account_info {
                                    Ok(info) => info,
                                    Err(e) => {
                                        logger::log_warn(&format!(
                                            "[WorkBuddy OAuth] 获取账号信息失败:{}",
                                            e
                                        ));
                                        (None, None, String::new(), None, None, None)
                                    }
                                };

                                return Ok(WorkbuddyOAuthCompletePayload {
                                    email,
                                    uid,
                                    nickname,
                                    enterprise_id,
                                    enterprise_name,
                                    access_token,
                                    refresh_token,
                                    token_type,
                                    expires_at,
                                    domain,
                                    plan_type: None,
                                    dosage_notify_code: None,
                                    dosage_notify_zh: None,
                                    dosage_notify_en: None,
                                    payment_type: None,
                                    quota_raw: None,
                                    auth_raw,
                                    profile_raw,
                                    usage_raw: None,
                                    status: Some("normal".to_string()),
                                    status_reason: None,
                                });
                            }
                        }
                    }
                }
            }
            Err(e) => {
                logger::log_warn(&format!("[WorkBuddy OAuth] 轮询 token 请求失败:{}", e));
            }
        }

        if now_timestamp() - start > OAUTH_TIMEOUT_SECONDS as i64 {
            let mut pending = PENDING_OAUTH_STATE
                .lock()
                .map_err(|_| "获取锁失败".to_string())?;
            *pending = None;
            return Err("登录超时".to_string());
        }

        tokio::time::sleep(std::time::Duration::from_millis(OAUTH_POLL_INTERVAL_MS)).await;
    }
}

pub fn cancel_login(login_id: Option<&str>) -> Result<(), String> {
    let mut pending = PENDING_OAUTH_STATE
        .lock()
        .map_err(|_| "获取锁失败".to_string())?;
    if let Some(state) = pending.as_mut() {
        if login_id.is_none() || login_id == Some(state.login_id.as_str()) {
            state.cancelled = true;
            *pending = None;
        }
    }
    Ok(())
}

async fn fetch_account_info(
    client: &reqwest::Client,
    access_token: &str,
    state: &str,
    domain: Option<&str>,
) -> Result<
    (
        Option<String>,
        Option<String>,
        String,
        Option<String>,
        Option<String>,
        Option<Value>,
    ),
    String,
> {
    let url = format!(
        "{}{}/login/account?state={}",
        WORKBUDDY_API_ENDPOINT, WORKBUDDY_API_PREFIX, state
    );

    let mut req = client
        .get(&url)
        .header("Authorization", format!("Bearer {}", access_token))
        .header("X-No-User-Id", "true")
        .header("X-No-Enterprise-Id", "true")
        .header("X-No-Department-Info", "true");

    if let Some(d) = domain {
        req = req.header("X-Domain", d);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("请求 login/account 失败:{}", e))?;

    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("解析 login/account 响应失败:{}", e))?;

    let data = body.get("data").cloned().unwrap_or(json!({}));

    let uid = data
        .get("uid")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let nickname = data
        .get("nickname")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let email = data
        .get("email")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let enterprise_id = data
        .get("enterpriseId")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let enterprise_name = data
        .get("enterpriseName")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let email_final = if email.is_empty() {
        nickname.clone().or_else(|| uid.clone()).unwrap_or_default()
    } else {
        email
    };

    Ok((
        uid,
        nickname,
        email_final,
        enterprise_id,
        enterprise_name,
        Some(data),
    ))
}

pub async fn refresh_token(
    access_token: &str,
    refresh_token: &str,
    domain: Option<&str>,
) -> Result<Value, String> {
    let client = build_client()?;
    let url = format!(
        "{}{}/auth/token/refresh",
        WORKBUDDY_API_ENDPOINT, WORKBUDDY_API_PREFIX
    );

    let mut req = client
        .post(&url)
        .header("Authorization", format!("Bearer {}", access_token))
        .header("X-Refresh-Token", refresh_token)
        .header("X-Auth-Refresh-Source", "plugin")
        .json(&json!({}));

    if let Some(d) = domain {
        req = req.header("X-Domain", d);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("刷新 token 失败:{}", e))?;

    // 非 JSON 的错误响应也要带上状态码，调用方据此识别 401。
    let status = resp.status();
    let body: Value = resp.json().await.map_err(|e| {
        if status.is_success() {
            format!("解析刷新响应失败:{}", e)
        } else {
            format!(
                "刷新 token 失败 (http={}): 解析刷新响应失败:{}",
                status, e
            )
        }
    })?;

    parse_refresh_response(status, body)
}

fn parse_refresh_response(status: reqwest::StatusCode, body: Value) -> Result<Value, String> {
    let code = body.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
    if !status.is_success() || (code != 0 && code != 200) {
        let msg = body
            .get("message")
            .or_else(|| body.get("msg"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown error");
        return Err(format!(
            "刷新 token 失败 (http={}, code={}): {}",
            status.as_u16(), code, msg
        ));
    }

    body.get("data")
        .cloned()
        .ok_or_else(|| "刷新响应缺少 data 字段".to_string())
}

/// 切换前用 refresh token 轮换出的新会话。
pub(crate) struct WorkbuddyRotatedAuth {
    pub(crate) token_data: Value,
    pub(crate) access_token: String,
    pub(crate) refresh_token: Option<String>,
    pub(crate) token_type: Option<String>,
    pub(crate) expires_at: Option<i64>,
    pub(crate) domain: Option<String>,
}

fn rotated_auth_string_field(data: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        data.get(*key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    })
}

fn parse_rotated_auth(token_data: Value) -> Result<WorkbuddyRotatedAuth, String> {
    let access_token = rotated_auth_string_field(&token_data, &["accessToken", "access_token"])
        .ok_or_else(|| "刷新 token 响应缺少 accessToken".to_string())?;
    let refresh_token = rotated_auth_string_field(&token_data, &["refreshToken", "refresh_token"]);
    let token_type = rotated_auth_string_field(&token_data, &["tokenType", "token_type"]);
    let domain = rotated_auth_string_field(&token_data, &["domain"]);
    let expires_at = token_expiry_at(&token_data);
    Ok(WorkbuddyRotatedAuth {
        token_data,
        access_token,
        refresh_token,
        token_type,
        expires_at,
        domain,
    })
}

/// 切换账号前真正轮换一次会话。
///
/// WorkBuddy 的 refresh token 是一次性的：旧值被轮换或吊销后，access token 在自身
/// 过期前仍可能通过资料接口探测，但官方客户端一旦刷新就会 401 并被登出。因此切换前
/// 必须用 refresh token 真正换一次新令牌，而不能只探测 access token；服务端判定已
/// 吊销时返回可被 `is_token_rejected_error` 识别的错误，由调用方拒绝切换。
pub(crate) async fn rotate_session_for_switch(
    account: &crate::models::workbuddy::WorkbuddyAccount,
) -> Result<WorkbuddyRotatedAuth, String> {
    let refresh_token_value = account
        .refresh_token
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "账号缺少 refresh token，无法确认会话可续期".to_string())?;
    let token_data = refresh_token(
        &account.access_token,
        refresh_token_value,
        account.domain.as_deref(),
    )
    .await?;
    parse_rotated_auth(token_data)
}

pub async fn fetch_dosage_notify(
    access_token: &str,
    uid: Option<&str>,
    enterprise_id: Option<&str>,
    domain: Option<&str>,
) -> Result<Value, String> {
    let client = build_client()?;
    let url = format!(
        "{}/v2/billing/meter/get-dosage-notify",
        WORKBUDDY_API_ENDPOINT
    );

    let mut req = client
        .post(&url)
        .header("Authorization", format!("Bearer {}", access_token))
        .header("Content-Type", "application/json");

    if let Some(u) = uid {
        req = req.header("X-User-Id", u);
    }
    if let Some(eid) = enterprise_id {
        req = req.header("X-Enterprise-Id", eid);
        req = req.header("X-Tenant-Id", eid);
    }
    if let Some(d) = domain {
        req = req.header("X-Domain", d);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("请求 dosage notify 失败:{}", e))?;

    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("解析 dosage 响应失败:{}", e))?;

    Ok(body)
}

pub async fn fetch_payment_type(
    access_token: &str,
    uid: Option<&str>,
    enterprise_id: Option<&str>,
    domain: Option<&str>,
) -> Result<Value, String> {
    let client = build_client()?;
    let url = format!(
        "{}/v2/billing/meter/get-payment-type",
        WORKBUDDY_API_ENDPOINT
    );

    let mut req = client
        .post(&url)
        .header("Authorization", format!("Bearer {}", access_token))
        .header("Content-Type", "application/json");

    if let Some(u) = uid {
        req = req.header("X-User-Id", u);
    }
    if let Some(eid) = enterprise_id {
        req = req.header("X-Enterprise-Id", eid);
        req = req.header("X-Tenant-Id", eid);
    }
    if let Some(d) = domain {
        req = req.header("X-Domain", d);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("请求 payment type 失败:{}", e))?;

    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("解析 payment type 响应失败:{}", e))?;

    Ok(body)
}

pub async fn fetch_user_resource_with_access_token(
    access_token: &str,
    uid: Option<&str>,
    enterprise_id: Option<&str>,
    domain: Option<&str>,
    product_code: &str,
    status: &[i32],
    _package_end_time_range_begin: &str,
    _package_end_time_range_end: &str,
    _page_number: i32,
    _page_size: i32,
) -> Result<Value, String> {
    let _ = (product_code, status);
    post_user_resource(access_token, uid, enterprise_id, domain).await
}

pub(super) fn billing_headers(
    access_token: &str,
    uid: Option<&str>,
    enterprise_id: Option<&str>,
    domain: Option<&str>,
    language: &'static str,
) -> Result<reqwest::header::HeaderMap, String> {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "Authorization",
        format!("Bearer {}", access_token)
            .parse()
            .map_err(|e| format!("Invalid authorization header: {}", e))?,
    );
    headers.insert(
        "Accept",
        reqwest::header::HeaderValue::from_static("application/json"),
    );
    headers.insert(
        "Accept-Language",
        reqwest::header::HeaderValue::from_static(language),
    );
    headers.insert(
        "X-User-Id",
        uid.unwrap_or_default()
            .parse()
            .map_err(|e| format!("Invalid user header: {}", e))?,
    );
    if let Some(id) = enterprise_id {
        headers.insert(
            "X-Enterprise-Id",
            id.parse()
                .map_err(|e| format!("Invalid enterprise header: {}", e))?,
        );
        headers.insert(
            "X-Tenant-Id",
            id.parse()
                .map_err(|e| format!("Invalid tenant header: {}", e))?,
        );
    }
    if let Some(domain) = domain.filter(|value| !value.is_empty()) {
        headers.insert(
            "X-Domain",
            domain
                .parse()
                .map_err(|e| format!("Invalid domain header: {}", e))?,
        );
    }
    Ok(headers)
}

async fn post_user_resource(
    access_token: &str,
    uid: Option<&str>,
    enterprise_id: Option<&str>,
    domain: Option<&str>,
) -> Result<Value, String> {
    let client = build_client()?;
    let headers = billing_headers(access_token, uid, enterprise_id, domain, "zh")?;
    crate::modules::buddy_resource_api::fetch(&client, WORKBUDDY_API_ENDPOINT, headers).await
}

pub async fn fetch_credit_packages(
    account: &crate::models::workbuddy::WorkbuddyAccount,
    package_codes: &[String],
    expired: bool,
    page: u32,
    locale: &str,
) -> Result<Value, String> {
    let language = if locale.to_ascii_lowercase().starts_with("zh") {
        "zh"
    } else {
        "en"
    };
    let headers = billing_headers(
        &account.access_token,
        account.uid.as_deref(),
        account.enterprise_id.as_deref(),
        account.domain.as_deref(),
        language,
    )?;
    crate::modules::buddy_resource_api::fetch_credit_packages(
        &build_client()?,
        WORKBUDDY_API_ENDPOINT,
        headers,
        package_codes,
        expired,
        page,
    )
    .await
}

pub async fn fetch_recent_credit_usage(
    account: &crate::models::workbuddy::WorkbuddyAccount,
) -> Result<Vec<Value>, String> {
    let mut headers = billing_headers(
        &account.access_token,
        account.uid.as_deref(),
        account.enterprise_id.as_deref(),
        account.domain.as_deref(),
        "zh",
    )?;
    headers.insert(
        "X-Client-Platform",
        reqwest::header::HeaderValue::from_static("workbuddy"),
    );
    crate::modules::buddy_resource_api::fetch_recent_credit_usage(
        &build_client()?,
        WORKBUDDY_API_ENDPOINT,
        headers,
    )
    .await
}

/// 企业版用户用量（网页端 /profile/usage 实际使用的接口）
pub async fn fetch_enterprise_user_usage(
    access_token: &str,
    uid: Option<&str>,
    enterprise_id: &str,
    domain: Option<&str>,
) -> Result<Value, String> {
    let client = build_client()?;
    let url = format!(
        "{}/v2/billing/meter/get-enterprise-user-usage",
        WORKBUDDY_API_ENDPOINT
    );

    let mut req = client
        .post(&url)
        .header("Accept", "application/json, text/plain, */*")
        .header("Accept-Language", "zh-CN,zh;q=0.9")
        .header("Authorization", format!("Bearer {}", access_token))
        .header("Content-Type", "application/json")
        .header("X-Enterprise-Id", enterprise_id)
        .header("X-Tenant-Id", enterprise_id);
    if let Some(uid) = uid {
        req = req.header("X-User-Id", uid);
    }
    if let Some(domain) = domain {
        req = req.header("X-Domain", domain);
    }

    let resp = req
        .json(&json!({}))
        .send()
        .await
        .map_err(|e| format!("请求 enterprise user usage 失败:{}", e))?;

    let status_code = resp.status();
    let body: Value = resp.json().await.map_err(|e| {
        format!(
            "解析 enterprise user usage 响应失败:{} (http={})",
            e,
            status_code.as_u16()
        )
    })?;

    if !status_code.is_success() {
        let message = body
            .get("message")
            .or_else(|| body.get("msg"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown error");
        return Err(format!(
            "请求 enterprise user usage 失败 (http={}):{}",
            status_code.as_u16(),
            message
        ));
    }

    if let Some(code) = body.get("code").and_then(|v| v.as_i64()) {
        if code != 0 && code != 200 {
            let message = body
                .get("message")
                .or_else(|| body.get("msg"))
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error");
            return Err(format!(
                "请求 enterprise user usage 失败 (code={}):{}",
                code, message
            ));
        }
    }

    if enterprise_usage_data(&body)
        .and_then(|data| data.get("limit_num").or_else(|| data.get("limitNum")))
        .and_then(|value| json_f64(Some(value)))
        .is_none()
    {
        return Err("enterprise user usage 响应缺少 limit_num/limitNum".to_string());
    }

    Ok(body)
}

/// 将企业用量响应包装成前端可识别的 get-user-resource 结构
pub fn wrap_enterprise_usage_as_resource(usage_body: &Value) -> Result<Value, String> {
    let data = enterprise_usage_data(usage_body)
        .ok_or_else(|| "enterprise user usage 响应缺少 data".to_string())?;
    let limit_num = data
        .get("limit_num")
        .or_else(|| data.get("limitNum"))
        .and_then(|value| json_f64(Some(value)))
        .ok_or_else(|| "enterprise user usage 响应缺少 limit_num/limitNum".to_string())?;
    let used_num = data
        .get("used_num")
        .or_else(|| data.get("usedNum"))
        .or_else(|| data.get("credit"))
        .and_then(|value| json_f64(Some(value)))
        .ok_or_else(|| "enterprise user usage 响应缺少 credit/used_num".to_string())?;
    let unlimited = limit_num == -1.0;
    let remain = if unlimited {
        -1.0
    } else {
        (limit_num - used_num).max(0.0)
    };
    let cycle_start_time = json_scalar_string(
        data.get("cycle_start_time")
            .or_else(|| data.get("cycleStartTime")),
    );
    let cycle_end_time = json_scalar_string(
        data.get("cycle_end_time")
            .or_else(|| data.get("cycleEndTime")),
    );
    let cycle_reset_time = json_scalar_string(
        data.get("cycle_reset_time")
            .or_else(|| data.get("cycleResetTime")),
    );

    let account = json!({
        "PackageCode": ENTERPRISE_PACKAGE_CODE,
        "PackageName": "企业版",
        "CycleCapacitySizePrecise": limit_num.to_string(),
        "CycleCapacityRemainPrecise": remain.to_string(),
        "CycleCapacityUsedPrecise": used_num.to_string(),
        "CycleCapacitySize": limit_num,
        "CycleCapacityRemain": remain,
        "CycleCapacityUsed": used_num,
        "CapacitySize": limit_num,
        "CapacityRemain": remain,
        "CapacityUsed": used_num,
        "CapacityUnit": "credits",
        "CycleStartTime": cycle_start_time,
        "CycleEndTime": cycle_end_time,
        "CycleResetTime": cycle_reset_time,
        "Unlimited": unlimited,
        "Status": 0
    });

    Ok(json!({
        "code": 0,
        "msg": "OK",
        "data": {
            "Response": {
                "Data": {
                    "Accounts": [account],
                    "TotalCount": 1,
                    "TotalDosage": used_num
                }
            }
        }
    }))
}

async fn fetch_user_resource_with_access_token_default(
    access_token: &str,
    uid: Option<&str>,
    enterprise_id: Option<&str>,
    domain: Option<&str>,
) -> Result<Value, String> {
    let payload = post_user_resource(access_token, uid, enterprise_id, domain).await?;
    if user_resource_has_shape(&payload) {
        Ok(payload)
    } else {
        Err("user resource 响应缺少 resources/Accounts".to_string())
    }
}

async fn fetch_quota_resource_for_account(
    access_token: &str,
    uid: Option<&str>,
    enterprise_id: Option<&str>,
    domain: Option<&str>,
) -> Result<Value, String> {
    if let Some(enterprise_id) = normalize_non_empty(enterprise_id) {
        let body = fetch_enterprise_user_usage(access_token, uid, &enterprise_id, domain).await?;
        wrap_enterprise_usage_as_resource(&body)
    } else {
        fetch_user_resource_with_access_token_default(access_token, uid, None, domain).await
    }
}

/// Refresh only the existing identity: never pick a different last-login user
/// or another enterprise returned by the same token.
fn merge_refreshed_profile(
    account: &crate::models::workbuddy::WorkbuddyAccount,
    body: &Value,
) -> Result<crate::models::workbuddy::WorkbuddyAccount, String> {
    let uid = normalize_non_empty(account.uid.as_deref()).ok_or("无法刷新缺少 UID 的账号资料")?;
    let enterprise_id = normalize_non_empty(account.enterprise_id.as_deref());
    let profile = body
        .pointer("/data/accounts")
        .and_then(Value::as_array)
        .and_then(|accounts| {
            accounts.iter().find(|profile| {
                normalize_non_empty(profile.get("uid").and_then(Value::as_str)).as_deref()
                    == Some(uid.as_str())
                    && normalize_non_empty(profile.get("enterpriseId").and_then(Value::as_str))
                        == enterprise_id
            })
        })
        .ok_or("账号资料响应中未找到匹配的 UID 和企业身份")?;

    let mut updated = account.clone();
    updated.enterprise_id = enterprise_id;
    updated.nickname = normalize_non_empty(profile.get("nickname").and_then(Value::as_str))
        .or_else(|| account.nickname.clone());
    updated.enterprise_name =
        normalize_non_empty(profile.get("enterpriseName").and_then(Value::as_str))
            .or_else(|| account.enterprise_name.clone());
    // The email field also stores a display-name fallback for accounts without
    // an email. Replace stale/imported placeholders, but keep a real email when
    // the profile endpoint does not return one.
    updated.email = normalize_non_empty(profile.get("email").and_then(Value::as_str))
        .or_else(|| {
            if account.email.contains('@') {
                Some(account.email.clone())
            } else {
                updated.nickname.clone()
            }
        })
        .unwrap_or_else(|| account.email.clone());
    updated.profile_raw = Some(profile.clone());
    Ok(updated)
}

async fn fetch_refreshed_profile(
    account: &crate::models::workbuddy::WorkbuddyAccount,
    access_token: &str,
    domain: Option<&str>,
) -> Result<crate::models::workbuddy::WorkbuddyAccount, String> {
    let client = build_client()?;
    let mut request = client
        .get(format!(
            "{}{}/accounts",
            WORKBUDDY_API_ENDPOINT, WORKBUDDY_API_PREFIX
        ))
        .bearer_auth(access_token);
    if let Some(domain) = normalize_non_empty(domain) {
        request = request.header("X-Domain", domain);
    }
    let response = request
        .send()
        .await
        .map_err(|_| "请求账号资料失败".to_string())?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("请求账号资料失败 (http={})", status.as_u16()));
    }
    let body: Value = response
        .json()
        .await
        .map_err(|_| "解析账号资料失败".to_string())?;
    if let Some(code) = body.get("code").and_then(Value::as_i64) {
        if code != 0 && code != 200 {
            return Err(format!("请求账号资料失败 (code={})", code));
        }
    }
    merge_refreshed_profile(account, &body)
}

fn combined_refresh_error(token_error: Option<String>, quota_error: Option<String>) -> Option<String> {
    match (token_error, quota_error) {
        (Some(token), Some(quota)) => Some(format!("{}; {}", token, quota)),
        (Some(token), None) => Some(token),
        (None, quota) => quota,
    }
}

async fn refresh_payload_for_account_inner(
    account: &crate::models::workbuddy::WorkbuddyAccount,
    require_user_resource: bool,
    refresh_access_token: bool,
) -> Result<(WorkbuddyOAuthCompletePayload, Option<String>), String> {
    let mut checkpoint = account.clone();
    let mut new_access_token = account.access_token.clone();
    let mut new_refresh_token = account.refresh_token.clone();
    let mut new_expires_at = account.expires_at;
    let mut new_domain = account.domain.clone();
    let mut token_refresh_error: Option<String> = None;

    // 每次刷新都会轮换 refresh token 并吊销旧值，而官方客户端也在用同一会话轮换，
    // 所以只在上层判定需要时才调用刷新接口。
    if refresh_access_token {
        if let Some(refresh_tk) = account.refresh_token.as_deref() {
            match refresh_token(
                &account.access_token,
                refresh_tk,
                account.domain.as_deref(),
            )
            .await
            {
                Ok(token_data) => {
                    let rotated = parse_rotated_auth(token_data)?;
                    // Commit one-use credentials before ANY profile/quota await.
                    // The authority's owned worker survives caller cancellation.
                    checkpoint = crate::modules::workbuddy_account::checkpoint_rotation(account, &rotated)?;
                    new_access_token = checkpoint.access_token.clone();
                    new_refresh_token = checkpoint.refresh_token.clone();
                    new_expires_at = checkpoint.expires_at;
                    new_domain = checkpoint.domain.clone();
                }
                Err(e) => {
                    logger::log_warn(&format!(
                        "[WorkBuddy] Token 刷新失败，将使用现有 token 查询配额:{}",
                        e
                    ));
                    token_refresh_error = Some(e);
                }
            }
        }
    }

    let account = &checkpoint;
    let (resolved_account, _profile_refreshed) =
        match fetch_refreshed_profile(account, &new_access_token, new_domain.as_deref()).await {
            Ok(updated) => (updated, true),
            Err(error) => {
                logger::log_warn(&format!(
                    "[WorkBuddy] 刷新账号资料失败，保留原身份并继续查询配额:{}",
                    error
                ));
                (account.clone(), false)
            }
        };
    let resolved_email = resolved_account.email;
    let resolved_uid = resolved_account.uid;
    let resolved_nickname = resolved_account.nickname;
    let resolved_enterprise_id = normalize_non_empty(resolved_account.enterprise_id.as_deref());
    let resolved_enterprise_name = resolved_account.enterprise_name;
    let resolved_profile_raw = resolved_account.profile_raw;

    let dosage = fetch_dosage_notify(
        &new_access_token,
        resolved_uid.as_deref(),
        resolved_enterprise_id.as_deref(),
        new_domain.as_deref(),
    )
    .await
    .ok();

    let payment = fetch_payment_type(
        &new_access_token,
        resolved_uid.as_deref(),
        resolved_enterprise_id.as_deref(),
        new_domain.as_deref(),
    )
    .await
    .ok();

    let mut quota_refresh_error: Option<String> = None;
    logger::log_info(&format!(
        "[WorkBuddy][IDE Token] 尝试刷新 user_resource: has_uid={}, has_enterprise_id={}, has_domain={}",
        resolved_uid.is_some(),
        resolved_enterprise_id.is_some(),
        new_domain.is_some()
    ));
    let user_resource = match fetch_quota_resource_for_account(
        new_access_token.as_str(),
        resolved_uid.as_deref(),
        resolved_enterprise_id.as_deref(),
        new_domain.as_deref(),
    )
    .await
    {
        Ok(payload) => {
            logger::log_info("[WorkBuddy][IDE Token] 刷新额度成功");
            Some(payload)
        }
        Err(err) => {
            logger::log_warn(&format!(
                "[WorkBuddy][IDE Token] 刷新 user_resource 失败:{}",
                err
            ));
            quota_refresh_error = Some(err.clone());
            if require_user_resource {
                return Err(
                    "使用 IDE token 刷新 user_resource 失败，无法获取资源包配额".to_string()
                );
            }
            None
        }
    };

    let dosage_data = dosage.as_ref().and_then(|v| v.get("data"));
    let dosage_notify_code = dosage_data
        .and_then(|d| d.get("dosageNotifyCode"))
        .map(|v| match v {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => v.to_string(),
        });
    let dosage_notify_zh = dosage_data
        .and_then(|d| d.get("dosageNotifyZh"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let dosage_notify_en = dosage_data
        .and_then(|d| d.get("dosageNotifyEn"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let payment_data = payment.as_ref().and_then(|v| v.get("data"));
    let payment_type = payment_data
        .and_then(|d| {
            d.as_str().map(|s| s.to_string()).or_else(|| {
                d.get("paymentType")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
        })
        .or_else(|| account.payment_type.clone());

    let mut combined_quota = account
        .quota_raw
        .as_ref()
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if let Some(d) = &dosage {
        combined_quota.insert("dosage".to_string(), d.clone());
    }
    if let Some(p) = &payment {
        combined_quota.insert("payment".to_string(), p.clone());
    }
    if let Some(r) = &user_resource {
        combined_quota.insert("userResource".to_string(), r.clone());
    }

    let quota_raw = if combined_quota.is_empty() {
        account.quota_raw.clone()
    } else {
        Some(Value::Object(combined_quota))
    };

    let final_email =
        normalize_non_empty(Some(resolved_email.as_str())).unwrap_or_else(|| account.email.clone());

    // Preserve refresh rejection independently from profile/access-token success.
    // Only the already-committed successful credential rotation clears it.
    let session_rejected = token_refresh_error
        .as_deref()
        .is_some_and(is_token_rejected_error);
    let (status, status_reason) = if session_rejected {
        (
            Some(crate::modules::workbuddy_account::ACCOUNT_STATUS_ERROR.to_string()),
            Some(
                crate::modules::workbuddy_account::STATUS_REASON_REFRESH_TOKEN_REVOKED
                    .to_string(),
            ),
        )
    } else {
        // An access/profile probe never validates a rejected refresh token.
        // checkpoint_rotation is the only refresh path clearing this marker.
        (account.status.clone(), account.status_reason.clone())
    };
    // Preserve the source token error even when quota succeeds, and preserve both
    // errors when quota also fails. A transient error must not become success.
    quota_refresh_error = combined_refresh_error(token_refresh_error, quota_refresh_error);

    Ok((
        WorkbuddyOAuthCompletePayload {
            email: final_email,
            uid: resolved_uid,
            nickname: resolved_nickname,
            enterprise_id: resolved_enterprise_id,
            enterprise_name: resolved_enterprise_name,
            access_token: new_access_token,
            refresh_token: new_refresh_token,
            token_type: account.token_type.clone(),
            expires_at: new_expires_at,
            domain: new_domain,
            plan_type: account.plan_type.clone(),
            dosage_notify_code,
            dosage_notify_zh,
            dosage_notify_en,
            payment_type,
            quota_raw,
            auth_raw: account.auth_raw.clone(),
            profile_raw: resolved_profile_raw,
            usage_raw: user_resource.or_else(|| account.usage_raw.clone()),
            status,
            status_reason,
        },
        quota_refresh_error,
    ))
}

pub async fn refresh_payload_for_account(
    account: &crate::models::workbuddy::WorkbuddyAccount,
) -> Result<(WorkbuddyOAuthCompletePayload, Option<String>), String> {
    let rotate_now = access_token_needs_refresh(
        &account.access_token,
        account.expires_at,
        chrono::Utc::now().timestamp(),
    );
    let (payload, quota_refresh_error) =
        refresh_payload_for_account_inner(account, false, rotate_now).await?;
    // 没轮换却仍被拒绝，说明现有 token 已失效：轮换一次后重试。
    if !rotate_now
        && account.refresh_token.is_some()
        && quota_refresh_error
            .as_deref()
            .is_some_and(is_auth_rejected_error)
    {
        return refresh_payload_for_account_inner(account, false, true).await;
    }
    Ok((payload, quota_refresh_error))
}

/// 会话已知失效时直接轮换并重试，不再先用旧 token 探测。
pub async fn refresh_payload_for_account_forced(
    account: &crate::models::workbuddy::WorkbuddyAccount,
) -> Result<(WorkbuddyOAuthCompletePayload, Option<String>), String> {
    refresh_payload_for_account_inner(account, false, true).await
}

/// 切换账号前用资料接口确认 access token 仍被服务端接受。
pub(crate) async fn probe_access_token(
    account: &crate::models::workbuddy::WorkbuddyAccount,
) -> Result<(), String> {
    fetch_refreshed_profile(account, &account.access_token, account.domain.as_deref())
        .await
        .map(|_| ())
}

pub async fn build_payload_from_token(
    access_token: &str,
) -> Result<WorkbuddyOAuthCompletePayload, String> {
    let client = build_client()?;

    let url = format!(
        "{}{}/accounts",
        WORKBUDDY_API_ENDPOINT, WORKBUDDY_API_PREFIX
    );

    let resp = client
        .get(&url)
        .header("Authorization", format!("Bearer {}", access_token))
        .send()
        .await
        .map_err(|e| format!("请求 accounts 失败: {}", e))?;

    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("解析 accounts 响应失败:{}", e))?;

    let accounts = body
        .get("data")
        .and_then(|d| d.get("accounts"))
        .and_then(|a| a.as_array());

    let account_data = accounts
        .and_then(|arr| {
            arr.iter().find(|a| {
                a.get("lastLogin")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            })
        })
        .or_else(|| accounts.and_then(|arr| arr.first()))
        .cloned()
        .unwrap_or(json!({}));

    let uid = account_data
        .get("uid")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let nickname = account_data
        .get("nickname")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let email = account_data
        .get("email")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let enterprise_id = account_data
        .get("enterpriseId")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let enterprise_name = account_data
        .get("enterpriseName")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let dosage = fetch_dosage_notify(access_token, uid.as_deref(), enterprise_id.as_deref(), None)
        .await
        .ok();

    let payment = fetch_payment_type(access_token, uid.as_deref(), enterprise_id.as_deref(), None)
        .await
        .ok();

    let user_resource = fetch_user_resource_with_access_token_default(
        access_token,
        uid.as_deref(),
        enterprise_id.as_deref(),
        None,
    )
    .await
    .ok();

    let dosage_data = dosage.as_ref().and_then(|v| v.get("data"));
    let dosage_notify_code = dosage_data
        .and_then(|d| d.get("dosageNotifyCode"))
        .map(|v| match v {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => v.to_string(),
        });
    let dosage_notify_zh = dosage_data
        .and_then(|d| d.get("dosageNotifyZh"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let dosage_notify_en = dosage_data
        .and_then(|d| d.get("dosageNotifyEn"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let payment_data = payment.as_ref().and_then(|v| v.get("data"));
    let payment_type = payment_data.and_then(|d| {
        d.as_str().map(|s| s.to_string()).or_else(|| {
            d.get("paymentType")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
    });

    let mut combined_quota = serde_json::Map::new();
    if let Some(payload) = dosage.as_ref() {
        combined_quota.insert("dosage".to_string(), payload.clone());
    }
    if let Some(payload) = payment.as_ref() {
        combined_quota.insert("payment".to_string(), payload.clone());
    }
    if let Some(payload) = user_resource.as_ref() {
        combined_quota.insert("userResource".to_string(), payload.clone());
    }
    let quota_raw = if combined_quota.is_empty() {
        None
    } else {
        Some(Value::Object(combined_quota))
    };

    let email_final = if email.is_empty() {
        nickname
            .clone()
            .or_else(|| uid.clone())
            .unwrap_or_else(|| "unknown".to_string())
    } else {
        email
    };

    Ok(WorkbuddyOAuthCompletePayload {
        email: email_final,
        uid,
        nickname,
        enterprise_id,
        enterprise_name,
        access_token: access_token.to_string(),
        refresh_token: None,
        token_type: Some("Bearer".to_string()),
        expires_at: None,
        domain: None,
        plan_type: None,
        dosage_notify_code,
        dosage_notify_zh,
        dosage_notify_en,
        payment_type,
        quota_raw,
        auth_raw: None,
        profile_raw: Some(account_data),
        usage_raw: user_resource,
        status: Some("normal".to_string()),
        status_reason: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_error_is_preserved_even_if_quota_succeeds_or_also_fails() {
        assert_eq!(combined_refresh_error(Some("HTTP=401 invalid_grant".to_string()), None).as_deref(), Some("HTTP=401 invalid_grant"));
        assert_eq!(combined_refresh_error(Some("token transport failure".to_string()), Some("quota failure".to_string())).as_deref(),
            Some("token transport failure; quota failure"));
        assert_eq!(combined_refresh_error(None, Some("quota failure".to_string())).as_deref(), Some("quota failure"));
        assert_eq!(combined_refresh_error(None, None), None);
    }

    fn personal_account() -> crate::models::workbuddy::WorkbuddyAccount {
        serde_json::from_value(json!({
            "id": "workbuddy_fixture", "email": "待识别账号 4", "uid": "personal-user",
            "enterprise_id": "", "access_token": "fixture", "created_at": 1, "last_used": 1
        }))
        .unwrap()
    }

    #[test]
    fn refreshes_placeholder_from_matching_personal_profile() {
        let account = personal_account();
        let updated = merge_refreshed_profile(
            &account,
            &json!({"data": {"accounts": [
                {"uid": "other-user", "nickname": "Other", "lastLogin": true},
                {"uid": "personal-user", "nickname": "Recovered name", "enterpriseId": ""}
            ]}}),
        )
        .unwrap();
        assert_eq!(updated.email, "Recovered name");
        assert_eq!(updated.nickname.as_deref(), Some("Recovered name"));
        assert_eq!(updated.uid, account.uid);
        assert_eq!(updated.enterprise_id, None);
        assert_eq!(updated.access_token, account.access_token);
    }

    #[test]
    fn does_not_switch_identity_or_clear_existing_data_on_profile_mismatch() {
        let account = personal_account();
        for profile in [
            json!({"uid": "other-user", "nickname": "Other"}),
            json!({"uid": "personal-user", "enterpriseId": "other-enterprise"}),
        ] {
            assert!(
                merge_refreshed_profile(&account, &json!({"data": {"accounts": [profile]}}))
                    .is_err()
            );
        }
        let mut account = account;
        account.email = "existing@example.test".into();
        let updated = merge_refreshed_profile(
            &account,
            &json!({"data": {"accounts": [
                {"uid": "personal-user", "nickname": "Current name"}
            ]}}),
        )
        .unwrap();
        assert_eq!(updated.email, "existing@example.test");
        assert_eq!(updated.nickname.as_deref(), Some("Current name"));
    }

    #[test]
    fn empty_and_whitespace_enterprise_ids_are_personal() {
        for id in [None, Some(""), Some("   ")] {
            assert_eq!(normalize_non_empty(id), None);
        }
        assert_eq!(
            normalize_non_empty(Some(" enterprise-id ")).as_deref(),
            Some("enterprise-id")
        );
    }

    #[test]
    fn auth_url_contains_detected_version_and_login_session() {
        let decorated = decorate_workbuddy_auth_url(
            "https://copilot.tencent.com/login?state=test",
            Some("5.4.5"),
            "00000000-0000-4000-8000-000000000000",
        );
        let parsed = url::Url::parse(&decorated).unwrap();
        let params = parsed
            .query_pairs()
            .collect::<std::collections::HashMap<_, _>>();
        assert_eq!(
            params.get("version").map(|value| value.as_ref()),
            Some("5.4.5")
        );
        assert_eq!(
            params.get("loginSessionId").map(|value| value.as_ref()),
            Some("00000000-0000-4000-8000-000000000000")
        );
    }

    /// Only the payload is signed by the fixture; the codec never verifies the signature.
    fn fixture_jwt(exp: i64) -> String {
        let payload = URL_SAFE_NO_PAD.encode(format!("{{\"sub\":\"uid\",\"exp\":{exp}}}"));
        format!("header.{payload}.signature")
    }

    #[test]
    fn workbuddy_login_url_uses_official_website_origin() {
        assert_eq!(
            to_workbuddy_login_url(
                "https://copilot.tencent.com/login?platform=workbuddy&state=abc"
            ),
            "https://www.workbuddy.cn/login?platform=workbuddy&state=abc"
        );
        assert_eq!(
            to_workbuddy_login_url("https://www.workbuddy.cn/login?state=abc"),
            "https://www.workbuddy.cn/login?state=abc"
        );
        assert_eq!(to_workbuddy_login_url("not a url"), "not a url");
    }

    #[test]
    fn rotates_only_when_access_token_is_close_to_expiry() {
        let now = 1_800_000_000;
        // 28 天有效期还剩很多：不轮换，避免和官方客户端互相作废 refresh token。
        assert!(!access_token_needs_refresh(
            &fixture_jwt(now + 28 * 24 * 60 * 60),
            None,
            now
        ));
        // 不足一天、已过期：轮换。
        assert!(access_token_needs_refresh(&fixture_jwt(now + 60 * 60), None, now));
        assert!(access_token_needs_refresh(&fixture_jwt(now - 1), None, now));
        // 没有 JWT 声明时看服务端到期时间（毫秒 / 秒），缺失则轮换。
        assert!(!access_token_needs_refresh(
            "opaque",
            Some((now + 3 * 24 * 60 * 60) * 1000),
            now
        ));
        assert!(access_token_needs_refresh("opaque", Some(now + 60 * 60), now));
        assert!(access_token_needs_refresh("opaque", None, now));
    }

    #[test]
    fn recognizes_revoked_refresh_tokens_but_not_network_failures() {
        for message in [
            "刷新 token 失败 (code=12153): 12153:refresh token failed:idsvc token: invalid_grant: refresh token revoked (http 401)",
            "刷新 token 失败 (http=401 Unauthorized): 解析刷新响应失败:eof",
        ] {
            assert!(is_token_rejected_error(message), "{message}");
        }
        assert!(!is_token_rejected_error(
            "刷新 token 失败:error sending request for url (https://copilot.tencent.com/v2/plugin/auth/token/refresh)"
        ));
        assert!(is_auth_rejected_error(
            "BUDDY_RESOURCE_HTTP: get-user-resource-free-packages 401"
        ));
        assert!(!is_auth_rejected_error(
            "BUDDY_RESOURCE_NETWORK: error sending request for url"
        ));
    }

    #[test]
    fn refresh_response_keeps_http_auth_rejection_even_without_message() {
        for body in [
            json!({ "code": 12153 }),
            json!({ "code": 0, "data": { "accessToken": "fixture" } }),
        ] {
            let error = parse_refresh_response(reqwest::StatusCode::UNAUTHORIZED, body)
                .unwrap_err();
            assert!(error.contains("http=401"));
            assert!(is_token_rejected_error(&error));
        }
        let error = parse_refresh_response(
            reqwest::StatusCode::OK,
            json!({ "code": 12153, "message": "invalid_grant: refresh token revoked" }),
        )
        .unwrap_err();
        assert!(is_token_rejected_error(&error));
    }

    #[test]
    fn refresh_response_distinguishes_server_failure_from_revoked_session() {
        let error = parse_refresh_response(
            reqwest::StatusCode::BAD_GATEWAY,
            json!({ "code": 0, "message": "upstream unavailable", "data": {} }),
        )
        .unwrap_err();
        assert!(error.contains("http=502"));
        assert!(!is_token_rejected_error(&error));
        for code in [0, 200] {
            let data = json!({ "accessToken": "fixture-access", "refreshToken": "fixture-refresh" });
            assert_eq!(
                parse_refresh_response(
                    reqwest::StatusCode::OK,
                    json!({ "code": code, "data": data.clone() }),
                )
                .unwrap(),
                data
            );
        }
        assert!(parse_refresh_response(reqwest::StatusCode::OK, json!({ "code": 0 })).is_err());
    }

    #[test]
    fn parsed_rotation_extracts_tokens_expiry_and_domain() {
        let rotated = parse_rotated_auth(json!({
            "accessToken": " new-access ",
            "refreshToken": " new-refresh ",
            "tokenType": "Bearer",
            "expiresAt": 1_793_368_047_633_i64,
            "domain": "www.workbuddy.cn",
            "scope": "openid"
        }))
        .unwrap();
        assert_eq!(rotated.access_token, "new-access");
        assert_eq!(rotated.refresh_token.as_deref(), Some("new-refresh"));
        assert_eq!(rotated.token_type.as_deref(), Some("Bearer"));
        assert_eq!(rotated.expires_at, Some(1_793_368_047_633));
        assert_eq!(rotated.domain.as_deref(), Some("www.workbuddy.cn"));
        assert_eq!(rotated.token_data["accessToken"], " new-access ");

        let before = chrono::Utc::now().timestamp_millis();
        let rotated = parse_rotated_auth(json!({
            "access_token": "snake-access",
            "refresh_token": "snake-refresh",
            "expires_in": 3600
        }))
        .unwrap();
        assert_eq!(rotated.access_token, "snake-access");
        assert_eq!(rotated.refresh_token.as_deref(), Some("snake-refresh"));
        assert!(rotated.expires_at.unwrap() >= before + 3_600_000);

        assert!(parse_rotated_auth(json!({ "refreshToken": "only-refresh" })).is_err());
    }

    #[test]
    fn token_expiry_accepts_duration_and_epoch_units() {
        let before = chrono::Utc::now().timestamp_millis();
        let relative = token_expiry_at(&json!({ "expiresIn": 60 })).unwrap();
        assert!(relative >= before + 60_000);
        assert_eq!(
            token_expiry_at(&json!({ "expiresAt": 1_793_368_047_633_i64 })),
            Some(1_793_368_047_633_i64)
        );
        assert_eq!(
            token_expiry_at(&json!({ "expiresAt": 1_793_368_047 })),
            Some(1_793_368_047_000)
        );
    }

    #[test]
    fn enterprise_unlimited_is_not_converted_to_zero() {
        let wrapped = wrap_enterprise_usage_as_resource(&json!({
            "data": { "limit_num": -1, "used_num": 12 }
        }))
        .unwrap();
        let resource = wrapped.pointer("/data/Response/Data/Accounts/0").unwrap();
        assert_eq!(resource.get("Unlimited"), Some(&json!(true)));
        assert_eq!(
            resource.get("CycleCapacityRemainPrecise"),
            Some(&json!("-1"))
        );
    }

    #[test]
    fn accepts_double_data_envelope_and_numeric_strings() {
        assert!(user_resource_has_payload(&json!({
            "data": { "data": { "Response": { "Data": { "Accounts": [{}] } } } }
        })));
        let wrapped = wrap_enterprise_usage_as_resource(&json!({
            "data": { "data": { "limitNum": "100", "credit": "20", "cycleResetTime": 1_800_000_000 } }
        })).unwrap();
        let resource = wrapped.pointer("/data/Response/Data/Accounts/0").unwrap();
        assert_eq!(resource["CycleCapacityRemainPrecise"], "80");
        assert_eq!(resource["CycleResetTime"], "1800000000");
    }

    #[test]
    fn derives_expiry_from_expires_in_when_absolute_time_is_missing() {
        let before = chrono::Utc::now().timestamp_millis() + 59_000;
        let expiry = token_expiry_at(&json!({ "expiresIn": "60" })).unwrap();
        let after = chrono::Utc::now().timestamp_millis() + 61_000;
        assert!((before..=after).contains(&expiry));
    }
}
