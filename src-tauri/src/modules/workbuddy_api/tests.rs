//! Deterministic local fixtures only: no user profiles, tokens, app lifecycle, or cloud services.
use super::{protocol::*, runtime::*, *};
use axum::{body::{Body, Bytes}, extract::State, http::{HeaderMap, StatusCode}, response::{IntoResponse, Response}, routing::{get, post}, Router};
use futures::{future::BoxFuture, StreamExt};
use serde_json::{json, Value};
use std::sync::{atomic::{AtomicBool, AtomicUsize, Ordering}, Arc, Mutex};
use crate::models::workbuddy::WorkbuddyAccount;

fn account() -> WorkbuddyAccount {
    serde_json::from_value(json!({"id":"fixture-account","email":"fixture@example.invalid","uid":"fixture-uid","access_token":"fixture-access","refresh_token":"fixture-refresh-not-sent","domain":"www.workbuddy.cn","created_at":1,"last_used":1,"expires_at":4102444800i64,"credential_generation":0})).unwrap()
}
struct Held(Arc<AtomicUsize>);
impl Drop for Held { fn drop(&mut self) { self.0.fetch_sub(1, Ordering::SeqCst); } }
struct Mock {
    base: String, held: Arc<AtomicUsize>, rejected: AtomicUsize, requests: AtomicUsize, mode: Mutex<String>, seen: Mutex<Vec<Value>>, multi: AtomicBool,
}
impl Backend for Mock {
    fn accounts(&self) -> Result<Vec<WorkbuddyAccount>, String> { let mut accounts = vec![account()]; if self.multi.load(Ordering::SeqCst) { let mut second = account(); second.id = "fixture-second".into(); second.enterprise_id = Some("second".into()); accounts.push(second); } Ok(accounts) }
    fn unavailable(&self, _: &WorkbuddyAccount) -> Option<String> { None }
    fn acquire(&self, id: String) -> BoxFuture<'_, Result<Lease, String>> {
        Box::pin(async move { let account = self.accounts()?.into_iter().find(|a| a.id == id).ok_or("account_not_found")?; self.held.fetch_add(1, Ordering::SeqCst); Ok(Lease { account, _guard: Box::new(Held(self.held.clone())) }) })
    }
    fn rejected(&self, _: WorkbuddyAccount) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move { self.rejected.fetch_add(1, Ordering::SeqCst); Ok(()) })
    }
    fn chat_url(&self) -> String { format!("{}/v2/chat/completions", self.base) }
    fn models_url(&self, scope: &str) -> String { format!("{}/{}", self.base, if scope == "second" { "models-second" } else { "models" }) }
}
fn frame(v: Value) -> String { format!("data: {v}\n\n") }
fn content_frame(text: &str, finish: Value) -> Value { json!({"id":"fixture-chat","model":"fixture-model","choices":[{"index":0,"delta":{"content":text},"finish_reason":finish}]}) }
async fn upstream_models(State(mock): State<Arc<Mock>>, headers: HeaderMap) -> Response {
    assert_eq!(headers["authorization"], "Bearer fixture-access");
    assert!(!headers.contains_key("x-refresh-token"));
    axum::Json(json!({"models":[{"id":"fixture-model"},{"id":"fixture-model"}]})).into_response()
}
async fn upstream_chat(State(mock): State<Arc<Mock>>, headers: HeaderMap, axum::Json(body): axum::Json<Value>) -> Response {
    mock.requests.fetch_add(1, Ordering::SeqCst);
    assert_eq!(headers["authorization"], "Bearer fixture-access");
    assert_eq!(headers["x-user-id"], "fixture-uid");
    assert_eq!(headers["x-domain"], "www.workbuddy.cn");
    assert!(!headers.contains_key("x-refresh-token"));
    assert!(!headers.contains_key("x-machine-id"));
    mock.seen.lock().unwrap().push(body);
    let mode = mock.mode.lock().unwrap().clone();
    if mode == "401" { return (StatusCode::UNAUTHORIZED, "untrusted token message").into_response(); }
    if mode == "403" { return (StatusCode::FORBIDDEN, "untrusted access denial").into_response(); }
    if mode == "429" { return (StatusCode::TOO_MANY_REQUESTS, [("retry-after", "7")], "untrusted body").into_response(); }
    if mode == "redirect" { return (StatusCode::TEMPORARY_REDIRECT, [("location", "http://example.invalid/")]).into_response(); }
    let text = match mode.as_str() {
        "empty" => "data: [DONE]\n\n".to_string(),
        "truncated" => frame(content_frame("part", Value::Null)),
        "miderror" => format!("{}{}", frame(content_frame("part", Value::Null)), frame(json!({"error":{"status":429,"message":"untrusted"}}))),
        "mid401" => format!("{}event: error\ndata: {}\n\n", frame(content_frame("part", Value::Null)), json!({"error":{"status":401,"message":"untrusted credential"}})),
        "tools" => format!("{}{}data: [DONE]\n\n", frame(json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"lookup","arguments":"{\"q\":"}}]},"finish_reason":null}]})), frame(json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"hello\"}"}}]},"finish_reason":"tool_calls"}]}))),
        _ => format!("{}{}data: [DONE]\n\n", frame(content_frame("你好", Value::Null)), frame(content_frame(" world", json!("stop")))),
    };
    let body = if mode == "hang" {
        Body::from_stream(futures::stream::once(async { Ok::<Bytes, std::io::Error>(Bytes::from(frame(content_frame("part", Value::Null)))) }).chain(futures::stream::pending()))
    } else {
        // Split every UTF-8 sequence and every SSE delimiter across transport chunks.
        Body::from_stream(futures::stream::iter(text.into_bytes().into_iter().map(|b| Ok::<Bytes, std::io::Error>(Bytes::from(vec![b])))))
    };
    let mut response = body.into_response();
    response.headers_mut().insert("content-type", "text/event-stream".parse().unwrap());
    response.headers_mut().insert("retry-after", "7".parse().unwrap());
    response
}
struct Harness { runtime: Arc<Runtime>, mock: Arc<Mock>, upstream: tokio::task::JoinHandle<()>, root: std::path::PathBuf, base: String, key: String }
impl Harness {
    async fn new() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock = Arc::new(Mock { base: format!("http://{}", listener.local_addr().unwrap()), held: Arc::new(AtomicUsize::new(0)), rejected: AtomicUsize::new(0), requests: AtomicUsize::new(0), mode: Mutex::new("ok".into()), seen: Mutex::new(Vec::new()), multi: AtomicBool::new(false) });
        let router = Router::new().route("/models", get(upstream_models)).route("/models-second", get(|| async { axum::Json(json!({"models":[{"id":"second-model"}]})) })).route("/v2/chat/completions", post(upstream_chat)).with_state(mock.clone());
        let upstream = tokio::spawn(async move { axum::serve(listener, router).await.unwrap(); });
        let root = std::env::temp_dir().join(format!("workbuddy-api-fixture-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let runtime = Runtime::new(mock.clone(), Some(root.clone()));
        let reserved = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = reserved.local_addr().unwrap().port(); drop(reserved);
        runtime.save_config(WorkbuddyApiConfig { enabled: true, port, account_ids: vec!["fixture-account".into()] }).await.unwrap();
        let key = runtime.key(false).await.unwrap();
        let base = format!("http://127.0.0.1:{port}");
        Self { runtime, mock, upstream, root, base, key }
    }
    async fn request(&self, body: Value) -> reqwest::Response {
        reqwest::Client::new().post(format!("{}/v1/chat/completions", self.base)).bearer_auth(&self.key).json(&body).send().await.unwrap()
    }
    fn body(stream: bool) -> Value { json!({"model":"fixture-model","messages":[{"role":"user","content":"fixture prompt"}],"stream":stream}) }
    async fn catalog(&self) { assert_eq!(self.runtime.fetch_models().await.unwrap(), vec!["fixture-model"]); }
    async fn finish(self) { self.runtime.shutdown().await.unwrap(); self.upstream.abort(); let _ = self.upstream.await; std::fs::remove_dir_all(self.root).unwrap(); }
}
#[test]
fn config_and_ipc_serialization_contract() {
    let config = WorkbuddyApiConfig::default();
    assert_eq!(serde_json::to_value(&config).unwrap(), json!({"enabled":false,"port":18089,"account_ids":[]}));
    assert!(validate_config(&WorkbuddyApiConfig { port: 0, ..config.clone() }).is_err());
    assert!(validate_config(&WorkbuddyApiConfig { enabled: true, ..config.clone() }).is_err());
    assert!(serde_json::from_value::<WorkbuddyApiConfig>(json!({"api_key":"not allowed"})).is_err());
    assert!(constant_equal(b"same", b"same")); assert!(!constant_equal(b"same", b"diff"));
    let state = WorkbuddyApiState { config, running: false, base_url: None, api_key_masked: None, last_error: None, active_requests: 0, accounts: Vec::new(), recent_requests: Vec::new(), models: Vec::new() };
    let value = serde_json::to_value(state).unwrap();
    assert_eq!(value.as_object().unwrap().len(), 9); assert!(value.get("api_key").is_none());
    // Type-check exact IPC signatures without invoking them or touching user state.
    let _ = crate::commands::workbuddy_api::get_workbuddy_api_state;
    let _ = crate::commands::workbuddy_api::save_workbuddy_api_config;
    let _ = crate::commands::workbuddy_api::set_workbuddy_api_enabled;
    let _ = crate::commands::workbuddy_api::rotate_workbuddy_api_key;
    let _ = crate::commands::workbuddy_api::get_workbuddy_api_key;
    let _ = crate::commands::workbuddy_api::get_workbuddy_api_models;
}
#[test]
fn rejects_nonrepresentable_requests_and_preserves_tool_roundtrip() {
    for mut body in [Harness::body(false), Harness::body(false), Harness::body(false)] {
        body["unknown_option"] = json!(true); assert!(parse_request(body.to_string().as_bytes()).is_err());
    }
    for kind in ["image_url", "input_audio", "video"] {
        let body = json!({"model":"fixture-model","messages":[{"role":"user","content":[{"type":kind}]}]});
        assert!(parse_request(body.to_string().as_bytes()).is_err());
    }
    let body = json!({"model":"fixture-model","messages":[{"role":"user","content":"hi"},{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"lookup","arguments":"{\"q\":\"hi\"}"}}]},{"role":"tool","tool_call_id":"call_1","content":"result"}],"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}],"tool_choice":{"type":"function","function":{"name":"lookup"}}});
    let parsed = parse_request(body.to_string().as_bytes()).unwrap();
    assert_eq!(parsed.body["messages"], body["messages"]); assert_eq!(parsed.body["tools"], body["tools"]); assert_eq!(parsed.body["tool_choice"], body["tool_choice"]);
    let mut omitted = body; omitted["messages"][1].as_object_mut().unwrap().remove("content"); omitted["tools"][0]["function"]["strict"] = json!(true);
    let parsed = parse_request(omitted.to_string().as_bytes()).unwrap(); assert!(parsed.body["messages"][1].get("content").is_none()); assert_eq!(parsed.body["tools"][0]["function"]["strict"], true);
}
#[test]
fn preserves_zcode_penalty_options_with_validated_bounds() {
    for field in ["frequency_penalty", "presence_penalty"] {
        for value in [-2.0, 0.0, 2.0] {
            let mut body = Harness::body(false);
            body[field] = json!(value);
            let parsed = parse_request(body.to_string().as_bytes()).unwrap();
            assert_eq!(parsed.body[field], json!(value));
        }
        for value in [json!(-2.1), json!(2.1), json!("0"), Value::Null] {
            let mut body = Harness::body(false);
            body[field] = value;
            assert!(parse_request(body.to_string().as_bytes()).is_err());
        }
    }
}

#[test]
fn bounded_decoder_utf8_and_truncated_empty_streams() {
    let raw = frame(content_frame("你好", json!("stop")));
    let mut decoder = Decoder::default();
    for byte in raw.bytes() { decoder.push(&[byte]).unwrap(); }
    let (event, data) = decoder.next().unwrap().unwrap();
    let mut aggregate = Aggregate::new("fixture-model"); aggregate.accept(&event, &data).unwrap();
    assert_eq!(aggregate.response().unwrap()["choices"][0]["message"]["content"], "你好");
    assert!(aggregate.response().unwrap().get("usage").is_none());
    let mut empty = Aggregate::new("fixture-model"); assert_eq!(empty.accept("", "[DONE]").unwrap_err().code, "empty_upstream_stream");
    let mut truncated = Aggregate::new("fixture-model"); truncated.accept("", &content_frame("part", Value::Null).to_string()).unwrap(); assert_eq!(truncated.response().unwrap_err().code, "truncated_upstream_stream");
    let mut decoder = Decoder::default(); decoder.push(&vec![b'x'; MAX_FRAME + 1]).unwrap(); assert_eq!(decoder.next().unwrap_err().code, "frame_too_large");
}
#[tokio::test]
async fn auth_models_invalid_body_and_encrypted_config() {
    let h = Harness::new().await;
    let client = reqwest::Client::new();
    let health = client.get(format!("{}/healthz", h.base)).send().await.unwrap().text().await.unwrap(); assert!(!health.contains(&h.key));
    assert_eq!(client.get(format!("{}/v1/models", h.base)).send().await.unwrap().status(), 401);
    assert_eq!(client.get(format!("{}/v1/models", h.base)).bearer_auth(&h.key).header("origin","http://example.invalid").send().await.unwrap().status(), 403);
    assert_eq!(h.request(Harness::body(false)).await.status(), 503);
    assert!(h.runtime.state().await.unwrap().models.is_empty());
    let catalog: Value = client.get(format!("{}/v1/models", h.base)).bearer_auth(&h.key).send().await.unwrap().json().await.unwrap(); assert_eq!(catalog["data"][0]["id"], "fixture-model");
    assert_eq!(h.request(json!({"model":"fixture-model","messages":[]})).await.status(), 400);
    assert_eq!(h.request(json!({"model":"fixture-model","messages":[{"role":"user","content":"hi"}],"response_format":{"type":"json_object"}})).await.status(), 400);
    let old = h.key.clone(); let new = h.runtime.key(true).await.unwrap(); assert_ne!(old, new);
    assert_eq!(h.request(Harness::body(false)).await.status(), 401);
    let state = serde_json::to_string(&h.runtime.state().await.unwrap()).unwrap(); assert!(!state.contains(&new)); assert!(!state.contains("fixture-access")); assert!(!state.contains("fixture prompt"));
    let encrypted = std::fs::read_to_string(h.root.join("workbuddy_api.vault.json")).unwrap(); assert!(!encrypted.contains(&new)); assert!(!encrypted.contains("fixture-account"));
    h.finish().await;
}
#[tokio::test]
async fn aggregation_streams_tools_and_upstream_errors() {
    let h = Harness::new().await; h.catalog().await;
    let body: Value = h.request(Harness::body(false)).await.json().await.unwrap(); assert_eq!(body["choices"][0]["message"]["content"], "你好 world"); assert!(body.get("usage").is_none());
    let stream = h.request(Harness::body(true)).await.text().await.unwrap(); assert!(stream.contains("你好")); assert!(stream.ends_with("data: [DONE]\n\n"));
    *h.mock.mode.lock().unwrap() = "tools".into();
    let body: Value = h.request(Harness::body(false)).await.json().await.unwrap(); assert_eq!(body["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"], "{\"q\":\"hello\"}");
    for mode in ["empty", "truncated", "redirect"] { *h.mock.mode.lock().unwrap() = mode.into(); assert_eq!(h.request(Harness::body(false)).await.status(), 502); }
    *h.mock.mode.lock().unwrap() = "403".into();
    let before = h.mock.requests.load(Ordering::SeqCst);
    let denied = h.request(Harness::body(false)).await; assert_eq!(denied.status(), 403);
    let denied: Value = denied.json().await.unwrap(); assert_eq!(denied["error"]["code"], "upstream_access_denied");
    assert_eq!(h.mock.requests.load(Ordering::SeqCst), before + 1); assert_eq!(h.mock.rejected.load(Ordering::SeqCst), 0);
    *h.mock.mode.lock().unwrap() = "401".into(); assert_eq!(h.request(Harness::body(false)).await.status(), 401); assert_eq!(h.mock.rejected.load(Ordering::SeqCst), 1);
    *h.mock.mode.lock().unwrap() = "429".into(); let response = h.request(Harness::body(false)).await; assert_eq!(response.status(), 429); assert_eq!(response.headers()["retry-after"], "7");
    *h.mock.mode.lock().unwrap() = "miderror".into(); let stream = h.request(Harness::body(true)).await.text().await.unwrap(); assert!(stream.contains("event: error")); assert!(!stream.contains("[DONE]")); assert!(!stream.contains("untrusted"));
    assert_eq!(h.mock.held.load(Ordering::SeqCst), 0);
    let state = h.runtime.state().await.unwrap(); assert_eq!(state.recent_requests[0].status, 429); assert!(state.recent_requests[0].at > 1_000_000_000_000);
    *h.mock.mode.lock().unwrap() = "mid401".into();
    let before = h.mock.requests.load(Ordering::SeqCst);
    let stream = h.request(Harness::body(true)).await.text().await.unwrap(); assert!(stream.contains("event: error")); assert!(!stream.contains("[DONE]")); assert!(!stream.contains("untrusted credential"));
    assert_eq!(h.mock.requests.load(Ordering::SeqCst), before + 1); assert_eq!(h.mock.rejected.load(Ordering::SeqCst), 2); assert_eq!(h.runtime.state().await.unwrap().recent_requests[0].status, 401);
    h.finish().await;
}
#[test]
fn usage_reasoning_refusal_and_invalid_tool_arguments() {
    let mut aggregate = Aggregate::new("fixture-model");
    let chunk = json!({"choices":[{"index":0,"delta":{"reasoning_content":"thought","refusal":"cannot comply"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":4,"total_tokens":7}});
    aggregate.accept("", &chunk.to_string()).unwrap();
    let response = aggregate.response().unwrap();
    assert_eq!(response["usage"]["total_tokens"], 7);
    assert_eq!(response["choices"][0]["message"]["reasoning_content"], "thought");
    assert_eq!(response["choices"][0]["message"]["refusal"], "cannot comply");
    let mut aggregate = Aggregate::new("fixture-model");
    aggregate.accept("", &json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"lookup","arguments":"{"}}]},"finish_reason":"tool_calls"}]}).to_string()).unwrap();
    assert_eq!(aggregate.accept("", "[DONE]").unwrap_err().code, "invalid_upstream_tool_arguments");
    let mut decoder = Decoder::default(); decoder.push(b"data: \xff\n\n").unwrap(); assert_eq!(decoder.next().unwrap_err().code, "invalid_utf8");
    let parsed = parse_request(json!({"model":"fixture-model","messages":[{"role":"user","content":[{"type":"text","text":"first"},{"type":"text","text":"second"}]}]}).to_string().as_bytes()).unwrap();
    assert_eq!(parsed.body["messages"][0]["content"][1]["text"], "second");
}
#[tokio::test]
async fn per_account_catalog_routes_only_representable_models() {
    let h = Harness::new().await; h.mock.multi.store(true, Ordering::SeqCst);
    // Unselected accounts remain visible for initial account selection.
    assert_eq!(h.runtime.state().await.unwrap().accounts.len(), 2);
    let mut config = h.runtime.state().await.unwrap().config;
    config.account_ids.push("fixture-second".into()); h.runtime.save_config(config).await.unwrap();
    assert_eq!(h.runtime.fetch_models().await.unwrap(), vec!["fixture-model", "second-model"]);
    let mut body = Harness::body(false); body["model"] = json!("second-model");
    assert_eq!(h.request(body).await.status(), 200);
    assert_eq!(h.runtime.state().await.unwrap().recent_requests[0].account_id.as_deref(), Some("fixture-second"));
    assert_eq!(h.mock.requests.load(Ordering::SeqCst), 1);
    h.finish().await;
}
#[tokio::test]
async fn bounded_concurrency_and_metadata_logs() {
    let h = Harness::new().await; h.catalog().await;
    for _ in 0..105 { assert_eq!(h.request(json!({"messages":[]})).await.status(), 400); }
    assert_eq!(h.runtime.state().await.unwrap().recent_requests.len(), 100);
    *h.mock.mode.lock().unwrap() = "hang".into();
    let mut responses = Vec::new();
    for _ in 0..4 { responses.push(h.request(Harness::body(true)).await); }
    assert_eq!(h.mock.held.load(Ordering::SeqCst), 4);
    assert_eq!(h.request(Harness::body(false)).await.status(), 429);
    drop(responses);
    for _ in 0..100 { if h.mock.held.load(Ordering::SeqCst) == 0 { break; } tokio::time::sleep(std::time::Duration::from_millis(10)).await; }
    assert_eq!(h.mock.held.load(Ordering::SeqCst), 0);
    let client = reqwest::Client::new();
    assert_eq!(client.post(format!("{}/v1/responses", h.base)).bearer_auth(&h.key).json(&json!({})).send().await.unwrap().status(), 404);
    h.finish().await;
}
#[tokio::test]
async fn disconnect_releases_response_lifetime_lease_without_retry() {
    let h = Harness::new().await; h.catalog().await; *h.mock.mode.lock().unwrap() = "hang".into();
    let response = h.request(Harness::body(true)).await;
    let mut stream = response.bytes_stream(); assert!(stream.next().await.unwrap().is_ok()); assert_eq!(h.mock.held.load(Ordering::SeqCst), 1); drop(stream);
    for _ in 0..100 { if h.mock.held.load(Ordering::SeqCst) == 0 { break; } tokio::time::sleep(std::time::Duration::from_millis(10)).await; }
    assert_eq!(h.mock.held.load(Ordering::SeqCst), 0); assert_eq!(h.mock.requests.load(Ordering::SeqCst), 1);
    assert_eq!(h.runtime.state().await.unwrap().recent_requests[0].status, 499);
    h.finish().await;
}
