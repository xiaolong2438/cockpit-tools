//! Strict, bounded OpenAI chat subset. No content rewriting or guessed model names.
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub(super) const MAX_BODY: usize = 1024 * 1024;
pub(super) const MAX_FRAME: usize = 256 * 1024;
pub(super) const MAX_RESPONSE: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub(super) struct ApiError {
    pub status: u16,
    pub code: &'static str,
    pub retry_after: Option<String>,
}
impl ApiError {
    pub fn new(status: u16, code: &'static str) -> Self {
        Self { status, code, retry_after: None }
    }
    pub fn body(&self) -> Value {
        let mut body = json!({"error":{"message":self.code,"type":"workbuddy_api_error","code":self.code}});
        if let Some(wait) = &self.retry_after { body["error"]["retry_after"] = json!(wait); }
        body
    }
}
fn invalid() -> ApiError { ApiError::new(400, "unsupported_or_invalid_request") }
fn object_keys(v: &Value, allowed: &[&str]) -> Result<(), ApiError> {
    let obj = v.as_object().ok_or_else(invalid)?;
    if obj.keys().any(|k| !allowed.contains(&k.as_str())) { return Err(invalid()); }
    Ok(())
}
fn name(v: &Value) -> bool {
    v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
}
fn validate_call(v: &Value) -> Result<(), ApiError> {
    object_keys(v, &["id", "type", "function"])?;
    if !name(&v["id"]) || v["type"] != "function" { return Err(invalid()); }
    object_keys(&v["function"], &["name", "arguments"])?;
    if !name(&v["function"]["name"]) { return Err(invalid()); }
    let args = v["function"]["arguments"].as_str().ok_or_else(invalid)?;
    if !serde_json::from_str::<Value>(args).map(|a| a.is_object()).unwrap_or(false) { return Err(invalid()); }
    Ok(())
}
pub(super) struct ChatRequest { pub body: Value, pub model: String, pub stream: bool, pub include_usage: bool }
pub(super) fn parse_request(raw: &[u8]) -> Result<ChatRequest, ApiError> {
    if raw.len() > MAX_BODY { return Err(ApiError::new(413, "body_too_large")); }
    let mut body: Value = serde_json::from_slice(raw).map_err(|_| invalid())?;
    object_keys(&body, &["model", "messages", "stream", "stream_options", "tools", "tool_choice", "temperature", "top_p", "frequency_penalty", "presence_penalty", "max_tokens", "stop", "n"])?;
    let model = body["model"].as_str().filter(|m| !m.trim().is_empty() && m.len() <= 256 && !m.chars().any(char::is_control)).ok_or_else(invalid)?.to_string();
    let stream = match body.get("stream") { None => false, Some(v) => v.as_bool().ok_or_else(invalid)? };
    let mut include_usage = false;
    if let Some(o) = body.get("stream_options") {
        object_keys(o, &["include_usage"])?;
        if !stream { return Err(invalid()); }
        include_usage = o["include_usage"].as_bool().ok_or_else(invalid)?;
    }
    if body.get("n").is_some_and(|n| n.as_u64() != Some(1)) { return Err(invalid()); }
    for (key, max) in [("temperature", 2.0), ("top_p", 1.0)] {
        if let Some(v) = body.get(key) { if !v.as_f64().is_some_and(|n| n >= 0.0 && n <= max) { return Err(invalid()); } }
    }
    for key in ["frequency_penalty", "presence_penalty"] {
        if body.get(key).is_some_and(|v| !v.as_f64().is_some_and(|n| (-2.0..=2.0).contains(&n))) { return Err(invalid()); }
    }
    if body.get("max_tokens").is_some_and(|v| !v.as_u64().is_some_and(|n| n > 0 && n <= 1_000_000)) { return Err(invalid()); }
    if let Some(stop) = body.get("stop") {
        if !(stop.as_str().is_some_and(|s| !s.is_empty()) || stop.as_array().is_some_and(|a| !a.is_empty() && a.len() <= 4 && a.iter().all(|s| s.as_str().is_some_and(|s| !s.is_empty())))) { return Err(invalid()); }
    }
    let mut tools = Vec::new();
    if let Some(t) = body.get("tools") {
        let t = t.as_array().filter(|t| !t.is_empty() && t.len() <= 64).ok_or_else(invalid)?;
        for tool in t {
            object_keys(tool, &["type", "function"])?;
            if tool["type"] != "function" { return Err(invalid()); }
            let f = &tool["function"];
            object_keys(f, &["name", "description", "parameters", "strict"])?;
            if !name(&f["name"]) || f.get("description").is_some_and(|d| !d.is_string()) || f.get("strict").is_some_and(|v| !v.is_boolean()) || !f["parameters"].is_object() { return Err(invalid()); }
            let n = f["name"].as_str().unwrap().to_string();
            if tools.contains(&n) { return Err(invalid()); }
            tools.push(n);
        }
    }
    if let Some(choice) = body.get("tool_choice") {
        if let Some(s) = choice.as_str() {
            if !["auto", "none", "required"].contains(&s) || (s != "none" && tools.is_empty()) { return Err(invalid()); }
        } else {
            object_keys(choice, &["type", "function"])?;
            object_keys(&choice["function"], &["name"])?;
            if choice["type"] != "function" || !tools.iter().any(|n| choice["function"]["name"].as_str() == Some(n)) { return Err(invalid()); }
        }
    }
    let messages = body["messages"].as_array().filter(|a| !a.is_empty() && a.len() <= 512).ok_or_else(invalid)?;
    let mut pending = std::collections::HashSet::new();
    for m in messages {
        object_keys(m, &["role", "content", "name", "tool_calls", "tool_call_id"])?;
        let role = m["role"].as_str().ok_or_else(invalid)?;
        if !["system", "user", "assistant", "tool"].contains(&role) { return Err(invalid()); }
        if m.get("name").is_some_and(|v| !name(v)) { return Err(invalid()); }
        if role != "tool" && !pending.is_empty() { return Err(invalid()); }
        let content = m.get("content");
        let tools_only = role == "assistant" && m.get("tool_calls").is_some() && content.is_none_or(Value::is_null);
        let text_content = content.is_some_and(|v| v.is_string() || v.as_array().is_some_and(|parts| !parts.is_empty() && parts.iter().all(|p| object_keys(p, &["type", "text"]).is_ok() && p["type"] == "text" && p["text"].is_string())));
        if !tools_only && !text_content { return Err(invalid()); }
        if role == "tool" {
            if m.get("tool_calls").is_some() { return Err(invalid()); }
            let id = m["tool_call_id"].as_str().ok_or_else(invalid)?;
            if !pending.remove(id) { return Err(invalid()); }
        } else if m.get("tool_call_id").is_some() { return Err(invalid()); }
        if let Some(calls) = m.get("tool_calls") {
            if role != "assistant" { return Err(invalid()); }
            for call in calls.as_array().filter(|a| !a.is_empty() && a.len() <= 64).ok_or_else(invalid)? {
                validate_call(call)?;
                if !pending.insert(call["id"].as_str().unwrap().to_string()) { return Err(invalid()); }
            }
        }
    }
    if !pending.is_empty() { return Err(invalid()); }
    // The native upstream supports SSE; aggregate it for nonstream requests.
    body["stream"] = Value::Bool(true);
    // Consumption of usage is local; request the upstream's standard usage frame.
    body["stream_options"] = json!({"include_usage":true});
    Ok(ChatRequest { body, model, stream, include_usage })
}

#[derive(Default)]
pub(super) struct Decoder { buffer: Vec<u8>, total: usize }
impl Decoder {
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), ApiError> {
        self.total += bytes.len();
        if self.total > MAX_RESPONSE { return Err(ApiError::new(502, "response_too_large")); }
        self.buffer.extend_from_slice(bytes);
        Ok(())
    }
    pub fn next(&mut self) -> Result<Option<(String, String)>, ApiError> {
        // Accept LF and CRLF without decoding partial UTF-8 chunks.
        let boundary = self.buffer.windows(2).position(|b| b == b"\n\n").map(|i| (i, 2))
            .into_iter().chain(self.buffer.windows(4).position(|b| b == b"\r\n\r\n").map(|i| (i, 4))).min_by_key(|v| v.0);
        let Some((end, delimiter)) = boundary else {
            if self.buffer.len() > MAX_FRAME { return Err(ApiError::new(502, "frame_too_large")); }
            return Ok(None);
        };
        if end > MAX_FRAME { return Err(ApiError::new(502, "frame_too_large")); }
        let frame = self.buffer.drain(..end + delimiter).collect::<Vec<_>>();
        let frame = std::str::from_utf8(&frame[..end]).map_err(|_| ApiError::new(502, "invalid_utf8"))?;
        let mut data = Vec::new();
        let mut event = String::new();
        for line in frame.lines() {
            if let Some(v) = line.strip_prefix("data:") { data.push(v.strip_prefix(' ').unwrap_or(v)); }
            if let Some(v) = line.strip_prefix("event:") { event = v.trim().to_string(); }
        }
        Ok(Some((event, data.join("\n"))))
    }
    pub fn has_partial(&self) -> bool { self.buffer.iter().any(|b| !b.is_ascii_whitespace()) }
}
#[derive(Default)]
struct Tool { id: String, name: String, args: String }
pub(super) struct Aggregate {
    id: String, model: String, created: i64, content: String, reasoning: String, refusal: String, tools: BTreeMap<usize, Tool>,
    usage: Option<Value>, finish: Option<String>, valid: usize, done: bool,
}
impl Aggregate {
    pub fn new(model: &str) -> Self {
        Self { id: format!("chatcmpl-{}", uuid::Uuid::new_v4()), model: model.into(), created: chrono::Utc::now().timestamp(), content: String::new(), reasoning: String::new(), refusal: String::new(), tools: BTreeMap::new(), usage: None, finish: None, valid: 0, done: false }
    }
    pub fn accept(&mut self, event: &str, data: &str) -> Result<Option<Value>, ApiError> {
        if !event.is_empty() && !["message", "error"].contains(&event) { return Err(ApiError::new(502, "unsupported_upstream_event")); }
        if data.is_empty() && event == "error" { return Err(ApiError::new(502, "upstream_stream_error")); }
        if data.is_empty() { return Ok(None); }
        if data == "[DONE]" {
            self.done = true;
            self.validate_complete()?;
            return Ok(None);
        }
        let mut v: Value = serde_json::from_str(data).map_err(|_| ApiError::new(502, "invalid_upstream_frame"))?;
        if event == "error" || v.get("error").is_some() || v.get("code").is_some_and(|c| c != 0 && c != "0") {
            let status = v["error"]["status"].as_u64().or_else(|| v["status"].as_u64());
            return Err(match status { Some(401) => ApiError::new(401, "upstream_auth_rejected"), Some(429) => ApiError::new(429, "upstream_rate_limited"), _ => ApiError::new(502, "upstream_stream_error") });
        }
        let choices = v["choices"].as_array().ok_or_else(|| ApiError::new(502, "invalid_upstream_frame"))?.clone();
        if choices.len() > 1 { return Err(ApiError::new(502, "unsupported_upstream_choices")); }
        if let Some(usage) = v.get("usage").filter(|u| !u.is_null()) {
            let fields = usage.as_object().ok_or_else(|| ApiError::new(502, "invalid_upstream_usage"))?;
            let mut safe_usage = serde_json::Map::new();
            for key in ["prompt_tokens", "completion_tokens", "total_tokens"] {
                if let Some(value) = fields.get(key) { if value.as_u64().is_none() { return Err(ApiError::new(502, "invalid_upstream_usage")); } safe_usage.insert(key.into(), value.clone()); }
            }
            for key in ["prompt_tokens_details", "completion_tokens_details"] {
                if let Some(value) = fields.get(key).filter(|v| !v.is_null()) {
                    let details = value.as_object().filter(|m| m.keys().all(|k| ["cached_tokens", "audio_tokens", "reasoning_tokens", "accepted_prediction_tokens", "rejected_prediction_tokens"].contains(&k.as_str())) && m.values().all(|n| n.as_u64().is_some())).ok_or_else(|| ApiError::new(502, "invalid_upstream_usage"))?;
                    safe_usage.insert(key.into(), Value::Object(details.clone()));
                }
            }
            if safe_usage.len() != fields.len() { return Err(ApiError::new(502, "unsupported_upstream_usage")); }
            self.usage = Some(Value::Object(safe_usage));
        }
        if let Some(id) = v["id"].as_str() { self.id = id.to_string(); }
        if let Some(model) = v["model"].as_str() { self.model = model.to_string(); }
        if let Some(created) = v["created"].as_i64() { self.created = created; }
        for choice in &choices {
            object_keys(choice, &["index", "delta", "message", "finish_reason", "logprobs"]).map_err(|_| ApiError::new(502, "unsupported_upstream_choice"))?;
            if choice.get("logprobs").is_some_and(|v| !v.is_null()) { return Err(ApiError::new(502, "unsupported_upstream_logprobs")); }
            if choice["index"].as_u64().is_some_and(|i| i != 0) { return Err(ApiError::new(502, "unsupported_upstream_choices")); }
            let delta = choice.get("delta").or_else(|| choice.get("message")).ok_or_else(|| ApiError::new(502, "invalid_upstream_delta"))?;
            if !delta.is_object() { return Err(ApiError::new(502, "invalid_upstream_delta")); }
            if delta.as_object().unwrap().keys().any(|k| !["role", "content", "tool_calls", "reasoning_content", "refusal"].contains(&k.as_str())) { return Err(ApiError::new(502, "unsupported_upstream_delta")); }
            if delta.get("role").is_some_and(|r| r != "assistant") { return Err(ApiError::new(502, "invalid_upstream_role")); }
            if let Some(content) = delta.get("content").filter(|v| !v.is_null()) {
                self.content.push_str(content.as_str().ok_or_else(|| ApiError::new(502, "unsupported_upstream_content"))?);
            }
            for (key, destination) in [("reasoning_content", &mut self.reasoning), ("refusal", &mut self.refusal)] {
                if let Some(text) = delta.get(key).filter(|v| !v.is_null()) { destination.push_str(text.as_str().ok_or_else(|| ApiError::new(502, "unsupported_upstream_content"))?); }
            }
            if let Some(calls) = delta.get("tool_calls") {
                for call in calls.as_array().ok_or_else(|| ApiError::new(502, "invalid_upstream_tools"))? {
                    object_keys(call, &["index", "id", "type", "function"]).map_err(|_| ApiError::new(502, "unsupported_upstream_tool"))?;
                    let index = call["index"].as_u64().filter(|i| *i < 64).ok_or_else(|| ApiError::new(502, "invalid_upstream_tool_index"))? as usize;
                    let tool = self.tools.entry(index).or_default();
                    if let Some(id) = call["id"].as_str() {
                        if !tool.id.is_empty() && tool.id != id { return Err(ApiError::new(502, "invalid_upstream_tool_id")); }
                        tool.id = id.to_string();
                    }
                    if call.get("type").is_some_and(|t| t != "function") { return Err(ApiError::new(502, "unsupported_upstream_tool")); }
                    if let Some(f) = call.get("function") {
                        object_keys(f, &["name", "arguments"]).map_err(|_| ApiError::new(502, "invalid_upstream_tool_function"))?;
                        if f.get("name").is_some_and(|v| !v.is_string()) || f.get("arguments").is_some_and(|v| !v.is_string()) { return Err(ApiError::new(502, "invalid_upstream_tool_function")); }
                        if let Some(n) = f["name"].as_str() { tool.name.push_str(n); }
                        if let Some(a) = f["arguments"].as_str() { tool.args.push_str(a); }
                    }
                }
            }
            if let Some(finish) = choice.get("finish_reason").filter(|v| !v.is_null()) {
                let finish = finish.as_str().filter(|s| ["stop", "length", "tool_calls", "content_filter"].contains(s)).ok_or_else(|| ApiError::new(502, "invalid_upstream_finish"))?;
                self.finish = Some(finish.to_string());
            }
            self.valid += 1;
        }
        // Normalize complete message frames into the streaming delta shape.
        if let Some(choices) = v["choices"].as_array_mut() { for c in choices { if let Some(message) = c.as_object_mut().unwrap().remove("message") { c["delta"] = message; } } }
        let mut normalized = json!({"object":"chat.completion.chunk", "id":self.id, "model":self.model, "created":self.created, "choices":v["choices"]});
        if v.get("usage").is_some() { normalized["usage"] = self.usage.clone().unwrap_or(Value::Null); }
        Ok(Some(normalized))
    }
    pub fn is_done(&self) -> bool { self.done }
    pub fn validate_complete(&self) -> Result<(), ApiError> {
        if self.valid == 0 { return Err(ApiError::new(502, "empty_upstream_stream")); }
        if !self.done && self.finish.is_none() { return Err(ApiError::new(502, "truncated_upstream_stream")); }
        for tool in self.tools.values() {
            let call = json!({"id":tool.id,"type":"function","function":{"name":tool.name,"arguments":tool.args}});
            validate_call(&call).map_err(|_| ApiError::new(502, "invalid_upstream_tool_arguments"))?;
        }
        Ok(())
    }
    pub fn response(&self) -> Result<Value, ApiError> {
        self.validate_complete()?;
        let mut message = json!({"role":"assistant", "content":self.content});
        if !self.reasoning.is_empty() { message["reasoning_content"] = json!(self.reasoning); }
        if !self.refusal.is_empty() { message["refusal"] = json!(self.refusal); }
        if !self.tools.is_empty() {
            if self.content.is_empty() { message["content"] = Value::Null; }
            message["tool_calls"] = Value::Array(self.tools.values().map(|t| json!({"id":t.id,"type":"function","function":{"name":t.name,"arguments":t.args}})).collect());
        }
        let mut out = json!({"id":self.id,"object":"chat.completion","created":self.created,"model":self.model,"choices":[{"index":0,"message":message,"finish_reason":self.finish.as_deref().unwrap_or(if self.tools.is_empty() {"stop"} else {"tool_calls"})}]});
        if let Some(usage) = &self.usage { out["usage"] = usage.clone(); }
        Ok(out)
    }
}
