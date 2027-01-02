use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;
use tauri::Emitter;

use crate::models::workbuddy::{
    WorkbuddyAccount, WorkbuddyAccountIndex, WorkbuddyOAuthCompletePayload,
};
use crate::modules::{account, logger, workbuddy_auth_crypto, workbuddy_oauth};

const ACCOUNTS_INDEX_FILE: &str = "workbuddy_accounts.json";
const ACCOUNTS_DIR: &str = "workbuddy_accounts";
const WORKBUDDY_QUOTA_ALERT_COOLDOWN_SECONDS: i64 = 10 * 60;
const WORKBUDDY_AUTH_FILE_NAME: &str = "workbuddy-desktop.info";
/// `status` 取值：会话不可用。
pub(crate) const ACCOUNT_STATUS_ERROR: &str = "error";
/// `status_reason` 取值：服务端已拒绝该账号的 refresh token。
pub(crate) const STATUS_REASON_REFRESH_TOKEN_REVOKED: &str = "refresh_token_revoked";
/// 已标记失效的账号再次发起真实请求的最短间隔。
const REVOKED_RETRY_INTERVAL_MS: i64 = 60 * 60 * 1000;
/// 官方 WorkBuddy 桌面端登录会话使用的身份域。
const WORKBUDDY_CLIENT_DOMAIN: &str = "www.workbuddy.cn";

lazy_static::lazy_static! {
    static ref WORKBUDDY_ACCOUNT_INDEX_LOCK: Mutex<()> = Mutex::new(());
    static ref WORKBUDDY_QUOTA_ALERT_LAST_SENT: Mutex<HashMap<String, i64>> = Mutex::new(HashMap::new());
}

fn now_ts() -> i64 {
    chrono::Utc::now().timestamp()
}

fn get_data_dir() -> Result<PathBuf, String> {
    account::get_data_dir()
}

fn get_accounts_dir() -> Result<PathBuf, String> {
    let base = get_data_dir()?;
    let dir = base.join(ACCOUNTS_DIR);
    if !dir.exists() {
        fs::create_dir_all(&dir).map_err(|e| format!("创建 WorkBuddy 账号目录失败:{}", e))?;
    }
    Ok(dir)
}

fn get_accounts_index_path() -> Result<PathBuf, String> {
    Ok(get_data_dir()?.join(ACCOUNTS_INDEX_FILE))
}

pub fn accounts_index_path_string() -> Result<String, String> {
    Ok(crate::modules::provider_account_index::storage_path::<WorkbuddyAccountIndex>(&get_accounts_index_path()?)?
        .to_string_lossy().into_owned())
}

fn normalize_account_id(account_id: &str) -> Result<String, String> {
    let trimmed = account_id.trim();
    if trimmed.is_empty() {
        return Err("账号 ID 不能为空".to_string());
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains("..") {
        return Err("账号 ID 非法，包含路径字符".to_string());
    }
    let valid = trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.');
    if !valid {
        return Err("账号 ID 非法，仅允许字母/数字/._-".to_string());
    }
    Ok(trimmed.to_string())
}

fn resolve_account_file_path(account_id: &str) -> Result<PathBuf, String> {
    let normalized = normalize_account_id(account_id)?;
    Ok(get_accounts_dir()?.join(format!("{}.json", normalized)))
}

pub fn load_account(account_id: &str) -> Option<WorkbuddyAccount> {
    let account_path = resolve_account_file_path(account_id).ok()?;
    if !account_path.exists() {
        return None;
    }
    let content = fs::read_to_string(&account_path).ok()?;
    match crate::modules::secure_account_storage::deserialize_account_file::<WorkbuddyAccount>(
        &account_path,
        &content,
    ) {
        Ok((account, needs_rotation)) => {
            if needs_rotation {
                let account_for_rewrite = account.clone();
                crate::modules::deferred_account_rewrite::schedule_account_rewrite_if_unchanged(
                    "workbuddy",
                    account_for_rewrite.id.clone(),
                    account_path.clone(),
                    content.as_bytes(),
                    move || {
                        crate::modules::secure_account_storage::serialize_account_file(
                            "workbuddy",
                            &account_for_rewrite,
                        )
                    },
                );
            }
            Some(account)
        }
        Err(_) => None,
    }
}

/// Credential fingerprint never leaves the authority/storage boundary.
pub(crate) fn credential_fingerprint(account: &WorkbuddyAccount) -> [u8; 32] {
    let bytes = serde_json::to_vec(&(
        account.credential_generation, &account.access_token, &account.refresh_token,
        &account.token_type, account.expires_at, &account.domain, &account.uid,
        &account.enterprise_id,
    )).expect("credential tuple serializes");
    Sha256::digest(bytes).into()
}

fn merge_snapshot_update(
    expected: &WorkbuddyAccount,
    updated: &WorkbuddyAccount,
    latest: &WorkbuddyAccount,
) -> Result<WorkbuddyAccount, String> {
    let before = serde_json::to_value(expected).map_err(|e| e.to_string())?;
    let after = serde_json::to_value(updated).map_err(|e| e.to_string())?;
    let mut merged = serde_json::to_value(latest).map_err(|e| e.to_string())?;
    let target = merged.as_object_mut().ok_or("invalid_account")?;
    let before = before.as_object().ok_or("invalid_account")?;
    let after = after.as_object().ok_or("invalid_account")?;
    let administrative_only = before.keys().chain(after.keys())
        .filter(|key| before.get(*key) != after.get(*key))
        .all(|key| matches!(key.as_str(), "tags" | "last_used" | "last_switched_at" | "last_checkin_time" | "checkin_streak" | "checkin_rewards" | "web_session_enabled"));
    if !administrative_only && credential_fingerprint(expected) != credential_fingerprint(latest) {
        return Err("credentials_changed".to_string());
    }
    // Apply only the operation's delta. Omitted optional fields are real removals.
    for key in before.keys().chain(after.keys()) {
        if before.get(key) != after.get(key) && key != "credential_generation" {
            match after.get(key) {
                Some(value) => { target.insert(key.clone(), value.clone()); }
                None => { target.remove(key); }
            }
        }
    }
    let mut merged: WorkbuddyAccount = serde_json::from_value(merged).map_err(|e| e.to_string())?;
    merged.last_used = merged.last_used.max(latest.last_used);
    merged.last_switched_at = merged.last_switched_at.max(latest.last_switched_at);
    merged.credential_generation = latest.credential_generation;
    if credential_fingerprint(&merged) != credential_fingerprint(latest)
        || updated.credential_generation > expected.credential_generation {
        merged.credential_generation = latest.credential_generation.checked_add(1)
            .ok_or("credential_generation_overflow")?;
    }
    if latest.status_reason.as_deref() == Some(STATUS_REASON_REFRESH_TOKEN_REVOKED)
        && updated.access_token == latest.access_token
        && updated.refresh_token == latest.refresh_token
        && updated.credential_generation <= expected.credential_generation {
        // A later access rejection/metadata response cannot downgrade evidence
        // of a rejected refresh credential or clear it with an access probe.
        merged.status = latest.status.clone();
        merged.status_reason = latest.status_reason.clone();
        merged.quota_query_last_error = latest.quota_query_last_error.clone();
        merged.quota_query_last_error_at = latest.quota_query_last_error_at;
    }
    Ok(merged)
}

fn save_snapshot_at(
    path: &Path,
    expected: &WorkbuddyAccount,
    updated: &WorkbuddyAccount,
) -> Result<WorkbuddyAccount, String> {
    save_snapshot_at_with(path, expected, updated, |content| {
        let value: Value = serde_json::from_str(content).map_err(|e| e.to_string())?;
        if value.get("ciphertext").is_some() {
            crate::modules::secure_account_storage::deserialize_encrypted_snapshot(content)
        } else {
            serde_json::from_value(value).map_err(|e| e.to_string())
        }
    }, |account| crate::modules::secure_account_storage::serialize_account_file("workbuddy", account))
}

fn save_snapshot_at_with(
    path: &Path,
    expected: &WorkbuddyAccount,
    updated: &WorkbuddyAccount,
    decode: impl Fn(&str) -> Result<WorkbuddyAccount, String>,
    mut encode: impl FnMut(&WorkbuddyAccount) -> Result<String, String>,
) -> Result<WorkbuddyAccount, String> {
    for _ in 0..16 {
        // A missing/deleted file is never recreated by an in-flight operation.
        let content = fs::read_to_string(path).map_err(|_| "account_not_found".to_string())?;
        let latest = decode(&content)?;
        let merged = merge_snapshot_update(expected, updated, &latest)?;
        let replacement = encode(&merged)?;
        // Exact-byte CAS is stronger than a hash CAS, and uses the shared path lock
        // also used by deletion and deferred credential encryption rewrites.
        if crate::modules::atomic_write::replace_secret_string_if_matches(path, Some(&content), Some(&replacement))? {
            return Ok(merged);
        }
    }
    Err("account_busy".to_string())
}

pub(crate) fn save_account_snapshot(
    expected: &WorkbuddyAccount,
    updated: &WorkbuddyAccount,
) -> Result<WorkbuddyAccount, String> {
    let _lock = WORKBUDDY_ACCOUNT_INDEX_LOCK.lock().map_err(|_| "account_busy".to_string())?;
    let saved = save_snapshot_at(&resolve_account_file_path(&expected.id)?, expected, updated)?;
    let mut index = load_account_index();
    refresh_summary(&mut index, &saved);
    save_account_index(&index)?;
    Ok(saved)
}

fn save_account_file(account: &WorkbuddyAccount) -> Result<(), String> {
    let path = resolve_account_file_path(&account.id)?;
    if let Some(latest) = load_account(&account.id) {
        save_snapshot_at(&path, &latest, account)?;
    } else {
        let content = crate::modules::secure_account_storage::serialize_account_file("workbuddy", account)?;
        if !crate::modules::atomic_write::replace_secret_string_if_matches(&path, None, Some(&content))? {
            return Err("credentials_changed".to_string());
        }
    }
    Ok(())
}

// Record credential-switch success separately from refresh activity.
pub fn touch_last_used(account_id: &str) -> Result<(), String> {
    let mut account = load_account(account_id)
        .ok_or_else(|| format!("WorkBuddy account not found: {}", account_id))?;
    let expected = account.clone();
    account.last_switched_at = Some(now_ts());
    save_account_snapshot(&expected, &account)?;
    Ok(())
}

fn delete_account_file(account_id: &str) -> Result<(), String> {
    let path = resolve_account_file_path(account_id)?;
    if path.exists() {
        crate::modules::atomic_write::remove_file_locked(&path)
            .map_err(|e| format!("删除账号文件失败:{}", e))?;
    }
    Ok(())
}

fn load_account_index() -> WorkbuddyAccountIndex {
    load_account_index_checked().unwrap_or_else(|error| {
        logger::log_warn(&format!("[Workbuddy Account] {error}"));
        WorkbuddyAccountIndex::new()
    })
}

fn load_account_index_checked() -> Result<WorkbuddyAccountIndex, String> {
    crate::modules::provider_account_index::checked(
        &get_accounts_index_path()?,
        crate::modules::provider_index_maintenance::schedule,
        repair_account_index_from_details,
        |index| index.accounts.is_empty(),
    )
}

fn save_account_index(index: &WorkbuddyAccountIndex) -> Result<(), String> {
    crate::modules::provider_account_index::save(&get_accounts_index_path()?, index)
}

fn repair_account_index_from_details(reason: &str) -> Option<WorkbuddyAccountIndex> {
    let accounts_dir = get_accounts_dir().ok()?;
    let mut accounts = crate::modules::account_index_repair::load_accounts_from_details(
        &accounts_dir,
        |account_id| load_account(account_id),
    )
    .ok()?;

    if accounts.is_empty() {
        return None;
    }

    crate::modules::account_index_repair::sort_accounts_by_recency(
        &mut accounts,
        |account| account.last_used,
        |account| account.created_at,
        |account| account.id.as_str(),
    );

    let mut index = WorkbuddyAccountIndex::new();
    index.accounts = accounts.iter().map(|account| account.summary()).collect();

    if let Err(error) = save_account_index(&index) {
        logger::log_warn(&format!("[Workbuddy Account] 保存恢复索引失败: reason={reason}, error={error}"));
        return None;
    }
    logger::log_info(&format!(
        "[Workbuddy Account] 已恢复账号索引: reason={reason}, accounts={}",
        index.accounts.len()
    ));
    Some(index)
}

fn refresh_summary(index: &mut WorkbuddyAccountIndex, account: &WorkbuddyAccount) {
    if let Some(summary) = index.accounts.iter_mut().find(|item| item.id == account.id) {
        *summary = account.summary();
        return;
    }
    index.accounts.push(account.summary());
}

fn upsert_account_record(account: WorkbuddyAccount) -> Result<WorkbuddyAccount, String> {
    let _credential_guard = crate::modules::workbuddy_session_authority::try_credential_write(&account.id)?;
    let _lock = WORKBUDDY_ACCOUNT_INDEX_LOCK
        .lock()
        .map_err(|_| "获取 WorkBuddy 账号锁失败".to_string())?;
    let mut index = load_account_index();
    save_account_file(&account)?;
    let account = load_account(&account.id).ok_or("account_not_found")?;
    refresh_summary(&mut index, &account);
    save_account_index(&index)?;
    Ok(account)
}

fn normalize_non_empty(value: Option<&str>) -> Option<String> {
    value.and_then(|raw| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn normalize_identity(value: Option<&str>) -> Option<String> {
    normalize_non_empty(value).map(|v| v.to_lowercase())
}

fn normalize_email_identity(value: Option<&str>) -> Option<String> {
    normalize_non_empty(value).and_then(|raw| {
        let lowered = raw.to_lowercase();
        if lowered.contains('@') {
            Some(lowered)
        } else {
            None
        }
    })
}

fn account_matches_payload_identity(
    existing_uid: Option<&String>,
    existing_email: Option<&String>,
    incoming_uid: Option<&String>,
    incoming_email: Option<&String>,
) -> bool {
    if let (Some(existing), Some(incoming)) = (existing_uid, incoming_uid) {
        if existing == incoming {
            return true;
        }
    }
    if let (Some(existing), Some(incoming)) = (existing_email, incoming_email) {
        if existing == incoming {
            if let (Some(eu), Some(iu)) = (existing_uid, incoming_uid) {
                if eu != iu {
                    return false;
                }
            }
            return true;
        }
    }
    false
}

fn accounts_are_duplicates(left: &WorkbuddyAccount, right: &WorkbuddyAccount) -> bool {
    let left_uid = normalize_identity(left.uid.as_deref());
    let right_uid = normalize_identity(right.uid.as_deref());
    let left_email = normalize_email_identity(Some(left.email.as_str()));
    let right_email = normalize_email_identity(Some(right.email.as_str()));

    let uid_conflict = matches!(
        (left_uid.as_ref(), right_uid.as_ref()),
        (Some(l), Some(r)) if l != r
    );
    let email_conflict = matches!(
        (left_email.as_ref(), right_email.as_ref()),
        (Some(l), Some(r)) if l != r
    );
    if uid_conflict || email_conflict {
        return false;
    }

    let uid_match = matches!(
        (left_uid.as_ref(), right_uid.as_ref()),
        (Some(l), Some(r)) if l == r
    );
    let email_match = matches!(
        (left_email.as_ref(), right_email.as_ref()),
        (Some(l), Some(r)) if l == r
    );

    uid_match || email_match
}

fn merge_string_list(
    primary: Option<Vec<String>>,
    secondary: Option<Vec<String>>,
) -> Option<Vec<String>> {
    let mut merged = Vec::new();
    let mut seen = HashSet::new();
    for source in [primary, secondary] {
        if let Some(values) = source {
            for value in values {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let key = trimmed.to_lowercase();
                if seen.insert(key) {
                    merged.push(trimmed.to_string());
                }
            }
        }
    }
    if merged.is_empty() {
        None
    } else {
        Some(merged)
    }
}

fn fill_if_none<T: Clone>(target: &mut Option<T>, source: &Option<T>) {
    if target.is_none() {
        *target = source.clone();
    }
}

fn merge_duplicate_account(primary: &mut WorkbuddyAccount, dup: &WorkbuddyAccount) {
    if primary.email.trim().is_empty() && !dup.email.trim().is_empty() {
        primary.email = dup.email.clone();
    }
    if primary.access_token.trim().is_empty() && !dup.access_token.trim().is_empty() {
        primary.access_token = dup.access_token.clone();
    }
    fill_if_none(&mut primary.uid, &dup.uid);
    fill_if_none(&mut primary.nickname, &dup.nickname);
    fill_if_none(&mut primary.enterprise_id, &dup.enterprise_id);
    fill_if_none(&mut primary.enterprise_name, &dup.enterprise_name);
    fill_if_none(&mut primary.refresh_token, &dup.refresh_token);
    fill_if_none(&mut primary.token_type, &dup.token_type);
    fill_if_none(&mut primary.expires_at, &dup.expires_at);
    fill_if_none(&mut primary.domain, &dup.domain);
    fill_if_none(&mut primary.plan_type, &dup.plan_type);
    fill_if_none(&mut primary.dosage_notify_code, &dup.dosage_notify_code);
    fill_if_none(&mut primary.payment_type, &dup.payment_type);
    fill_if_none(&mut primary.quota_raw, &dup.quota_raw);
    fill_if_none(&mut primary.auth_raw, &dup.auth_raw);
    fill_if_none(&mut primary.profile_raw, &dup.profile_raw);
    fill_if_none(&mut primary.usage_raw, &dup.usage_raw);
    fill_if_none(&mut primary.status, &dup.status);
    fill_if_none(
        &mut primary.quota_query_last_error,
        &dup.quota_query_last_error,
    );
    fill_if_none(
        &mut primary.quota_query_last_error_at,
        &dup.quota_query_last_error_at,
    );
    primary.tags = merge_string_list(primary.tags.clone(), dup.tags.clone());
    primary.created_at = primary.created_at.min(dup.created_at);
    primary.last_used = primary.last_used.max(dup.last_used);
    primary.last_switched_at = primary.last_switched_at.max(dup.last_switched_at);
}

fn choose_primary_account_index(group: &[usize], accounts: &[WorkbuddyAccount]) -> usize {
    group
        .iter()
        .copied()
        .max_by(|l, r| {
            accounts[*l]
                .last_used
                .cmp(&accounts[*r].last_used)
                .then_with(|| accounts[*r].created_at.cmp(&accounts[*l].created_at))
        })
        .unwrap_or(group[0])
}

fn normalize_account_index(index: &mut WorkbuddyAccountIndex) -> Vec<WorkbuddyAccount> {
    let mut loaded = Vec::new();
    let mut seen = HashSet::new();
    for summary in &index.accounts {
        if !seen.insert(summary.id.clone()) {
            continue;
        }
        if let Some(account) = load_account(&summary.id) {
            loaded.push(account);
        }
    }
    if loaded.len() <= 1 {
        index.accounts = loaded.iter().map(|a| a.summary()).collect();
        return loaded;
    }

    let mut parents: Vec<usize> = (0..loaded.len()).collect();
    fn find(parents: &mut [usize], idx: usize) -> usize {
        let p = parents[idx];
        if p == idx {
            return idx;
        }
        let root = find(parents, p);
        parents[idx] = root;
        root
    }
    fn union(parents: &mut [usize], l: usize, r: usize) {
        let lr = find(parents, l);
        let rr = find(parents, r);
        if lr != rr {
            parents[rr] = lr;
        }
    }

    let total = loaded.len();
    for l in 0..total {
        for r in (l + 1)..total {
            if accounts_are_duplicates(&loaded[l], &loaded[r]) {
                union(&mut parents, l, r);
            }
        }
    }

    let mut grouped: HashMap<usize, Vec<usize>> = HashMap::new();
    for idx in 0..total {
        let root = find(&mut parents, idx);
        grouped.entry(root).or_default().push(idx);
    }

    let mut processed = HashSet::new();
    let mut normalized = Vec::new();
    let mut removed_ids = Vec::new();
    for idx in 0..total {
        let root = find(&mut parents, idx);
        if !processed.insert(root) {
            continue;
        }
        let Some(group) = grouped.get(&root) else {
            continue;
        };
        if group.len() == 1 {
            normalized.push(loaded[group[0]].clone());
            continue;
        }
        let primary_idx = choose_primary_account_index(group, &loaded);
        let mut primary = loaded[primary_idx].clone();
        for member in group {
            if *member == primary_idx {
                continue;
            }
            merge_duplicate_account(&mut primary, &loaded[*member]);
            removed_ids.push(loaded[*member].id.clone());
        }
        normalized.push(primary);
    }

    if !removed_ids.is_empty() {
        let guards = loaded.iter().map(|account| crate::modules::workbuddy_session_authority::try_credential_write(&account.id))
            .collect::<Result<Vec<_>, _>>();
        let Ok(_guards) = guards else { return loaded; };
        for acc in &normalized {
            if let Some(expected) = loaded.iter().find(|before| before.id == acc.id) {
                if save_snapshot_at(&resolve_account_file_path(&acc.id).unwrap_or_default(), expected, acc).is_err() {
                    return loaded;
                }
            }
        }
        for id in &removed_ids {
            let _ = delete_account_file(id);
        }
        logger::log_warn(&format!(
            "[WorkBuddy Account] 检测到重复账号并已合并:removed_ids={}",
            removed_ids.join(",")
        ));
    }

    index.accounts = normalized.iter().map(|a| a.summary()).collect();
    normalized
}

pub fn list_accounts() -> Vec<WorkbuddyAccount> {
    let mut index = load_account_index();
    let had_index_accounts = !index.accounts.is_empty();
    let index_before_normalize = serde_json::to_vec(&index).ok();
    let accounts = normalize_account_index(&mut index);
    if had_index_accounts && accounts.is_empty() {
        logger::log_warn(
            "[WorkBuddy Account] 账号索引中存在账号，但详情文件均无法读取，已跳过空索引写回",
        );
        return accounts;
    }
    let index_changed = index_before_normalize
        .as_ref()
        .map(|before| Some(before.as_slice()) != serde_json::to_vec(&index).ok().as_deref())
        .unwrap_or(true);
    if index_changed {
        if let Err(err) = save_account_index(&index) {
            logger::log_warn(&format!("[WorkBuddy Account] 保存账号索引失败:{}", err));
        }
    }
    accounts
}

pub fn list_accounts_checked() -> Result<Vec<WorkbuddyAccount>, String> {
    let mut index = load_account_index_checked()?;
    let had_index_accounts = !index.accounts.is_empty();
    let index_before_normalize = serde_json::to_vec(&index).ok();
    let accounts = normalize_account_index(&mut index);
    if had_index_accounts && accounts.is_empty() {
        return Err("WorkBuddy 账号索引中存在账号，但详情文件均无法读取；已保留前端缓存，请从账号备份或本地账号文件恢复。".to_string());
    }
    let index_changed = index_before_normalize
        .as_ref()
        .map(|before| Some(before.as_slice()) != serde_json::to_vec(&index).ok().as_deref())
        .unwrap_or(true);
    if index_changed {
        if let Err(err) = save_account_index(&index) {
            logger::log_warn(&format!("[WorkBuddy Account] 保存账号索引失败:{}", err));
        }
    }
    Ok(accounts)
}

fn apply_payload(account: &mut WorkbuddyAccount, payload: WorkbuddyOAuthCompletePayload) {
    let incoming_email = payload.email.trim().to_string();
    if !incoming_email.is_empty() {
        account.email = incoming_email;
    }
    account.uid = payload.uid;
    account.nickname = payload.nickname;
    account.enterprise_id = payload.enterprise_id;
    account.enterprise_name = payload.enterprise_name;
    account.access_token = payload.access_token;
    account.refresh_token = payload.refresh_token;
    account.token_type = payload.token_type;
    account.expires_at = payload.expires_at;
    account.domain = payload.domain;
    if payload.plan_type.is_some() {
        account.plan_type = payload.plan_type;
    }
    if payload.dosage_notify_code.is_some() {
        account.dosage_notify_code = payload.dosage_notify_code;
    }
    if payload.dosage_notify_zh.is_some() {
        account.dosage_notify_zh = payload.dosage_notify_zh;
    }
    if payload.dosage_notify_en.is_some() {
        account.dosage_notify_en = payload.dosage_notify_en;
    }
    if payload.payment_type.is_some() {
        account.payment_type = payload.payment_type;
    }
    if payload.quota_raw.is_some() {
        account.quota_raw = payload.quota_raw;
    }
    account.auth_raw = payload.auth_raw;
    if payload.profile_raw.is_some() {
        account.profile_raw = payload.profile_raw;
    }
    if payload.usage_raw.is_some() {
        account.usage_raw = payload.usage_raw;
    }
    account.status = payload.status;
    account.status_reason = payload.status_reason;
    account.last_used = now_ts();
}

pub fn upsert_account(payload: WorkbuddyOAuthCompletePayload) -> Result<WorkbuddyAccount, String> {
    let now = now_ts();
    let mut index = load_account_index();

    let incoming_uid = normalize_identity(payload.uid.as_deref());
    let incoming_email = normalize_email_identity(Some(payload.email.as_str()));

    let identity_seed = incoming_uid
        .clone()
        .or_else(|| incoming_email.clone())
        .unwrap_or_else(|| "workbuddy_user".to_string())
        .to_lowercase();
    let generated_id = format!("workbuddy_{:x}", md5::compute(identity_seed.as_bytes()));

    let account_id = index
        .accounts
        .iter()
        .filter_map(|item| load_account(&item.id))
        .find(|account| {
            let existing_uid = normalize_identity(account.uid.as_deref());
            let existing_email = normalize_email_identity(Some(account.email.as_str()));
            account_matches_payload_identity(
                existing_uid.as_ref(),
                existing_email.as_ref(),
                incoming_uid.as_ref(),
                incoming_email.as_ref(),
            )
        })
        .map(|a| a.id)
        .unwrap_or(generated_id);

    let _credential_guard = crate::modules::workbuddy_session_authority::try_credential_write(&account_id)?;
    let _lock = WORKBUDDY_ACCOUNT_INDEX_LOCK.lock().map_err(|_| "account_busy")?;
    let mut index = load_account_index();
    let existing = load_account(&account_id);
    let tags = existing.as_ref().and_then(|a| a.tags.clone());
    let created_at = existing.as_ref().map(|a| a.created_at).unwrap_or(now);

    let mut account = existing.unwrap_or(WorkbuddyAccount {
        credential_generation: 0,
        last_switched_at: None,
        id: account_id.clone(),
        email: payload.email.clone(),
        uid: payload.uid.clone(),
        nickname: payload.nickname.clone(),
        enterprise_id: payload.enterprise_id.clone(),
        enterprise_name: payload.enterprise_name.clone(),
        tags,
        access_token: payload.access_token.clone(),
        refresh_token: payload.refresh_token.clone(),
        token_type: payload.token_type.clone(),
        expires_at: payload.expires_at,
        domain: payload.domain.clone(),
        plan_type: payload.plan_type.clone(),
        dosage_notify_code: payload.dosage_notify_code.clone(),
        dosage_notify_zh: payload.dosage_notify_zh.clone(),
        dosage_notify_en: payload.dosage_notify_en.clone(),
        payment_type: payload.payment_type.clone(),
        quota_raw: payload.quota_raw.clone(),
        auth_raw: payload.auth_raw.clone(),
        profile_raw: payload.profile_raw.clone(),
        usage_raw: payload.usage_raw.clone(),
        status: payload.status.clone(),
        status_reason: payload.status_reason.clone(),
        quota_query_last_error: None,
        quota_query_last_error_at: None,
        usage_updated_at: None,
        last_checkin_time: None,
        checkin_streak: None,
        checkin_rewards: None,
        created_at,
        last_used: now,
        web_session_enabled: None,
    });

    apply_payload(&mut account, payload);
    account.id = account_id;
    account.created_at = created_at;
    account.last_used = now;

    save_account_file(&account)?;
    let account = load_account(&account.id).ok_or("account_not_found")?;
    refresh_summary(&mut index, &account);
    save_account_index(&index)?;

    logger::log_info(&format!(
        "WorkBuddy 账号已保存:id={}, email={}",
        account.id, account.email
    ));
    Ok(account)
}

fn revoked_retry_pending(account: &WorkbuddyAccount) -> bool {
    account
        .quota_query_last_error_at
        .map(|flagged_at| {
            chrono::Utc::now().timestamp_millis() - flagged_at < REVOKED_RETRY_INTERVAL_MS
        })
        .unwrap_or(false)
}

/// 会话已被服务端拒绝时展示给用户的原因与恢复方式。
fn revoked_session_message() -> String {
    "登录已失效：refresh token 已被服务端吊销。请在 Cockpit Tools 重新登录该账号，或在官方客户端登录后点击「本机导入」。"
        .to_string()
}

fn revoked_switch_message(account: &WorkbuddyAccount) -> String {
    format!(
        "账号「{}」的登录已失效（refresh token 已被服务端吊销）。为避免把官方客户端也登出，已取消切换。请在 Cockpit Tools 重新登录该账号，或在官方客户端登录后点击「本机导入」。",
        account.email
    )
}

fn refresh_result(account: WorkbuddyAccount) -> Result<WorkbuddyAccount, String> {
    if account.status_reason.as_deref() == Some(STATUS_REASON_REFRESH_TOKEN_REVOKED) {
        return Err(revoked_session_message());
    }
    Ok(account)
}

/// `force_rotate` 用于切换前已确认 token 被拒绝的场景：不受失效退避窗口限制，立即重试。
pub(crate) async fn refresh_account_token_unlocked(
    account_id: &str,
    force_rotate: bool,
) -> Result<WorkbuddyAccount, String> {
    let started_at = Instant::now();
    let mut account = load_account(account_id).ok_or_else(|| "账号不存在".to_string())?;
    logger::log_info(&format!(
        "[WorkBuddy Refresh] 开始刷新账号:id={}, email={}",
        account.id, account.email
    ));

    // Never independently refresh the active desktop/shared session. Reading a
    // newer same-UID client snapshot is safe; rotating its one-use token is not.
    account = sync_official_client_snapshot(&account)?;
    if let Some(reason) = desktop_account_unavailable_reason(&account) {
        return Err(reason);
    }
    let was_revoked =
        account.status_reason.as_deref() == Some(STATUS_REASON_REFRESH_TOKEN_REVOKED);
    if was_revoked && !force_rotate && revoked_retry_pending(&account) {
        logger::log_info(&format!(
            "[WorkBuddy Refresh] 会话已被服务端拒绝，未到重试时间，本轮跳过: id={}",
            account.id
        ));
        return refresh_result(account);
    }

    let (payload, quota_refresh_error) = if was_revoked {
        workbuddy_oauth::refresh_payload_for_account_forced(&account).await?
    } else {
        workbuddy_oauth::refresh_payload_for_account(&account).await?
    };
    let usage_refreshed = quota_refresh_error.is_none()
        && (payload.quota_raw.is_some() || payload.usage_raw.is_some());
    // OAuth may already have checkpointed a rotation. Merge metadata against
    // that exact credential generation, not the predecessor read before await.
    let expected = load_account(account_id).ok_or("account_not_found")?;
    if expected.access_token != payload.access_token || expected.refresh_token != payload.refresh_token {
        return Err("credentials_changed".to_string());
    }
    account = expected.clone();
    let tags = account.tags.clone();
    let created_at = account.created_at;
    apply_payload(&mut account, payload);
    let source_error = quota_refresh_error.clone();
    let now_ms = chrono::Utc::now().timestamp_millis();
    if let Some(err) = quota_refresh_error {
        account.quota_query_last_error = Some(err);
        account.quota_query_last_error_at = Some(now_ms);
    } else {
        account.quota_query_last_error = None;
        account.quota_query_last_error_at = None;
    }
    // 会话被服务端拒绝时给出可操作的原因，而不是只留下连续的 401。
    if account.status_reason.as_deref() == Some(STATUS_REASON_REFRESH_TOKEN_REVOKED) {
        account.quota_query_last_error = Some(revoked_session_message());
        account.quota_query_last_error_at = Some(now_ms);
    }
    account.tags = tags;
    account.created_at = created_at;
    let refreshed_at = now_ts();
    if usage_refreshed {
        account.usage_updated_at = Some(refreshed_at);
    }
    account.last_used = refreshed_at;

    // 先保存失效状态，再向调用方报错；不能把跳过或失败的刷新记为成功。
    let updated = refresh_result(save_account_snapshot(&expected, &account)?)?;
    if let Some(error) = source_error {
        return Err(error);
    }
    logger::log_info(&format!(
        "[WorkBuddy Refresh] 刷新完成:id={}, email={}, elapsed={}ms",
        updated.id,
        updated.email,
        started_at.elapsed().as_millis()
    ));
    Ok(updated)
}

pub async fn refresh_account_token(account_id: &str) -> Result<WorkbuddyAccount, String> {
    crate::modules::workbuddy_session_authority::refresh_account(account_id, false).await
}

pub async fn refresh_all_tokens() -> Result<Vec<(String, Result<WorkbuddyAccount, String>)>, String>
{
    use futures::future::join_all;
    use std::sync::Arc;
    use tokio::sync::Semaphore;

    const MAX_CONCURRENT: usize = 5;
    let accounts = list_accounts();
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT));
    let tasks: Vec<_> = accounts
        .into_iter()
        .map(|account| {
            let id = account.id;
            let semaphore = semaphore.clone();
            async move {
                let _permit = semaphore
                    .acquire_owned()
                    .await
                    .map_err(|e| format!("获取并发许可失败:{}", e))?;
                let result = refresh_account_token(&id).await;
                Ok::<(String, Result<WorkbuddyAccount, String>), String>((id, result))
            }
        })
        .collect();

    let mut results = Vec::with_capacity(tasks.len());
    for task in join_all(tasks).await {
        match task {
            Ok(item) => results.push(item),
            Err(err) => return Err(err),
        }
    }
    Ok(results)
}

pub fn remove_account(account_id: &str) -> Result<(), String> {
    let _lock = WORKBUDDY_ACCOUNT_INDEX_LOCK
        .lock()
        .map_err(|_| "获取 WorkBuddy 账号锁失败".to_string())?;
    let mut index = load_account_index();
    index.accounts.retain(|item| item.id != account_id);
    save_account_index(&index)?;
    delete_account_file(account_id)?;
    Ok(())
}

pub fn remove_accounts(account_ids: &[String]) -> Result<(), String> {
    for id in account_ids {
        remove_account(id)?;
    }
    Ok(())
}

pub fn update_account_tags(
    account_id: &str,
    tags: Vec<String>,
) -> Result<WorkbuddyAccount, String> {
    let mut account = load_account(account_id).ok_or_else(|| "账号不存在".to_string())?;
    let expected = account.clone();
    account.tags = Some(tags);
    account.last_used = now_ts();
    save_account_snapshot(&expected, &account)
}

pub fn import_from_json(json_content: &str) -> Result<Vec<WorkbuddyAccount>, String> {
    if let Ok(account) = serde_json::from_str::<WorkbuddyAccount>(json_content) {
        let saved = upsert_account_record(account)?;
        return Ok(vec![saved]);
    }

    if let Ok(accounts) = serde_json::from_str::<Vec<WorkbuddyAccount>>(json_content) {
        let mut result = Vec::new();
        for account in accounts {
            let saved = upsert_account_record(account)?;
            result.push(saved);
        }
        return Ok(result);
    }

    if let Ok(value) = serde_json::from_str::<Value>(json_content) {
        return import_from_json_value(value);
    }

    Err("无法解析 WorkBuddy JSON 导入内容".to_string())
}

fn import_from_json_value(value: Value) -> Result<Vec<WorkbuddyAccount>, String> {
    match value {
        Value::Array(items) => {
            if items.is_empty() {
                return Err("导入数组为空".to_string());
            }
            let mut results = Vec::new();
            for (idx, item) in items.into_iter().enumerate() {
                let payload = payload_from_import_value(item)
                    .map_err(|e| format!("第 {} 条记录解析失败: {}", idx + 1, e))?;
                let account = upsert_account_record_from_payload(payload)?;
                results.push(account);
            }
            Ok(results)
        }
        Value::Object(mut obj) => {
            let object_value = Value::Object(obj.clone());
            if let Ok(payload) = payload_from_import_value(object_value) {
                let account = upsert_account_record_from_payload(payload)?;
                return Ok(vec![account]);
            }

            if let Some(accounts) = obj
                .remove("accounts")
                .or_else(|| obj.remove("items"))
                .and_then(|raw| raw.as_array().cloned())
            {
                if accounts.is_empty() {
                    return Err("导入数组为空".to_string());
                }
                let mut results = Vec::new();
                for (idx, item) in accounts.into_iter().enumerate() {
                    let payload = payload_from_import_value(item)
                        .map_err(|e| format!("第 {} 条记录解析失败: {}", idx + 1, e))?;
                    let account = upsert_account_record_from_payload(payload)?;
                    results.push(account);
                }
                return Ok(results);
            }

            Err("无法解析 WorkBuddy 导入对象".to_string())
        }
        _ => Err("WorkBuddy 导入 JSON 必须是对象或数组".to_string()),
    }
}

fn upsert_account_record_from_payload(
    payload: WorkbuddyOAuthCompletePayload,
) -> Result<WorkbuddyAccount, String> {
    drop(
        WORKBUDDY_ACCOUNT_INDEX_LOCK
            .lock()
            .map_err(|_| "获取锁失败".to_string())?,
    );
    let now = now_ts();
    let incoming_uid = normalize_identity(payload.uid.as_deref());
    let incoming_email = normalize_email_identity(Some(payload.email.as_str()));
    let identity_seed = incoming_uid
        .or_else(|| incoming_email)
        .unwrap_or_else(|| "workbuddy_user".to_string());
    let generated_id = format!("workbuddy_{:x}", md5::compute(identity_seed.as_bytes()));

    let account = WorkbuddyAccount {
        credential_generation: 0,
        last_switched_at: None,
        id: generated_id,
        email: payload.email,
        uid: payload.uid,
        nickname: payload.nickname,
        enterprise_id: payload.enterprise_id,
        enterprise_name: payload.enterprise_name,
        tags: None,
        access_token: payload.access_token,
        refresh_token: payload.refresh_token,
        token_type: payload.token_type,
        expires_at: payload.expires_at,
        domain: payload.domain,
        plan_type: payload.plan_type,
        dosage_notify_code: payload.dosage_notify_code,
        dosage_notify_zh: payload.dosage_notify_zh,
        dosage_notify_en: payload.dosage_notify_en,
        payment_type: payload.payment_type,
        quota_raw: payload.quota_raw,
        auth_raw: payload.auth_raw,
        profile_raw: payload.profile_raw,
        usage_raw: payload.usage_raw,
        status: payload.status,
        status_reason: payload.status_reason,
        quota_query_last_error: None,
        quota_query_last_error_at: None,
        usage_updated_at: None,
        last_checkin_time: None,
        checkin_streak: None,
        checkin_rewards: None,
        created_at: now,
        last_used: now,
        web_session_enabled: None,
    };
    upsert_account_record(account)
}

fn payload_from_import_value(raw: Value) -> Result<WorkbuddyOAuthCompletePayload, String> {
    let obj = raw
        .as_object()
        .ok_or_else(|| "导入条目必须是对象".to_string())?;

    let access_token = obj
        .get("access_token")
        .or_else(|| obj.get("accessToken"))
        .or_else(|| obj.get("token"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    if access_token.is_empty() {
        return Err("缺少 access_token".to_string());
    }

    let email = obj
        .get("email")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let uid = obj
        .get("uid")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let nickname = obj
        .get("nickname")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let enterprise_id = obj
        .get("enterprise_id")
        .or_else(|| obj.get("enterpriseId"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let enterprise_name = obj
        .get("enterprise_name")
        .or_else(|| obj.get("enterpriseName"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let refresh_token = obj
        .get("refresh_token")
        .or_else(|| obj.get("refreshToken"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let domain = obj
        .get("domain")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let expires_at = json_object_i64_field(obj, &["expires_at", "expiresAt"]);

    Ok(WorkbuddyOAuthCompletePayload {
        email,
        uid,
        nickname,
        enterprise_id,
        enterprise_name,
        access_token,
        refresh_token,
        token_type: Some("Bearer".to_string()),
        expires_at,
        domain,
        plan_type: None,
        dosage_notify_code: None,
        dosage_notify_zh: None,
        dosage_notify_en: None,
        payment_type: None,
        quota_raw: None,
        auth_raw: obj.get("auth_raw").cloned(),
        profile_raw: obj.get("profile_raw").cloned(),
        usage_raw: obj.get("usage_raw").cloned(),
        status: Some("normal".to_string()),
        status_reason: None,
    })
}

pub fn export_accounts(account_ids: &[String]) -> Result<String, String> {
    let accounts: Vec<WorkbuddyAccount> = account_ids
        .iter()
        .filter_map(|id| load_account(id))
        .collect();
    serde_json::to_string_pretty(&accounts).map_err(|e| format!("导出失败:{}", e))
}

pub fn get_default_workbuddy_data_dir() -> Option<PathBuf> {
    dirs::home_dir().map(|home| home.join(".workbuddy").join("app"))
}

fn get_workbuddy_shared_auth_dir() -> Option<PathBuf> {
    let home = dirs::home_dir()?;
    #[cfg(target_os = "macos")]
    {
        return Some(
            home.join("Library")
                .join("Application Support")
                .join("CodeBuddyExtension")
                .join("Data")
                .join("Public")
                .join("auth"),
        );
    }

    #[cfg(target_os = "windows")]
    {
        return Some(
            home.join("AppData")
                .join("Local")
                .join("CodeBuddyExtension")
                .join("Data")
                .join("Public")
                .join("auth"),
        );
    }

    #[cfg(target_os = "linux")]
    {
        return Some(
            home.join(".local")
                .join("share")
                .join("CodeBuddyExtension")
                .join("Data")
                .join("Public")
                .join("auth"),
        );
    }

    #[allow(unreachable_code)]
    None
}

pub fn get_default_workbuddy_auth_file_path() -> Option<PathBuf> {
    get_workbuddy_shared_auth_dir().map(|dir| dir.join(WORKBUDDY_AUTH_FILE_NAME))
}

fn workbuddy_logout_marker_path(auth_file: &Path) -> PathBuf {
    PathBuf::from(format!("{}.logged-out", auth_file.to_string_lossy()))
}

/// 读取官方客户端当前的登录会话；文件不存在或客户端已登出时返回 None。
fn read_client_session(auth_file: &Path, prepare_key: bool) -> Option<Value> {
    if !auth_file.exists() || workbuddy_logout_marker_path(auth_file).exists() {
        return None;
    }
    let content = fs::read_to_string(auth_file).ok()?;
    let value: Value = serde_json::from_str(&content).ok()?;
    if !workbuddy_auth_crypto::contains_encrypted_wrapper(&value) {
        return Some(value);
    }
    // 读取路径不阻塞等待密钥：拿不到就跳过，后台继续准备，下次再同步。
    if prepare_key && workbuddy_auth_crypto::prepare().is_err() {
        return None;
    }
    workbuddy_auth_crypto::decode_session(&value).ok()
}

fn read_default_client_session(prepare_key: bool) -> Option<Value> {
    let auth_file = get_default_workbuddy_auth_file_path()?;
    read_client_session(&auth_file, prepare_key)
}

/// Read-only authority wrappers: no key preparation, credential writes or login.
pub(crate) fn read_official_client_session() -> Result<Option<Value>, String> {
    let path = get_default_workbuddy_auth_file_path().ok_or("desktop_session_unknown")?;
    if workbuddy_logout_marker_path(&path).try_exists().map_err(|_| "desktop_session_unknown")? {
        return Ok(None);
    }
    if !path.try_exists().map_err(|_| "desktop_session_unknown")? {
        return Ok(None);
    }
    let session = read_client_session(&path, false).ok_or("desktop_session_unknown")?;
    if let (Some(uid), Some(subject)) = (session_uid(&session), session_access_token(&session).and_then(extract_uid_from_jwt)) {
        if normalize_identity(Some(&uid)) != normalize_identity(Some(&subject)) {
            return Err("desktop_session_unknown".to_string());
        }
    }
    Ok(Some(session))
}

pub(crate) fn official_client_session_uid(session: &Value) -> Option<String> {
    session_uid(session)
}

pub(crate) fn desktop_account_unavailable_reason(account: &WorkbuddyAccount) -> Option<String> {
    match crate::modules::provider_current_state::get_current_account_id("workbuddy") {
        Ok(Some(id)) if id == account.id => return Some("desktop_account_in_use".to_string()),
        Err(_) => return Some("desktop_session_unknown".to_string()),
        _ => {}
    }
    // Instances use the same shared auth file. Even a stopped bound instance may
    // be launched independently; do not rotate its session behind its back.
    match crate::modules::workbuddy_instance::load_instance_store() {
        Ok(store) => {
            if store.default_settings.bind_account_id.as_deref() == Some(account.id.as_str())
                || store.instances.iter().any(|instance| instance.bind_account_id.as_deref() == Some(account.id.as_str())) {
                return Some("desktop_account_in_use".to_string());
            }
        }
        Err(_) => return Some("desktop_session_unknown".to_string()),
    }
    match read_official_client_session() {
        Ok(Some(session)) => {
            let Some(uid) = official_client_session_uid(&session) else {
                return Some("desktop_session_unknown".to_string());
            };
            if normalize_identity(Some(&uid)) == normalize_identity(account.uid.as_deref())
                || session_access_token(&session) == Some(account.access_token.as_str()) {
                return Some("desktop_account_in_use".to_string());
            }
            None
        }
        Ok(None) => None,
        Err(reason) => Some(reason),
    }
}

pub(crate) fn sync_official_client_snapshot(account: &WorkbuddyAccount) -> Result<WorkbuddyAccount, String> {
    let Some(session) = read_official_client_session()? else { return Ok(account.clone()); };
    let mut updated = account.clone();
    if adopt_client_session(&mut updated, &session) {
        save_account_snapshot(account, &updated)
    } else {
        Ok(account.clone())
    }
}

pub fn mark_api_auth_rejected(expected: &WorkbuddyAccount) -> Result<(), String> {
    let mut updated = expected.clone();
    if updated.status_reason.as_deref() != Some(STATUS_REASON_REFRESH_TOKEN_REVOKED) {
        updated.status = Some(ACCOUNT_STATUS_ERROR.to_string());
        updated.status_reason = Some("auth_rejected".to_string());
        updated.quota_query_last_error = Some("auth_rejected".to_string());
        updated.quota_query_last_error_at = Some(chrono::Utc::now().timestamp_millis());
    }
    save_account_snapshot(expected, &updated).map(|_| ())
}

fn session_access_token(session: &Value) -> Option<&str> {
    session
        .get("auth")
        .and_then(|auth| auth.get("accessToken").or_else(|| auth.get("access_token")))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn session_uid(session: &Value) -> Option<String> {
    if let Some(uid) = session
        .get("account")
        .and_then(Value::as_object)
        .and_then(|account| json_object_string_field(account, &["uid", "id"]))
    {
        return Some(uid);
    }
    session
        .get("uid")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| session_access_token(session).and_then(extract_uid_from_jwt))
}

fn session_auth_string(session: &Value, keys: &[&str]) -> Option<String> {
    session
        .get("auth")
        .and_then(Value::as_object)
        .and_then(|auth| json_object_string_field(auth, keys))
}

fn session_account_string(session: &Value, keys: &[&str]) -> Option<String> {
    session
        .get("account")
        .and_then(Value::as_object)
        .and_then(|account| json_object_string_field(account, keys))
}

/// 官方客户端持有同一账号的更新会话时采用它。服务端的 refresh token 会轮换，
/// 谁刷新谁拿到新值，另一方的旧值随即失效，所以本地快照必须跟着客户端走；
/// 只接受未过期且不早于本地快照的 token，避免把已轮换的旧值写回。
fn adopt_client_session(account: &mut WorkbuddyAccount, session: &Value) -> bool {
    let Some(client_uid) = session_uid(session) else {
        return false;
    };
    if normalize_identity(Some(client_uid.as_str()))
        != normalize_identity(account.uid.as_deref())
    {
        return false;
    }
    let Some(client_token) = session_access_token(session) else {
        return false;
    };
    if client_token == account.access_token {
        return false;
    }
    let client_issued = workbuddy_oauth::jwt_claim(client_token, "iat");
    let stored_issued = workbuddy_oauth::jwt_claim(&account.access_token, "iat");
    if matches!(
        (client_issued, stored_issued),
        (Some(client), Some(stored)) if client < stored
    ) {
        return false;
    }
    // A known local rotation can share the predecessor's iat second. Never
    // adopt a different same-iat/unknown-iat token after any local rotation.
    if account.credential_generation > 0
        && !matches!((client_issued, stored_issued), (Some(client), Some(stored)) if client > stored) {
        return false;
    }
    let client_expires = workbuddy_oauth::jwt_claim(client_token, "exp");
    if client_expires.is_some_and(|exp| exp <= now_ts()) {
        return false;
    }

    let client_refresh_token = session_auth_string(session, &["refreshToken", "refresh_token"]);
    let has_new_refresh_token = client_refresh_token.as_deref()
        .is_some_and(|token| Some(token) != account.refresh_token.as_deref());
    let was_refresh_revoked =
        account.status_reason.as_deref() == Some(STATUS_REASON_REFRESH_TOKEN_REVOKED);
    account.access_token = client_token.to_string();
    if let Some(refresh_token) = client_refresh_token {
        account.refresh_token = Some(refresh_token);
    }
    if let Some(token_type) = session_auth_string(session, &["tokenType", "token_type"]) {
        account.token_type = Some(token_type);
    }
    if let Some(domain) = session_auth_string(session, &["domain"]) {
        account.domain = Some(domain);
    }
    let expires_at = session
        .get("auth")
        .and_then(Value::as_object)
        .and_then(|auth| json_object_i64_field(auth, &["expiresAt", "expires_at"]))
        .filter(|value| *value > 0)
        .or_else(|| client_expires.map(|exp| exp * 1000));
    if let Some(expires_at) = expires_at {
        account.expires_at = Some(expires_at);
    }
    // 与「本机导入」一致：auth_raw 保存整份登录文件（保留 accounts / allAccounts），
    // profile_raw 保存 account 子对象。
    account.auth_raw = Some(session.clone());
    if let Some(profile) = session.get("account") {
        account.profile_raw = Some(profile.clone());
    }
    if let Some(nickname) = session_account_string(session, &["nickname", "name"]) {
        account.nickname = Some(nickname);
    }
    if let Some(enterprise_id) =
        session_account_string(session, &["enterpriseId", "enterprise_id"])
    {
        account.enterprise_id = Some(enterprise_id);
    }
    if let Some(enterprise_name) =
        session_account_string(session, &["enterpriseName", "enterprise_name"])
    {
        account.enterprise_name = Some(enterprise_name);
    }
    // A changed access token alone cannot restore a revoked refresh credential.
    // Legacy snapshots without local rotation history may adopt a new login pair.
    // Known rotations still require a successful exchange or explicit re-login/import.
    if !was_refresh_revoked || (account.credential_generation == 0 && has_new_refresh_token) {
        account.status = Some("normal".to_string());
        account.status_reason = None;
        account.quota_query_last_error = None;
        account.quota_query_last_error_at = None;
    }
    true
}

/// 采用客户端会话并落盘；返回是否拿到了更新的会话。
fn capture_client_session_for_account(account: &mut WorkbuddyAccount, session: &Value) -> bool {
    let expected = account.clone();
    if !adopt_client_session(account, session) {
        return false;
    }
    match save_account_snapshot(&expected, account) {
        Ok(saved) => {
            *account = saved;
            logger::log_info(&format!(
                "[WorkBuddy Account] 已采用官方客户端的最新会话: id={}, email={}",
                account.id, account.email
            ));
            true
        }
        Err(error) => {
            logger::log_warn(&format!(
                "[WorkBuddy Account] 保存官方客户端会话失败: id={}, error={}",
                account.id, error
            ));
            false
        }
    }
}

/// 把官方客户端登录文件中的最新会话回写到同一 uid 的本地账号。
fn capture_client_sessions(auth_file: &Path, prepare_key: bool) -> bool {
    let Some(session) = read_client_session(auth_file, prepare_key) else {
        return false;
    };
    let mut adopted_any = false;
    for account in list_accounts() {
        let mut updated = account;
        adopted_any |= capture_client_session_for_account(&mut updated, &session);
    }
    adopted_any
}

/// Cockpit Tools 轮换了某账号的 token 后，如果官方客户端的登录文件正是该账号，
/// 把新会话写回，避免客户端继续持有已被轮换掉的旧值而被登出。
fn push_rotated_tokens_to_client(account: &WorkbuddyAccount) -> Result<bool, String> {
    let Some(session) = read_default_client_session(false) else {
        return Ok(false);
    };
    let same_account = session_uid(&session)
        .map(|client_uid| {
            normalize_identity(Some(client_uid.as_str()))
                == normalize_identity(account.uid.as_deref())
        })
        .unwrap_or(false);
    if !same_account {
        return Ok(false);
    }
    let mut latest = account.clone();
    // 客户端那一份更新时以它为准，无需回写。
    if capture_client_session_for_account(&mut latest, &session) {
        return Ok(false);
    }
    if session_access_token(&session) == Some(account.access_token.as_str()) {
        return Ok(false);
    }
    let auth_file = get_default_workbuddy_auth_file_path()
        .ok_or_else(|| "无法定位默认 WorkBuddy 登录信息路径".to_string())?;
    write_account_to_auth_file(account, &auth_file)?;
    logger::log_info(&format!(
        "[WorkBuddy Account] 已把轮换后的会话写回官方客户端: id={}",
        account.id
    ));
    Ok(true)
}

/// 旧版「WorkBuddy 登录」拿到的是 CodeBuddy 身份域的 token；登录会话域为
/// `www.workbuddy.cn` 的新版官方客户端收到后，业务接口会返回 401 并登出。
fn legacy_realm_block_reason(account: &WorkbuddyAccount) -> Option<String> {
    let account_domain = account
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|domain| !domain.is_empty())?;
    let legacy_codebuddy_realm = account_domain.eq_ignore_ascii_case("www.codebuddy.cn")
        || account_domain.eq_ignore_ascii_case("copilot.tencent.com");
    if !legacy_codebuddy_realm {
        return None;
    }
    let session = read_default_client_session(false)?;
    let client_domain = session_auth_string(&session, &["domain"])?;
    if !client_domain.eq_ignore_ascii_case(WORKBUDDY_CLIENT_DOMAIN) {
        return None;
    }
    Some(format!(
        "账号「{}」是通过旧的登录方式添加的（{} 身份域），当前官方客户端使用 {} 身份域，切换后会被客户端登出。请在 Cockpit Tools 重新登录该账号，或在官方客户端登录后点击「本机导入」。",
        account.email, account_domain, client_domain
    ))
}

/// 切换前把轮换得到的新会话写入账号快照。
fn apply_rotated_auth(
    account: &mut WorkbuddyAccount,
    rotated: &workbuddy_oauth::WorkbuddyRotatedAuth,
) {
    account.access_token = rotated.access_token.clone();
    if let Some(refresh_token) = rotated
        .refresh_token
        .as_ref()
        .filter(|value| !value.trim().is_empty())
    {
        account.refresh_token = Some(refresh_token.clone());
    }
    if let Some(token_type) = rotated
        .token_type
        .as_ref()
        .filter(|value| !value.trim().is_empty())
    {
        account.token_type = Some(token_type.clone());
    }
    if let Some(expires_at) = rotated.expires_at {
        account.expires_at = Some(expires_at);
    }
    if let Some(domain) = rotated
        .domain
        .as_ref()
        .filter(|value| !value.trim().is_empty())
    {
        account.domain = Some(domain.clone());
    }
    // 保留 auth_raw 中 scope / refreshExpiresAt / sessionState 等官方字段，
    // 只覆盖本次刷新返回的鉴权字段，避免旧令牌继续留在快照里。
    if let Some(auth) = account
        .auth_raw
        .as_mut()
        .and_then(|root| root.get_mut("auth"))
        .and_then(Value::as_object_mut)
    {
        if let Some(data) = rotated.token_data.as_object() {
            for (key, value) in data {
                auth.insert(key.clone(), value.clone());
            }
        }
    }
    account.status = Some("normal".to_string());
    account.status_reason = None;
    account.quota_query_last_error = None;
    account.quota_query_last_error_at = None;
}

pub(crate) fn checkpoint_rotation(
    expected: &WorkbuddyAccount,
    rotated: &workbuddy_oauth::WorkbuddyRotatedAuth,
) -> Result<WorkbuddyAccount, String> {
    let mut updated = expected.clone();
    apply_rotated_auth(&mut updated, rotated);
    updated.credential_generation = expected.credential_generation.checked_add(1)
        .ok_or("credential_generation_overflow")?;
    save_account_snapshot(expected, &updated)
}

fn mark_refresh_token_revoked(account: &mut WorkbuddyAccount) {
    let now_ms = chrono::Utc::now().timestamp_millis();
    account.status = Some(ACCOUNT_STATUS_ERROR.to_string());
    account.status_reason = Some(STATUS_REASON_REFRESH_TOKEN_REVOKED.to_string());
    account.quota_query_last_error = Some(revoked_session_message());
    account.quota_query_last_error_at = Some(now_ms);
}

/// 切换前的本地校验（不访问网络）：同步官方客户端的最新会话，并拦截已知不可用的会话。
pub fn check_account_switchable_offline(account_id: &str) -> Result<(), String> {
    let Some(mut account) = load_account(account_id) else {
        return Ok(());
    };
    if let Some(session) = read_default_client_session(false) {
        capture_client_session_for_account(&mut account, &session);
    }
    if account.status_reason.as_deref() == Some(STATUS_REASON_REFRESH_TOKEN_REVOKED) {
        return Err(revoked_switch_message(&account));
    }
    legacy_realm_block_reason(&account).map_or(Ok(()), Err)
}

/// 切换账号前的完整校验：同步官方客户端的最新会话后，确认目标账号的会话确实还能
/// 续期。access token 未过期不代表会话有效——refresh token 是一次性的，被轮换或吊销
/// 后 access token 在自身过期前仍可能通过资料探测，但官方客户端随后刷新就会 401 并
/// 被登出。因此这里必须真正用 refresh token 轮换一次，并只把成功换到的会话交给
/// 官方客户端；refresh token 已被服务端拒绝时拒绝切换。
pub async fn ensure_account_switchable(account_id: &str) -> Result<WorkbuddyAccount, String> {
    crate::modules::workbuddy_session_authority::prepare_client_switch(account_id)
        .await.map(|prepared| prepared.account.clone())
}

/// Caller owns the client gate and account write guard. Never call a locking
/// wrapper from here (the prepared switch retains both guards through injection).
pub(crate) async fn ensure_account_switchable_unlocked(account_id: &str) -> Result<WorkbuddyAccount, String> {
    let stored = load_account(account_id).ok_or("account_not_found")?;
    let account = sync_official_client_snapshot(&stored)?;
    if account.status_reason.as_deref() == Some(STATUS_REASON_REFRESH_TOKEN_REVOKED) {
        return Err(revoked_switch_message(&account));
    }
    if let Some(reason) = legacy_realm_block_reason(&account) { return Err(reason); }
    let desktop_reason = desktop_account_unavailable_reason(&account);
    if desktop_reason.as_deref() == Some("desktop_session_unknown") {
        return Err("desktop_session_unknown".to_string());
    }
    let active_desktop = match read_official_client_session()? {
        Some(session) => {
            let uid = official_client_session_uid(&session).ok_or("desktop_session_unknown")?;
            normalize_identity(Some(&uid)) == normalize_identity(account.uid.as_deref())
        }
        None if desktop_reason.is_some() => return Err("desktop_session_unknown".to_string()),
        None => false,
    };
    // Conservative API exclusion of bound IDs does not prove that the desktop
    // actually holds this session. Only a verified same-UID client skips rotation.
    if !active_desktop && account.refresh_token.as_deref().is_some_and(|token| !token.trim().is_empty()) {
        match workbuddy_oauth::rotate_session_for_switch(&account).await {
            Ok(rotated) => return checkpoint_rotation(&account, &rotated),
            Err(error) if workbuddy_oauth::is_token_rejected_error(&error) => {
                let mut rejected = account.clone();
                mark_refresh_token_revoked(&mut rejected);
                save_account_snapshot(&account, &rejected)?;
                return Err(revoked_switch_message(&rejected));
            }
            // Uncertain rotation results must never inject a potentially spent token.
            Err(error) => return Err(error),
        }
    }
    workbuddy_oauth::probe_access_token(&account).await?;
    Ok(account)
}

fn parse_local_access_token(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Value::Array(arr) => arr.iter().find_map(parse_local_access_token),
        Value::Object(obj) => {
            let direct = obj
                .get("token")
                .or_else(|| obj.get("access_token"))
                .or_else(|| obj.get("accessToken"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if let Some(token) = direct {
                return Some(token);
            }

            let auth_token = obj
                .get("auth")
                .and_then(|v| v.as_object())
                .and_then(|auth| {
                    auth.get("accessToken")
                        .or_else(|| auth.get("access_token"))
                        .and_then(|v| v.as_str())
                })
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if let Some(token) = auth_token {
                return Some(token);
            }

            let encoded = obj
                .get("session")
                .or_else(|| obj.get("data"))
                .and_then(parse_local_access_token);
            if encoded.is_some() {
                return encoded;
            }

            None
        }
        _ => None,
    }
}

fn normalize_local_workbuddy_token(token: &str) -> Option<String> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((_, suffix)) = trimmed.split_once('+') {
        let suffix = suffix.trim();
        if !suffix.is_empty() {
            return Some(suffix.to_string());
        }
    }
    Some(trimmed.to_string())
}

fn extract_local_workbuddy_token_parts(token: &str) -> Option<(Option<String>, String)> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((prefix, suffix)) = trimmed.split_once('+') {
        let uid = prefix.trim();
        let token_value = suffix.trim();
        if token_value.is_empty() {
            return None;
        }
        let uid_opt = if uid.is_empty() {
            None
        } else {
            Some(uid.to_string())
        };
        return Some((uid_opt, token_value.to_string()));
    }
    Some((None, trimmed.to_string()))
}

// 新版 WorkBuddy 本机登录态使用标准 JWT 作为 access token，其 payload 的 `sub`
// 字段即为客户端账号 uid（与 CodeBuddyExtension/Data/{uid} 目录名一致）。
// 当 token 前缀/账号字段都无法取出 uid 时，回退到解析 JWT 的 `sub`。
fn extract_uid_from_jwt(token: &str) -> Option<String> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() < 2 {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(parts[1])
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(parts[1]))
        .ok()?;
    let value: Value = serde_json::from_slice(&decoded).ok()?;
    value
        .get("sub")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn json_object_string_field(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        let value = obj
            .get(*key)
            .and_then(|v| v.as_str())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        if let Some(found) = value {
            return Some(found.to_string());
        }
    }
    None
}

fn json_object_i64_field(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<i64> {
    for key in keys {
        let Some(raw) = obj.get(*key) else {
            continue;
        };
        if let Some(v) = raw.as_i64() {
            return Some(v);
        }
        if let Some(v) = raw.as_u64() {
            if let Ok(parsed) = i64::try_from(v) {
                return Some(parsed);
            }
        }
        if let Some(v) = raw.as_str() {
            if let Ok(parsed) = v.trim().parse::<i64>() {
                return Some(parsed);
            }
        }
    }
    None
}

fn build_local_import_payload(
    access_token: String,
    parsed_json: Option<Value>,
    uid_from_token: Option<String>,
) -> WorkbuddyOAuthCompletePayload {
    let root_obj = parsed_json.as_ref().and_then(|v| v.as_object());
    let account_obj = root_obj.and_then(|obj| obj.get("account").and_then(|v| v.as_object()));
    let auth_obj = root_obj.and_then(|obj| obj.get("auth").and_then(|v| v.as_object()));

    let uid = root_obj
        .and_then(|obj| json_object_string_field(obj, &["uid"]))
        .or_else(|| account_obj.and_then(|obj| json_object_string_field(obj, &["uid", "id"])))
        .or(uid_from_token);

    let nickname = root_obj
        .and_then(|obj| json_object_string_field(obj, &["nickname", "name"]))
        .or_else(|| {
            account_obj.and_then(|obj| json_object_string_field(obj, &["nickname", "label"]))
        });

    let email = root_obj
        .and_then(|obj| json_object_string_field(obj, &["email"]))
        .or_else(|| account_obj.and_then(|obj| json_object_string_field(obj, &["email"])))
        .or_else(|| auth_obj.and_then(|obj| json_object_string_field(obj, &["email"])))
        .or_else(|| nickname.clone())
        .or_else(|| uid.clone())
        .unwrap_or_else(|| "unknown".to_string());

    let enterprise_id = root_obj
        .and_then(|obj| json_object_string_field(obj, &["enterpriseId", "enterprise_id"]))
        .or_else(|| {
            account_obj
                .and_then(|obj| json_object_string_field(obj, &["enterpriseId", "enterprise_id"]))
        });
    let enterprise_name = root_obj
        .and_then(|obj| json_object_string_field(obj, &["enterpriseName", "enterprise_name"]))
        .or_else(|| {
            account_obj.and_then(|obj| {
                json_object_string_field(obj, &["enterpriseName", "enterprise_name"])
            })
        });

    let refresh_token = root_obj
        .and_then(|obj| json_object_string_field(obj, &["refreshToken", "refresh_token"]))
        .or_else(|| {
            auth_obj
                .and_then(|obj| json_object_string_field(obj, &["refreshToken", "refresh_token"]))
        });
    let token_type = root_obj
        .and_then(|obj| json_object_string_field(obj, &["tokenType", "token_type"]))
        .or_else(|| {
            auth_obj.and_then(|obj| json_object_string_field(obj, &["tokenType", "token_type"]))
        })
        .or_else(|| Some("Bearer".to_string()));
    let domain = root_obj
        .and_then(|obj| json_object_string_field(obj, &["domain"]))
        .or_else(|| auth_obj.and_then(|obj| json_object_string_field(obj, &["domain"])));
    let expires_at = root_obj
        .and_then(|obj| json_object_i64_field(obj, &["expiresAt", "expires_at"]))
        .or_else(|| {
            auth_obj.and_then(|obj| json_object_i64_field(obj, &["expiresAt", "expires_at"]))
        });

    WorkbuddyOAuthCompletePayload {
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
        auth_raw: parsed_json.clone(),
        profile_raw: account_obj.map(|obj| Value::Object(obj.clone())),
        usage_raw: None,
        status: Some("normal".to_string()),
        status_reason: None,
    }
}

fn build_default_auth_account_value(account: &WorkbuddyAccount) -> Value {
    let mut account_obj = account
        .profile_raw
        .as_ref()
        .and_then(|value| value.as_object())
        .cloned()
        .or_else(|| {
            account
                .auth_raw
                .as_ref()
                .and_then(|value| value.as_object())
                .and_then(|obj| obj.get("account").and_then(|value| value.as_object()))
                .cloned()
        })
        .unwrap_or_else(serde_json::Map::new);

    if let Some(uid) = account
        .uid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        account_obj.insert("uid".to_string(), Value::String(uid.to_string()));
    }
    if let Some(nickname) = account
        .nickname
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        account_obj.insert("nickname".to_string(), Value::String(nickname.to_string()));
    }
    if let Some(enterprise_id) = account
        .enterprise_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        account_obj.insert(
            "enterpriseId".to_string(),
            Value::String(enterprise_id.to_string()),
        );
    }
    if let Some(enterprise_name) = account
        .enterprise_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        account_obj.insert(
            "enterpriseName".to_string(),
            Value::String(enterprise_name.to_string()),
        );
    }

    account_obj
        .entry("type".to_string())
        .or_insert_with(|| Value::String("personal".to_string()));
    account_obj
        .entry("accountType".to_string())
        .or_insert_with(|| Value::String(String::new()));
    account_obj
        .entry("idp".to_string())
        .or_insert_with(|| Value::String(String::new()));
    account_obj
        .entry("oneidAccountId".to_string())
        .or_insert_with(|| Value::String(String::new()));
    account_obj
        .entry("areaInfoComplete".to_string())
        .or_insert_with(|| Value::Bool(false));
    account_obj
        .entry("isCurrentOneIdEnterprise".to_string())
        .or_insert_with(|| Value::Bool(false));
    account_obj
        .entry("isFirstLogin".to_string())
        .or_insert_with(|| Value::Bool(false));
    account_obj.insert("lastLogin".to_string(), Value::Bool(true));
    account_obj.insert("pluginEnabled".to_string(), Value::Bool(true));
    account_obj
        .entry("deployStatus".to_string())
        .or_insert_with(|| {
            serde_json::json!({
                "statusCode": 0,
                "statusMsg": "",
                "detailMsg": ""
            })
        });
    account_obj.entry("sso".to_string()).or_insert_with(|| {
        serde_json::json!({
            "domain": "",
            "domainModifiedTimes": 0
        })
    });

    Value::Object(account_obj)
}

fn seconds_until_ms(timestamp_ms: i64, now_ms: i64) -> i64 {
    if timestamp_ms > now_ms {
        (timestamp_ms - now_ms) / 1000
    } else {
        0
    }
}

fn build_default_auth_value(account: &WorkbuddyAccount) -> Value {
    let root_obj = account
        .auth_raw
        .as_ref()
        .and_then(|value| value.as_object());
    let raw_auth_obj = root_obj.and_then(|obj| obj.get("auth").and_then(|value| value.as_object()));
    let mut auth_obj = raw_auth_obj
        .cloned()
        .or_else(|| {
            root_obj
                .filter(|obj| obj.contains_key("accessToken") || obj.contains_key("refreshToken"))
                .cloned()
        })
        .unwrap_or_else(serde_json::Map::new);

    let now_ms = chrono::Utc::now().timestamp_millis();
    let refresh_token = account.refresh_token.as_deref().unwrap_or("");
    let token_type = account.token_type.as_deref().unwrap_or("Bearer");
    let domain = account.domain.as_deref().unwrap_or("");

    auth_obj.insert(
        "accessToken".to_string(),
        Value::String(account.access_token.clone()),
    );
    auth_obj.insert(
        "refreshToken".to_string(),
        Value::String(refresh_token.to_string()),
    );
    auth_obj.insert(
        "tokenType".to_string(),
        Value::String(token_type.to_string()),
    );
    auth_obj.insert("domain".to_string(), Value::String(domain.to_string()));
    auth_obj.insert(
        "lastRefreshTime".to_string(),
        Value::Number(serde_json::Number::from(now_ms)),
    );

    if let Some(expires_at) = account.expires_at {
        auth_obj.insert(
            "expiresAt".to_string(),
            Value::Number(serde_json::Number::from(expires_at)),
        );
        auth_obj.insert(
            "expiresIn".to_string(),
            Value::Number(serde_json::Number::from(seconds_until_ms(
                expires_at, now_ms,
            ))),
        );

        let refresh_expires_at = raw_auth_obj
            .and_then(|obj| json_object_i64_field(obj, &["refreshExpiresAt", "refresh_expires_at"]))
            .unwrap_or(expires_at);
        auth_obj.insert(
            "refreshExpiresAt".to_string(),
            Value::Number(serde_json::Number::from(refresh_expires_at)),
        );
        auth_obj.insert(
            "refreshExpiresIn".to_string(),
            Value::Number(serde_json::Number::from(seconds_until_ms(
                refresh_expires_at,
                now_ms,
            ))),
        );
    } else {
        auth_obj
            .entry("expiresIn".to_string())
            .or_insert_with(|| Value::Number(serde_json::Number::from(0)));
        auth_obj
            .entry("refreshExpiresIn".to_string())
            .or_insert_with(|| Value::Number(serde_json::Number::from(0)));
    }

    auth_obj
        .entry("scope".to_string())
        .or_insert_with(|| Value::String("openid profile offline_access email".to_string()));

    Value::Object(auth_obj)
}

fn build_default_client_auth_session_from_base(
    account: &WorkbuddyAccount,
    base_session: Option<&Value>,
) -> Value {
    let account_value = build_default_auth_account_value(account);
    let root_obj = base_session
        .and_then(Value::as_object)
        .or_else(|| account.auth_raw.as_ref().and_then(Value::as_object));
    let existing_accounts = root_obj
        .and_then(|obj| obj.get("accounts"))
        .and_then(Value::as_array)
        .cloned();
    let existing_all_accounts = root_obj
        .and_then(|obj| obj.get("allAccounts"))
        .and_then(Value::as_array)
        .cloned();
    let merge_current = |items: Option<Vec<Value>>| {
        let target_uid = account_value.get("uid").and_then(Value::as_str);
        let mut found = false;
        let mut merged = items
            .unwrap_or_default()
            .into_iter()
            .map(|mut item| {
                let matches =
                    target_uid.is_some() && item.get("uid").and_then(Value::as_str) == target_uid;
                if matches {
                    found = true;
                    return account_value.clone();
                }
                if let Some(obj) = item.as_object_mut() {
                    obj.insert("lastLogin".to_string(), Value::Bool(false));
                }
                item
            })
            .collect::<Vec<_>>();
        if !found {
            merged.push(account_value.clone());
        }
        merged
    };
    let accounts = merge_current(existing_accounts);
    let all_accounts = merge_current(existing_all_accounts);
    let mut session = root_obj.cloned().unwrap_or_default();
    session.insert("account".to_string(), account_value);
    session.insert("auth".to_string(), build_default_auth_value(account));
    session.insert("accounts".to_string(), Value::Array(accounts));
    session.insert("allAccounts".to_string(), Value::Array(all_accounts));
    Value::Object(session)
}

fn build_default_client_auth_session(account: &WorkbuddyAccount) -> Value {
    build_default_client_auth_session_from_base(account, None)
}

pub fn import_payload_from_local() -> Result<Option<WorkbuddyOAuthCompletePayload>, String> {
    import_payload_from_local_with_key_preparation(false)
}

/// 显式导入使用后台线程等待有界密钥准备；托盘等读取入口仅使用内存缓存。
pub fn import_payload_from_local_prepared() -> Result<Option<WorkbuddyOAuthCompletePayload>, String>
{
    import_payload_from_local_with_key_preparation(true)
}

fn import_payload_from_local_with_key_preparation(
    prepare_key: bool,
) -> Result<Option<WorkbuddyOAuthCompletePayload>, String> {
    let auth_file = match get_default_workbuddy_auth_file_path() {
        Some(path) => path,
        None => return Ok(None),
    };
    if !auth_file.exists() || workbuddy_logout_marker_path(&auth_file).exists() {
        return Ok(None);
    }

    let secret = fs::read_to_string(&auth_file)
        .map_err(|e| format!("读取本机 WorkBuddy 登录信息失败: {}", e))?;

    parse_local_auth_secret(&secret, prepare_key).map(Some)
}

fn parse_local_auth_secret(
    secret: &str,
    prepare_key: bool,
) -> Result<WorkbuddyOAuthCompletePayload, String> {
    let mut parsed_json = serde_json::from_str::<Value>(secret).ok();
    if let Some(raw) = parsed_json.as_ref() {
        if workbuddy_auth_crypto::contains_encrypted_wrapper(raw) {
            if prepare_key {
                workbuddy_auth_crypto::prepare()?;
            }
            parsed_json = Some(workbuddy_auth_crypto::decode_session(raw)?);
        }
    }
    let token_candidate = parsed_json
        .as_ref()
        .and_then(parse_local_access_token)
        .or_else(|| {
            let raw = secret.trim();
            // JSON 登录文件缺少 token 时必须报错，不能把整个 JSON 当作凭据。
            if parsed_json.is_some() || raw.is_empty() {
                None
            } else {
                Some(raw.to_string())
            }
        });

    let Some(raw_token) = token_candidate else {
        return Err("本地 WorkBuddy 登录信息解析失败: 未找到 access token".to_string());
    };

    let Some((uid_from_token, normalized_token)) = extract_local_workbuddy_token_parts(&raw_token)
    else {
        return Err("本地 WorkBuddy 登录信息解析失败: access token 无效".to_string());
    };
    // 回退：新版 JWT token 无法从前缀得到 uid，改从 sub 声明提取。
    let uid_from_token = uid_from_token.or_else(|| extract_uid_from_jwt(&raw_token));
    let Some(access_token) = normalize_local_workbuddy_token(&normalized_token) else {
        return Err("本地 WorkBuddy 登录信息解析失败: access token 为空".to_string());
    };

    let payload = build_local_import_payload(access_token, parsed_json, uid_from_token);
    Ok(payload)
}

pub fn write_account_to_default_client(account: &WorkbuddyAccount) -> Result<(), String> {
    let auth_file = get_default_workbuddy_auth_file_path()
        .ok_or_else(|| "无法定位默认 WorkBuddy 登录信息路径".to_string())?;
    // The prepared switch already captured/validated the final client snapshot.
    // Never reload and inject an unvalidated record or re-enter credential locks.
    let latest = load_account(&account.id).ok_or("account_not_found")?;
    if credential_fingerprint(&latest) != credential_fingerprint(account) {
        return Err("credentials_changed".to_string());
    }
    if latest.status_reason.as_deref() == Some(STATUS_REASON_REFRESH_TOKEN_REVOKED) {
        return Err("revoked_session".to_string());
    }
    if latest.status_reason.as_deref() == Some("auth_rejected") {
        return Err("auth_rejected".to_string());
    }
    write_account_to_auth_file(account, &auth_file)
}

fn write_account_to_auth_file(account: &WorkbuddyAccount, auth_file: &Path) -> Result<(), String> {
    let marker_path = workbuddy_logout_marker_path(auth_file);
    let marker_hash_before: Option<[u8; 32]> = fs::read(&marker_path)
        .ok()
        .map(|bytes| Sha256::digest(&bytes).into());
    let existing = if auth_file.exists() {
        Some(fs::read(auth_file).map_err(|e| format!("读取现有 WorkBuddy 登录信息失败: {}", e))?)
    } else {
        None
    };
    let existing_json = existing
        .as_deref()
        .map(serde_json::from_slice::<Value>)
        .transpose()
        .map_err(|e| format!("现有 WorkBuddy 登录信息不是有效 JSON，已停止覆盖: {}", e))?;
    let encrypt = existing_json
        .as_ref()
        .is_some_and(workbuddy_auth_crypto::contains_encrypted_wrapper)
        || account
            .auth_raw
            .as_ref()
            .is_some_and(workbuddy_auth_crypto::contains_encrypted_wrapper)
        || account
            .profile_raw
            .as_ref()
            .is_some_and(workbuddy_auth_crypto::contains_encrypted_wrapper);
    let mut decoded_account = account.clone();
    let decoded_existing = if encrypt {
        workbuddy_auth_crypto::prepare()?;
        decoded_account.auth_raw = account
            .auth_raw
            .as_ref()
            .map(workbuddy_auth_crypto::decode_session)
            .transpose()?;
        // 历史导入会将 account 单独保存到 profile_raw；构造登录态时它的
        // 优先级高于 auth_raw.account，必须按同一官方字段规则解密。
        decoded_account.profile_raw = account
            .profile_raw
            .as_ref()
            .map(|profile| {
                let session = serde_json::json!({ "account": profile });
                workbuddy_auth_crypto::decode_session(&session)
                    .map(|decoded| decoded["account"].clone())
            })
            .transpose()?;
        existing_json
            .as_ref()
            .map(workbuddy_auth_crypto::decode_session)
            .transpose()?
    } else {
        existing_json
    };
    let session = match decoded_existing.as_ref() {
        Some(existing) => {
            build_default_client_auth_session_from_base(&decoded_account, Some(existing))
        }
        None => build_default_client_auth_session(&decoded_account),
    };
    let session = if encrypt {
        workbuddy_auth_crypto::encode_session(&session)?
    } else {
        session
    };
    let content =
        serde_json::to_string_pretty(&session).map_err(|e| format!("序列化登录信息失败: {}", e))?;
    if let Some(existing) = existing {
        let expected_hash: [u8; 32] = Sha256::digest(&existing).into();
        let written = crate::modules::atomic_write::write_string_atomic_if_hash_matches(
            auth_file,
            expected_hash,
            || Ok(content),
        )
        .map_err(|e| format!("写入 WorkBuddy 登录信息失败: {}", e))?;
        if !written {
            return Err(
                "WorkBuddy 登录信息在切号期间被官方客户端更新，已停止覆盖，请重试".to_string(),
            );
        }
    } else {
        if !crate::modules::atomic_write::replace_secret_string_if_matches(auth_file, None, Some(&content))? {
            return Err("credentials_changed".to_string());
        }
    }

    if let Some(expected_hash) = marker_hash_before {
        let _ =
            crate::modules::atomic_write::remove_file_if_hash_matches(&marker_path, expected_hash)
                .map_err(|e| format!("清理 WorkBuddy 登出标记失败: {}", e))?;
    }

    let written = fs::read_to_string(&auth_file)
        .map_err(|e| format!("校验 WorkBuddy 登录信息失败: {}", e))?;
    let written_json: Value = serde_json::from_str(&written)
        .map_err(|e| format!("校验 WorkBuddy 登录信息 JSON 失败: {}", e))?;
    let written_json = workbuddy_auth_crypto::decode_session(&written_json)?;
    let written_token = written_json
        .get("auth")
        .and_then(|auth| auth.get("accessToken"))
        .and_then(|value| value.as_str());
    if written_token != Some(account.access_token.as_str()) {
        return Err(format!(
            "校验 WorkBuddy 登录信息失败，未写入目标账号: {}",
            auth_file.display()
        ));
    }
    for key in ["account", "auth", "accounts", "allAccounts"] {
        if written_json.get(key).is_none() {
            return Err(format!("校验 WorkBuddy 登录信息失败，缺少官方字段 {}", key));
        }
    }

    Ok(())
}

pub fn sync_account_to_default_client(account_id: &str) -> Result<(), String> {
    let account =
        load_account(account_id).ok_or_else(|| format!("WorkBuddy 账号不存在: {}", account_id))?;
    write_account_to_default_client(&account)
}

pub(crate) fn resolve_current_account_id(accounts: &[WorkbuddyAccount]) -> Option<String> {
    match import_payload_from_local() {
        Ok(Some(payload)) => {
            let incoming_uid = normalize_identity(payload.uid.as_deref());
            let incoming_email = normalize_email_identity(Some(payload.email.as_str()));

            if let Some(account_id) = accounts
                .iter()
                .find(|account| {
                    let existing_uid = normalize_identity(account.uid.as_deref());
                    let existing_email = normalize_email_identity(Some(account.email.as_str()));
                    account_matches_payload_identity(
                        existing_uid.as_ref(),
                        existing_email.as_ref(),
                        incoming_uid.as_ref(),
                        incoming_email.as_ref(),
                    )
                })
                .map(|account| account.id.clone())
            {
                return Some(account_id);
            }
        }
        Ok(None) => {}
        Err(err) => logger::log_warn(&format!(
            "[WorkBuddy Account] 读取默认客户端当前账号失败，回退内部当前账号: {}",
            err
        )),
    }

    crate::modules::provider_current_state::resolve_existing_current_account_id(
        "workbuddy",
        accounts.iter().map(|account| account.id.as_str()),
    )
}

pub fn run_quota_alert_if_needed() -> Result<(), String> {
    let config = crate::modules::config::get_user_config();
    if !config.workbuddy_quota_alert_enabled {
        return Ok(());
    }
    let threshold = config.workbuddy_quota_alert_threshold;
    if threshold <= 0 {
        return Ok(());
    }

    let accounts = list_accounts();
    let now = now_ts();
    let mut last_sent = WORKBUDDY_QUOTA_ALERT_LAST_SENT
        .lock()
        .map_err(|_| "获取预警锁失败".to_string())?;

    for account in &accounts {
        let cooldown_key = account.id.clone();
        if let Some(last) = last_sent.get(&cooldown_key) {
            if now - last < WORKBUDDY_QUOTA_ALERT_COOLDOWN_SECONDS {
                continue;
            }
        }

        let should_alert = match account.dosage_notify_code.as_deref() {
            Some(code) if code != "USAGE_NORMAL" && !code.is_empty() => true,
            _ => false,
        };

        if should_alert {
            last_sent.insert(cooldown_key, now);
            if let Some(app) = crate::get_app_handle() {
                let msg = account
                    .dosage_notify_zh
                    .as_deref()
                    .or(account.dosage_notify_en.as_deref())
                    .unwrap_or("配额即将耗尽");

                let _ = app.emit(
                    "quota:alert",
                    serde_json::json!({
                        "platform": "workbuddy",
                        "accountId": account.id,
                        "email": account.email,
                        "message": msg,
                    }),
                );
            }
        }
    }

    Ok(())
}

/// 将 WorkBuddy 账号同步到 CodeBuddy CN
pub fn sync_accounts_to_codebuddy_cn() -> Result<usize, String> {
    use crate::models::codebuddy::CodebuddyOAuthCompletePayload;
    use crate::modules::codebuddy_cn_account;

    let workbuddy_accounts = list_accounts();
    if workbuddy_accounts.is_empty() {
        return Ok(0);
    }

    let mut synced_count = 0;
    for wb_account in workbuddy_accounts {
        // 将 WorkBuddy 账号转换为 CodeBuddy CN payload
        let payload = CodebuddyOAuthCompletePayload {
            email: wb_account.email.clone(),
            uid: wb_account.uid.clone(),
            nickname: wb_account.nickname.clone(),
            enterprise_id: wb_account.enterprise_id.clone(),
            enterprise_name: wb_account.enterprise_name.clone(),
            access_token: wb_account.access_token.clone(),
            refresh_token: wb_account.refresh_token.clone(),
            token_type: wb_account.token_type.clone(),
            expires_at: wb_account.expires_at,
            domain: wb_account.domain.clone(),
            plan_type: wb_account.plan_type.clone(),
            dosage_notify_code: wb_account.dosage_notify_code.clone(),
            dosage_notify_zh: wb_account.dosage_notify_zh.clone(),
            dosage_notify_en: wb_account.dosage_notify_en.clone(),
            payment_type: wb_account.payment_type.clone(),
            quota_raw: wb_account.quota_raw.clone(),
            auth_raw: wb_account.auth_raw.clone(),
            profile_raw: wb_account.profile_raw.clone(),
            usage_raw: wb_account.usage_raw.clone(),
            status: wb_account.status.clone(),
            status_reason: wb_account.status_reason.clone(),
            last_checkin_time: None,
            checkin_streak: 0,
            checkin_rewards: None,
        };

        // 使用 CodeBuddy CN 的 upsert 函数保存账号
        match codebuddy_cn_account::upsert_account(payload) {
            Ok(_) => {
                synced_count += 1;
                logger::log_info(&format!(
                    "[WorkBuddy -> CodeBuddy CN] 同步账号成功: email={}",
                    wb_account.email
                ));
            }
            Err(e) => {
                logger::log_warn(&format!(
                    "[WorkBuddy -> CodeBuddy CN] 同步账号失败: email={}, error={}",
                    wb_account.email, e
                ));
            }
        }
    }

    Ok(synced_count)
}

pub fn update_checkin_info(
    account_id: &str,
    last_checkin_time: Option<i64>,
    streak: i32,
    rewards: Option<serde_json::Value>,
) -> Result<WorkbuddyAccount, String> {
    let mut account = load_account(account_id).ok_or_else(|| "账号不存在".to_string())?;
    let expected = account.clone();

    if let Some(time) = last_checkin_time {
        account.last_checkin_time = Some(time);
    }
    account.checkin_streak = Some(streak);
    account.checkin_rewards = rewards;

    account.last_used = now_ts();
    let updated = save_account_snapshot(&expected, &account)?;

    logger::log_info(&format!(
        "[WorkBuddy Checkin] 签到信息已更新: account_id={}, streak={}",
        updated.id, streak
    ));

    Ok(updated)
}

#[cfg(test)]
mod session_cas_tests {
    use super::*;
    use serde_json::json;

    fn account() -> WorkbuddyAccount {
        serde_json::from_value(json!({"id":"isolated","email":"synthetic@example.invalid",
            "uid":"synthetic-user","access_token":"synthetic-old","refresh_token":"synthetic-refresh",
            "domain":"www.workbuddy.cn","created_at":0,"last_used":0})).unwrap()
    }

    fn decode(content: &str) -> Result<WorkbuddyAccount, String> {
        serde_json::from_str(content).map_err(|e| e.to_string())
    }

    fn encode(account: &WorkbuddyAccount) -> Result<String, String> {
        serde_json::to_string(account).map_err(|e| e.to_string())
    }

    #[test]
    fn rotation_merges_latest_unrelated_metadata_and_advances_generation_once() {
        let expected = account();
        let mut rotated = expected.clone();
        rotated.access_token = "synthetic-new".to_string();
        rotated.refresh_token = Some("synthetic-new-refresh".to_string());
        let mut latest = expected.clone();
        latest.tags = Some(vec!["latest-tag".to_string()]);
        latest.last_switched_at = Some(50);
        latest.checkin_streak = Some(9);
        let saved = merge_snapshot_update(&expected, &rotated, &latest).unwrap();
        assert_eq!(saved.access_token, rotated.access_token);
        assert_eq!(saved.credential_generation, 1);
        assert_eq!(saved.tags, latest.tags);
        assert_eq!(saved.checkin_streak, latest.checkin_streak);
        assert_eq!(saved.last_switched_at, Some(50));
    }

    #[test]
    fn metadata_only_update_preserves_newer_credentials() {
        let expected = account();
        let mut tags = expected.clone();
        tags.tags = Some(vec!["new-tag".to_string()]);
        let mut latest = expected.clone();
        latest.access_token = "synthetic-rotated".to_string();
        latest.credential_generation = 7;
        let saved = merge_snapshot_update(&expected, &tags, &latest).unwrap();
        assert_eq!(saved.access_token, latest.access_token);
        assert_eq!(saved.credential_generation, 7);
        assert_eq!(saved.tags, tags.tags);
    }

    #[test]
    fn stale_failure_rejected_even_when_generation_or_token_alone_changes() {
        let expected = account();
        let mut rejected = expected.clone();
        rejected.status_reason = Some("auth_rejected".to_string());
        for latest in [
            { let mut latest = expected.clone(); latest.credential_generation = 1; latest },
            { let mut latest = expected.clone(); latest.refresh_token = Some("synthetic-new".to_string()); latest },
        ] {
            assert_eq!(merge_snapshot_update(&expected, &rejected, &latest).unwrap_err(), "credentials_changed");
        }
    }

    #[test]
    fn access_rejection_does_not_downgrade_known_refresh_revocation() {
        let expected = account();
        let mut rejected = expected.clone();
        rejected.status_reason = Some("auth_rejected".to_string());
        let mut latest = expected.clone();
        mark_refresh_token_revoked(&mut latest);
        let saved = merge_snapshot_update(&expected, &rejected, &latest).unwrap();
        assert_eq!(saved.status_reason.as_deref(), Some(STATUS_REASON_REFRESH_TOKEN_REVOKED));
    }

    #[test]
    fn exact_byte_cas_retries_metadata_race_and_never_resurrects_deletion() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("isolated.json");
        let expected = account();
        fs::write(&path, encode(&expected).unwrap()).unwrap();
        let mut rotated = expected.clone();
        rotated.access_token = "synthetic-next".to_string();
        let mut injected_race = false;
        let saved = save_snapshot_at_with(&path, &expected, &rotated, decode, |value| {
            if !injected_race {
                injected_race = true;
                let mut latest = expected.clone();
                latest.tags = Some(vec!["concurrent-tag".to_string()]);
                fs::write(&path, encode(&latest).unwrap()).unwrap();
            }
            encode(value)
        }).unwrap();
        assert_eq!(saved.tags, Some(vec!["concurrent-tag".to_string()]));
        assert_eq!(saved.credential_generation, 1);
        assert_eq!(decode(&fs::read_to_string(&path).unwrap()).unwrap().access_token, rotated.access_token);
        let mut next = saved.clone();
        next.access_token = "synthetic-third".to_string();
        let result = save_snapshot_at_with(&path, &saved, &next, decode, |value| {
            fs::remove_file(&path).unwrap();
            encode(value)
        });
        assert_eq!(result.unwrap_err(), "account_not_found");
        assert!(!path.exists());
    }

    #[test]
    fn known_rotation_never_adopts_same_iat_predecessor() {
        let jwt = |iat| format!("synthetic.{}.signature", URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({"sub":"synthetic-user","iat":iat,"exp":9999999999i64})).unwrap()));
        let mut account = account();
        account.access_token = jwt(100);
        account.credential_generation = 1;
        let mut predecessor = jwt(100);
        predecessor.push_str("-different");
        let session = json!({"account":{"uid":"synthetic-user"},"auth":{"accessToken":predecessor,"refreshToken":"synthetic-old"}});
        assert!(!adopt_client_session(&mut account, &session));
        account.status_reason = Some(STATUS_REASON_REFRESH_TOKEN_REVOKED.to_string());
        let session = json!({"account":{"uid":"synthetic-user"},"auth":{"accessToken":jwt(101),"refreshToken":"synthetic-new"}});
        assert!(adopt_client_session(&mut account, &session));
        assert_eq!(account.status_reason.as_deref(), Some(STATUS_REASON_REFRESH_TOKEN_REVOKED));
    }
}

#[cfg(test)]
mod client_auth_session_tests {
    use super::*;
    use serde_json::json;

    struct TestAuthFile {
        path: PathBuf,
        _dir: tempfile::TempDir,
    }

    impl TestAuthFile {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            Self {
                path: dir.path().join(WORKBUDDY_AUTH_FILE_NAME),
                _dir: dir,
            }
        }
    }

    fn test_account(auth_raw: Option<Value>) -> WorkbuddyAccount {
        serde_json::from_value(json!({
            "id": "test",
            "email": "test@example.com",
            "uid": "uid-current",
            "access_token": "access-redacted",
            "refresh_token": "refresh-redacted",
            "auth_raw": auth_raw,
            "created_at": 1,
            "last_used": 2
        }))
        .unwrap()
    }

    #[test]
    fn default_session_keeps_all_official_root_collections() {
        let session = build_default_client_auth_session(&test_account(None));
        for key in ["account", "auth", "accounts", "allAccounts"] {
            assert!(session.get(key).is_some(), "missing {key}");
        }
        assert_eq!(session["accounts"].as_array().unwrap().len(), 1);
        assert_eq!(session["allAccounts"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn default_session_preserves_other_official_accounts() {
        let raw = json!({
            "accounts": [{ "uid": "uid-other", "lastLogin": true }],
            "allAccounts": [{ "uid": "uid-other", "lastLogin": true }]
        });
        let session = build_default_client_auth_session(&test_account(Some(raw)));
        for key in ["accounts", "allAccounts"] {
            let items = session[key].as_array().unwrap();
            assert_eq!(items.len(), 2);
            assert_eq!(items[0]["uid"], "uid-other");
            assert_eq!(items[0]["lastLogin"], false);
            assert_eq!(items[1]["uid"], "uid-current");
            assert_eq!(items[1]["lastLogin"], true);
        }
    }

    #[test]
    fn default_session_preserves_unknown_official_root_fields() {
        let raw = json!({
            "accounts": [],
            "allAccounts": [],
            "futureOfficialField": { "revision": 2 }
        });
        let session = build_default_client_auth_session_from_base(&test_account(None), Some(&raw));
        assert_eq!(session["futureOfficialField"]["revision"], 2);
    }

    #[test]
    fn detects_future_official_encrypted_wrappers() {
        assert!(workbuddy_auth_crypto::contains_encrypted_wrapper(&json!({
            "auth": { "accessToken": { "$wbEncrypted": 1, "envelope": "opaque" } }
        })));
        assert!(!workbuddy_auth_crypto::contains_encrypted_wrapper(&json!({
            "auth": { "accessToken": "plaintext-current-build" }
        })));
    }

    #[test]
    fn local_import_rejects_json_without_token_and_keeps_legacy_token() {
        assert!(
            parse_local_auth_secret(r#"{"auth":{},"account":{"uid":"someone"}}"#, false).is_err()
        );
        let payload = parse_local_auth_secret("legacy-user+legacy-token", false).unwrap();
        assert_eq!(payload.uid.as_deref(), Some("legacy-user"));
        assert_eq!(payload.access_token, "legacy-token");
    }

    #[test]
    fn encrypted_local_import_decodes_token_and_rejects_bad_envelope() {
        workbuddy_auth_crypto::with_test_key(|| {
            let session = build_default_client_auth_session(&test_account(None));
            let mut encrypted = workbuddy_auth_crypto::encode_session(&session).unwrap();
            let payload = parse_local_auth_secret(&encrypted.to_string(), false).unwrap();
            assert_eq!(payload.access_token, "access-redacted");
            assert_eq!(payload.refresh_token.as_deref(), Some("refresh-redacted"));
            assert_eq!(payload.uid.as_deref(), Some("uid-current"));
            encrypted["auth"]["accessToken"] = json!({"$wbEncrypted": 1, "envelope": "invalid"});
            assert!(parse_local_auth_secret(&encrypted.to_string(), false).is_err());
        });
    }

    #[test]
    fn encrypted_switch_preserves_encryption_other_accounts_and_unknown_fields() {
        workbuddy_auth_crypto::with_test_key(|| {
            let file = TestAuthFile::new();
            let mut old = test_account(None);
            old.uid = Some("uid-other".to_string());
            let mut session = build_default_client_auth_session(&old);
            session["futureOfficialField"] = json!({"revision": 2});
            let encrypted = workbuddy_auth_crypto::encode_session(&session).unwrap();
            fs::write(&file.path, encrypted.to_string()).unwrap();
            let marker = workbuddy_logout_marker_path(&file.path);
            fs::write(&marker, "logged-out").unwrap();

            let target = test_account(None);
            write_account_to_auth_file(&target, &file.path).unwrap();
            let written: Value = serde_json::from_slice(&fs::read(&file.path).unwrap()).unwrap();
            assert!(workbuddy_auth_crypto::contains_encrypted_wrapper(&written));
            assert!(!written["auth"]["accessToken"].is_string());
            let decoded = workbuddy_auth_crypto::decode_session(&written).unwrap();
            assert_eq!(decoded["auth"]["accessToken"], target.access_token);
            assert_eq!(decoded["auth"]["refreshToken"], "refresh-redacted");
            assert_eq!(decoded["futureOfficialField"]["revision"], 2);
            assert_eq!(decoded["accounts"].as_array().unwrap().len(), 2);
            assert_eq!(decoded["accounts"][0]["lastLogin"], false);
            assert_eq!(decoded["accounts"][1]["uid"], "uid-current");
            assert!(!marker.exists());
        });
    }

    #[test]
    fn failed_encrypted_switch_keeps_auth_file_and_logout_marker_unchanged() {
        workbuddy_auth_crypto::with_test_key(|| {
            let file = TestAuthFile::new();
            let original = r#"{"auth":{"accessToken":{"$wbEncrypted":1,"envelope":"invalid"}}}"#;
            fs::write(&file.path, original).unwrap();
            let marker = workbuddy_logout_marker_path(&file.path);
            fs::write(&marker, "logged-out").unwrap();
            assert!(write_account_to_auth_file(&test_account(None), &file.path).is_err());
            assert_eq!(fs::read_to_string(&file.path).unwrap(), original);
            assert_eq!(fs::read_to_string(&marker).unwrap(), "logged-out");
        });
    }

    #[test]
    fn new_file_uses_encryption_when_imported_auth_was_encrypted() {
        workbuddy_auth_crypto::with_test_key(|| {
            let file = TestAuthFile::new();
            let original = build_default_client_auth_session(&test_account(None));
            let raw = workbuddy_auth_crypto::encode_session(&original).unwrap();
            write_account_to_auth_file(&test_account(Some(raw)), &file.path).unwrap();
            let written: Value = serde_json::from_slice(&fs::read(&file.path).unwrap()).unwrap();
            assert!(workbuddy_auth_crypto::contains_encrypted_wrapper(&written));
        });
    }

    #[test]
    fn historical_encrypted_profile_is_decoded_before_building_target_session() {
        workbuddy_auth_crypto::with_test_key(|| {
            let plain = json!({"account": {
                "uid": "uid-current",
                "nickname": "历史昵称",
                "phoneNumber": "12345",
                "departmentFullName": "team",
                "futureOfficialField": {"revision": 2}
            }});
            let encrypted = workbuddy_auth_crypto::encode_session(&plain).unwrap();
            // 既覆盖只保留 profile_raw 的导入，也覆盖旧版两个 raw 字段并存。
            for with_auth_raw in [false, true] {
                let file = TestAuthFile::new();
                let mut account = test_account(with_auth_raw.then(|| encrypted.clone()));
                account.profile_raw = Some(encrypted["account"].clone());
                write_account_to_auth_file(&account, &file.path).unwrap();
                let written: Value = serde_json::from_slice(&fs::read(&file.path).unwrap()).unwrap();
                assert!(written["account"]["phoneNumber"].is_object());
                let decoded = workbuddy_auth_crypto::decode_session(&written).unwrap();
                for field in [
                    "nickname",
                    "phoneNumber",
                    "departmentFullName",
                    "futureOfficialField",
                ] {
                    assert_eq!(decoded["account"][field], plain["account"][field]);
                }
                assert_eq!(decoded["auth"]["accessToken"], "access-redacted");
            }
        });
    }

    #[test]
    fn plaintext_switch_does_not_require_official_key_or_change_storage_format() {
        let file = TestAuthFile::new();
        write_account_to_auth_file(&test_account(None), &file.path).unwrap();
        let written: Value = serde_json::from_slice(&fs::read(&file.path).unwrap()).unwrap();
        assert!(!workbuddy_auth_crypto::contains_encrypted_wrapper(&written));
        assert_eq!(written["auth"]["accessToken"], "access-redacted");
        write_account_to_auth_file(&test_account(None), &file.path).unwrap();
    }

    /// Only the payload is signed by the fixture; the codec never verifies the signature.
    fn fixture_jwt(sub: &str, iat: i64, exp: i64) -> String {
        let payload = URL_SAFE_NO_PAD.encode(format!(
            "{{\"sub\":\"{sub}\",\"iat\":{iat},\"exp\":{exp}}}"
        ));
        format!("header.{payload}.signature")
    }

    fn client_session(uid: &str, token: &str, domain: &str) -> Value {
        json!({
            "account": { "uid": uid, "nickname": "客户端昵称", "type": "personal" },
            "auth": {
                "accessToken": token,
                "refreshToken": "client-refresh",
                "tokenType": "Bearer",
                "domain": domain,
                "lastRefreshTime": 1
            }
        })
    }

    #[test]
    fn adopts_newer_client_session_and_clears_revoked_flag() {
        let now = chrono::Utc::now().timestamp();
        let mut account = test_account(None);
        account.status = Some(ACCOUNT_STATUS_ERROR.to_string());
        account.status_reason = Some(STATUS_REASON_REFRESH_TOKEN_REVOKED.to_string());
        account.domain = Some("www.workbuddy.cn".to_string());

        let token = fixture_jwt("uid-current", now - 60, now + 86_400);
        assert!(adopt_client_session(
            &mut account,
            &client_session("uid-current", &token, "www.workbuddy.cn")
        ));

        assert_eq!(account.access_token, token);
        assert_eq!(account.refresh_token.as_deref(), Some("client-refresh"));
        assert_eq!(account.domain.as_deref(), Some("www.workbuddy.cn"));
        // 客户端没给到期时间时退回 JWT 的 exp。
        assert_eq!(account.expires_at, Some((now + 86_400) * 1000));
        assert_eq!(account.nickname.as_deref(), Some("客户端昵称"));
        assert_eq!(account.status.as_deref(), Some("normal"));
        assert_eq!(account.status_reason, None);
    }

    #[test]
    fn ignores_client_session_that_is_not_a_fresher_copy_of_the_account() {
        let now = chrono::Utc::now().timestamp();
        let fresh = fixture_jwt("uid-current", now - 60, now + 86_400);

        // 客户端登录的是别的账号。
        let mut other = test_account(None);
        other.uid = Some("uid-other".to_string());
        assert!(!adopt_client_session(
            &mut other,
            &client_session("uid-current", &fresh, "www.workbuddy.cn")
        ));
        assert_eq!(other.access_token, "access-redacted");

        // token 相同，没有可同步的内容。
        let mut same = test_account(None);
        same.access_token = fresh.clone();
        assert!(!adopt_client_session(
            &mut same,
            &client_session("uid-current", &fresh, "www.workbuddy.cn")
        ));

        // 本地已经轮换到更新的 token，不能把客户端的旧值写回。
        let rotated = fixture_jwt("uid-current", now - 10, now + 86_400);
        let mut local_newer = test_account(None);
        local_newer.access_token = rotated.clone();
        assert!(!adopt_client_session(
            &mut local_newer,
            &client_session("uid-current", &fresh, "www.workbuddy.cn")
        ));
        assert_eq!(local_newer.access_token, rotated);

        // 客户端的 token 已过期。
        let mut untouched = test_account(None);
        assert!(!adopt_client_session(
            &mut untouched,
            &client_session(
                "uid-current",
                &fixture_jwt("uid-current", now - 7_200, now - 3_600),
                "www.workbuddy.cn"
            )
        ));
        assert_eq!(untouched.access_token, "access-redacted");
    }

    #[test]
    fn adopted_session_is_written_back_to_the_client_unchanged() {
        let now = chrono::Utc::now().timestamp();
        let token = fixture_jwt("uid-current", now - 60, now + 86_400);
        let mut account = test_account(None);
        assert!(adopt_client_session(
            &mut account,
            &client_session("uid-current", &token, "www.workbuddy.cn")
        ));

        let written = build_default_client_auth_session(&account);
        assert_eq!(written["auth"]["accessToken"], token.as_str());
        assert_eq!(written["auth"]["refreshToken"], "client-refresh");
        assert_eq!(written["auth"]["domain"], "www.workbuddy.cn");
        assert_eq!(written["account"]["uid"], "uid-current");
        assert_eq!(written["account"]["nickname"], "客户端昵称");
        // 登录文件的根结构原样保留，auth 字段不会散落到根级。
        assert!(written.get("accessToken").is_none());
        assert_eq!(written["accounts"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn session_uid_falls_back_to_token_subject() {
        let now = chrono::Utc::now().timestamp();
        let legacy = json!({ "auth": { "accessToken": fixture_jwt("uid-from-token", now - 1, now + 60) } });
        assert_eq!(session_uid(&legacy).as_deref(), Some("uid-from-token"));
        assert_eq!(
            session_uid(&json!({ "account": { "uid": " uid-explicit " } })).as_deref(),
            Some("uid-explicit")
        );
        assert_eq!(session_uid(&json!({ "auth": { "accessToken": "not-a-jwt" } })), None);
    }

    #[test]
    fn rotated_auth_updates_snapshot_and_clears_revoked_state() {
        let now = chrono::Utc::now().timestamp();
        let new_token = fixture_jwt("uid-current", now - 10, now + 86_400);
        let mut account = test_account(Some(json!({
            "auth": {
                "accessToken": "access-redacted",
                "refreshToken": "refresh-redacted",
                "scope": "openid profile",
                "sessionState": "state-1"
            }
        })));
        account.status = Some(ACCOUNT_STATUS_ERROR.to_string());
        account.status_reason = Some(STATUS_REASON_REFRESH_TOKEN_REVOKED.to_string());
        account.quota_query_last_error = Some("old error".to_string());
        account.quota_query_last_error_at = Some(1);

        let rotated = workbuddy_oauth::WorkbuddyRotatedAuth {
            token_data: json!({
                "accessToken": new_token.clone(),
                "refreshToken": "rotated-refresh",
                "tokenType": "Bearer",
                "expiresAt": 4_102_444_800_000_i64,
                "domain": "www.workbuddy.cn"
            }),
            access_token: new_token.clone(),
            refresh_token: Some("rotated-refresh".to_string()),
            token_type: Some("Bearer".to_string()),
            expires_at: Some(4_102_444_800_000),
            domain: Some("www.workbuddy.cn".to_string()),
        };
        apply_rotated_auth(&mut account, &rotated);

        assert_eq!(account.access_token, new_token);
        assert_eq!(account.refresh_token.as_deref(), Some("rotated-refresh"));
        assert_eq!(account.token_type.as_deref(), Some("Bearer"));
        assert_eq!(account.expires_at, Some(4_102_444_800_000));
        assert_eq!(account.domain.as_deref(), Some("www.workbuddy.cn"));
        let auth = &account.auth_raw.as_ref().unwrap()["auth"];
        assert_eq!(auth["accessToken"].as_str(), Some(new_token.as_str()));
        assert_eq!(auth["refreshToken"], "rotated-refresh");
        // 刷新响应未携带的官方字段保持原值。
        assert_eq!(auth["scope"], "openid profile");
        assert_eq!(auth["sessionState"], "state-1");
        assert_eq!(account.status.as_deref(), Some("normal"));
        assert_eq!(account.status_reason, None);
        assert_eq!(account.quota_query_last_error, None);
        assert_eq!(account.quota_query_last_error_at, None);
    }

    #[test]
    fn revoked_refresh_cooldown_is_not_a_successful_refresh() {
        let mut account = test_account(None);
        mark_refresh_token_revoked(&mut account);
        assert!(revoked_retry_pending(&account));
        let error = refresh_result(account).unwrap_err();
        assert!(error.contains("重新登录"));
        assert!(error.contains("本机导入"));
    }

    #[test]
    fn revoked_refresh_result_is_rejected_after_cooldown_too() {
        let mut account = test_account(None);
        mark_refresh_token_revoked(&mut account);
        account.quota_query_last_error_at = Some(
            chrono::Utc::now().timestamp_millis() - REVOKED_RETRY_INTERVAL_MS - 1_000,
        );
        assert!(!revoked_retry_pending(&account));
        assert!(refresh_result(account).is_err());
    }

    #[test]
    fn healthy_refresh_result_preserves_account_data() {
        let mut account = test_account(None);
        account.tags = Some(vec!["work".to_string()]);
        account.quota_raw = Some(json!({ "remaining": 123 }));
        account.quota_query_last_error = Some("network unavailable".to_string());
        let refreshed = refresh_result(account).unwrap();
        assert_eq!(refreshed.access_token, "access-redacted");
        assert_eq!(refreshed.tags, Some(vec!["work".to_string()]));
        assert_eq!(refreshed.quota_raw, Some(json!({ "remaining": 123 })));
        assert_eq!(refreshed.quota_query_last_error.as_deref(), Some("network unavailable"));
    }

    #[test]
    fn fresh_client_login_can_restore_successful_refresh_result() {
        let now = chrono::Utc::now().timestamp();
        let mut account = test_account(None);
        mark_refresh_token_revoked(&mut account);
        let token = fixture_jwt("uid-current", now - 1, now + 86_400);
        assert!(adopt_client_session(
            &mut account,
            &client_session("uid-current", &token, "www.workbuddy.cn")
        ));
        let restored = refresh_result(account).unwrap();
        assert_eq!(restored.access_token, token);
        assert_eq!(restored.refresh_token.as_deref(), Some("client-refresh"));
        assert_eq!(restored.status_reason, None);
    }

    #[test]
    fn access_only_client_update_cannot_restore_revoked_refresh_token() {
        let now = chrono::Utc::now().timestamp();
        for keep_refresh in [true, false] {
            let mut account = test_account(None);
            account.refresh_token = Some("revoked-refresh".to_string());
            mark_refresh_token_revoked(&mut account);
            let token = fixture_jwt("uid-current", now - 1, now + 86_400);
            let mut session = client_session("uid-current", &token, "www.workbuddy.cn");
            if keep_refresh {
                session["auth"]["refreshToken"] = json!("revoked-refresh");
            } else {
                session["auth"].as_object_mut().unwrap().remove("refreshToken");
            }
            assert!(adopt_client_session(&mut account, &session));
            assert_eq!(account.access_token, token);
            assert_eq!(account.refresh_token.as_deref(), Some("revoked-refresh"));
            assert_eq!(
                account.status_reason.as_deref(),
                Some(STATUS_REASON_REFRESH_TOKEN_REVOKED)
            );
            assert!(refresh_result(account).is_err());
        }
    }

    #[test]
    fn revoked_retry_waits_for_the_backoff_window() {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let mut account = test_account(None);
        assert!(!revoked_retry_pending(&account));
        account.quota_query_last_error_at = Some(now_ms - 60_000);
        assert!(revoked_retry_pending(&account));
        account.quota_query_last_error_at = Some(now_ms - REVOKED_RETRY_INTERVAL_MS - 1_000);
        assert!(!revoked_retry_pending(&account));
    }

    #[test]
    fn only_legacy_codebuddy_realms_can_be_reported() {
        let mut account = test_account(None);
        // 官方客户端自身的身份域与其它部署的域名都不涉及旧登录方式。
        account.domain = Some("www.workbuddy.cn".to_string());
        assert!(legacy_realm_block_reason(&account).is_none());
        account.domain = Some("enterprise.example.com".to_string());
        assert!(legacy_realm_block_reason(&account).is_none());
        account.domain = None;
        assert!(legacy_realm_block_reason(&account).is_none());
    }
}
