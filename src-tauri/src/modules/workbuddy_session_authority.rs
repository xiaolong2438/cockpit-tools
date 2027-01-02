//! WorkBuddy one-use credential/session authority.
//! Lock order: client gate -> per-account RwLock -> short synchronous storage CAS.
//! No synchronous lock is retained across an await. All exchanges run in owned
//! workers, so cancelling a command cannot discard a rotated refresh token.
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::sync::{OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock};

use crate::models::workbuddy::WorkbuddyAccount;
use crate::modules::{workbuddy_account as accounts, workbuddy_oauth as oauth};

const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
static CLIENT_GATE: LazyLock<Arc<RwLock<()>>> = LazyLock::new(|| Arc::new(RwLock::new(())));
static ACCOUNT_LOCKS: LazyLock<Mutex<HashMap<String, Arc<RwLock<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn account_lock(account_id: &str) -> Result<Arc<RwLock<()>>, String> {
    let id = account_id.trim();
    if id.is_empty() { return Err("account_not_found".to_string()); }
    let mut locks = ACCOUNT_LOCKS.lock().map_err(|_| "account_busy".to_string())?;
    Ok(locks.entry(id.to_string()).or_insert_with(|| Arc::new(RwLock::new(()))).clone())
}

async fn client_read() -> Result<OwnedRwLockReadGuard<()>, String> {
    tokio::time::timeout(DRAIN_TIMEOUT, CLIENT_GATE.clone().read_owned()).await
        .map_err(|_| "account_busy".to_string())
}

pub(crate) async fn acquire_client_switch_gate() -> Result<OwnedRwLockWriteGuard<()>, String> {
    tokio::time::timeout(DRAIN_TIMEOUT, CLIENT_GATE.clone().write_owned()).await
        .map_err(|_| "account_busy".to_string())
}

async fn account_write(account_id: &str) -> Result<OwnedRwLockWriteGuard<()>, String> {
    tokio::time::timeout(DRAIN_TIMEOUT, account_lock(account_id)?.write_owned()).await
        .map_err(|_| "account_busy".to_string())
}

/// Used by synchronous re-login/import writers. Never wait on an async lock in a
/// synchronous command; an admitted stream/exchange wins and the writer retries.
pub(crate) fn try_credential_write(account_id: &str) -> Result<(OwnedRwLockReadGuard<()>, OwnedRwLockWriteGuard<()>), String> {
    let gate = CLIENT_GATE.clone().try_read_owned().map_err(|_| "account_busy".to_string())?;
    let account = account_lock(account_id)?.try_write_owned().map_err(|_| "account_busy".to_string())?;
    Ok((gate, account))
}

/// Both leases stay pinned until the gateway finishes/drops its response stream.
/// The global read gate makes a desktop switch block admission before draining.
pub struct ApiAccountLease {
    pub account: WorkbuddyAccount,
    _account_guard: OwnedRwLockReadGuard<()>,
    _client_guard: OwnedRwLockReadGuard<()>,
}

fn local_account_unavailable_reason(account: &WorkbuddyAccount) -> Option<String> {
    if account.status_reason.as_deref() == Some(accounts::STATUS_REASON_REFRESH_TOKEN_REVOKED) {
        return Some("revoked_session".to_string());
    }
    if account.uid.as_deref().is_none_or(|uid| uid.trim().is_empty() || uid.trim().eq_ignore_ascii_case("unknown"))
        || account.access_token.trim().is_empty() {
        return Some("missing_identity".to_string());
    }
    if !account.domain.as_deref().is_some_and(|domain| domain.trim().eq_ignore_ascii_case("www.workbuddy.cn")) {
        return Some("unsupported_domain".to_string());
    }
    if account.status_reason.as_deref() == Some("auth_rejected") {
        return Some("auth_rejected".to_string());
    }
    None
}

/// Only local checks: does not prepare crypto keys, refresh, probe or write auth.
pub fn api_account_unavailable_reason(account: &WorkbuddyAccount) -> Option<String> {
    local_account_unavailable_reason(account).or_else(|| accounts::desktop_account_unavailable_reason(account))
}

async fn owned_worker<T: Send + 'static>(
    work: impl std::future::Future<Output = Result<T, String>> + Send + 'static,
) -> Result<T, String> {
    tokio::spawn(work).await.map_err(|error| format!("session_worker_failed: {error}"))?
}

pub async fn acquire_api_account(account_id: &str) -> Result<ApiAccountLease, String> {
    let id = account_id.trim().to_string();
    owned_worker(async move {
        let client_guard = client_read().await?;
        let lock = account_lock(&id)?;
        let read = tokio::time::timeout(DRAIN_TIMEOUT, lock.clone().read_owned()).await
            .map_err(|_| "account_busy".to_string())?;
        let mut account = accounts::load_account(&id).ok_or("account_not_found")?;
        if let Some(reason) = api_account_unavailable_reason(&account) { return Err(reason); }
        let read = if oauth::access_token_needs_refresh(&account.access_token, account.expires_at, chrono::Utc::now().timestamp()) {
            drop(read);
            let write = account_write(&id).await?;
            // Another queued refresh may have completed while readers drained.
            account = accounts::load_account(&id).ok_or("account_not_found")?;
            if let Some(reason) = api_account_unavailable_reason(&account) { return Err(reason); }
            if oauth::access_token_needs_refresh(&account.access_token, account.expires_at, chrono::Utc::now().timestamp()) {
                account = accounts::refresh_account_token_unlocked(&id, false).await?;
            }
            OwnedRwLockWriteGuard::downgrade(write)
        } else { read };
        if let Some(reason) = api_account_unavailable_reason(&account) { return Err(reason); }
        if oauth::access_token_needs_refresh(&account.access_token, account.expires_at, chrono::Utc::now().timestamp()) {
            // Missing refresh credentials or an unverifiable expiry must not
            // turn a metadata-only refresh into a fresh API admission.
            return Err("credential_expired".to_string());
        }
        if let Err(error) = oauth::probe_access_token(&account).await {
            if oauth::is_token_rejected_error(&error) {
                accounts::mark_api_auth_rejected(&account)?;
                return Err("auth_rejected".to_string());
            }
            return Err(error);
        }
        let latest = accounts::load_account(&id).ok_or("account_not_found")?;
        if accounts::credential_fingerprint(&latest) != accounts::credential_fingerprint(&account) {
            return Err("credentials_changed".to_string());
        }
        if let Some(reason) = api_account_unavailable_reason(&latest) { return Err(reason); }
        Ok(ApiAccountLease { account: latest, _account_guard: read, _client_guard: client_guard })
    }).await
}

/// Billing/checkin are read-only consumers, not local API admissions. They may
/// inspect the desktop account, but never independently rotate its credentials.
pub(crate) async fn acquire_metadata_account(account_id: &str) -> Result<ApiAccountLease, String> {
    let client_guard = client_read().await?;
    let account_guard = tokio::time::timeout(DRAIN_TIMEOUT, account_lock(account_id)?.read_owned()).await
        .map_err(|_| "account_busy".to_string())?;
    let account = accounts::load_account(account_id).ok_or("account_not_found")?;
    if account.status_reason.as_deref() == Some(accounts::STATUS_REASON_REFRESH_TOKEN_REVOKED) {
        return Err("revoked_session".to_string());
    }
    if account.status_reason.as_deref() == Some("auth_rejected") {
        return Err("auth_rejected".to_string());
    }
    Ok(ApiAccountLease { account, _account_guard: account_guard, _client_guard: client_guard })
}

pub fn mark_api_auth_rejected(expected: &WorkbuddyAccount) -> Result<(), String> {
    accounts::mark_api_auth_rejected(expected)
}

pub(crate) async fn refresh_account(account_id: &str, force: bool) -> Result<WorkbuddyAccount, String> {
    let id = account_id.trim().to_string();
    owned_worker(async move {
        let _client = client_read().await?;
        let _account = account_write(&id).await?;
        accounts::refresh_account_token_unlocked(&id, force).await
    }).await
}

pub(crate) struct PreparedClientSwitch {
    pub(crate) account: WorkbuddyAccount,
    checked_client_session: Option<serde_json::Value>,
    _account_guard: OwnedRwLockWriteGuard<()>,
    _client_guard: OwnedRwLockWriteGuard<()>,
}

pub(crate) async fn prepare_client_switch(account_id: &str) -> Result<PreparedClientSwitch, String> {
    let id = account_id.trim().to_string();
    owned_worker(async move {
        // A pending writer immediately stops new API/read/refresh admissions.
        let client = tokio::time::timeout(DRAIN_TIMEOUT, CLIENT_GATE.clone().write_owned()).await
            .map_err(|_| "account_busy".to_string())?;
        let account_guard = account_write(&id).await?;
        let account = accounts::ensure_account_switchable_unlocked(&id).await?;
        let checked_client_session = accounts::read_official_client_session()?;
        let prepared = PreparedClientSwitch { account, checked_client_session, _account_guard: account_guard, _client_guard: client };
        check_prepared_snapshot(&prepared)?;
        Ok(prepared)
    }).await
}

pub(crate) fn check_prepared_snapshot(prepared: &PreparedClientSwitch) -> Result<(), String> {
    let current = accounts::load_account(&prepared.account.id).ok_or("account_not_found")?;
    if accounts::credential_fingerprint(&current) != accounts::credential_fingerprint(&prepared.account) {
        return Err("credentials_changed".to_string());
    }
    if current.status_reason.as_deref() == Some(accounts::STATUS_REASON_REFRESH_TOKEN_REVOKED) {
        return Err("revoked_session".to_string());
    }
    if current.status_reason.as_deref() == Some("auth_rejected") {
        return Err("auth_rejected".to_string());
    }
    Ok(())
}

/// Check shutdown's last same-UID session without reloading unvalidated storage.
pub(crate) async fn recheck_client_switch(prepared: &mut PreparedClientSwitch) -> Result<(), String> {
    check_prepared_snapshot(prepared)?;
    let session = accounts::read_official_client_session()?;
    if session != prepared.checked_client_session {
        let target_uid = prepared.account.uid.as_deref();
        let old_target = prepared.checked_client_session.as_ref()
            .and_then(accounts::official_client_session_uid).as_deref() == target_uid;
        let new_target = session.as_ref().and_then(accounts::official_client_session_uid).as_deref() == target_uid;
        if old_target && !new_target { return Err("credentials_changed".to_string()); }
        let account = accounts::sync_official_client_snapshot(&prepared.account)?;
        tokio::time::timeout(Duration::from_secs(3), oauth::probe_access_token(&account)).await
            .map_err(|_| "credentials_changed".to_string())??;
        prepared.account = account;
        prepared.checked_client_session = session;
    }
    check_prepared_snapshot(prepared)
}

#[cfg(test)]
pub(crate) async fn test_prepared(account: WorkbuddyAccount) -> PreparedClientSwitch {
    PreparedClientSwitch {
        account, checked_client_session: None,
        _account_guard: Arc::new(RwLock::new(())).write_owned().await,
        _client_guard: Arc::new(RwLock::new(())).write_owned().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::poll;
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::sync::oneshot;

    fn account() -> WorkbuddyAccount {
        serde_json::from_value(json!({"id":"authority_fixture","email":"synthetic@example.invalid",
            "uid":"synthetic-user","access_token":"synthetic-token", "domain":"www.workbuddy.cn",
            "created_at":0,"last_used":0})).unwrap()
    }

    #[test]
    fn old_records_default_generation_and_local_eligibility_is_fail_closed() {
        let mut account = account();
        assert_eq!(account.credential_generation, 0);
        assert_eq!(local_account_unavailable_reason(&account), None);
        account.uid = Some(" ".to_string());
        assert_eq!(local_account_unavailable_reason(&account).as_deref(), Some("missing_identity"));
        account.uid = Some("synthetic-user".to_string());
        for domain in [None, Some("www.codebuddy.cn"), Some("www.workbuddy.ai")] {
            account.domain = domain.map(str::to_string);
            assert_eq!(local_account_unavailable_reason(&account).as_deref(), Some("unsupported_domain"));
        }
        account.status_reason = Some(accounts::STATUS_REASON_REFRESH_TOKEN_REVOKED.to_string());
        assert_eq!(local_account_unavailable_reason(&account).as_deref(), Some("revoked_session"));
        account.status_reason = Some("auth_rejected".to_string());
        account.domain = Some("www.workbuddy.cn".to_string());
        assert_eq!(local_account_unavailable_reason(&account).as_deref(), Some("auth_rejected"));
        // Unknown expiration is not considered fresh just because identity exists.
        assert!(oauth::access_token_needs_refresh(&account.access_token, None, 10));
        assert!(oauth::access_token_needs_refresh(&account.access_token, Some(9), 10));
    }

    #[tokio::test]
    async fn same_account_stream_pins_write_but_other_account_is_independent() {
        let first = account_lock("authority_stream_first").unwrap();
        let second = account_lock("authority_stream_second").unwrap();
        let gate = Arc::new(RwLock::new(()));
        let lease = ApiAccountLease { account: account(), _account_guard: first.clone().read_owned().await,
            _client_guard: gate.read_owned().await };
        let mut writer = Box::pin(account_write("authority_stream_first"));
        assert!(poll!(writer.as_mut()).is_pending());
        // Tokio's queued writer excludes new readers before old streams drain.
        assert!(first.clone().try_read_owned().is_err());
        assert!(second.clone().try_write_owned().is_ok());
        drop(lease);
        assert!(writer.await.is_ok());
    }

    #[tokio::test]
    async fn client_switch_blocks_new_admission_until_stream_release() {
        let gate = Arc::new(RwLock::new(()));
        let stream = gate.clone().read_owned().await;
        let mut switching = Box::pin(gate.clone().write_owned());
        assert!(poll!(switching.as_mut()).is_pending());
        assert!(gate.clone().try_read_owned().is_err());
        drop(stream);
        let switching = switching.await;
        assert!(gate.clone().try_read_owned().is_err());
        drop(switching);
        assert!(gate.try_read_owned().is_ok());
    }

    #[tokio::test]
    async fn drain_timeout_leaves_existing_stream_valid() {
        assert_eq!(DRAIN_TIMEOUT, Duration::from_secs(30));
        let lock = Arc::new(RwLock::new(()));
        let read = lock.clone().read_owned().await;
        assert!(tokio::time::timeout(Duration::ZERO, lock.clone().write_owned()).await.is_err());
        assert!(lock.clone().try_read_owned().is_ok());
        drop(read);
        assert!(lock.try_write_owned().is_ok());
    }

    #[tokio::test]
    async fn cancelled_caller_does_not_cancel_owned_exchange_or_release_guard_early() {
        let lock = account_lock("authority_cancelled_worker").unwrap();
        let checkpoint = Arc::new(AtomicU64::new(0));
        let (started_tx, started_rx) = oneshot::channel();
        let (finish_tx, finish_rx) = oneshot::channel();
        let (committed_tx, committed_rx) = oneshot::channel();
        let worker_lock = lock.clone();
        let worker_checkpoint = checkpoint.clone();
        let caller = tokio::spawn(async move {
            owned_worker(async move {
                let _guard = worker_lock.write_owned().await;
                started_tx.send(()).unwrap();
                finish_rx.await.unwrap();
                worker_checkpoint.store(1, Ordering::SeqCst);
                committed_tx.send(()).unwrap();
                Ok(())
            }).await
        });
        started_rx.await.unwrap();
        caller.abort();
        assert!(lock.clone().try_write_owned().is_err());
        finish_tx.send(()).unwrap();
        committed_rx.await.unwrap();
        let _after = lock.write_owned().await;
        assert_eq!(checkpoint.load(Ordering::SeqCst), 1);
    }
}
