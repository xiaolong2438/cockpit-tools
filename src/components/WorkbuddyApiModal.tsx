import { useRef, useState } from 'react';
import { Copy, KeyRound, Power, RefreshCw, Server, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useEscCloseTopmost } from '../hooks/useEscClose';
import { redactWorkbuddyApiError, useWorkbuddyApi } from '../hooks/useWorkbuddyApi';
import { workbuddyApiClientBaseUrl } from '../types/workbuddyApi';
import './WorkbuddyApiModal.css';

interface WorkbuddyApiModalProps {
  isOpen: boolean;
  onClose: () => void;
  maskAccountText: (value?: string | null) => string;
}

const REASON_KEYS: Record<string, string> = {
  revoked_session: 'workbuddy.api.reasons.revoked_session',
  missing_identity: 'workbuddy.api.reasons.missing_identity',
  unsupported_domain: 'workbuddy.api.reasons.unsupported_domain',
  desktop_account_in_use: 'workbuddy.api.reasons.desktop_account_in_use',
  desktop_session_unknown: 'workbuddy.api.reasons.desktop_session_unknown',
  account_busy: 'workbuddy.api.reasons.account_busy',
};

export function WorkbuddyApiModal({ isOpen, onClose, maskAccountText }: WorkbuddyApiModalProps) {
  const { t, i18n } = useTranslation();
  const dialog = useRef<HTMLDivElement>(null);
  useEscCloseTopmost(isOpen, onClose, dialog);
  const api = useWorkbuddyApi(isOpen);
  const [confirmReset, setConfirmReset] = useState(false);
  if (!isOpen) return null;

  const { state, busy } = api;
  const baseUrl = workbuddyApiClientBaseUrl(state?.base_url || `http://127.0.0.1:${state?.config.port ?? 18089}`);
  const status = !state ? (api.error ? 'error' : 'loading') : state.running ? 'running'
    : state.last_error || state.config.enabled ? 'error' : 'stopped';
  const accounts = state?.accounts ?? [];
  const missingIds = api.accountIds.filter((id) => !accounts.some((account) => account.account_id === id));
  const reasonLabel = (reason: string | null) => reason && REASON_KEYS[reason]
    ? t(REASON_KEYS[reason]) : reason ? maskAccountText(redactWorkbuddyApiError(reason)) : t('workbuddy.api.unavailable');

  return (
    <div className="modal-overlay workbuddy-api-overlay">
      <div ref={dialog} className="modal-content workbuddy-api-modal" role="dialog" aria-modal="true" aria-labelledby="workbuddy-api-title" aria-busy={busy}>
        <div className="modal-header">
          <h2 id="workbuddy-api-title"><Server size={20} aria-hidden="true" /> {t('workbuddy.api.title')}</h2>
          <button type="button" className="modal-close" aria-label={t('common.close', 'Close')} onClick={onClose}><X size={20} /></button>
        </div>
        <div className="modal-body workbuddy-api-body">
          <p className="workbuddy-api-hint">{t('workbuddy.api.intro')}</p>
          <p className="workbuddy-api-hint">{t('workbuddy.api.scope')}</p>
          <p className="workbuddy-api-warning">{t('workbuddy.api.quotaWarning')}</p>
          {api.error && <div role="alert" className="workbuddy-api-error">{maskAccountText(api.error)}</div>}
          {state?.last_error && <div role="alert" className="workbuddy-api-error">{maskAccountText(redactWorkbuddyApiError(state.last_error))}</div>}
          {api.notice && <div role="status">{api.notice}</div>}

          <section className="workbuddy-api-section" aria-labelledby="workbuddy-api-service">
            <div className="workbuddy-api-row">
              <h3 id="workbuddy-api-service">{t('workbuddy.api.service')}</h3>
              <span className={`workbuddy-api-status ${status}`} role="status">{t(`workbuddy.api.status.${status}`)}</span>
              <button type="button" className="btn btn-secondary btn-sm" disabled={busy} onClick={() => void api.refresh()}>
                <RefreshCw size={14} aria-hidden="true" /> {t('workbuddy.api.refreshState')}
              </button>
              <button type="button" className="btn btn-secondary btn-sm" disabled={busy || !state || (!state.config.enabled && (api.dirty || api.accountIds.length === 0 || api.unavailableSelection))} onClick={() => void api.toggleEnabled()}>
                <Power size={14} aria-hidden="true" /> {t(state?.config.enabled ? 'workbuddy.api.stop' : 'workbuddy.api.start')}
              </button>
            </div>
            <p className="workbuddy-api-hint">{t('workbuddy.api.keepRunning')}</p>
            <label className="workbuddy-api-row" htmlFor="workbuddy-api-port">
              <span>{t('workbuddy.api.port')}</span>
              <input id="workbuddy-api-port" type="number" min={1} max={65535} step={1} value={api.port} disabled={busy || !state} aria-invalid={api.parsedPort === null} aria-describedby={api.parsedPort === null ? 'workbuddy-api-port-error' : undefined} onChange={(event) => api.changePort(event.target.value)} />
              <span className="workbuddy-api-hint">127.0.0.1</span>
            </label>
            {api.parsedPort === null && <p id="workbuddy-api-port-error" className="workbuddy-api-error" role="alert">{t('workbuddy.api.invalidPort')}</p>}
          </section>

          <section className="workbuddy-api-section" aria-labelledby="workbuddy-api-accounts">
            <h3 id="workbuddy-api-accounts">{t('workbuddy.api.accounts')}</h3>
            <p className="workbuddy-api-hint">{t('workbuddy.api.accountHint')}</p>
            {state && accounts.length === 0 && <p>{t('workbuddy.api.noAccounts')}</p>}
            <div className="workbuddy-api-accounts">
              {accounts.map((account) => (
                <label key={account.account_id} className="workbuddy-api-account">
                  <input type="checkbox" checked={api.accountIds.includes(account.account_id)} disabled={busy || (!account.available && !api.accountIds.includes(account.account_id))} onChange={() => api.toggleAccount(account.account_id)} />
                  <span>{maskAccountText(account.email || account.account_id)}</span>
                  {!account.available && <span className="workbuddy-api-hint">{reasonLabel(account.reason)}</span>}
                </label>
              ))}
              {missingIds.map((id) => (
                <label key={id} className="workbuddy-api-account">
                  <input type="checkbox" checked disabled={busy} onChange={() => api.toggleAccount(id)} />
                  <span>{maskAccountText(id)}</span><span className="workbuddy-api-hint">{t('workbuddy.api.unavailable')}</span>
                </label>
              ))}
            </div>
            {api.unavailableSelection && <p className="workbuddy-api-warning">{t('workbuddy.api.removeUnavailable')}</p>}
            <div className="workbuddy-api-row">
              <button type="button" className="btn btn-primary btn-sm" disabled={busy || !state || !api.dirty || api.parsedPort === null || api.unavailableSelection} onClick={() => void api.save()}>{t('workbuddy.api.save')}</button>
              {api.dirty && <span className="workbuddy-api-hint">{t('workbuddy.api.unsaved')}</span>}
            </div>
          </section>

          <section className="workbuddy-api-section" aria-labelledby="workbuddy-api-connect">
            <h3 id="workbuddy-api-connect">{t('workbuddy.api.connect')}</h3>
            <div className="workbuddy-api-row">
              <span>{t('workbuddy.api.baseUrl')}</span><code>{baseUrl}</code>
              <button type="button" className="btn btn-secondary btn-sm" disabled={busy || !state} onClick={() => void api.copy(baseUrl)}><Copy size={14} aria-hidden="true" />{t('workbuddy.api.copyBaseUrl')}</button>
            </div>
            <div className="workbuddy-api-row">
              <span>{t('workbuddy.api.apiKey')}</span><code>{state?.api_key_masked || '—'}</code>
              <button type="button" className="btn btn-secondary btn-sm" disabled={busy || !state?.api_key_masked} onClick={() => void api.copyKey()}><Copy size={14} aria-hidden="true" />{t('workbuddy.api.copyKey')}</button>
              <button type="button" className="btn btn-secondary btn-sm" disabled={busy || !state} onClick={() => setConfirmReset(true)}><KeyRound size={14} aria-hidden="true" />{t('workbuddy.api.resetKey')}</button>
            </div>
            {confirmReset && <div className="workbuddy-api-reset">
              <p>{t('workbuddy.api.resetWarning')}</p>
              <div className="workbuddy-api-row">
                <button type="button" className="btn btn-danger btn-sm" disabled={busy} onClick={() => { setConfirmReset(false); void api.resetKey(); }}>{t('workbuddy.api.confirmReset')}</button>
                <button type="button" className="btn btn-secondary btn-sm" disabled={busy} onClick={() => setConfirmReset(false)}>{t('common.cancel', 'Cancel')}</button>
              </div>
            </div>}
            <p className="workbuddy-api-hint">{t('workbuddy.api.zcodeInstructions')}</p>
          </section>

          <section className="workbuddy-api-section" aria-labelledby="workbuddy-api-models">
            <div className="workbuddy-api-row">
              <h3 id="workbuddy-api-models">{t('workbuddy.api.models')}</h3>
              <button type="button" className="btn btn-secondary btn-sm" disabled={busy || !state || state.config.account_ids.length === 0} onClick={() => void api.refreshModels()}><RefreshCw size={14} aria-hidden="true" />{t('workbuddy.api.refreshModels')}</button>
            </div>
            <p className="workbuddy-api-hint">{t('workbuddy.api.modelHint')}</p>
            {state?.models.length ? <div className="workbuddy-api-models">{state.models.map((model) => <code key={model}>{model}</code>)}</div> : <p className="workbuddy-api-hint">{t('workbuddy.api.noModels')}</p>}
          </section>

          <section className="workbuddy-api-section" aria-labelledby="workbuddy-api-requests">
            <h3 id="workbuddy-api-requests">{t('workbuddy.api.requests')}</h3>
            <p>{t('workbuddy.api.activeRequests', { count: state?.active_requests ?? 0 })}</p>
            <p className="workbuddy-api-hint">{t('workbuddy.api.metadataOnly')}</p>
            {state?.recent_requests.length ? <div className="workbuddy-api-table-scroll"><table className="workbuddy-api-table">
              <thead><tr>
                <th>{t('workbuddy.api.requestTime')}</th><th>{t('workbuddy.api.requestAccount')}</th><th>{t('workbuddy.api.requestModel')}</th><th>{t('workbuddy.api.requestStatus')}</th><th>{t('workbuddy.api.requestDuration')}</th><th>{t('workbuddy.api.requestError')}</th>
              </tr></thead>
              <tbody>{state.recent_requests.map((request, index) => {
                const account = accounts.find((item) => item.account_id === request.account_id);
                return <tr key={`${request.at}-${index}`}>
                  <td>{new Date(request.at).toLocaleString(i18n.resolvedLanguage)}</td>
                  <td>{request.account_id ? maskAccountText(account?.email || request.account_id) : '—'}</td>
                  <td><code>{request.model || '—'}</code></td><td>{request.status}</td><td>{request.duration_ms} ms</td><td>{request.error_code ? maskAccountText(redactWorkbuddyApiError(request.error_code)) : '—'}</td>
                </tr>;
              })}</tbody>
            </table></div> : <p className="workbuddy-api-hint">{t('workbuddy.api.noRequests')}</p>}
          </section>
        </div>
        <div className="modal-footer"><button type="button" className="btn btn-secondary" onClick={onClose}>{t('common.close', 'Close')}</button></div>
      </div>
    </div>
  );
}
