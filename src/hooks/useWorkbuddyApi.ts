import { useCallback, useEffect, useRef, useState } from 'react';
import { writeText } from '@tauri-apps/plugin-clipboard-manager';
import { useTranslation } from 'react-i18next';
import * as api from '../services/workbuddyApiService';
import {
  parseWorkbuddyApiPort,
  WORKBUDDY_API_DEFAULT_PORT,
  type WorkbuddyApiState,
} from '../types/workbuddyApi';

export function redactWorkbuddyApiError(error: unknown): string {
  const text = error instanceof Error ? error.message : String(error);
  return text
    .replace(/Bearer\s+\S+/gi, 'Bearer [redacted]')
    .replace(/\b(?:sk-|wb-api-|wb_api_|wb-)[A-Za-z0-9_-]+/g, '[redacted]')
    .replace(/((?:api[_ -]?key|access[_ -]?token|refresh[_ -]?token)\s*[=:]\s*)[^\s,;]+/gi, '$1[redacted]')
    .slice(0, 500);
}

/** Remains mounted when the dialog closes: closing never stops the service or loses a pending action. */
export function useWorkbuddyApi(isOpen: boolean) {
  const { t } = useTranslation();
  const [state, setState] = useState<WorkbuddyApiState | null>(null);
  const [port, setPort] = useState(String(WORKBUDDY_API_DEFAULT_PORT));
  const [accountIds, setAccountIds] = useState<string[]>([]);
  const [dirty, setDirty] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const inFlight = useRef(false);
  const mounted = useRef(false);
  const dirtyRef = useRef(false);

  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  const applyState = useCallback((next: WorkbuddyApiState, saved = false) => {
    if (!mounted.current) return;
    setState(next);
    if (saved || !dirtyRef.current) {
      setPort(String(next.config.port));
      setAccountIds([...next.config.account_ids]);
      dirtyRef.current = false;
      setDirty(false);
    }
  }, []);

  const run = useCallback(async (action: () => Promise<void>, sensitive = false) => {
    // React's disabled buttons do not prevent two clicks before the next render.
    if (inFlight.current) return;
    inFlight.current = true;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await action();
    } catch (cause) {
      if (mounted.current) setError(sensitive
        ? t('workbuddy.api.keyActionFailed')
        : t('workbuddy.api.actionFailed', { error: redactWorkbuddyApiError(cause) }));
    } finally {
      inFlight.current = false;
      if (mounted.current) setBusy(false);
    }
  }, [t]);

  const refresh = useCallback(() => run(async () => {
    applyState(await api.getWorkbuddyApiState());
  }), [run, applyState]);

  useEffect(() => {
    if (isOpen) void refresh();
  }, [isOpen, refresh]);

  function changePort(value: string) {
    if (inFlight.current) return;
    dirtyRef.current = true;
    setDirty(true);
    setPort(value);
  }

  function toggleAccount(accountId: string) {
    if (inFlight.current || !state) return;
    const selected = accountIds.includes(accountId);
    // Unavailable saved members may be removed, but can never be newly selected.
    if (!selected && !state.accounts.some((account) => account.account_id === accountId && account.available)) return;
    dirtyRef.current = true;
    setDirty(true);
    setAccountIds((previous) => previous.includes(accountId)
      ? previous.filter((id) => id !== accountId) : [...previous, accountId]);
  }

  const parsedPort = parseWorkbuddyApiPort(port);
  const unavailableSelection = accountIds.some((id) => !state?.accounts.some((account) => account.account_id === id && account.available));

  const save = () => run(async () => {
    if (!state || parsedPort === null || unavailableSelection) return;
    // Saving drafts never enables/disables the server. Only the explicit toggle does that.
    applyState(await api.saveWorkbuddyApiConfig({
      enabled: state.config.enabled,
      port: parsedPort,
      account_ids: [...accountIds],
    }), true);
  });

  const toggleEnabled = () => run(async () => {
    if (!state) return;
    if (!state.config.enabled && (dirty || accountIds.length === 0 || unavailableSelection)) return;
    applyState(await api.setWorkbuddyApiEnabled(!state.config.enabled));
  });

  const copy = (value: string) => run(async () => {
    await writeText(value);
    if (mounted.current) setNotice(t('workbuddy.api.copied'));
  });

  const copyKey = () => run(async () => {
    await writeText(await api.getWorkbuddyApiKey());
    if (mounted.current) setNotice(t('workbuddy.api.copied'));
  }, true);

  const resetKey = () => run(async () => {
    const key = await api.rotateWorkbuddyApiKey();
    // Refresh the mask even if the clipboard rejects the new key. Never put plaintext in React state.
    try {
      await writeText(key);
      if (mounted.current) setNotice(t('workbuddy.api.copied'));
    } finally {
      applyState(await api.getWorkbuddyApiState());
    }
  }, true);

  const refreshModels = () => run(async () => {
    const models = await api.getWorkbuddyApiModels();
    if (mounted.current) setState((previous) => previous ? { ...previous, models } : previous);
  });

  return {
    state, port, accountIds, dirty, busy, error, notice, parsedPort, unavailableSelection,
    changePort, toggleAccount, refresh, save, toggleEnabled, copy, copyKey, resetKey, refreshModels,
  };
}
