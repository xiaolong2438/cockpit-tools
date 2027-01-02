import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { it } from 'node:test';
import { loadHookModule } from './helpers/reactHookHarness';
import { workbuddyApiClientBaseUrl, type WorkbuddyApiState } from '../src/types/workbuddyApi';

const english = JSON.parse(readFileSync(new URL('../src/locales/en.json', import.meta.url), 'utf8'));
const t = (key: string, options?: Record<string, unknown>) => {
  const value = key.split('.').reduce((result: any, part) => result?.[part], english);
  return typeof value === 'string' ? value.replace(/{{(\w+)}}/g, (_, name) => String(options?.[name] ?? '')) : key;
};
const state = (overrides: Partial<WorkbuddyApiState> = {}): WorkbuddyApiState => ({
  config: { enabled: false, port: 18089, account_ids: [] }, running: false,
  base_url: null, api_key_masked: 'wb-api-••••abcd', last_error: null, active_requests: 0,
  accounts: [
    { account_id: 'a', email: 'alice@example.com', available: true, reason: null },
    { account_id: 'desktop', email: 'desktop@example.com', available: false, reason: 'desktop_account_in_use' },
    { account_id: 'revoked', email: 'revoked@example.com', available: false, reason: 'revoked_session' },
  ], models: [], recent_requests: [], ...overrides,
});

function elements(node: any): any[] {
  if (node == null || typeof node === 'boolean') return [];
  if (Array.isArray(node)) return node.flatMap(elements);
  return typeof node === 'object' ? [node, ...elements(node.props?.children)] : [];
}
function text(node: any): string {
  if (node == null || typeof node === 'boolean') return '';
  if (Array.isArray(node)) return node.map(text).join(' ');
  return typeof node === 'object' ? text(node.props?.children) : String(node);
}

function createModal(overrides: Record<string, any> = {}) {
  let opened = true;
  const calls: string[] = [];
  const handlers = ['refresh', 'save', 'toggleEnabled', 'copy', 'copyKey', 'resetKey', 'refreshModels', 'toggleAccount', 'changePort'];
  const api: Record<string, any> = {
    state: state(), busy: false, error: null, notice: null, port: '18089', accountIds: [], dirty: false,
    parsedPort: 18089, unavailableSelection: false,
    ...Object.fromEntries(handlers.map((name) => [name, () => { calls.push(name); }])), ...overrides,
  };
  const module = loadHookModule(new URL('../src/components/WorkbuddyApiModal.tsx', import.meta.url), {
    'react-i18next': { useTranslation: () => ({ t, i18n: { resolvedLanguage: 'en-US' } }) },
    '../hooks/useEscClose': { useEscCloseTopmost: () => {} },
    '../hooks/useWorkbuddyApi': { useWorkbuddyApi: () => api, redactWorkbuddyApiError: (value: unknown) => String(value).replace(/Bearer\s+\S+/g, 'Bearer [redacted]') },
    '../types/workbuddyApi': { workbuddyApiClientBaseUrl },
  });
  const mask = (value?: string | null) => value?.replace(/[a-z]+@example\.com/g, 'masked@example.com') ?? '';
  module.render(() => module.exports.WorkbuddyApiModal({ isOpen: opened, onClose: () => { calls.push('close'); }, maskAccountText: mask }));
  const view = () => module.flush();
  return {
    api, calls, view,
    open(value: boolean) { opened = value; return view(); },
    buttons: () => elements(view()).filter((node) => node.type === 'button'),
    button: (label: string) => elements(view()).find((node) => node.type === 'button' && text(node).trim() === label),
  };
}

it('renders a localized accessible disabled-by-default local-only panel, and no IPC actions on render', () => {
  const h = createModal();
  const dialog = elements(h.view()).find((node) => node.props?.role === 'dialog');
  assert.equal(dialog.props['aria-modal'], 'true');
  assert.equal(dialog.props['aria-labelledby'], 'workbuddy-api-title');
  assert.equal(h.button('Start service').props.disabled, true);
  assert.equal(h.button('Save configuration').props.disabled, true);
  assert.equal(h.button('Refresh models').props.disabled, true);
  assert.match(text(h.view()), /Disabled by default/);
  assert.match(text(h.view()), /127\.0\.0\.1:18089\/v1/);
  assert.match(text(h.view()), /www\.workbuddy\.cn/);
  assert.match(text(h.view()), /consume WorkBuddy credits\/quota/);
  assert.match(text(h.view()), /openai-compatible/);
  assert.match(text(h.view()), /no images, video, Responses API or Anthropic API/);
  assert.equal(h.calls.length, 0);
  assert.equal(h.open(false), null);
  assert.equal(h.calls.length, 0);
});

it('renders loading, stopped, running and error states without optimistic status', () => {
  const h = createModal({ state: null });
  assert.match(text(h.view()), /Loading/);
  h.api.state = state();
  assert.ok(elements(h.view()).some((node) => node.props?.role === 'status' && text(node) === 'Stopped'));
  h.api.state = state({ running: true, config: { enabled: true, port: 18089, account_ids: ['a'] } });
  assert.ok(elements(h.view()).some((node) => node.props?.role === 'status' && text(node) === 'Running'));
  assert.equal(h.button('Stop service').props.disabled, false);
  h.api.state = state({ last_error: 'bind failed', config: { enabled: true, port: 18089, account_ids: ['a'] } });
  assert.ok(elements(h.view()).some((node) => node.props?.role === 'status' && text(node) === 'Error'));
  assert.ok(elements(h.view()).some((node) => node.props?.role === 'alert' && text(node) === 'bind failed'));
});

it('disables unavailable account selection, allows removal and uses localized reasons with masked emails', () => {
  const h = createModal();
  const checkboxes = elements(h.view()).filter((node) => node.type === 'input' && node.props.type === 'checkbox');
  assert.deepEqual(checkboxes.map((node) => node.props.disabled), [false, true, true]);
  assert.match(text(h.view()), /Currently used by the official desktop app/);
  assert.match(text(h.view()), /Session revoked/);
  assert.doesNotMatch(text(h.view()), /alice@example.com|desktop@example.com|revoked@example.com/);
  h.api.accountIds = ['revoked'];
  h.api.unavailableSelection = true;
  const selected = elements(h.view()).filter((node) => node.type === 'input' && node.props.type === 'checkbox')[2];
  assert.equal(selected.props.disabled, false);
  assert.equal(selected.props.checked, true);
  assert.equal(h.button('Save configuration').props.disabled, true);
  assert.match(text(h.view()), /Remove unavailable accounts/);
});

it('requires explicit confirmation before rotating and copying a new key', () => {
  const h = createModal();
  h.button('Reset key').props.onClick();
  assert.equal(h.calls.length, 0);
  assert.match(text(h.view()), /invalidates the old key/);
  h.button('Reset and copy new key').props.onClick();
  assert.deepEqual(h.calls, ['resetKey']);
  assert.equal(h.button('Reset and copy new key'), undefined);
  h.button('Copy key').props.onClick();
  assert.deepEqual(h.calls, ['resetKey', 'copyKey']);
  assert.doesNotMatch(text(h.view()), /secret-key/);
});

it('disables action and input controls while busy but closing never stops the service', () => {
  const h = createModal({ busy: true, state: state({ running: true, config: { enabled: true, port: 18089, account_ids: ['a'] } }) });
  for (const button of h.buttons()) {
    if (text(button).trim() === 'Close' || button.props['aria-label'] === 'Close') continue;
    assert.equal(button.props.disabled, true, text(button));
  }
  const port = elements(h.view()).find((node) => node.props?.id === 'workbuddy-api-port');
  assert.equal(port.props.disabled, true);
  h.button('Close').props.onClick();
  assert.deepEqual(h.calls, ['close']);
});

it('shows port validation, unsaved drafts and manual model refresh action', () => {
  const h = createModal({ dirty: true, parsedPort: null, port: '0' });
  assert.equal(h.button('Save configuration').props.disabled, true);
  assert.match(text(h.view()), /integer port from 1 to 65535/);
  assert.match(text(h.view()), /Unsaved changes/);
  h.api.state = state({ config: { enabled: false, port: 18089, account_ids: ['a'] } });
  h.api.accountIds = ['a']; h.api.dirty = false; h.api.parsedPort = 18089;
  assert.equal(h.button('Start service').props.disabled, false);
  assert.equal(h.button('Refresh models').props.disabled, false);
  h.button('Refresh models').props.onClick();
  assert.deepEqual(h.calls, ['refreshModels']);
});

it('renders only request metadata, handles nullable fields and formats epoch milliseconds', () => {
  const at = Date.UTC(2027, 0, 2, 12);
  const h = createModal({ state: state({ active_requests: 2, models: ['model-code-1'], recent_requests: [
    { at, account_id: 'a', model: 'model-code-1', status: 200, duration_ms: 123, error_code: null },
    { at, account_id: null, model: null, status: 401, duration_ms: 10, error_code: 'unauthorized' },
  ] }) });
  const content = text(h.view());
  assert.match(content, /Active requests: 2/);
  assert.match(content, /2027/);
  assert.match(content, /masked@example.com/);
  assert.match(content, /model-code-1/);
  assert.match(content, /123.*ms/);
  assert.match(content, /unauthorized/);
  assert.equal(elements(h.view()).filter((node) => node.type === 'textarea').length, 0);
  assert.equal(elements(h.view()).filter((node) => node.type === 'tr').length, 3);
  assert.equal(h.calls.length, 0);
});

it('integrates the modal in the WorkBuddy-owned toolbar without conditional unmount on close', () => {
  const page = readFileSync(new URL('../src/pages/WorkbuddyAccountsPage.tsx', import.meta.url), 'utf8');
  assert.match(page, /onClick=\{\(\) => setApiOpen\(true\)\}/);
  assert.match(page, /<WorkbuddyApiModal isOpen=\{apiOpen\}/);
  assert.doesNotMatch(page, /apiOpen &&/);
});
