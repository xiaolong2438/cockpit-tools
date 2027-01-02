import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { it } from 'node:test';
import { loadHookModule, deferred, settlePromises } from './helpers/reactHookHarness';
import {
  parseWorkbuddyApiPort,
  workbuddyApiClientBaseUrl,
  type WorkbuddyApiState,
} from '../src/types/workbuddyApi';

const english = JSON.parse(readFileSync(new URL('../src/locales/en.json', import.meta.url), 'utf8'));
const t = (key: string, options?: Record<string, unknown> | string) => {
  let value: any = english;
  for (const part of key.split('.')) value = value?.[part];
  return typeof value === 'string' ? value.replace(/{{(\w+)}}/g, (_, name) => String(typeof options === 'object' ? options[name] : '')) : key;
};
const fixture = (overrides: Partial<WorkbuddyApiState> = {}): WorkbuddyApiState => ({
  config: { enabled: false, port: 18089, account_ids: [] },
  running: false, base_url: null, api_key_masked: 'wb-api-••••abcd', last_error: null,
  active_requests: 0,
  accounts: [
    { account_id: 'a', email: 'a@example.com', available: true, reason: null },
    { account_id: 'desktop', email: 'desktop@example.com', available: false, reason: 'desktop_account_in_use' },
    { account_id: 'revoked', email: 'revoked@example.com', available: false, reason: 'revoked_session' },
  ],
  recent_requests: [], models: [], ...overrides,
});
const json = (value: unknown) => JSON.parse(JSON.stringify(value));

function createHarness(initial = fixture(), overrides: Record<string, (...args: any[]) => any> = {}) {
  let opened = false;
  let server = initial;
  const calls: Array<{ name: string; args: unknown[] }> = [];
  const defaults: Record<string, (...args: any[]) => any> = {
    getWorkbuddyApiState: () => server,
    saveWorkbuddyApiConfig: (config) => server = { ...server, config },
    setWorkbuddyApiEnabled: (enabled) => server = { ...server, config: { ...server.config, enabled }, running: enabled },
    getWorkbuddyApiKey: () => 'wb-api-secret-original',
    rotateWorkbuddyApiKey: () => { server = { ...server, api_key_masked: 'wb-api-••••new' }; return 'wb-api-secret-new'; },
    getWorkbuddyApiModels: () => ['model-code-1'],
    writeText: () => {},
  };
  const mocks = Object.fromEntries(Object.keys(defaults).map((name) => [name, async (...args: any[]) => {
    calls.push({ name, args: json(args) });
    return (overrides[name] ?? defaults[name])(...args);
  }]));
  const hook = loadHookModule(new URL('../src/hooks/useWorkbuddyApi.ts', import.meta.url), {
    '../services/workbuddyApiService': mocks,
    '../types/workbuddyApi': { parseWorkbuddyApiPort, WORKBUDDY_API_DEFAULT_PORT: 18089 },
    '@tauri-apps/plugin-clipboard-manager': { writeText: mocks.writeText },
    'react-i18next': { useTranslation: () => ({ t }) },
  }, {
    fetch: () => { throw new Error('network forbidden'); },
    localStorage: { getItem() { throw new Error('storage forbidden'); }, setItem() { throw new Error('storage forbidden'); } },
    navigator: { clipboard: { writeText() { throw new Error('browser clipboard forbidden'); } } },
  });
  hook.render(() => hook.exports.useWorkbuddyApi(opened));
  return {
    hook, calls, view: () => hook.flush(),
    setServer: (state: WorkbuddyApiState) => { server = state; },
    async open(value = true) { opened = value; hook.flush(); await settlePromises(); return hook.flush(); },
  };
}

it('validates ports without silently accepting invalid, fractional or exponential values', () => {
  for (const value of ['', ' ', '0', '-1', '65536', '1.5', '1e3', 'NaN', 'Infinity', '18089abc']) assert.equal(parseWorkbuddyApiPort(value), null, value);
  for (const value of ['1', '18089', '65535', ' 18089 ']) assert.equal(parseWorkbuddyApiPort(value), Number(value));
  assert.equal(workbuddyApiClientBaseUrl('http://127.0.0.1:18089/'), 'http://127.0.0.1:18089/v1');
});

it('does no IPC while closed and only reads state on open; defaults disabled with no selected accounts', async () => {
  const h = createHarness();
  assert.equal(h.calls.length, 0);
  assert.equal(h.view().port, '18089');
  assert.deepEqual(json(h.view().accountIds), []);
  const api = await h.open();
  assert.equal(api.state.config.enabled, false);
  assert.deepEqual(h.calls.map((call) => call.name), ['getWorkbuddyApiState']);
  assert.equal(api.state.models.length, 0);
  h.hook.unmount();
});

it('selects only backend-available accounts, saves exact config without enabling, and starts only explicitly', async () => {
  const h = createHarness();
  await h.open();
  for (const id of ['desktop', 'revoked', 'unknown']) h.view().toggleAccount(id);
  assert.deepEqual(json(h.view().accountIds), []);
  h.view().toggleAccount('a');
  h.view().changePort('19000');
  await h.view().toggleEnabled();
  assert.equal(h.calls.filter((call) => call.name === 'setWorkbuddyApiEnabled').length, 0, 'unsaved drafts cannot start');
  await h.view().save();
  assert.deepEqual(h.calls.find((call) => call.name === 'saveWorkbuddyApiConfig')?.args, [{ enabled: false, port: 19000, account_ids: ['a'] }]);
  assert.equal(h.view().state.config.enabled, false);
  assert.equal(h.view().dirty, false);
  await h.view().toggleEnabled();
  assert.deepEqual(h.calls.find((call) => call.name === 'setWorkbuddyApiEnabled')?.args, [true]);
  assert.equal(h.view().state.running, true);
  h.hook.unmount();
});

it('rejects invalid ports and unavailable saved selections, while allowing unavailable members to be removed', async () => {
  const h = createHarness(fixture({ config: { enabled: false, port: 18089, account_ids: ['revoked', 'missing'] } }));
  await h.open();
  assert.equal(h.view().unavailableSelection, true);
  await h.view().save();
  assert.equal(h.calls.length, 1);
  h.view().toggleAccount('revoked');
  h.view().toggleAccount('missing');
  h.view().toggleAccount('a');
  h.view().changePort('0');
  await h.view().save();
  assert.equal(h.calls.length, 1);
  h.view().changePort('65535');
  await h.view().save();
  assert.deepEqual(h.calls[1].args, [{ enabled: false, port: 65535, account_ids: ['a'] }]);
  h.hook.unmount();
});

it('preserves drafts during state refresh and close/reopen; closing never stops the server', async () => {
  const h = createHarness(fixture({ config: { enabled: true, port: 18089, account_ids: ['a'] }, running: true }));
  await h.open();
  h.view().changePort('19001');
  await h.view().refresh();
  assert.equal(h.view().port, '19001');
  await h.open(false);
  await h.open();
  assert.equal(h.view().port, '19001');
  assert.equal(h.view().dirty, true);
  assert.equal(h.view().state.running, true);
  assert.equal(h.calls.filter((call) => call.name === 'setWorkbuddyApiEnabled').length, 0);
  await h.view().toggleEnabled();
  assert.equal(h.view().state.config.enabled, false, 'stop is allowed even with unsaved drafts');
  assert.equal(h.view().port, '19001');
  h.hook.unmount();
});

it('serializes pending actions and retains their result after closing without optimistic success', async () => {
  const saved = deferred<WorkbuddyApiState>();
  const h = createHarness(fixture(), { saveWorkbuddyApiConfig: () => saved.promise });
  await h.open();
  h.view().toggleAccount('a');
  const pending = h.view().save();
  assert.equal(h.view().busy, true);
  await h.view().save();
  await h.view().toggleEnabled();
  assert.equal(h.calls.filter((call) => call.name === 'saveWorkbuddyApiConfig').length, 1);
  assert.equal(h.view().state.config.account_ids.length, 0);
  await h.open(false);
  saved.resolve(fixture({ config: { enabled: false, port: 18089, account_ids: ['a'] } }));
  await pending;
  assert.equal(h.view().busy, false);
  assert.deepEqual(json(h.view().state.config.account_ids), ['a']);
  assert.equal(h.view().notice, null);
  h.hook.unmount();
});

it('shows failed saves/start errors without replacing confirmed state or discarding drafts', async () => {
  const h = createHarness(fixture(), { saveWorkbuddyApiConfig: () => { throw new Error('port in use'); } });
  await h.open();
  h.view().toggleAccount('a');
  await h.view().save();
  assert.match(h.view().error, /port in use/);
  assert.equal(h.view().dirty, true);
  assert.equal(h.view().state.config.account_ids.length, 0);
  assert.equal(h.view().busy, false);
  assert.equal(h.view().notice, null);
  h.hook.unmount();
  const failed = createHarness(fixture({ config: { enabled: false, port: 18089, account_ids: ['a'] } }), {
    setWorkbuddyApiEnabled: () => fixture({ config: { enabled: true, port: 18089, account_ids: ['a'] }, last_error: 'bind failed' }),
  });
  await failed.open();
  await failed.view().toggleEnabled();
  assert.equal(failed.view().state.running, false);
  assert.equal(failed.view().state.last_error, 'bind failed');
  failed.hook.unmount();
});

it('retrieves plaintext only for explicit plugin clipboard actions, and refreshes the mask on reset', async () => {
  const h = createHarness();
  await h.open();
  await h.view().copyKey();
  assert.deepEqual(h.calls.slice(1), [
    { name: 'getWorkbuddyApiKey', args: [] }, { name: 'writeText', args: ['wb-api-secret-original'] },
  ]);
  assert.equal(h.view().notice, t('workbuddy.api.copied'));
  assert.doesNotMatch(JSON.stringify(h.view()), /secret-original/);
  await h.view().resetKey();
  assert.deepEqual(h.calls.slice(3).map((call) => call.name), ['rotateWorkbuddyApiKey', 'writeText', 'getWorkbuddyApiState']);
  assert.equal(h.view().state.api_key_masked, 'wb-api-••••new');
  assert.doesNotMatch(JSON.stringify(h.view()), /secret-new/);
  h.hook.unmount();
});

it('does not report copied on clipboard failure or leak a plaintext key in errors, including after reset', async () => {
  const h = createHarness(fixture(), { writeText: (key) => { throw new Error(`could not copy ${key}`); } });
  await h.open();
  await h.view().copyKey();
  assert.equal(h.view().notice, null);
  assert.equal(h.view().error, t('workbuddy.api.keyActionFailed'));
  await h.view().resetKey();
  assert.equal(h.view().state.api_key_masked, 'wb-api-••••new');
  assert.equal(h.view().notice, null);
  assert.doesNotMatch(JSON.stringify(h.view()), /secret-original|secret-new/);
  h.hook.unmount();
});

it('refreshes model metadata only on explicit action, without invoking chat or inference', async () => {
  const h = createHarness();
  await h.open();
  await h.view().refreshModels();
  assert.deepEqual(h.calls.map((call) => call.name), ['getWorkbuddyApiState', 'getWorkbuddyApiModels']);
  assert.deepEqual(json(h.view().state.models), ['model-code-1']);
  h.hook.unmount();
});

it('redacts credential-like strings while retaining useful non-secret error context', () => {
  const h = createHarness();
  const redact = h.hook.exports.redactWorkbuddyApiError;
  assert.equal(redact('port in use'), 'port in use');
  assert.doesNotMatch(redact('Bearer secret-token api_key=secret-key access_token=secret-access refresh_token=secret-refresh sk-test-key wb-api-test-key'), /secret-token|secret-key|secret-access|secret-refresh|sk-test-key|wb-api-test-key/);
  h.hook.unmount();
});

it('matches all six exact backend IPC names and payload shapes', async () => {
  const calls: Array<[string, unknown]> = [];
  const module = loadHookModule(new URL('../src/services/workbuddyApiService.ts', import.meta.url), {
    '@tauri-apps/api/core': { invoke: async (command: string, args?: unknown) => { calls.push([command, args]); return null; } },
  });
  const service = module.exports;
  const config = { enabled: false, port: 18089, account_ids: ['a'] };
  await service.getWorkbuddyApiState(); await service.saveWorkbuddyApiConfig(config);
  await service.setWorkbuddyApiEnabled(true); await service.rotateWorkbuddyApiKey();
  await service.getWorkbuddyApiKey(); await service.getWorkbuddyApiModels();
  assert.deepEqual(calls.map(([command, args]) => [command, args === undefined ? null : json(args)]), [
    ['get_workbuddy_api_state', null], ['save_workbuddy_api_config', { config }],
    ['set_workbuddy_api_enabled', { enabled: true }], ['rotate_workbuddy_api_key', null],
    ['get_workbuddy_api_key', null], ['get_workbuddy_api_models', null],
  ]);
});

it('includes every API UI key and unchanged interpolation placeholders in all eighteen locales', () => {
  const dir = new URL('../src/locales/', import.meta.url);
  const flatten = (value: Record<string, any>, prefix = ''): Record<string, string> => Object.assign({}, ...Object.entries(value).map(([key, item]) => typeof item === 'string' ? { [prefix + key]: item } : flatten(item, `${prefix}${key}.`)));
  const expected = flatten(english.workbuddy.api);
  const files = readdirSync(dir).filter((name) => name.endsWith('.json'));
  assert.equal(files.length, 18);
  assert.equal(Object.keys(expected).length, 54);
  for (const file of files) {
    const api = flatten(JSON.parse(readFileSync(new URL(file, dir), 'utf8')).workbuddy.api);
    assert.deepEqual(Object.keys(api).sort(), Object.keys(expected).sort(), file);
    for (const [key, value] of Object.entries(api)) {
      assert.ok(value.trim(), `${file}: ${key}`);
      assert.deepEqual(value.match(/{{\w+}}/g) ?? [], expected[key].match(/{{\w+}}/g) ?? [], `${file}: ${key}`);
    }
    for (const literal of ['openai-compatible', '<base>/v1', 'www.workbuddy.cn']) assert.ok(Object.values(api).some((value) => value.includes(literal)), `${file}: ${literal}`);
  }
});
