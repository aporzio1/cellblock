const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const appPath = process.env.CELLBLOCK_APP_PATH || path.join(__dirname, '../../app.js');

function storage() {
  const values = new Map();
  return { getItem: k => values.get(k) ?? null, setItem: (k,v) => values.set(k,String(v)), removeItem: k => values.delete(k) };
}

test('logout removes cached data, auth state and refresh token', () => {
  const localStorage = storage(), sessionStorage = storage();
  let target;
  const context = vm.createContext({ localStorage, sessionStorage, URL, URLSearchParams, console,
    window: { location: { origin: 'https://cellblock.cc', pathname: '/', replace: p => { target = p; } } },
    document: { addEventListener() {} }, setTimeout, clearTimeout });
  vm.runInContext(fs.readFileSync(appPath, 'utf8'), context);
  vm.runInContext("localStorage.setItem(REFRESH_KEY, 'secret'); sessionStorage.setItem(CACHE_KEY, 'private'); sessionStorage.setItem('auth_state', 'state'); logout()", context);
  assert.equal(vm.runInContext('localStorage.getItem(REFRESH_KEY)', context), null);
  assert.equal(vm.runInContext('sessionStorage.getItem(CACHE_KEY)', context), null);
  assert.equal(sessionStorage.getItem('auth_state'), null);
  assert.equal(target, '/');
});

test('a token response arriving after logout cannot restore credentials', async () => {
  const localStorage = storage(), sessionStorage = storage();
  let deliver;
  const pending = new Promise(resolve => { deliver = resolve; });
  const context = vm.createContext({ localStorage, sessionStorage, URL, URLSearchParams, console,
    window: { location: { origin: 'https://cellblock.cc', pathname: '/', replace() {} } },
    document: { addEventListener() {} }, setTimeout, clearTimeout, pending });
  vm.runInContext(fs.readFileSync(appPath, 'utf8'), context);
  const task = vm.runInContext("refreshToken = 'old'; fordFetch = () => pending; refreshAccessToken().catch(() => {})", context);
  vm.runInContext('logout()', context);
  deliver({ ok: true, status: 200, json: async () => ({ access_token: 'new-access', refresh_token: 'new-refresh' }) });
  await task;
  assert.equal(vm.runInContext('localStorage.getItem(REFRESH_KEY)', context), null);
  assert.equal(vm.runInContext('accessToken', context), null);
});

test('a vehicle response arriving after logout is rejected', async () => {
  let deliver;
  const pending = new Promise(resolve => { deliver = resolve; });
  const context = vm.createContext({ localStorage: storage(), sessionStorage: storage(), URL, URLSearchParams, console,
    window: { location: { origin: 'https://cellblock.cc', pathname: '/', replace() {} } },
    document: { addEventListener() {} }, setTimeout, clearTimeout, pending });
  vm.runInContext(fs.readFileSync(appPath, 'utf8'), context);
  const task = vm.runInContext("accessToken = 'old'; fordFetch = () => pending; apiCall('/telemetry')", context);
  vm.runInContext('logout()', context);
  deliver({ ok: true, status: 200, json: async () => ({ vin: 'old-vehicle' }) });
  await assert.rejects(task, /Session ended/);
});
