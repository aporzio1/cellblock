const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const root = path.join(__dirname, '../..');
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');

test('CSP blocks inline scripts and every static action has a handler', () => {
  assert.match(html, /script-src 'self';/);
  assert.doesNotMatch(html, /on(?:click|load|error)\s*=/i);
  assert.deepEqual([...new Set([...html.matchAll(/data-action="([^"]+)"/g)].map(m => m[1]))].sort(),
    ['login', 'logout', 'manual-token', 'refresh', 'toggle-section']);
});

test('buttons invoke the correct action', () => {
  const names = ['login', 'logout', 'manual-token', 'refresh', 'toggle-section'];
  const buttons = names.map(action => ({ dataset: { action }, addEventListener: (_, fn) => { buttons[names.indexOf(action)].click = fn; } }));
  const calls = [];
  const storage = { getItem: () => null, setItem() {}, removeItem() {} };
  const context = vm.createContext({ localStorage: storage, sessionStorage: storage, URL, URLSearchParams, console,
    window: { location: { origin: 'https://cellblock.cc', pathname: '/' } },
    document: { addEventListener() {}, querySelectorAll: () => buttons }, setTimeout, clearTimeout, calls });
  vm.runInContext(fs.readFileSync(path.join(root, 'app.js'), 'utf8'), context);
  vm.runInContext("startLogin=()=>calls.push('login'); logout=()=>calls.push('logout'); useManualToken=()=>calls.push('manual-token'); refreshData=()=>calls.push('refresh'); toggleSection=()=>calls.push('toggle-section'); setupPageActions()", context);
  buttons.forEach(button => button.click());
  assert.deepEqual(calls, names);
});
