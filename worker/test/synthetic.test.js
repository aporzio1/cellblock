import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { handleInstallationRequest } from '../installations.js';
import { registerHooks } from 'node:module';
const hooks = registerHooks({ resolve(specifier, context, nextResolve) {
  if (specifier === 'cloudflare:workers') return { url: 'data:text/javascript,export class DurableObject {}', shortCircuit: true };
  return nextResolve(specifier, context);
} });
const { FordRateLimiter } = await import('../index.js');
hooks.deregister();
if (!globalThis.crypto) globalThis.crypto = webcrypto;

class KV {
  values = new Map();
  async get(k) { return this.values.get(k) ?? null; }
  async put(k, v) { this.values.set(k, v); }
  async delete(k) { this.values.delete(k); }
}
const req = (path, token, body, method = 'POST') => new Request('https://example.test' + path, {
  method, headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
  ...(body === undefined ? {} : { body: JSON.stringify(body) })
});
const garage = async () => new Response('{}', { headers: { 'Content-Type': 'application/json' } });
class Limiter {
  buckets = new Map();
  idFromName(name) { return name; }
  get(id) {
    if (!this.buckets.has(id)) {
      const values = new Map();
      const kv = { get: k => values.get(k), put: (k, v) => values.set(k, v) };
      this.buckets.set(id, new FordRateLimiter({ storage: { kv } }, {}));
    }
    return this.buckets.get(id);
  }
}
async function setup() {
  const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const bytes = new Uint8Array(await crypto.subtle.exportKey('pkcs8', keys.privateKey));
  const env = { FORD_RATE_LIMITER: new Limiter(), INSTALLATIONS: new KV(), INSTALLATION_ENCRYPTION_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(7))),
    APNS_TEAM_ID: 'team', APNS_KEY_ID: 'key', APNS_TOPIC: 'com.example.app',
    APNS_PRIVATE_KEY_P8: `-----BEGIN PRIVATE KEY-----\n${btoa(String.fromCharCode(...bytes))}\n-----END PRIVATE KEY-----` };
  const bootstrap = await (await handleInstallationRequest(req('/api/installations/bootstrap', 'ford', {}), env, { fetchImpl: garage })).json();
  await handleInstallationRequest(req('/api/live-activities/enroll', bootstrap.token,
    { opaqueVehicleID: 'vehicle', apnsEnvironment: 'sandbox', chargingMode: 'both', units: 'metric' }), env);
  return { env, token: bootstrap.token };
}
async function register(env, credential, kind, value, vehicle = 'vehicle') {
  const r = await handleInstallationRequest(req('/api/live-activities/tokens', credential,
    { opaqueVehicleID: vehicle, tokenKind: kind, token: value, apnsEnvironment: 'sandbox' }, 'PUT'), env);
  assert.equal(r.status, 200);
}
const path = '/api/live-activities/test';

test('synthetic push route authenticates and stays disabled without making network calls', async () => {
  const { env, token } = await setup();
  assert.equal((await handleInstallationRequest(req(path, null, {}), env)).status, 401);
  assert.equal((await handleInstallationRequest(req(path, 'invalid', {}), env)).status, 401);
  const before = new Map(env.INSTALLATIONS.values);
  let calls = 0;
  for (const action of ['start', 'update', 'end']) {
    const result = await handleInstallationRequest(req(path, token, { opaqueVehicleID: 'vehicle', action }), env,
      { fetchImpl: async () => { calls++; return new Response(null, { status: 200 }); } });
    assert.equal(result.status, 410);
  }
  assert.equal(calls, 0);
  assert.deepEqual(env.INSTALLATIONS.values, before);
});
