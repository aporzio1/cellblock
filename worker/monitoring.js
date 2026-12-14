const FORD_TOKEN_URL = 'https://api.vehicle.ford.com/dah2vb2cprod.onmicrosoft.com/oauth2/v2.0/token?p=B2C_1A_FCON_AUTHORIZE';
// All telemetry reads — app and monitoring cron — go through the proxy
// worker's /api/data/telemetry so every request for one vehicle serializes
// on the shared VIN-keyed FordRateLimiter bucket. Override per environment.
const FORD_DATA_PROXY_BASE = 'https://proxy.cellblock.cc/api/data';
const REGISTERED_REDIRECT_URI = 'https://cellblock.cc/';
const AUTHORIZATION_INDEX_KEY = 'ford-authorization-index';
import { deliveryOwnerKey, mutateDelivery } from './delivery-state.js';
const MIN_CHARGING_POWER_KW = 0.5;
const FAST_CHARGING_POWER_KW = 25;

function base64UrlEncode(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64Decode(value) {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '=');
  return Uint8Array.from(atob(normalized), character => character.charCodeAt(0));
}

export function validateVIN(vin) {
  return typeof vin === 'string' && /^[A-Z0-9]{17}$/.test(vin);
}

export async function encryptValue(value, encodedKey) {
  let keyBytes;
  try { keyBytes = base64Decode(encodedKey); } catch { throw new Error('Invalid encryption key'); }
  if (keyBytes.byteLength !== 32) throw new Error('Invalid encryption key');
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(value));
  return JSON.stringify({ algorithm: 'AES-GCM', iv: base64UrlEncode(iv), ciphertext: base64UrlEncode(new Uint8Array(ciphertext)) });
}

export async function decryptValue(ciphertext, encodedKey) {
  let keyBytes;
  try { keyBytes = base64Decode(encodedKey); } catch { throw new Error('Invalid encryption key'); }
  if (keyBytes.byteLength !== 32) throw new Error('Invalid encryption key');
  let envelope;
  try { envelope = JSON.parse(ciphertext); } catch { throw new Error('Invalid ciphertext'); }
  if (envelope?.algorithm !== 'AES-GCM' || typeof envelope.iv !== 'string' || typeof envelope.ciphertext !== 'string') {
    throw new Error('Invalid ciphertext');
  }
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
  const clear = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64Decode(envelope.iv) }, key, base64Decode(envelope.ciphertext)
  );
  return new TextDecoder().decode(clear);
}

function sha256Hex(value) {
  return crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)).then(bytes =>
    Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, '0')).join('')
  );
}

function metricValue(metrics, name) {
  const item = metrics?.[name];
  if (item && typeof item === 'object' && 'value' in item) return item.value;
  return item;
}

function numberValue(value) {
  const number = typeof value === 'number' ? value : Number(value);
  return Number.isFinite(number) ? number : null;
}

function stringValue(value) { return typeof value === 'string' ? value.toUpperCase() : ''; }

export function decodeTelemetry(body, now = Date.now()) {
  const metrics = body?.metrics || {};
  const displayStatus = stringValue(metricValue(metrics, 'xevBatteryChargeDisplayStatus'));
  const plugStatus = stringValue(metricValue(metrics, 'xevPlugChargerStatus'));
  const isDC = stringValue(metricValue(metrics, 'xevChargeStationPowerType')) === 'DC_FAST';
  const voltage = numberValue(metricValue(metrics, isDC ? 'xevEvseBatteryDcVoltageOutput' : 'xevBatteryChargerVoltageOutput'));
  const current = numberValue(metricValue(metrics, isDC ? 'xevEvseBatteryDcCurrentOutput' : 'xevBatteryChargerCurrentOutput'));
  const voltageTime = Date.parse(metrics?.xevEvseBatteryDcVoltageOutput?.updateTime);
  const currentTime = Date.parse(metrics?.xevEvseBatteryDcCurrentOutput?.updateTime);
  const freshDC = !isDC || (Number.isFinite(voltageTime) && Number.isFinite(currentTime) &&
    Math.abs(voltageTime - currentTime) <= 300_000 && Math.abs(now - voltageTime) <= 300_000 && Math.abs(now - currentTime) <= 300_000);
  const powerKW = freshDC && voltage !== null && current !== null && voltage >= 0 && current >= 0 ? (voltage * current) / 1000 : null;
  const explicitCharging = displayStatus === 'CHARGING' || displayStatus === 'IN_PROGRESS' ||
    plugStatus === 'CHARGING' || plugStatus === 'IN_PROGRESS';
  const explicitUnplugged = ['UNPLUGGED', 'DISCONNECTED', 'NOT_CHARGING', 'UNPLUGGED_STATUS'].includes(displayStatus) ||
    ['UNPLUGGED', 'DISCONNECTED', 'NOT_CHARGING'].includes(plugStatus);
  const sourceTimestamp = body?.updateTime || body?.timestamp || body?.sourceTimestamp || body?.lastUpdated || null;
  const sourceMilliseconds = typeof sourceTimestamp === 'number' ? sourceTimestamp : Date.parse(sourceTimestamp);
  return {
    charging: !explicitUnplugged && (explicitCharging || (powerKW !== null && powerKW >= MIN_CHARGING_POWER_KW)),
    isDC,
    powerKW,
    socPercent: numberValue(metricValue(metrics, 'xevBatteryStateOfCharge')),
    rangeKm: numberValue(metricValue(metrics, 'xevBatteryRange')),
    etaMinutes: numberValue(metricValue(metrics, 'xevBatteryTimeToFullCharge')),
    sourceTimestamp: Number.isFinite(sourceMilliseconds) && Math.abs(sourceMilliseconds) <= 8.64e15 ? new Date(sourceMilliseconds).toISOString() : null
  };
}

export function modeAllowsCharging(mode, telemetry) {
  if (!telemetry.charging) return false;
  if (telemetry.isDC) return mode === 'fast' || mode === 'both' || !mode;
  if (mode === 'fast') return telemetry.powerKW !== null && telemetry.powerKW >= FAST_CHARGING_POWER_KW;
  if (mode === 'allAC' || mode === 'home') return telemetry.powerKW !== null && telemetry.powerKW < FAST_CHARGING_POWER_KW;
  return mode === 'both' || !mode;
}

function installationKey(id) { return `ford-authorization:${id}`; }
function enrollmentKey(id, hash) { return `live-activity:${id}:${hash}`; }
async function tokenKey(id, hash, kind) { return `live-activity-token:${id}:${hash}:${await sha256Hex(kind)}`; }

async function updateAuthorization(env, key, record, changes) {
  await env.INSTALLATIONS.put(key, JSON.stringify({ ...record, ...changes }));
}

async function exchangeRefreshToken(env, refreshToken, fetchImpl) {
  const clientId = env.CLIENT_ID || env.FORD_CLIENT_ID;
  const clientSecret = env.CLIENT_SECRET || env.FORD_CLIENT_SECRET;
  const scope = `${clientId} offline_access openid`;
  const response = await fetchImpl(FORD_TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'refresh_token', refresh_token: refreshToken,
      redirect_uri: REGISTERED_REDIRECT_URI, client_id: clientId, client_secret: clientSecret, scope
    })
  });
  let body = {};
  try { body = await response.json(); } catch { /* response is intentionally discarded */ }
  if (response.status === 401 || body.error === 'invalid_grant' || !response.ok) {
    const error = new Error(response.status === 401 || body.error === 'invalid_grant' ? 'authorization expired' : 'token exchange failed');
    error.authorizationExpired = response.status === 401 || body.error === 'invalid_grant';
    error.retryable = response.status === 429 || response.status >= 500;
    throw error;
  }
  if (typeof body.access_token !== 'string' || body.access_token.length === 0) throw new Error('token exchange failed');
  return body.access_token;
}

function parsePEM(pem) {
  const body = String(pem || '').replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----/g, '').replace(/\s+/g, '');
  return base64Decode(body);
}

async function apnsJWT(env, now) {
  if (!env.APNS_TEAM_ID || !env.APNS_KEY_ID || !env.APNS_PRIVATE_KEY_P8 || !env.APNS_TOPIC) return null;
  const header = base64UrlEncode(new TextEncoder().encode(JSON.stringify({ alg: 'ES256', kid: env.APNS_KEY_ID })));
  const payload = base64UrlEncode(new TextEncoder().encode(JSON.stringify({ iss: env.APNS_TEAM_ID, iat: Math.floor(now / 1000) })));
  const input = `${header}.${payload}`;
  const key = await crypto.subtle.importKey('pkcs8', parsePEM(env.APNS_PRIVATE_KEY_P8), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(input));
  return `${input}.${base64UrlEncode(new Uint8Array(signature))}`;
}

// The user's measurement-system preference, carried to the widget so range is
// rendered in mi or km. The widget falls back to the device locale when the
// field is absent (an enrollment made before units existed).
const VALID_UNITS = new Set(['imperial', 'metric']);

function contentState(telemetry, state, now, units) {
  const swiftDate = value => {
    const milliseconds = typeof value === 'number' ? value : Date.parse(value);
    if (!Number.isFinite(milliseconds)) return (now - 978307200000) / 1000;
    return (milliseconds > 10_000_000_000 ? milliseconds / 1000 : milliseconds) - 978307200;
  };
  const sourceMs = typeof telemetry.sourceTimestamp === 'number' ? telemetry.sourceTimestamp : Date.parse(telemetry.sourceTimestamp);
  return {
    phase: telemetry.charging ? 'active' : 'completed',
    powerKW: telemetry.charging ? telemetry.powerKW : null,
    socPercent: telemetry.socPercent,
    rangeKm: telemetry.rangeKm,
    timeToFullMinutes: telemetry.etaMinutes === null ? null : Math.round(telemetry.etaMinutes),
    startedAt: swiftDate(state.startedAt || now),
    lastSourceUpdatedAt: swiftDate(telemetry.sourceTimestamp),
    isStale: !Number.isFinite(sourceMs) || Math.abs(now - sourceMs) > 900_000,
    units: VALID_UNITS.has(units) ? units : null
  };
}

export function apnsPayload(event, telemetry, state, now, attributesType) {
  const aps = { timestamp: Math.floor(now / 1000), event, 'content-state': contentState(telemetry, state, now, state.units) };
  if (event === 'start') {
    // Match Apple's push-to-start example: use the declared attributes name.
    aps['attributes-type'] = attributesType || 'ChargingActivityAttributes';
    aps.alert = { title: 'CellBlock charging', body: 'Charging activity started.' };
    aps.attributes = { sessionID: state.enrollmentID || 'background', vehicleDisplayName: 'Your vehicle' };
  }
  return { aps };
}

export async function sendAPNs(env, environment, token, event, telemetry, state, now, fetchImpl) {
  const jwt = await apnsJWT(env, now);
  if (!jwt || !token) return { outcome: 'apnsUnavailable' };
  const host = environment === 'production' ? 'api.push.apple.com' : 'api.sandbox.push.apple.com';
  const topic = `${env.APNS_TOPIC}.push-type.liveactivity`;
  const response = await fetchImpl(`https://${host}/3/device/${encodeURIComponent(token)}`, {
    method: 'POST',
    headers: {
      authorization: `bearer ${jwt}`,
      'apns-topic': topic,
      'apns-push-type': 'liveactivity',
      'content-type': 'application/json'
    },
    body: JSON.stringify(apnsPayload(event, telemetry, state, now))
  });
  if (response.ok) return { outcome: 'sent', status: response.status };
  let reason = null;
  try { reason = (await response.json())?.reason ?? null; } catch { /* non-JSON body */ }
  // Only 410 Unregistered is proof the token is dead. A 400 (BadTopic,
  // BadMessageId, Payload…) usually means the token is fine and our request
  // is wrong — deleting the token there converts a bug into lost delivery.
  if (response.status === 410) return { outcome: 'invalidToken', status: response.status, reason };
  return { outcome: 'retryable', status: response.status, reason };
}

async function monitorAuthorization(env, key, record, fetchImpl, now, durableStorage) {
  const installationID = key.slice('ford-authorization:'.length);
  const storeMonitoringError = async (code, status) => {
    const previous = record.monitoringError;
    if (previous?.code === code && previous?.status === status) return;
    const monitoringError = { code, updatedAt: now };
    if (status !== undefined) monitoringError.status = status;
    await updateAuthorization(env, key, record, { monitoringError });
  };
  if (record?.status === 'reauthorizationRequired') return;
  if (!record?.refreshTokenCiphertext || !record?.vinCiphertext || !record?.opaqueVehicleIDHash) return;
  // Check enrollment before exchanging credentials or contacting Ford. The
  // coordinator's durable state is authoritative once it has been created.
  const ownerBeforePoll = durableStorage ? await durableStorage.get(deliveryOwnerKey(installationID)) : null;
  let enrollmentBeforePoll = ownerBeforePoll?.enrollment;
  if (!ownerBeforePoll) {
    try { enrollmentBeforePoll = JSON.parse(await env.INSTALLATIONS.get(enrollmentKey(installationID, record.opaqueVehicleIDHash)) || 'null'); }
    catch { return; }
  }
  if (!enrollmentBeforePoll?.enrollmentID) return;
  let refreshToken;
  let vin;
  try {
    refreshToken = await decryptValue(record.refreshTokenCiphertext, env.INSTALLATION_ENCRYPTION_KEY);
    vin = await decryptValue(record.vinCiphertext, env.INSTALLATION_ENCRYPTION_KEY);
  } catch {
    await storeMonitoringError('invalidStoredAuthorization');
    return;
  }
  let accessToken;
  try { accessToken = await exchangeRefreshToken(env, refreshToken, fetchImpl); }
  catch (error) {
    if (error.authorizationExpired) await updateAuthorization(env, key, record, { status: 'reauthorizationRequired' });
    else await storeMonitoringError(error.retryable ? 'retryableUpstream' : 'tokenExchangeFailed');
    return;
  }
  const proxyBase = env.FORD_PROXY_BASE || FORD_DATA_PROXY_BASE;
  const telemetryURL = new URL(`${proxyBase}/telemetry`);
  telemetryURL.searchParams.set('vin', vin);
  const telemetryResponse = await fetchImpl(telemetryURL, { headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' } });
  if (telemetryResponse.status === 401) {
    await updateAuthorization(env, key, record, { status: 'reauthorizationRequired' });
    return;
  }
  if (telemetryResponse.status === 429 || telemetryResponse.status >= 500) {
    await storeMonitoringError('retryableUpstream', telemetryResponse.status);
    return;
  }
  if (!telemetryResponse.ok) {
    await storeMonitoringError('telemetryFailed', telemetryResponse.status);
    return;
  }
  let body;
  try { body = await telemetryResponse.json(); } catch {
    await storeMonitoringError('invalidTelemetry');
    return;
  }
  const telemetry = decodeTelemetry(body, now);
  const deliveryOwner = durableStorage ? await durableStorage.get(deliveryOwnerKey(installationID)) : null;
  const enrollmentRaw = deliveryOwner ? null : await env.INSTALLATIONS.get(enrollmentKey(installationID, record.opaqueVehicleIDHash));
  let enrollment;
  if (deliveryOwner) enrollment = deliveryOwner.enrollment;
  else { try { enrollment = JSON.parse(enrollmentRaw || 'null'); } catch { return; } }
  if (typeof enrollment?.enrollmentID !== 'string' || !enrollment.enrollmentID ||
      !['production', 'sandbox'].includes(enrollment.apnsEnvironment) ||
      !['both', 'fast', 'allAC', 'home'].includes(enrollment.chargingMode)) return;
  const durableKey = `${key}:${enrollment.enrollmentID}`;
  const durable = durableStorage ? await durableStorage.get(durableKey) : null;
  const charging = modeAllowsCharging(enrollment.chargingMode, telemetry);
  const previous = durable?.lastState || record.lastState || { charging: false };
  const current = { charging, socPercent: telemetry.socPercent, powerKW: telemetry.powerKW, etaMinutes: telemetry.etaMinutes, sourceTimestamp: telemetry.sourceTimestamp, startedAt: previous.startedAt };
  const started = !previous.charging && charging;
  const ended = previous.charging && !charging;
  const powerChanged = previous.powerKW !== undefined && telemetry.powerKW !== null &&
    Math.abs(telemetry.powerKW - (previous.powerKW ?? 0)) >= 2;
  const meaningfulUpdate = previous.charging && charging &&
    ((telemetry.socPercent !== null && telemetry.socPercent !== previous.socPercent) ||
      (telemetry.etaMinutes !== null && telemetry.etaMinutes !== previous.etaMinutes) ||
      powerChanged);
  const invalidated = deliveryOwner?.tokens?.activity?.invalidated;
  const recovering = charging && invalidated && (durable?.recoveryAttempts || 0) < 1 && now - invalidated >= 900_000;
  const event = started || recovering ? 'start' : ended ? 'end' : meaningfulUpdate ? 'update' : null;
  const nextState = { ...current, startedAt: started ? new Date(now).toISOString() : previous.startedAt };
  if (ended && invalidated) {
    await durableStorage.put({ [durableKey]: { lastState: nextState, pending: null, recoveryAttempts: 0 }, activeOwner: null });
    await updateAuthorization(env, key, record, { lastState: nextState });
    return;
  }
  if (!event) {
    if (durable?.pending) await durableStorage.put({ [durableKey]: { ...durable, pending: null },
      activeOwner: previous.charging ? { key, enrollmentID: enrollment.enrollmentID } : null });
    if (!record.lastState && !durable?.lastState) await updateAuthorization(env, key, record, { lastState: nextState, lastSourceTimestamp: telemetry.sourceTimestamp });
    return;
  }
  const kind = event === 'start' ? 'pushToStart' : 'activity';
  const tokenRaw = await env.INSTALLATIONS.get(await tokenKey(installationID, record.opaqueVehicleIDHash, kind));
  let tokenRecord;
  try { tokenRecord = tokenRaw ? JSON.parse(tokenRaw) : null; } catch { tokenRecord = null; }
  if (deliveryOwner?.legacyDisabled) tokenRecord = null;
  // Once an ordered client registers a kind, legacy KV writes cannot replace it.
  if (deliveryOwner?.tokens?.[kind]) tokenRecord = deliveryOwner.tokens[kind];
  if (tokenRecord?.invalidated || tokenRecord?.retired) tokenRecord = null;
  let token;
  try { token = tokenRecord?.tokenCiphertext ? await decryptValue(tokenRecord.tokenCiphertext, env.INSTALLATION_ENCRYPTION_KEY) : null; } catch { token = null; }
  if (tokenRecord?.apnsEnvironment !== enrollment.apnsEnvironment) token = null;
  // Count attempts before network I/O: a crash after APNs acceptance is ambiguous.
  // Three attempts per 15-minute window bounds duplicate push-to-starts while
  // allowing eventual recovery without permanently consuming a failed edge.
  if (durableStorage && token && env.APNS_PRIVATE_KEY_P8) {
    const old = durable?.pending;
    const pending = old?.event === event && now - old.windowStart < 900_000
      ? old : { event, windowStart: now, attempts: 0 };
    if (pending.attempts >= 3) return;
    await durableStorage.put({ [durableKey]: { ...durable,
      recoveryAttempts: (durable?.recoveryAttempts || 0) + (recovering ? 1 : 0),
      pending: { ...pending, attempts: pending.attempts + 1 } },
      activeOwner: { key, enrollmentID: enrollment.enrollmentID } });
  }
  // Durable owners are protected by the coordinator guard. Legacy KV-only
  // owners still need revalidation, which cannot make opt-outs linearizable.
  if (!deliveryOwner && await env.INSTALLATIONS.get(enrollmentKey(installationID, record.opaqueVehicleIDHash)) !== enrollmentRaw) return;
  let result;
  try {
    result = await sendAPNs(env, enrollment.apnsEnvironment, token, event, { ...telemetry, charging }, { ...nextState, enrollmentID: enrollment.enrollmentID, units: enrollment.units }, now, fetchImpl);
  } catch {
    // A network failure may occur after APNs accepted the request. Retrying
    // favors delivery over uniqueness, especially for push-to-start.
    result = { outcome: 'retryable' };
  }
  if (result.outcome === 'sent') {
    if (durableStorage) {
      // Atomically commit the delivery and its owner; stale KV must not select
      // a different registration and issue another start for the same vehicle.
      const retiredOwner = event === 'end' && tokenRecord ? (deliveryOwner || { enrollment, tokens: {} }) : null;
      if (retiredOwner) retiredOwner.tokens.activity = { ...tokenRecord, tokenVersionHash: tokenRecord.tokenVersionHash || tokenRecord.tokenHash, retired: true };
      await durableStorage.put({ ...(retiredOwner ? { [deliveryOwnerKey(installationID)]: retiredOwner } : {}), [durableKey]: { lastState: nextState, pending: null,
        recoveryAttempts: charging ? (durable?.recoveryAttempts || 0) + (recovering ? 1 : 0) : 0 },
        activeOwner: charging ? { key, enrollmentID: enrollment.enrollmentID } : null });
    }
    await updateAuthorization(env, key, record, { lastState: nextState, lastSourceTimestamp: telemetry.sourceTimestamp, monitoringError: null });
  } else if (result.outcome === 'invalidToken') {
    if (durableStorage && tokenRecord) {
      // The coordinator holds its mutation guard across this send. Legacy KV
      // records are copied as tombstones, preventing their later resurrection.
      const currentOwner = await durableStorage.get(deliveryOwnerKey(installationID));
      const owner = currentOwner || { enrollment, tokens: {} };
      const currentToken = owner.tokens[kind];
      const attemptedHash = tokenRecord.tokenVersionHash || tokenRecord.tokenHash;
      if (attemptedHash && (!currentToken ||
          (currentToken.tokenVersionHash || currentToken.tokenHash) === attemptedHash)) {
        owner.tokens[kind] = { ...tokenRecord, tokenVersionHash: attemptedHash, invalidated: now };
        await durableStorage.put(deliveryOwnerKey(installationID), owner);
      }
      if (event === 'end') {
        await durableStorage.put({ [durableKey]: { lastState: nextState, pending: null, recoveryAttempts: 0 }, activeOwner: null });
        await updateAuthorization(env, key, record, { lastState: nextState });
      }
    }
    // KV cannot compare-and-delete: a registration could have rotated the
    // token after this send began. Preserve it rather than deleting the new one.
    await updateAuthorization(env, key, record, { monitoringError: { code: 'apnsUnregistered', updatedAt: now, status: result.status, reason: result.reason } });
  } else {
    if (durableStorage && result.status && [500, 502, 503, 504].includes(result.status)) {
      // APNs returned a transient server status: the push was not accepted,
      // so return the reserved attempt. A failed recovery must not permanently
      // consume the session's replacement allowance; ambiguous network throws
      // (no status) keep their reservation to bound duplicate starts.
      const reserved = await durableStorage.get(durableKey);
      const pending = reserved?.pending?.event === event && now - reserved.pending.windowStart < 900_000 ? reserved.pending : null;
      const attempts = Math.max(0, (pending?.attempts || 1) - 1);
      await durableStorage.put({ [durableKey]: {
        ...reserved,
        pending: attempts > 0 ? { ...pending, attempts } : null,
        recoveryAttempts: recovering ? Math.max(0, (reserved?.recoveryAttempts || 1) - 1) : reserved?.recoveryAttempts || 0 },
        activeOwner: previous.charging ? { key, enrollmentID: enrollment.enrollmentID } : null });
    }
    await updateAuthorization(env, key, record, { monitoringError: { code: result.outcome, updatedAt: now, status: result.status, reason: result.reason } });
  }
}

// Among several registrations for one vehicle, prefer the one whose push-to-
// start token is on record — the only registration that can actually receive a
// Live Activity push. A stale re-registration shares the vehicle's rate budget
// but can never deliver, so polling it first would silently drop the event.
async function chooseDeliverable(env, group, storage = null) {
  // Prefer an active registration with an activity token, so its end/update
  // is not starved by a dormant registration's push-to-start token.
  for (const kind of ['activity', 'pushToStart']) for (const candidate of group) {
    const installationID = candidate.key.slice('ford-authorization:'.length);
    const record = candidate.record;
    if (kind === 'activity' && !record?.lastState?.charging) continue;
    if (record?.status !== 'authorized' || !record.refreshTokenCiphertext || !record.vinCiphertext || !record.opaqueVehicleIDHash) continue;
    try {
      const owner = storage ? await storage.get(deliveryOwnerKey(installationID)) : null;
      const enrollment = owner ? owner.enrollment : JSON.parse(await env.INSTALLATIONS.get(enrollmentKey(installationID, record.opaqueVehicleIDHash)) || 'null');
      const tokenRecord = owner?.tokens?.[kind] || (owner?.legacyDisabled ? null : JSON.parse(await env.INSTALLATIONS.get(
        await tokenKey(installationID, record.opaqueVehicleIDHash, kind)
      ) || 'null'));
      if (!enrollment?.enrollmentID || !['production', 'sandbox'].includes(enrollment.apnsEnvironment) ||
          !['both', 'fast', 'allAC', 'home'].includes(enrollment.chargingMode) ||
          tokenRecord?.invalidated || tokenRecord?.retired || tokenRecord?.apnsEnvironment !== enrollment.apnsEnvironment || !tokenRecord.tokenCiphertext) continue;
      if (await decryptValue(tokenRecord.tokenCiphertext, env.INSTALLATION_ENCRYPTION_KEY)) return candidate;
    } catch {
      // KV can be temporarily inconsistent; never delete or modify candidates.
    }
  }
  return null;
}

// Set the guard before any await. Concurrent cron calls skip rather than queue.
export class MonitoringCoordinatorCore {
  async readOwner(installationID) { return await this.storage.get(deliveryOwnerKey(installationID)) || null; }

  async mutate(command) {
    if (this.busy) return { status: 503 };
    this.busy = true;
    try { return await mutateDelivery(this.storage, this.env, command); }
    finally { this.busy = false; }
  }

  constructor(storage, env, fetchImpl = fetch) {
    this.storage = storage;
    this.env = env;
    this.fetchImpl = fetchImpl;
    this.busy = false;
  }

  async run(keys, now = Date.now()) {
    if (this.busy) return { skipped: true };
    this.busy = true;
    try {
      const group = [];
      for (const key of keys) {
        try {
          const record = JSON.parse(await this.env.INSTALLATIONS.get(key) || 'null');
          if (record) group.push({ key, record });
        } catch { /* isolate malformed registrations */ }
      }
      const active = await this.storage.get('activeOwner');
      // The index is eventually consistent and can omit a still-active owner.
      // Read that owner directly before considering another registration.
      let chosen;
      if (active) {
        chosen = group.find(candidate => candidate.key === active.key);
        if (!chosen) {
          const raw = await this.env.INSTALLATIONS.get(active.key);
          try {
            const record = JSON.parse(raw || 'null');
            if (record && group.some(candidate => candidate.record.opaqueVehicleIDHash === record.opaqueVehicleIDHash)) {
              chosen = { key: active.key, record };
            }
          } catch { /* malformed; apply grace period */ }
        }
        const id = active.key.slice('ford-authorization:'.length);
        const vehicleHash = chosen?.record.opaqueVehicleIDHash || group[0]?.record.opaqueVehicleIDHash;
        let enrollment;
        const owner = await this.storage.get(deliveryOwnerKey(id));
        if (owner) enrollment = owner.enrollment;
        else {
          const enrollmentRaw = vehicleHash ? await this.env.INSTALLATIONS.get(enrollmentKey(id, vehicleHash)) : null;
          try { enrollment = JSON.parse(enrollmentRaw || 'null'); } catch { /* malformed */ }
        }
        const available = chosen && chosen.record.status === 'authorized' && enrollment?.enrollmentID === active.enrollmentID;
        if (available) {
          if (active.unavailableSince != null) await this.storage.put('activeOwner', { key: active.key, enrollmentID: active.enrollmentID });
        } else {
          // Absence can be a stale KV read or an opt-out. Bound the risk of
          // duplicate starts by requiring 15 minutes of observed unavailability.
          if (active.unavailableSince == null || now < active.unavailableSince) {
            await this.storage.put('activeOwner', { ...active, unavailableSince: now });
            return { skipped: true };
          }
          if (now - active.unavailableSince < 900_000) return { skipped: true };
          await this.storage.put('activeOwner', null);
          chosen = null;
        }
      }
      if (!chosen) chosen = group.length === 1 ? group[0] : await chooseDeliverable(this.env, group, this.storage);
      if (chosen) await monitorAuthorization(this.env, chosen.key, chosen.record, this.fetchImpl, now, this.storage);
      return { skipped: false };
    } finally {
      this.busy = false;
    }
  }
}

export async function runScheduledMonitoring(env, options = {}) {
  const fetchImpl = options.fetchImpl || fetch;
  const now = options.now || Date.now();
  if (!env?.INSTALLATIONS || typeof env.INSTALLATIONS.get !== 'function') return;
  let keys;
  try {
    keys = JSON.parse(await env.INSTALLATIONS.get(AUTHORIZATION_INDEX_KEY) || '[]');
  } catch {
    keys = [];
  }
  if (!Array.isArray(keys)) return;

  // Ford's rate budget is per-vehicle. Duplicate registrations of the same
  // vehicle would compete for the one shared slot and a token-less copy could
  // win it and drop the push, so group by vehicle and poll each once.
  const byVehicle = new Map();
  for (const key of keys) {
    if (typeof key !== 'string' || !key.startsWith('ford-authorization:')) continue;
    try {
      const raw = await env.INSTALLATIONS.get(key);
      if (!raw) continue;
      const record = JSON.parse(raw);
      const vehicleHash = record?.opaqueVehicleIDHash || key;
      const group = byVehicle.get(vehicleHash);
      if (group) group.push({ key, record });
      else byVehicle.set(vehicleHash, [{ key, record }]);
    } catch {
      // A bad record must not prevent the remaining vehicles from running.
    }
  }

  for (const [vehicleHash, group] of byVehicle) {
    try {
      if (env.MONITORING_COORDINATOR) {
        const stub = env.MONITORING_COORDINATOR.get(env.MONITORING_COORDINATOR.idFromName(vehicleHash));
        await stub.run(group.map(candidate => candidate.key), now);
      } else if (options.fetchImpl) {
        // Legacy unit-test injection only; production fails closed without the binding.
        const chosen = group.length === 1 ? group[0] : await chooseDeliverable(env, group);
        if (chosen) await monitorAuthorization(env, chosen.key, chosen.record, fetchImpl, now);
      }
    } catch {
      // A failure for one vehicle must not stop the others.
    }
  }
}

