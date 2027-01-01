const MASTER_ID = "master";
const DAY = 86400;
const ACCESS_TTL = 900;
const AUTH_TTL = 365 * DAY;
const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

function json(data, status = 200, origin = "", allowedOrigin = "") {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Pragma": "no-cache"
  });
  if (origin && origin === allowedOrigin) {
    headers.set("Access-Control-Allow-Origin", allowedOrigin);
    headers.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    headers.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
    headers.set("Access-Control-Max-Age", "600");
    headers.set("Vary", "Origin");
  }
  return new Response(JSON.stringify(data), { status, headers });
}
async function sha256(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2, "0")).join("");
}
function randomToken(bytes = 32) {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  let binary = "";
  for (const byte of data) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
}
function pairCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  let out = "";
  for (const byte of bytes) out += ALPHABET[byte & 31];
  return out.match(/.{1,4}/g).join("-");
}
function bearer(request) {
  const value = request.headers.get("Authorization") || "";
  return value.startsWith("Bearer ") ? value.slice(7) : "";
}
async function ensureTables(DB) {
  await DB.batch([
    DB.prepare(`CREATE TABLE IF NOT EXISTS android_auto_pair_codes (
      id TEXT PRIMARY KEY, code_hash TEXT NOT NULL UNIQUE, created_by TEXT NOT NULL,
      expires_at INTEGER NOT NULL, used_at INTEGER, created_at INTEGER NOT NULL DEFAULT (unixepoch())
    )`),
    DB.prepare(`CREATE TABLE IF NOT EXISTS android_auto_devices (
      id TEXT PRIMARY KEY, user_id TEXT NOT NULL, device_name TEXT NOT NULL,
      access_hash TEXT NOT NULL UNIQUE, access_expires_at INTEGER NOT NULL,
      refresh_hash TEXT NOT NULL UNIQUE, authorized_until INTEGER NOT NULL,
      created_at INTEGER NOT NULL DEFAULT (unixepoch()), last_used_at INTEGER, revoked_at INTEGER
    )`),
    DB.prepare(`CREATE TABLE IF NOT EXISTS android_auto_attempts (
      ip TEXT PRIMARY KEY, window_started_at INTEGER NOT NULL, attempts INTEGER NOT NULL
    )`)
  ]);
}
async function masterAuth(request, env) {
  if (request.headers.get("Origin") !== env.WEBAUTHN_ORIGIN) return null;
  const token = bearer(request);
  if (!token || token.length > 256) return null;
  const tokenHash = await sha256(token);
  const session = await env.DB.prepare(
    "SELECT s.id, u.name FROM webauthn_sessions s JOIN app_users u ON u.id=s.user_id WHERE s.token_hash=? AND s.user_id=? AND s.expires_at>unixepoch() AND s.revoked_at IS NULL AND u.status='active' AND u.role='master'"
  ).bind(tokenHash, MASTER_ID).first();
  if (!session) return null;
  await env.DB.prepare("UPDATE webauthn_sessions SET last_used_at=unixepoch(), expires_at=unixepoch()+2592000 WHERE id=? AND revoked_at IS NULL").bind(session.id).run();
  return { id: MASTER_ID, name: session.name };
}
async function limitActivation(request, DB) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  await DB.prepare(`INSERT INTO android_auto_attempts(ip,window_started_at,attempts) VALUES(?,unixepoch(),1)
    ON CONFLICT(ip) DO UPDATE SET
      attempts=CASE WHEN window_started_at < unixepoch()-900 THEN 1 ELSE attempts+1 END,
      window_started_at=CASE WHEN window_started_at < unixepoch()-900 THEN unixepoch() ELSE window_started_at END`).bind(ip).run();
  const row = await DB.prepare("SELECT attempts FROM android_auto_attempts WHERE ip=?").bind(ip).first();
  return Number(row?.attempts || 0) <= 8;
}
async function handle(request, env) {
  const url = new URL(request.url);
  const origin = request.headers.get("Origin") || "";
  const allowedOrigin = env.WEBAUTHN_ORIGIN || "";
  const path = url.pathname;
  if (request.method === "OPTIONS") {
    if (origin !== allowedOrigin) return new Response(null, { status: 403 });
    return new Response(null, { status: 204, headers: {
      "Access-Control-Allow-Origin": allowedOrigin,
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Access-Control-Max-Age": "600", "Vary": "Origin"
    }});
  }
  if (!env.DB || !allowedOrigin) return json({ error: "Configurazione Preview incompleta." }, 500, origin, allowedOrigin);
  await ensureTables(env.DB);

  if (path.startsWith("/admin/android-auto/")) {
    const master = await masterAuth(request, env);
    if (!master) return json({ error: "Sessione MASTER non valida." }, 401, origin, allowedOrigin);

    if (request.method === "POST" && path === "/admin/android-auto/pair-code") {
      const code = pairCode();
      const codeHash = await sha256(code.replace(/-/g, ""));
      const expiresAt = Math.floor(Date.now() / 1000) + 600;
      await env.DB.prepare("UPDATE android_auto_pair_codes SET used_at=COALESCE(used_at,unixepoch()) WHERE created_by=? AND used_at IS NULL").bind(MASTER_ID).run();
      await env.DB.prepare("INSERT INTO android_auto_pair_codes(id,code_hash,created_by,expires_at) VALUES(?,?,?,?)")
        .bind(crypto.randomUUID(), codeHash, MASTER_ID, expiresAt).run();
      return json({ ok: true, code, expiresAt, expiresIn: 600 }, 200, origin, allowedOrigin);
    }

    if (request.method === "GET" && path === "/admin/android-auto/devices") {
      const result = await env.DB.prepare("SELECT id,device_name,created_at,last_used_at,authorized_until,revoked_at FROM android_auto_devices WHERE user_id=? ORDER BY created_at DESC")
        .bind(MASTER_ID).all();
      return json({ devices: result.results || [] }, 200, origin, allowedOrigin);
    }

    if (request.method === "POST" && path === "/admin/android-auto/devices/revoke") {
      const body = await request.json().catch(() => ({}));
      if (typeof body.deviceId !== "string" || !body.deviceId) return json({ error: "Dispositivo non valido." }, 400, origin, allowedOrigin);
      const result = await env.DB.prepare("UPDATE android_auto_devices SET revoked_at=unixepoch(),access_hash=?,refresh_hash=? WHERE id=? AND user_id=? AND revoked_at IS NULL")
        .bind("revoked-access-" + crypto.randomUUID(), "revoked-refresh-" + crypto.randomUUID(), body.deviceId, MASTER_ID).run();
      return json({ ok: true, revoked: Number(result?.meta?.changes || 0) === 1 }, 200, origin, allowedOrigin);
    }
    return json({ error: "Endpoint amministrativo non trovato." }, 404, origin, allowedOrigin);
  }

  if (origin && origin !== allowedOrigin) return json({ error: "Origine non autorizzata." }, 403, origin, allowedOrigin);

  if (request.method === "POST" && path === "/android-auto/activate") {
    if (!await limitActivation(request, env.DB)) return json({ error: "Troppi tentativi. Riprova tra 15 minuti." }, 429, origin, allowedOrigin);
    const body = await request.json().catch(() => ({}));
    const code = typeof body.code === "string" ? body.code.toUpperCase().replace(/[\\s-]/g, "") : "";
    const deviceId = typeof body.deviceId === "string" ? body.deviceId.trim() : "";
    const deviceName = typeof body.deviceName === "string" ? body.deviceName.trim().slice(0, 80) : "";
    if (!/^[A-Z2-9]{16}$/.test(code) || !/^[A-Za-z0-9._:-]{8,128}$/.test(deviceId) || deviceName.length < 2)
      return json({ error: "Codice o dati del dispositivo non validi." }, 400, origin, allowedOrigin);
    const codeHash = await sha256(code);
    const consumed = await env.DB.prepare("UPDATE android_auto_pair_codes SET used_at=unixepoch() WHERE code_hash=? AND used_at IS NULL AND expires_at>unixepoch() RETURNING created_by")
      .bind(codeHash).first();
    if (!consumed) return json({ error: "Codice scaduto, errato o già utilizzato." }, 401, origin, allowedOrigin);
    const existing = await env.DB.prepare("SELECT id FROM android_auto_devices WHERE id=?").bind(deviceId).first();
    if (existing) return json({ error: "Questo dispositivo risulta già registrato. Revocalo dal MASTER prima di ripetere l'abbinamento." }, 409, origin, allowedOrigin);
    const accessToken = randomToken(), refreshToken = randomToken();
    const now = Math.floor(Date.now() / 1000), authorizedUntil = now + AUTH_TTL;
    await env.DB.prepare("INSERT INTO android_auto_devices(id,user_id,device_name,access_hash,access_expires_at,refresh_hash,authorized_until) VALUES(?,?,?,?,?,?,?)")
      .bind(deviceId, consumed.created_by, deviceName, await sha256(accessToken), now + ACCESS_TTL, await sha256(refreshToken), authorizedUntil).run();
    return json({ ok: true, deviceId, accessToken, refreshToken, accessExpiresIn: ACCESS_TTL, authorizedUntil }, 200, origin, allowedOrigin);
  }

  if (request.method === "POST" && path === "/android-auto/session/refresh") {
    const body = await request.json().catch(() => ({}));
    const oldRefresh = typeof body.refreshToken === "string" ? body.refreshToken : "";
    if (!oldRefresh || oldRefresh.length > 256) return json({ error: "Sessione dispositivo non valida." }, 401, origin, allowedOrigin);
    const oldHash = await sha256(oldRefresh);
    const device = await env.DB.prepare("SELECT id,device_name,authorized_until FROM android_auto_devices WHERE refresh_hash=? AND revoked_at IS NULL AND authorized_until>unixepoch()")
      .bind(oldHash).first();
    if (!device) return json({ error: "Autorizzazione dispositivo scaduta o revocata." }, 401, origin, allowedOrigin);
    const accessToken = randomToken(), refreshToken = randomToken(), now = Math.floor(Date.now() / 1000);
    const result = await env.DB.prepare("UPDATE android_auto_devices SET access_hash=?,access_expires_at=?,refresh_hash=?,last_used_at=unixepoch() WHERE id=? AND refresh_hash=? AND revoked_at IS NULL AND authorized_until>unixepoch()")
      .bind(await sha256(accessToken), now + ACCESS_TTL, await sha256(refreshToken), device.id, oldHash).run();
    if (Number(result?.meta?.changes || 0) !== 1) return json({ error: "Rinnovo già utilizzato o dispositivo revocato." }, 401, origin, allowedOrigin);
    return json({ ok: true, deviceId: device.id, deviceName: device.device_name, accessToken, refreshToken, accessExpiresIn: ACCESS_TTL, authorizedUntil: device.authorized_until }, 200, origin, allowedOrigin);
  }

  if (request.method === "GET" && path === "/android-auto/session") {
    const token = bearer(request);
    if (!token || token.length > 256) return json({ authenticated: false }, 401, origin, allowedOrigin);
    const tokenHash = await sha256(token);
    const device = await env.DB.prepare("SELECT id,device_name,authorized_until FROM android_auto_devices WHERE access_hash=? AND access_expires_at>unixepoch() AND authorized_until>unixepoch() AND revoked_at IS NULL")
      .bind(tokenHash).first();
    if (!device) return json({ authenticated: false }, 401, origin, allowedOrigin);
    await env.DB.prepare("UPDATE android_auto_devices SET last_used_at=unixepoch() WHERE id=? AND revoked_at IS NULL").bind(device.id).run();
    return json({ authenticated: true, deviceId: device.id, deviceName: device.device_name, authorizedUntil: device.authorized_until }, 200, origin, allowedOrigin);
  }

  return json({ error: "Endpoint non trovato." }, 404, origin, allowedOrigin);
}

export default { async fetch(request, env) {
  try { return await handle(request, env); }
  catch (error) {
    return json({ error: "Errore interno Android Auto Preview.", detail: env?.DEBUG === "true" ? String(error) : undefined }, 500,
      request.headers.get("Origin") || "", env?.WEBAUTHN_ORIGIN || "");
  }
} };
