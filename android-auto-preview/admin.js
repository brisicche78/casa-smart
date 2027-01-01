(() => {
"use strict";
const API = "https://casa-smart-android-auto-preview.brisicche78.workers.dev";
const $ = id => document.getElementById(id);
function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open("casa-santini-auth-preview", 1);
    req.onupgradeneeded = () => { if (!req.result.objectStoreNames.contains("session")) req.result.createObjectStore("session"); };
    req.onsuccess = () => resolve(req.result); req.onerror = () => reject(req.error);
  });
}
async function masterToken() {
  const db = await openDb();
  const value = await new Promise((resolve, reject) => {
    const tx = db.transaction("session", "readonly"), req = tx.objectStore("session").get("master-token");
    req.onsuccess = () => resolve(req.result || ""); req.onerror = () => reject(req.error);
  });
  db.close(); return value;
}
async function api(path, options = {}) {
  const headers = {};
  if (options.body) headers["Content-Type"] = "application/json";
  if (options.token) headers.Authorization = "Bearer " + options.token;
  const response = await fetch(API + path, { method: options.method || "POST", headers,
    body: options.body ? JSON.stringify(options.body) : undefined, cache: "no-store",
    credentials: "omit", referrerPolicy: "no-referrer" });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || ("Errore HTTP " + response.status));
  return data;
}
function renderDevices(devices) {
  const target = $("androidAutoDevices"); target.replaceChildren();
  if (!devices.length) { target.textContent = "Nessun dispositivo Android Auto abbinato."; return; }
  for (const device of devices) {
    const row = document.createElement("div"); row.className = "family-row";
    const title = document.createElement("strong"); title.textContent = device.device_name; row.appendChild(title);
    const note = document.createElement("small");
    const date = new Date(device.authorized_until * 1000).toLocaleDateString("it-IT");
    note.textContent = device.revoked_at ? "Revocato" : "Autorizzato fino al " + date;
    row.appendChild(note);
    if (!device.revoked_at) {
      const actions = document.createElement("div"); actions.className = "family-actions";
      const button = document.createElement("button"); button.type = "button"; button.className = "secondary"; button.textContent = "REVOCA";
      button.addEventListener("click", async () => {
        if (!confirm("Revocare immediatamente " + device.device_name + "?")) return;
        button.disabled = true;
        try {
          const token = await masterToken();
          await api("/admin/android-auto/devices/revoke", { token, body: { deviceId: device.id } });
          await loadDevices();
          $("androidAutoStatus").textContent = "Dispositivo revocato. Non potrà più rinnovare la sessione.";
        } catch (error) { $("androidAutoStatus").textContent = error.message; button.disabled = false; }
      });
      actions.appendChild(button); row.appendChild(actions);
    }
    target.appendChild(row);
  }
}
async function loadDevices() {
  const token = await masterToken();
  if (!token) throw new Error("Sessione MASTER non disponibile. Accedi nuovamente.");
  const data = await api("/admin/android-auto/devices", { method: "GET", token });
  renderDevices(data.devices || []);
}
async function generateCode() {
  const button = $("androidAutoCodeBtn"); button.disabled = true;
  try {
    const token = await masterToken();
    const data = await api("/admin/android-auto/pair-code", { token, body: {} });
    $("androidAutoCode").textContent = data.code;
    $("androidAutoCode").classList.remove("hidden");
    $("androidAutoStatus").textContent = "Codice valido per 10 minuti. Usalo una sola volta nell'app Android Auto.";
    await loadDevices();
  } catch (error) { $("androidAutoStatus").textContent = error.message; }
  finally { button.disabled = false; }
}
function init() {
  $("androidAutoCodeBtn").addEventListener("click", generateCode);
  $("androidAutoRefreshBtn").addEventListener("click", () => loadDevices().catch(e => $("androidAutoStatus").textContent = e.message));
  const dashboard = $("dashboard");
  new MutationObserver(() => {
    if (!dashboard.classList.contains("hidden")) loadDevices().catch(e => $("androidAutoStatus").textContent = e.message);
  }).observe(dashboard, { attributes: true, attributeFilter: ["class"] });
  if (!dashboard.classList.contains("hidden")) loadDevices().catch(() => {});
}
if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
})();