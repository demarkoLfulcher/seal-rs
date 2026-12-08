// Thin client for the sealserver HTTP API (seal-rs/src/seal-server.rs).
//
// Backend quirks this file works around:
//  * There are no user accounts. The only credential is an optional API key,
//    sent as X-Api-Key, and only checked when signing.
//  * There is no endpoint that just checks an API key, so checkApiKey() asks the
//    remote-signing endpoint for a signature size (no digest), which runs the
//    same key check without signing anything.
//  * Files are sent as the raw request body, not multipart; options go in the
//    query string.
//  * Errors come back as JSON {"error": "..."}; a signed file comes back as bytes.

async function errorFrom(res) {
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && data.error === "Please sign in again.") {
    return new Error("Your session has ended. Sign out and sign in again.");
  }
  if (data.error === "Unknown file format.") {
    // The backend only takes text, JPEG and ZIP. Text must be UTF-8 and at least 8 bytes.
    return new Error(
      "Unknown file format. Only text, JPEG and ZIP files are supported. A text file must be " +
        "saved as UTF-8 (not UTF-16/\"Unicode\") and be at least 8 characters long."
    );
  }
  return new Error(data.error || `Server returned HTTP ${res.status}`);
}

export async function getStatus() {
  let res;
  try {
    res = await fetch("/api/status");
  } catch {
    throw new Error("Cannot reach the SEAL server.");
  }
  if (!res.ok) {
    if (res.status === 502 || res.status === 504 || res.status === 500) {
      throw new Error("Cannot reach the SEAL server. Is sealserver running on port 8080?");
    }
    throw await errorFrom(res);
  }
  return res.json();
}

/** Returns true if the server accepts this API key for signing. */
export async function checkApiKey(apiKey) {
  const res = await fetch("/api/remote-sign", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ seal: "1", apikey: apiKey }).toString(),
  });
  if (res.status === 401) return false;
  if (!res.ok) throw await errorFrom(res);
  return true;
}

/** Verify a File/Blob. Returns the server's FileReport JSON. */
export async function verifyFile(file, { name, mtime, dnsTxt } = {}) {
  const q = new URLSearchParams({ name: name || file.name || "upload" });
  const lm = mtime ?? file.lastModified;
  if (lm) q.set("mtime", String(lm));
  const headers = { "Content-Type": "application/octet-stream" };
  if (dnsTxt && dnsTxt.trim()) headers["X-Seal-Dns"] = dnsTxt.trim().replace(/\s+/g, " ");
  const res = await fetch(`/api/verify?${q}`, { method: "POST", headers, body: file });
  if (!res.ok) throw await errorFrom(res);
  return res.json();
}

/** Sign a File. Returns { blob, filename, record }. */
export async function signFile(file, apiKey, opts = {}) {
  const q = new URLSearchParams({ name: file.name || "upload" });
  for (const k of ["info", "copyright", "comment", "id"]) {
    const v = (opts[k] || "").trim();
    if (v) q.set(k, v);
  }
  if (opts.append) q.set("append", "1");
  if (opts.inline) q.set("inline", "1");
  const headers = { "Content-Type": "application/octet-stream" };
  if (apiKey) headers["X-Api-Key"] = apiKey;
  const res = await fetch(`/api/sign?${q}`, { method: "POST", headers, body: file });
  if (!res.ok) throw await errorFrom(res);
  const cd = res.headers.get("Content-Disposition") || "";
  const m = /filename="([^"]+)"/.exec(cd);
  return {
    blob: await res.blob(),
    filename: m ? m[1] : file.name,
    record: res.headers.get("X-Seal-Record"),
  };
}

/** Overall verdict from a report's return_code bits (same as sealtool's exit code). */
export function overall(report) {
  const rc = report.return_code;
  if (rc & 0x10) return { cls: "revoked", label: "Revoked" };
  if (rc & 0x01) return { cls: "invalid", label: "Invalid" };
  if (rc & 0x80) return { cls: "invalid", label: "Error" };
  if (rc & 0x02) return { cls: "unverifiable", label: "No signature" };
  if (rc & 0x04) return { cls: "unverifiable", label: "Not validated" };
  if (rc & 0x08) return { cls: "unverifiable", label: "Unauthenticated" };
  return { cls: "valid", label: "Valid" };
}

// ---- Key management (only when `npm run dev` manages sealserver; see seal-dev-server.js) ----

async function admin(method, url, apiKey, body) {
  const headers = { "Content-Type": "application/json" };
  if (apiKey) headers["X-Api-Key"] = apiKey;
  let res;
  try {
    res = await fetch(url, { method, headers, body: body ? JSON.stringify(body) : undefined });
  } catch {
    return null;
  }
  if (res.status === 404 && method === "GET") return null; // not managed (e.g. production build)
  const data = await res.json().catch(() => null);
  if (!data) return null;
  if (!res.ok) throw Object.assign(new Error(data.failed || data.error || `HTTP ${res.status}`), { data });
  return data;
}

/** Returns the managed keys, or null when the dev helper is not running. */
export const getKeys = (apiKey) => admin("GET", "/admin/keys", apiKey);
export const createKey = (apiKey, k) => admin("POST", "/admin/keys", apiKey, k);
export const useKey = (apiKey, k) => admin("POST", "/admin/keys/use", apiKey, k);
export const revokeKey = (apiKey, k) => admin("POST", "/admin/keys/revoke", apiKey, k);
export const unrevokeKey = (apiKey, k) => admin("POST", "/admin/keys/unrevoke", apiKey, k);
export const restartServer = (apiKey) => admin("POST", "/admin/restart", apiKey);
export const unlockKey = (apiKey, k) => admin("POST", "/admin/keys/unlock", apiKey, k);
export const lockKey = (apiKey, k) => admin("POST", "/admin/keys/lock", apiKey, k);
export const saveSettings = (apiKey, s) => admin("POST", "/admin/settings", apiKey, s);

/**
 * Verify, and in online mode fall back to the website's own keys: they are only
 * found in DNS once published, so a "not validated" result is retried against each
 * of them (as a pasted DNS record) before it is shown.
 */
export async function verifyWithFallback(file, opts, status) {
  const report = await verifyFile(file, opts);
  // 0x04 = no public key found, 0x08 = inline key not confirmed by DNS.
  if (status.offline || !status.dns_override || (opts.dnsTxt && opts.dnsTxt.trim()) || !(report.return_code & 0x0c))
    return report;
  const keys = await getKeys().catch(() => null);
  for (const k of keys?.keys || []) {
    const r = await verifyFile(file, { ...opts, dnsTxt: k.dns }).catch(() => null);
    // Only accept the key that actually made the signature (not invalid, not unproven).
    if (r && !(r.return_code & 0x0d)) return { ...r, ownKey: k.name };
  }
  return report;
}

// ---- API-key sign-in (dev helper only; keys are stored in SQLite) ----

async function call(method, url, body) {
  const res = await fetch(url, {
    method,
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => null);
  if (!res.ok) throw Object.assign(new Error(data?.failed || data?.error || `HTTP ${res.status}`), { data });
  return data;
}

/** { key: {label, prefix} | null, setup } or null when sign-in is not available (sealserver run by hand). */
export async function getMe() {
  try {
    return await call("GET", "/auth/me");
  } catch {
    return null;
  }
}

export const loginWithKey = (apikey) => call("POST", "/auth/login", { apikey });
export const setupFirstKey = (label, key) => call("POST", "/auth/setup", { label, key });
export const logout = () => call("POST", "/auth/logout").catch(() => {});
export const listApiKeys = () => call("GET", "/admin/apikeys");
export const createApiKey = (label, key) => call("POST", "/admin/apikeys", { label, key });
export const deleteApiKey = (id) => call("POST", "/admin/apikeys/delete", { id });
