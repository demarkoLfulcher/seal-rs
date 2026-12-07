// Vite dev-server helper: runs sealserver for you, adds API-key sign-in,
// and lets the website create, switch and revoke keys. The Rust backend itself is not changed: this only calls
// the sealtool and sealserver programs, the same way you would on the command line.
//
// Only active under `npm run dev`. Set SEAL_MANAGE=0 to turn it off and run
// sealserver yourself. Keys, settings and accounts are stored in the SQLite
// database ../seal-rs/keys/seal.db (see seal-db.js).

import { spawn, execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { openDb, dnsRecord } from "./seal-db.js";

const EXE = process.platform === "win32" ? ".exe" : "";
const KEY_TYPES = ["ec", "P-384", "P-521", "rsa", "rsa-3072", "rsa-4096", "rsa-8192", "rsa-16384"];
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$/;
const DOMAIN_RE = /^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/;

export default function sealDevServer({ sealRs, bind = "127.0.0.1:8080" }) {
  const binDir = path.join(sealRs, "target", "release");
  const sealserver = path.join(binDir, "sealserver" + EXE);
  const sealtool = path.join(binDir, "sealtool" + EXE);
  const keysDir = path.join(sealRs, "keys");
  const dbFile = path.join(keysDir, "seal.db");
  // sealserver reads its key and trusted public keys from files when it starts.
  // They are written from the database just before, and the private key file is
  // deleted again as soon as the server is up.
  const runDir = path.join(keysDir, "run");
  const activePem = path.join(runDir, "active-private.pem");
  const trustFile = path.join(runDir, "trusted-keys.dns");

  // sealserver is started with a random API key that only this helper knows, and
  // the helper adds it to /api requests that carry a valid API key from the database
  // (signed-in browser session, or an X-Api-Key header for scripts). So signing through
  // the website needs a login, and nothing else on the computer can sign either.
  const internalKey = crypto.randomBytes(24).toString("hex");
  const sessions = new Map(); // token -> { keyId, expires }
  const SESSION_MS = 12 * 60 * 60 * 1000;

  let child = null;
  let log = [];
  let lastError = "";
  let db = null;

  const note = (line) => {
    log.push(line);
    if (log.length > 40) log = log.slice(-40);
  };

  function openDatabase() {
    db = openDb(dbFile);
    if (db.getSetting("domain") === null) db.setSetting("domain", "example.com");
    importOldFiles();
  }

  // One-time import of what earlier versions kept in files (server.json,
  // <name>-private.pem / <name>-public.dns, or seal-rs/seal-private.pem). The old
  // files are moved to keys/imported/ afterwards.
  function importOldFiles() {
    const read = (f) => (fs.existsSync(f) ? fs.readFileSync(f, "utf8") : null);
    const moved = [];
    const keep = (f) => fs.existsSync(f) && moved.push(f);
    const now = new Date().toISOString();
    db.transaction(() => {
      const cfgText = read(path.join(keysDir, "server.json"));
      if (cfgText) {
        const cfg = JSON.parse(cfgText);
        for (const [name, k] of Object.entries(cfg.keys || {})) {
          const pem = read(path.join(keysDir, `${name}-private.pem`));
          const dns = read(path.join(keysDir, `${name}-public.dns`));
          if (pem && dns && !db.getKey(name)) {
            const r = /(?:^|\s)r=(\S+)/.exec(dns);
            db.addKey({ name, type: k.type, created: k.created || now, private_pem: pem, public_dns: dns.trim() });
            if (r) db.setRevoked(name, r[1]);
          }
          keep(path.join(keysDir, `${name}-private.pem`));
          keep(path.join(keysDir, `${name}-public.dns`));
        }
        if (cfg.domain) db.setSetting("domain", cfg.domain);
        if (cfg.active) db.setSetting("active", cfg.active);
        keep(path.join(keysDir, "server.json"));
        keep(path.join(keysDir, "trusted-keys.dns"));
      }
      keep(path.join(keysDir, "users.json")); // email/password accounts are no longer used
      // A key made with the README's sealtool command, before the website managed keys.
      const pem = read(path.join(sealRs, "seal-private.pem"));
      const dns = read(path.join(sealRs, "seal-public.dns"));
      if (pem && dns && db.listKeys().length === 0) {
        db.addKey({ name: "default", type: "ec", created: now, private_pem: pem, public_dns: dns.trim() });
        db.setSetting("active", "default");
      }
    });
    if (moved.length) {
      const dest = path.join(keysDir, "imported");
      fs.mkdirSync(dest, { recursive: true });
      for (const f of moved) fs.renameSync(f, path.join(dest, path.basename(f)));
      console.log(`[seal] Imported keys and accounts into ${dbFile}; old files moved to ${dest}`);
    }
  }

  function writeRuntimeFiles() {
    fs.mkdirSync(runDir, { recursive: true });
    const keys = db.listKeys();
    // Offline mode: verify against every key in the database, so files signed with
    // an older key still check out. Real DNS is not used.
    fs.writeFileSync(trustFile, keys.map(dnsRecord).join("\n") + "\n");
    const active = db.getSetting("active");
    const k = active && db.getKey(active);
    if (k) fs.writeFileSync(activePem, k.private_pem, { mode: 0o600 });
    return { signing: !!k, trusted: keys.length > 0 };
  }

  function removePrivateKeyFile() {
    fs.rmSync(activePem, { force: true });
  }

  function args() {
    const a = ["-b", bind];
    const f = writeRuntimeFiles();
    if (f.signing) a.push("-k", activePem, "-d", db.getSetting("domain"));
    if (f.trusted) a.push("-D", trustFile);
    else a.push("--no-net");
    a.push("--apikey", internalKey);
    return a;
  }

  async function waitUntilUp(proc) {
    for (let i = 0; i < 50; i++) {
      if (proc.exitCode !== null) return false;
      try {
        const r = await fetch(`http://${bind}/api/status`);
        if (r.ok) return true;
      } catch {
        /* not listening yet */
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    return false;
  }

  async function start() {
    if (!fs.existsSync(sealserver)) {
      lastError = `sealserver not found at ${sealserver}. Run "cargo build --release" in seal-rs first.`;
      console.error(`[seal] ${lastError}`);
      return false;
    }
    lastError = "";
    const proc = spawn(sealserver, args(), {
      cwd: sealRs,
      env: { ...process.env, SEAL_PASSWORD: "" },
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    child = proc;
    const onData = (d) => String(d).split(/\r?\n/).filter(Boolean).forEach((l) => {
      note(l);
      console.log(`[sealserver] ${l}`);
    });
    proc.stdout.on("data", onData);
    proc.stderr.on("data", onData);
    proc.on("exit", (code) => {
      if (child === proc) child = null;
      if (code !== null && code !== 0) {
        lastError = log.slice(-1)[0] || `sealserver stopped (exit code ${code})`;
        if (/cannot bind|address.*in use|os error (98|10048)/i.test(lastError)) {
          lastError = `Port ${bind.split(":")[1]} is already in use. Close any other sealserver window, then click Restart.`;
        }
      }
    });
    const up = await waitUntilUp(proc);
    removePrivateKeyFile(); // sealserver has loaded it (or failed); it lives only in the database
    if (!up && !lastError) lastError = log.slice(-1)[0] || "sealserver did not start";
    return up;
  }

  async function stop() {
    const proc = child;
    if (!proc) return;
    child = null;
    await new Promise((resolve) => {
      proc.once("exit", resolve);
      proc.kill();
      setTimeout(resolve, 3000);
    });
    await new Promise((r) => setTimeout(r, 200)); // let the port close
  }

  async function restart() {
    await stop();
    return start();
  }

  function run(file, argv) {
    return new Promise((resolve, reject) => {
      execFile(
        file,
        argv,
        { cwd: sealRs, env: { ...process.env, SEAL_PASSWORD: "" }, timeout: 30 * 60 * 1000 /* big RSA keys can take minutes */, windowsHide: true },
        (err, stdout, stderr) => (err ? reject(new Error((stderr || stdout || err.message).trim())) : resolve(stdout))
      );
    });
  }

  function summary() {
    return {
      managed: true,
      running: !!child,
      error: lastError,
      database: dbFile,
      domain: db.getSetting("domain"),
      active: db.getSetting("active"),
      keys: db.listKeys().map((k) => ({
        name: k.name,
        type: k.type,
        created: k.created,
        created_by: k.created_by,
        dns: dnsRecord(k),
        revoked: k.revoked,
      })),
    };
  }

  // ---- API keys ----

  const sha256 = (s) => crypto.createHash("sha256").update(s).digest("hex");

  // `chosen`: a key the user typed. Blank = generate a random one.
  function newApiKey(label, createdBy, chosen) {
    // The name is optional; without one the key is called "Key 1", "Key 2", ...
    label = String(label || "").trim() || `Key ${db.countApiKeys() + 1}`;
    if (label.length > 60) throw new Error("Use a name of up to 60 characters.");
    let key = String(chosen || "").trim();
    if (key) {
      if (key.length < 8 || key.length > 200) throw new Error("Your own key must be 8 to 200 characters.");
      if (/\s/.test(key)) throw new Error("The key can't contain spaces.");
      if (db.apiKeyByHash(sha256(key))) throw new Error("That key is already in use. Pick another.");
    } else {
      key = "seal_" + crypto.randomBytes(24).toString("base64url");
    }
    const id = db.addApiKey({
      label,
      // Random keys show their first 10 characters; your own keys only the first 2.
      prefix: key.startsWith("seal_") ? key.slice(0, 10) : key.slice(0, 2),
      hash: sha256(key),
      created: new Date().toISOString(),
      created_by: createdBy,
    });
    return { id, key };
  }

  /** The API-key row for a presented key, or null. */
  function lookupApiKey(key) {
    if (typeof key !== "string" || key.length < 8 || key.length > 200) return null;
    const k = db.apiKeyByHash(sha256(key)); // SHA-256 lookup: no timing leak of the key
    if (k) db.touchApiKey(k.id);
    return k;
  }

  function newSession(res, keyId) {
    const token = crypto.randomBytes(32).toString("hex");
    sessions.set(token, { keyId, expires: Date.now() + SESSION_MS });
    res.setHeader("Set-Cookie", `seal_session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_MS / 1000}`);
  }

  /** Who is calling: a browser session or an X-Api-Key header. Returns the key row or null. */
  function caller(req) {
    const m = /(?:^|;\s*)seal_session=([a-f0-9]{64})/.exec(req.headers.cookie || "");
    const s = m && sessions.get(m[1]);
    if (s) {
      const k = s.expires > Date.now() && db.apiKeyById(s.keyId); // deleted key = signed out
      if (k) return { ...k, token: m[1] };
      sessions.delete(m[1]);
    }
    const header = req.headers["x-api-key"];
    return header ? lookupApiKey(header) : null;
  }

  const delay = (ms) => new Promise((r) => setTimeout(r, ms));

  async function authRoute(req, res, url, send) {
    if (req.method === "GET" && url === "/auth/me") {
      const c = caller(req);
      return send(200, { key: c ? { label: c.label, prefix: c.prefix } : null, setup: db.countApiKeys() === 0 });
    }
    if (req.method !== "POST") return send(405, { error: "method not allowed" });
    const body = await readJson(req);
    if (url === "/auth/setup") {
      // First-time setup only: create the first API key.
      if (db.countApiKeys() > 0) return send(403, { error: "Setup is already done. Sign in with an API key." });
      const { id, key } = newApiKey(body.label, null, body.key);
      newSession(res, id);
      // Echo the key only when it was generated (you already know your own).
      return send(200, { key: body.key ? null : key, label: db.apiKeyById(id).label });
    }
    if (url === "/auth/login") {
      const k = lookupApiKey(String(body.apikey || "").trim());
      if (!k) {
        await delay(700); // slow down guessing
        return send(401, { error: "That API key was not accepted." });
      }
      newSession(res, k.id);
      return send(200, { label: k.label, prefix: k.prefix });
    }
    if (url === "/auth/logout") {
      const c = caller(req);
      if (c?.token) sessions.delete(c.token);
      res.setHeader("Set-Cookie", "seal_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
      return send(200, {});
    }
    return send(404, { error: "not found" });
  }

  function apiKeyList(me) {
    return {
      current: me.id,
      keys: db.listApiKeys().map((k) => ({ ...k, current: k.id === me.id })),
    };
  }

  // ---- HTTP handlers ----

  async function createKey({ name, type, domain }, me) {
    if (!NAME_RE.test(name || "")) throw new Error("Use a name of letters, numbers, - or _ (up to 40).");
    if (db.getKey(name)) throw new Error(`A key named "${name}" already exists.`);
    if (!KEY_TYPES.includes(type)) throw new Error("Unknown key type.");
    if (domain && !DOMAIN_RE.test(domain)) throw new Error("That does not look like a domain name.");
    // sealtool writes the key pair to files; read them into the database and delete them.
    const tmp = fs.mkdtempSync(path.join(keysDir, "new-"));
    try {
      const pem = path.join(tmp, "private.pem");
      const dns = path.join(tmp, "public.dns");
      await run(sealtool, ["-g", "-K", type, "-k", pem, "-D", dns]);
      db.transaction(() => {
        db.addKey({
          name,
          type,
          created: new Date().toISOString(),
          created_by: `API key ${me.prefix}…`,
          private_pem: fs.readFileSync(pem, "utf8"),
          public_dns: fs.readFileSync(dns, "utf8").trim(),
        });
        db.setSetting("active", name);
        if (domain) db.setSetting("domain", domain);
      });
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
    await restart();
  }

  async function useKey({ name, domain }) {
    if (!db.getKey(name)) throw new Error("No such key.");
    if (domain && !DOMAIN_RE.test(domain)) throw new Error("That does not look like a domain name.");
    db.transaction(() => {
      db.setSetting("active", name);
      if (domain) db.setSetting("domain", domain);
    });
    await restart();
  }

  async function revokeKey({ name, mode, date }) {
    if (!db.getKey(name)) throw new Error("No such key.");
    let r;
    if (mode === "all") r = "revoke";
    else if (/^\d{4}-\d{2}-\d{2}$/.test(date || "")) r = date;
    else throw new Error("Pick a date.");
    db.setRevoked(name, r);
    await restart();
  }

  async function unrevokeKey({ name }) {
    if (!db.getKey(name)) throw new Error("No such key.");
    db.setRevoked(name, null);
    await restart();
  }

  // Same rules sealserver uses: local Host only, same-origin browser requests only.
  function allowed(req) {
    const host = req.headers.host || "";
    const hostname = host.replace(/:\d+$/, "");
    if (!["localhost", "127.0.0.1", "[::1]"].includes(hostname)) return false;
    const origin = req.headers.origin;
    if (origin && origin !== `http://${host}` && origin !== `https://${host}`) return false;
    return true;
  }

  function readJson(req) {
    return new Promise((resolve, reject) => {
      let body = "";
      req.on("data", (c) => {
        body += c;
        if (body.length > 10000) reject(new Error("too large"));
      });
      req.on("end", () => {
        try {
          resolve(body ? JSON.parse(body) : {});
        } catch {
          reject(new Error("invalid JSON"));
        }
      });
    });
  }

  const ROUTES = {
    "POST /admin/keys": createKey,
    "POST /admin/keys/use": useKey,
    "POST /admin/keys/revoke": revokeKey,
    "POST /admin/keys/unrevoke": unrevokeKey,
    "POST /admin/restart": () => restart(),
  };

  return {
    name: "seal-dev-server",
    apply: "serve",
    async configureServer(server) {
      if (process.env.SEAL_MANAGE === "0") return;
      try {
        openDatabase();
      } catch (e) {
        console.error(`[seal] ${e.message}`);
        throw e;
      }
      start();
      const shutdown = () => {
        if (child) child.kill();
        removePrivateKeyFile();
      };
      process.once("exit", shutdown);
      server.httpServer?.once("close", shutdown);

      server.middlewares.use(async (req, res, next) => {
        const url = (req.url || "").split("?")[0];
        const send = (status, body) => {
          res.statusCode = status;
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify(body));
        };
        if (url.startsWith("/api/")) {
          // Everything but the status check needs a valid API key (session or header).
          if (url === "/api/status") {
            delete req.headers["x-api-key"];
            return next();
          }
          const c = caller(req);
          delete req.headers["x-api-key"];
          if (!c) return send(401, { error: "Please sign in again." });
          req.headers["x-api-key"] = internalKey;
          return next();
        }
        if (!url.startsWith("/admin") && !url.startsWith("/auth/")) return next();
        if (!allowed(req)) return send(403, { error: "not allowed" });
        try {
          if (url.startsWith("/auth/")) return await authRoute(req, res, url, send);
          const me = caller(req);
          if (!me) return send(401, { error: "Please sign in again." });
          if (url === "/admin/apikeys") {
            if (req.method === "GET") return send(200, apiKeyList(me));
            if (req.method === "POST") {
              const body = await readJson(req);
              let key;
              try {
                ({ key } = newApiKey(body.label, me.id, body.key));
              } catch (e) {
                return send(400, { ...apiKeyList(me), failed: e.message });
              }
              return send(200, { ...apiKeyList(me), created: body.key ? null : key, added: db.apiKeyByHash(sha256(body.key || key))?.label });
            }
          }
          if (req.method === "POST" && url === "/admin/apikeys/delete") {
            const { id } = await readJson(req);
            if (db.countApiKeys() <= 1) return send(400, { ...apiKeyList(me), failed: "You can't delete the last API key." });
            db.deleteApiKey(Number(id));
            return send(200, apiKeyList(me));
          }
          if (req.method === "GET" && url === "/admin/keys") return send(200, summary());
          const handler = ROUTES[`${req.method} ${url}`];
          if (!handler) return send(404, { error: "not found" });
          await handler(await readJson(req), me);
          send(200, summary());
        } catch (e) {
          send(400, { ...summary(), failed: e.message });
        }
      });
    },
  };
}
