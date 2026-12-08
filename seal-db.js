// Storage for the dev helper. Signing keys and API keys are in SQLite
// (../seal-rs/keys/seal.db, Node's built-in node:sqlite, Node 22.13 or newer).
// Server settings are in a plain JSON file you can edit by hand
// (../seal-rs/keys/server-settings.json).

import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const SCHEMA = `
CREATE TABLE IF NOT EXISTS keys (
  name        TEXT PRIMARY KEY,
  type        TEXT NOT NULL,
  created     TEXT NOT NULL,
  created_by  TEXT,
  private_pem TEXT NOT NULL,   -- PKCS#8 PEM, unencrypted
  public_dns  TEXT NOT NULL,   -- "seal=1 kv=1 ka=ec p=..." without r=
  revoked     TEXT             -- NULL, a date (YYYY-MM-DD) or 'revoke'
);
CREATE TABLE IF NOT EXISTS api_keys (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  label      TEXT NOT NULL,
  prefix     TEXT NOT NULL,          -- first characters, to tell keys apart
  hash       TEXT NOT NULL UNIQUE,   -- SHA-256 of the key; the key itself is never stored
  created    TEXT NOT NULL,
  created_by INTEGER,                -- id of the API key that created it
  last_used  TEXT
);
`;

function loadSqlite() {
  // Silence the "SQLite is an experimental feature" warning Node prints once.
  const emit = process.emitWarning;
  process.emitWarning = (w, ...a) => (String(w).includes("SQLite") ? undefined : emit.call(process, w, ...a));
  try {
    return createRequire(import.meta.url)("node:sqlite");
  } catch {
    throw new Error(
      `This needs Node.js 22.13 or newer for its built-in SQLite (you have ${process.version}). ` +
        "Install the current LTS from https://nodejs.org and run npm run dev again."
    );
  } finally {
    process.emitWarning = emit;
  }
}

export function openDb(file, settingsFile) {
  const { DatabaseSync } = loadSqlite();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec(SCHEMA);
  const settings = openSettings(settingsFile, db);
  try {
    fs.chmodSync(file, 0o600);
  } catch {
    /* Windows */
  }

  const q = (sql) => db.prepare(sql);
  const stmts = {
    listKeys: q(
      "SELECT name, type, created, created_by, public_dns, revoked, instr(private_pem, 'ENCRYPTED') > 0 AS encrypted FROM keys ORDER BY created"
    ),
    getKey: q("SELECT * FROM keys WHERE name = ?"),
    addKey: q("INSERT INTO keys (name, type, created, created_by, private_pem, public_dns) VALUES (?, ?, ?, ?, ?, ?)"),
    setRevoked: q("UPDATE keys SET revoked = ? WHERE name = ?"),
    countApiKeys: q("SELECT COUNT(*) AS n FROM api_keys"),
    listApiKeys: q("SELECT id, label, prefix, created, created_by, last_used FROM api_keys ORDER BY id"),
    apiKeyByHash: q("SELECT id, label, prefix FROM api_keys WHERE hash = ?"),
    apiKeyById: q("SELECT id, label, prefix FROM api_keys WHERE id = ?"),
    addApiKey: q("INSERT INTO api_keys (label, prefix, hash, created, created_by) VALUES (?, ?, ?, ?, ?)"),
    touchApiKey: q("UPDATE api_keys SET last_used = ? WHERE id = ?"),
    deleteApiKey: q("DELETE FROM api_keys WHERE id = ?"),
  };

  return {
    close: () => db.close(),
    transaction(fn) {
      db.exec("BEGIN");
      try {
        const r = fn();
        db.exec("COMMIT");
        return r;
      } catch (e) {
        db.exec("ROLLBACK");
        throw e;
      }
    },
    getSetting: settings.get,
    setSetting: settings.set,
    settingsProblem: settings.problem,
    listKeys: () => stmts.listKeys.all().map((k) => ({ ...k })),
    getKey: (name) => {
      const k = stmts.getKey.get(name);
      return k ? { ...k } : null;
    },
    addKey: (k) =>
      stmts.addKey.run(k.name, k.type, k.created, k.created_by ?? null, k.private_pem, k.public_dns),
    setRevoked: (name, revoked) => stmts.setRevoked.run(revoked, name),
    countApiKeys: () => Number(stmts.countApiKeys.get().n),
    listApiKeys: () => stmts.listApiKeys.all().map((k) => ({ ...k })),
    apiKeyByHash: (hash) => {
      const k = stmts.apiKeyByHash.get(hash);
      return k ? { ...k } : null;
    },
    apiKeyById: (id) => {
      const k = stmts.apiKeyById.get(id);
      return k ? { ...k } : null;
    },
    addApiKey: (k) =>
      Number(stmts.addApiKey.run(k.label, k.prefix, k.hash, k.created, k.created_by ?? null).lastInsertRowid),
    touchApiKey: (id) => stmts.touchApiKey.run(new Date().toISOString(), id),
    deleteApiKey: (id) => stmts.deleteApiKey.run(id),
  };
}

// ---- server-settings.json ----
// Natural JSON types in the file (true/false, numbers), strings to the code.
const DEFAULTS = {
  domain: "example.com", // domain to sign as (-d)
  active: null, // name of the signing key in use (-k)
  online: false, // check signatures against real DNS instead of local keys
  digest: "sha256", // -A
  sf: "date:HEX", // --sf
  concurrent: false, // --concurrent
  workers: null, // -w, null = automatic
  max_upload_mb: 64, // --max-upload-mb
  dns_override: true, // false adds --no-dns-override
};
const BOOLS = new Set(["online", "concurrent", "dns_override"]);
const NUMS = new Set(["workers", "max_upload_mb"]);

function openSettings(file, db) {
  const write = (obj) => fs.writeFileSync(file, JSON.stringify(obj, null, 2) + "\n");
  if (!fs.existsSync(file)) {
    const init = { ...DEFAULTS };
    // Earlier versions kept settings in a table in seal.db: move them over once.
    const hasTable = db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'settings'").get();
    if (hasTable) {
      for (const { name, value } of db.prepare("SELECT name, value FROM settings").all()) init[name] = toJson(name, value);
    }
    write(init);
    if (hasTable) db.exec("DROP TABLE settings");
  }
  // Read on every call, so hand edits take effect at the next (re)start. If the
  // file is broken, the defaults are used and Save refuses to overwrite it.
  let warned = "";
  const parse = () => {
    if (!fs.existsSync(file)) write(DEFAULTS); // deleted by hand: start again from the defaults
    try {
      warned = "";
      return { ok: true, data: { ...DEFAULTS, ...JSON.parse(fs.readFileSync(file, "utf8")) } };
    } catch (e) {
      const msg = `${file} is not valid JSON (${e.message}). Using the defaults until you fix or delete it.`;
      if (warned !== msg) console.warn(`[seal] ${msg}`);
      warned = msg;
      return { ok: false, data: { ...DEFAULTS }, error: msg };
    }
  };
  return {
    get(name, fallback = null) {
      const v = parse().data[name];
      if (v === null || v === undefined || v === "") return fallback;
      if (typeof v === "boolean") return v ? "1" : "0";
      return String(v);
    },
    set(name, value) {
      const r = parse();
      if (!r.ok) throw new Error(r.error);
      r.data[name] = toJson(name, value);
      write(r.data);
    },
    problem: () => parse().error || "",
  };
}

function toJson(name, value) {
  if (value === null || value === undefined) return null;
  if (BOOLS.has(name)) return value === true || value === "1" || value === 1;
  if (NUMS.has(name)) return value === "" ? null : Number(value);
  return String(value);
}

/** The DNS TXT record for a key, with its revocation (if any) added. */
export function dnsRecord(k) {
  const base = k.public_dns.trim().split(/\s+/).filter((f) => f && !f.startsWith("r="));
  if (k.revoked) base.push(`r=${k.revoked}`);
  return base.join(" ");
}
