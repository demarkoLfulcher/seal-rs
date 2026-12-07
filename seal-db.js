// SQLite storage for the dev helper: signing keys, settings and API keys.
// Uses Node's built-in node:sqlite (Node 22.13 or newer), so nothing to install.
// File: ../seal-rs/keys/seal.db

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
CREATE TABLE IF NOT EXISTS settings (
  name  TEXT PRIMARY KEY,
  value TEXT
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

export function openDb(file) {
  const { DatabaseSync } = loadSqlite();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec(SCHEMA);
  try {
    fs.chmodSync(file, 0o600);
  } catch {
    /* Windows */
  }

  const q = (sql) => db.prepare(sql);
  const stmts = {
    getSetting: q("SELECT value FROM settings WHERE name = ?"),
    setSetting: q("INSERT INTO settings (name, value) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value"),
    listKeys: q("SELECT name, type, created, created_by, public_dns, revoked FROM keys ORDER BY created"),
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
    getSetting: (name, fallback = null) => stmts.getSetting.get(name)?.value ?? fallback,
    setSetting: (name, value) => stmts.setSetting.run(name, value),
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

/** The DNS TXT record for a key, with its revocation (if any) added. */
export function dnsRecord(k) {
  const base = k.public_dns.trim().split(/\s+/).filter((f) => f && !f.startsWith("r="));
  if (k.revoked) base.push(`r=${k.revoked}`);
  return base.join(" ");
}
