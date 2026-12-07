import { useEffect, useState } from "react";
import { createKey, getKeys, revokeKey, unrevokeKey, useKey, restartServer } from "../api.js";

// Under `npm run dev`, the dev helper (seal-dev-server.js) runs sealserver and
// lets this tab create, switch and revoke keys. Otherwise the tab falls back to
// showing the server's key and command-line instructions.

const KEY_TYPES = [
  ["ec", "EC P-256 (recommended)"],
  ["P-384", "EC P-384"],
  ["P-521", "EC P-521"],
  ["rsa", "RSA 2048 (a few seconds to create)"],
  ["rsa-3072", "RSA 3072 (slow to create)"],
  ["rsa-4096", "RSA 4096 (slow to create)"],
  ["rsa-8192", "RSA 8192 (minutes to create)"],
  ["rsa-16384", "RSA 16384 (can take 10+ minutes to create)"],
];

const today = () => new Date().toISOString().slice(0, 10);

/** The DNS TXT record with a revocation added: r=<date> or r=revoke. */
function revokedRecord(txt, mode, date) {
  const fields = txt.trim().replace(/^"|"$/g, "").split(/\s+/).filter(Boolean);
  if (!fields.length || !fields[0].startsWith("seal=")) return null;
  // r=revoke cancels just this key. (p=revoke would cancel every key of the domain.)
  return [...fields.filter((f) => !f.startsWith("r=")), `r=${mode === "all" ? "revoke" : date}`].join(" ");
}

function RevokeChoice({ mode, setMode, date, setDate, name }) {
  return (
    <>
      <label className="check">
        <input type="radio" name={name} checked={mode === "after"} onChange={() => setMode("after")} />
        Revoke signatures made on or after
        <input
          type="date"
          value={date}
          disabled={mode !== "after"}
          onChange={(e) => setDate(e.target.value)}
        />
        <span className="muted small">(the day the key was lost or stolen)</span>
      </label>
      <label className="check">
        <input type="radio" name={name} checked={mode === "all"} onChange={() => setMode("all")} />
        Revoke every signature made with this key
      </label>
    </>
  );
}

function DnsBuilder({ initial = "" }) {
  const [txt, setTxt] = useState(initial);
  const [mode, setMode] = useState("after");
  const [date, setDate] = useState(today());
  const out = txt.trim() ? revokedRecord(txt, mode, date) : "";
  return (
    <>
      <label htmlFor="dns-current">Current DNS TXT record for the key</label>
      <textarea
        id="dns-current"
        rows={3}
        placeholder="seal=1 ka=ec kv=1 p=MFkw..."
        value={txt}
        onChange={(e) => setTxt(e.target.value)}
      />
      <RevokeChoice mode={mode} setMode={setMode} date={date} setDate={setDate} name="dns-mode" />
      {out === null && <p className="error">That does not look like a SEAL record (it must start with seal=).</p>}
      {out && (
        <>
          <label>Replace the TXT record with</label>
          <code className="block">{out}</code>
        </>
      )}
    </>
  );
}

function ManagedKeys({ keys, setKeys, apiKey, onServerChange }) {
  const [form, setForm] = useState({ name: "", type: "ec", domain: keys.domain });
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [revoking, setRevoking] = useState(null);
  const [mode, setMode] = useState("after");
  const [date, setDate] = useState(today());
  const [domain, setDomain] = useState(keys.domain);

  async function act(label, fn, done) {
    setBusy(label);
    setError("");
    setMessage("");
    try {
      const data = await fn();
      if (data) setKeys(data);
      if (data?.error) setError(data.error);
      else if (done) setMessage(done);
      await onServerChange();
    } catch (e) {
      if (e.data) setKeys(e.data);
      setError(e.message);
    } finally {
      setBusy("");
    }
  }

  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  const fmt = (iso) => new Date(iso).toLocaleString();

  return (
    <>
      {keys.error && (
        <p className="notice notice-error">
          Server problem: {keys.error}{" "}
          <button type="button" className="btn btn-small" onClick={() => act("restart", () => restartServer(apiKey), "Server restarted.")}>
            Restart server
          </button>
        </p>
      )}
      {error && <p className="notice notice-error">{error}</p>}
      {message && <p className="notice notice-success">{message}</p>}
      {busy && <p className="notice notice-info">Working… the server restarts with the change.</p>}

      <table className="key-table">
        <thead>
          <tr>
            <th>Name</th>
            <th>Type</th>
            <th>Created</th>
            <th>Status</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {keys.keys.length === 0 && (
            <tr>
              <td colSpan={5} className="muted">
                No keys yet. Create one below to start signing.
              </td>
            </tr>
          )}
          {keys.keys.map((k) => (
            <tr key={k.name}>
              <td>{k.name}</td>
              <td>{k.type}</td>
              <td className="small">
                {fmt(k.created)}
                {k.created_by && <div className="muted">by {k.created_by}</div>}
              </td>
              <td>
                {k.revoked ? (
                  <span className="badge badge-revoked">
                    revoked{k.revoked === "revoke" ? "" : ` from ${k.revoked}`}
                  </span>
                ) : k.name === keys.active ? (
                  <span className="badge badge-active">in use</span>
                ) : (
                  <span className="badge badge-muted">not in use</span>
                )}
                {k.revoked && k.name === keys.active && <span className="badge badge-active">in use</span>}
              </td>
              <td className="right nowrap">
                {k.name !== keys.active && (
                  <button
                    type="button"
                    className="btn btn-secondary btn-small"
                    disabled={!!busy}
                    onClick={() => act("use", () => useKey(apiKey, { name: k.name }), `Now signing with "${k.name}".`)}
                  >
                    Use
                  </button>
                )}{" "}
                {k.revoked ? (
                  <button
                    type="button"
                    className="btn btn-secondary btn-small"
                    disabled={!!busy}
                    onClick={() => act("unrevoke", () => unrevokeKey(apiKey, { name: k.name }), `"${k.name}" is no longer revoked.`)}
                  >
                    Undo revoke
                  </button>
                ) : (
                  <button
                    type="button"
                    className="btn btn-danger btn-small"
                    disabled={!!busy}
                    onClick={() => setRevoking(revoking === k.name ? null : k.name)}
                  >
                    Revoke
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      {revoking && (
        <div className="revoke-box stack">
          <strong>Revoke "{revoking}"</strong>
          <RevokeChoice mode={mode} setMode={setMode} date={date} setDate={setDate} name="managed-mode" />
          <div className="row">
            <button
              type="button"
              className="btn btn-danger btn-small"
              disabled={!!busy}
              onClick={() =>
                act("revoke", () => revokeKey(apiKey, { name: revoking, mode, date }), `"${revoking}" revoked. Verify now reports its signatures as Revoked.`).then(() =>
                  setRevoking(null)
                )
              }
            >
              Revoke key
            </button>
            <button type="button" className="btn btn-secondary btn-small" onClick={() => setRevoking(null)}>
              Cancel
            </button>
          </div>
          <p className="muted small">
            This updates the server's local copy of the public key. For files checked by others, publish
            the same change in your domain's DNS:
          </p>
          <code className="block">
            {revokedRecord(keys.keys.find((k) => k.name === revoking)?.dns || "", mode, date)}
          </code>
        </div>
      )}

      {keys.database && <p className="muted small">Keys are stored in the database {keys.database}.</p>}

      <h3>Create a key</h3>
      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          act("create", () => createKey(apiKey, form), `Created "${form.name}". The server now signs with it.`).then(() =>
            setForm((f) => ({ ...f, name: "" }))
          );
        }}
      >
        <label htmlFor="key-name">Name</label>
        <input id="key-name" type="text" placeholder="e.g. photos-2026" value={form.name} onChange={set("name")} />
        <label htmlFor="key-type">Type</label>
        <select id="key-type" value={form.type} onChange={set("type")}>
          {KEY_TYPES.map(([v, l]) => (
            <option key={v} value={v}>
              {l}
            </option>
          ))}
        </select>
        <label htmlFor="key-domain">Domain to sign as</label>
        <input id="key-domain" type="text" value={form.domain} onChange={set("domain")} />
        <button type="submit" className="btn" disabled={!!busy || !form.name}>
          {busy === "create" ? "Creating…" : "Create key and restart server"}
        </button>
        <p className="muted small">
          The new key is used straight away. Older keys stay trusted for verifying files they signed.
        </p>
      </form>

      <h3>Domain</h3>
      <form
        className="inline-form"
        onSubmit={(e) => {
          e.preventDefault();
          if (keys.active) act("domain", () => useKey(apiKey, { name: keys.active, domain }), `Now signing as ${domain}.`);
        }}
      >
        <input type="text" value={domain} onChange={(e) => setDomain(e.target.value)} />
        <button type="submit" className="btn" disabled={!!busy || !keys.active || domain === keys.domain}>
          Change domain
        </button>
      </form>

      {keys.active && (
        <>
          <h3>Publish the key</h3>
          <p className="muted small">
            To let anyone verify your files, add this as a DNS TXT record for {keys.domain}. Until then
            the server checks files against its own copy (offline mode).
          </p>
          <code className="block">{keys.keys.find((k) => k.name === keys.active)?.dns}</code>
        </>
      )}
    </>
  );
}

export default function RevokePanel({ status, apiKey, onServerChange }) {
  const [keys, setKeys] = useState(undefined); // undefined = loading, null = not managed

  useEffect(() => {
    getKeys(apiKey).then(setKeys).catch(() => setKeys(null));
  }, [apiKey]);

  return (
    <div className="stack">
      <h2>Keys</h2>
      <p className="muted">
        The server signs with one key at a time. Others check signatures against the public key in
        your domain's DNS, so that is where a key is revoked.
      </p>

      {keys === undefined && <p className="muted">Loading…</p>}

      {keys && (
        <ManagedKeys keys={keys} setKeys={setKeys} apiKey={apiKey} onServerChange={onServerChange} />
      )}

      {keys === null && (
        <>
          <table className="key-table">
            <thead>
              <tr>
                <th>Domain</th>
                <th>Key</th>
                <th>Format</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {status.signing ? (
                <tr>
                  <td>{status.domain}</td>
                  <td>
                    {String(status.ka).toUpperCase()}-{status.key_bits}
                  </td>
                  <td>
                    {status.da}, sf={status.sf}
                  </td>
                  <td>
                    <span className="badge badge-active">in use</span>
                  </td>
                </tr>
              ) : (
                <tr>
                  <td colSpan={4} className="muted">
                    No signing key loaded. The server is in verify-only mode.
                  </td>
                </tr>
              )}
            </tbody>
          </table>

          <h3>Create a key</h3>
          <p className="muted">
            Run the website with <code>npm run dev</code> to create keys here. Otherwise use the command
            line and restart the server with the new key:
          </p>
          <code className="block">
            sealtool -g -K ec -k seal-private.pem -D seal-public.dns{"\n"}
            sealserver -k seal-private.pem -d {status.domain || "example.com"}
          </code>

          <h3>Revoke a key</h3>
          <DnsBuilder />
        </>
      )}
    </div>
  );
}
