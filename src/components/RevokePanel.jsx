import { Fragment, useEffect, useState } from "react";
import { createKey, getKeys, lockKey, revokeKey, unlockKey, unrevokeKey, useKey, restartServer } from "../api.js";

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

const PAGE_SIZE = 10;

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
  const [form, setForm] = useState({ name: "", type: "ec", domain: keys.domain, kv: "", uid: "", password: "", confirm: "" });
  const [unlocking, setUnlocking] = useState("");
  const [unlockPw, setUnlockPw] = useState("");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [revoking, setRevoking] = useState(null);
  const [mode, setMode] = useState("after");
  const [date, setDate] = useState(today());
  // The table shows 10 keys at a time, newest first, with ‹ › buttons to page.
  const [page, setPage] = useState(0);
  const [showNew, setShowNew] = useState(false);
  // Esc closes the New key and Unlock pop-ups, wherever the focus is.
  useEffect(() => {
    if (!showNew && !unlocking) return;
    const onKey = (e) => {
      if (e.key !== "Escape" || busy === "create" || busy === "unlock") return;
      setShowNew(false);
      setUnlocking("");
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [showNew, unlocking, busy]);
  const sortedKeys = [...keys.keys].reverse();
  const pageCount = Math.max(1, Math.ceil(sortedKeys.length / PAGE_SIZE));
  const shownPage = Math.min(page, pageCount - 1);
  const pageKeys = sortedKeys.slice(shownPage * PAGE_SIZE, shownPage * PAGE_SIZE + PAGE_SIZE);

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
      return !data?.error;
    } catch (e) {
      if (e.data) setKeys(e.data);
      setError(e.message);
      return false;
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
      {/* While a pop-up is open, its error shows inside it instead. */}
      {error && !showNew && !unlocking && <p className="notice notice-error">{error}</p>}
      {message && <p className="notice notice-success">{message}</p>}
      {busy && <p className="notice notice-info">Working… the server restarts with the change.</p>}

      <div className="section-head">
        <h3>Signing keys</h3>
        <button
          type="button"
          className="btn"
          disabled={!!busy}
          onClick={() => {
            setError("");
            setMessage("");
            setShowNew(true);
          }}
        >
          + New key
        </button>
      </div>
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
                No keys yet. Click + New key to create one and start signing.
              </td>
            </tr>
          )}
          {pageKeys.map((k) => (
            <Fragment key={k.name}>
            <tr>
              <td>{k.name}</td>
              <td>
                {k.type}
                {(k.kv !== "1" || k.uid) && (
                  <div className="muted small">
                    kv={k.kv}
                    {k.uid ? ` uid=${k.uid}` : ""}
                  </div>
                )}
              </td>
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
                {k.encrypted && (
                  <span
                    className={`badge ${k.name === keys.active && keys.locked ? "badge-revoked" : k.name === keys.active ? "badge-active" : "badge-muted"}`}
                  >
                    {k.name !== keys.active ? "password" : keys.locked ? "locked" : "unlocked"}
                  </span>
                )}
              </td>
              <td className="right nowrap">
                {k.encrypted && k.name === keys.active && keys.locked && (
                  <button
                    type="button"
                    className="btn btn-small has-tip"
                    data-tip="Allow signing"
                    aria-haspopup="dialog"
                    onClick={() => {
                      setUnlockPw("");
                      setError("");
                      setMessage("");
                      setUnlocking(k.name);
                    }}
                  >
                    Unlock
                  </button>
                )}
                {k.encrypted && k.name === keys.active && !keys.locked && (
                  <button
                    type="button"
                    className="btn btn-secondary btn-small has-tip"
                    disabled={!!busy}
                    data-tip="Disallow signing"
                    onClick={() => act("lock", () => lockKey(apiKey, { name: k.name }), `"${k.name}" locked. Signing is off until you unlock it.`)}
                  >
                    Lock
                  </button>
                )}{" "}
                {k.name !== keys.active && (
                  <button
                    type="button"
                    className="btn btn-secondary btn-small"
                    disabled={!!busy}
                    onClick={() =>
                      act(
                        "use",
                        () => useKey(apiKey, { name: k.name }),
                        k.encrypted ? `"${k.name}" is in use. Unlock it with its password to start signing.` : `Now signing with "${k.name}".`
                      ).then((ok) => {
                        if (ok && k.encrypted) {
                          setUnlockPw("");
                          setUnlocking(k.name); // open its password box straight away
                        }
                      })
                    }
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
            </Fragment>
          ))}
        </tbody>
      </table>
      {pageCount > 1 && (
        <div className="pager">
          <button
            type="button"
            className="btn btn-secondary btn-small"
            aria-label="Previous page"
            disabled={shownPage === 0}
            onClick={() => setPage(shownPage - 1)}
          >
            ‹ Prev
          </button>
          <span className="muted small">
            Page {shownPage + 1} of {pageCount} · keys {shownPage * PAGE_SIZE + 1}–{shownPage * PAGE_SIZE + pageKeys.length} of {sortedKeys.length}
          </span>
          <button
            type="button"
            className="btn btn-secondary btn-small"
            aria-label="Next page"
            disabled={shownPage >= pageCount - 1}
            onClick={() => setPage(shownPage + 1)}
          >
            Next ›
          </button>
        </div>
      )}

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

      {unlocking && (
        <div
          className="modal-backdrop"
          onMouseDown={(e) => e.target === e.currentTarget && busy !== "unlock" && setUnlocking("")}
        >
          <div className="modal modal-small" role="dialog" aria-modal="true" aria-labelledby="unlock-title">
            <div className="modal-head">
              <h2 id="unlock-title">Unlock "{unlocking}"</h2>
              <button type="button" className="modal-close" aria-label="Close" disabled={busy === "unlock"} onClick={() => setUnlocking("")}>
                ×
              </button>
            </div>
            <p className="muted small">Enter the key's password to allow signing.</p>
            {error && <p className="notice notice-error">{error}</p>}
            <form
              className="stack"
              onSubmit={(e) => {
                e.preventDefault();
                const name = unlocking;
                act("unlock", () => unlockKey(apiKey, { name, password: unlockPw }), `"${name}" unlocked. Signing is on.`).then((ok) => {
                  if (ok) setUnlocking("");
                  setUnlockPw("");
                });
              }}
            >
              <label htmlFor="unlock-pw">Key password</label>
              <input
                id="unlock-pw"
                type="password"
                autoFocus
                autoComplete="current-password"
                value={unlockPw}
                onChange={(e) => setUnlockPw(e.target.value)}
              />
              <div className="row">
                <button type="submit" className="btn" disabled={!unlockPw || !!busy}>
                  {busy === "unlock" ? "Unlocking…" : "Unlock"}
                </button>
                <button type="button" className="btn btn-secondary" disabled={busy === "unlock"} onClick={() => setUnlocking("")}>
                  Cancel
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {showNew && (
        <div
          className="modal-backdrop"
          onMouseDown={(e) => e.target === e.currentTarget && busy !== "create" && setShowNew(false)}
        >
          <div className="modal" role="dialog" aria-modal="true" aria-labelledby="new-key-title">
            <div className="modal-head">
              <h2 id="new-key-title">New signing key</h2>
              <button type="button" className="modal-close" aria-label="Close" disabled={busy === "create"} onClick={() => setShowNew(false)}>
                ×
              </button>
            </div>
            {error && <p className="notice notice-error">{error}</p>}
            {busy === "create" && <p className="notice notice-info">Creating the key… RSA keys can take a while.</p>}
            <form
              className="stack"
              onSubmit={(e) => {
                e.preventDefault();
                if (form.password && form.password !== form.confirm) {
                  setError("The key passwords do not match.");
                  return;
                }
                act("create", () => createKey(apiKey, { ...form, confirm: undefined }), `Created "${form.name}". The server now signs with it.`).then((ok) => {
                  if (!ok) return; // keep the dialog open with the error shown
                  setPage(0); // the new key is first in the table
                  setShowNew(false);
                  setForm((f) => ({ ...f, name: "", kv: "", uid: "", password: "", confirm: "" }));
                });
              }}
            >
              <label htmlFor="key-name">Name</label>
              <input id="key-name" type="text" autoFocus placeholder="e.g. photos-2026" value={form.name} onChange={set("name")} />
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
              <details>
                <summary>Advanced: key version, key ID and password</summary>
                <p className="muted small">
                  Optional. Use these to tell several keys on one domain apart, e.g. one key per AI model
                  (key ID <code>demogen-v1</code>). They are written into the key's DNS record and every
                  signature it makes.
                </p>
                <div className="stack">
                  <label htmlFor="key-kv">Key version (kv, default 1)</label>
                  <input id="key-kv" type="text" placeholder="1" value={form.kv} onChange={set("kv")} />
                  <label htmlFor="key-uid">Key ID (uid)</label>
                  <input id="key-uid" type="text" placeholder="e.g. demogen-v1" value={form.uid} onChange={set("uid")} />
                  <label htmlFor="key-pw">Key password (optional, at least 8 characters)</label>
                  <input id="key-pw" type="password" autoComplete="new-password" value={form.password} onChange={set("password")} />
                  {form.password && (
                    <>
                      <label htmlFor="key-pw2">Confirm key password</label>
                      <input id="key-pw2" type="password" autoComplete="new-password" value={form.confirm} onChange={set("confirm")} />
                    </>
                  )}
                  <p className="muted small">
                    With a password the private key is stored encrypted. After every restart of the server,
                    unlock it once with its password (here or on the Sign tab) before signing. A forgotten password can't be recovered.
                  </p>
                </div>
              </details>
              <div className="row">
                <button type="submit" className="btn" disabled={!!busy || !form.name}>
                  {busy === "create" ? "Creating…" : "Create key and restart server"}
                </button>
                <button type="button" className="btn btn-secondary" disabled={busy === "create"} onClick={() => setShowNew(false)}>
                  Cancel
                </button>
              </div>
              <p className="muted small">
                The new key is used straight away. Older keys stay trusted for verifying files they signed.
              </p>
            </form>
          </div>
        </div>
      )}

      <p className="muted small">
        The domain to sign as, digest, signature format, online mode and the other server options are in the menu (☰) at the top right, under <strong>Settings</strong>.
      </p>

      {keys.active && (
        <>
          <h3>Publish the key</h3>
          <p className="muted small">
            To let anyone verify your files, add this as a DNS TXT record for {keys.domain}. Until then
            this website checks your files against its own copy of the key.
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
