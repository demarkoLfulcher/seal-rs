import FilePicker from "./FilePicker.jsx";
import { useEffect, useState } from "react";
import { getKeys, signFile, unlockKey, verifyWithFallback } from "../api.js";
import Report from "./Report.jsx";

export default function SignPanel({ status, apiKey, keyName, onServerChange }) {
  const [files, setFiles] = useState([]);
  const [fields, setFields] = useState({ info: "", comment: "", copyright: "", id: "" });
  const [append, setAppend] = useState(false);
  const [inline, setInline] = useState(false);
  const [results, setResults] = useState([]);
  const [busy, setBusy] = useState(false);

  // Release download URLs when results change or the panel closes.
  useEffect(() => () => results.forEach((r) => r.url && URL.revokeObjectURL(r.url)), [results]);

  // When signing is off, ask the dev helper why: a key that needs its password
  // can be given it right here instead of on the Keys tab.
  const [keyInfo, setKeyInfo] = useState(null);
  const [password, setPassword] = useState("");
  const [pwBusy, setPwBusy] = useState(false);
  const [pwError, setPwError] = useState("");
  useEffect(() => {
    if (status.signing) return;
    getKeys(apiKey)
      .then(setKeyInfo)
      .catch(() => setKeyInfo(null)); // sealserver run by hand: no key management
  }, [status.signing, apiKey]);

  if (!status.signing) {
    const needsPassword = keyInfo?.active && keyInfo.locked;
    return (
      <div className="stack">
        <h2>Sign a file</h2>
        {needsPassword ? (
          <form
            className="revoke-box stack"
            onSubmit={async (e) => {
              e.preventDefault();
              setPwBusy(true);
              setPwError("");
              try {
                await unlockKey(apiKey, { name: keyInfo.active, password });
                setPassword("");
                await onServerChange?.();
              } catch (err) {
                setPwError(err.message);
              } finally {
                setPwBusy(false);
              }
            }}
          >
            <strong>The signing key "{keyInfo.active}" is locked</strong>
            <p className="muted small">
              Unlock it with its password to allow signing. Keys with a password start locked after each
              restart of the server.
            </p>
            {pwError && <p className="notice notice-error">{pwError}</p>}
            <div className="row">
              <input
                type="password"
                autoComplete="current-password"
                placeholder="Key password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
              <button type="submit" className="btn has-tip" data-tip="Allow signing" disabled={!password || pwBusy}>
                {pwBusy ? "Unlocking…" : "Unlock"}
              </button>
            </div>
          </form>
        ) : (
          <p className="notice notice-info">
            Signing is turned off because no signing key is in use. Create one with <strong>+ New key</strong>, or
            click <strong>Use</strong> on a key, on the Revoke / Keys tab.
          </p>
        )}
      </div>
    );
  }

  const set = (k) => (e) => setFields({ ...fields, [k]: e.target.value });

  async function handleSubmit(e) {
    e.preventDefault();
    if (!files.length) return;
    setBusy(true);
    const out = await Promise.all(
      files.map(async (f) => {
        try {
          const signed = await signFile(f, apiKey, { ...fields, append, inline });
          const url = URL.createObjectURL(signed.blob);
          // Check the signed copy straight away, as the server's own page does.
          let report = null;
          try {
            report = await verifyWithFallback(signed.blob, { name: signed.filename, mtime: Date.now() }, status);
          } catch {
            /* the download still works */
          }
          return { name: f.name, filename: signed.filename, url, report };
        } catch (err) {
          return { name: f.name, error: err.message };
        }
      })
    );
    setResults(out);
    setBusy(false);
  }

  return (
    <form onSubmit={handleSubmit} className="stack">
      <h2>Sign a file</h2>
      <p className="muted">Attach a SEAL signature so others can verify who published it.</p>

      <label>File</label>
      <FilePicker
        id="sign-file"
        files={files}
        onChange={(f) => {
          setFiles(f);
          setResults([]);
        }}
      />

      <label id="sign-key-label">Signing key</label>
      {/* sealserver holds exactly one key, chosen when it starts: shown, not picked. */}
      <div id="sign-key" className="readonly-field" aria-labelledby="sign-key-label">
        {keyName ? `${keyName} | ` : ""}
        {status.domain} | {String(status.ka).toUpperCase()}-{status.key_bits} | {status.da}
      </div>

      <label htmlFor="sign-info">Info / label (optional)</label>
      <input
        id="sign-info"
        type="text"
        placeholder="e.g. AI-generated; model=DemoGen v1"
        value={fields.info}
        onChange={set("info")}
      />

      <label htmlFor="sign-comment">Comment (optional)</label>
      <input id="sign-comment" type="text" value={fields.comment} onChange={set("comment")} />

      <label htmlFor="sign-copyright">Copyright (optional)</label>
      <input id="sign-copyright" type="text" value={fields.copyright} onChange={set("copyright")} />

      <label htmlFor="sign-id">User ID (optional)</label>
      <input id="sign-id" type="text" value={fields.id} onChange={set("id")} />

      <label className="check">
        <input type="checkbox" checked={append} onChange={(e) => setAppend(e.target.checked)} />
        Leave room for more signatures (don't finalize the file)
      </label>
      <label className="check">
        <input type="checkbox" checked={inline} onChange={(e) => setInline(e.target.checked)} />
        Include the public key in the signature (inline)
      </label>

      <button type="submit" className="btn" disabled={busy || !files.length}>
        {busy ? "Signing…" : "Sign file"}
      </button>

      {results.map((r, i) =>
        r.error ? (
          <div key={i} className="verdict verdict-invalid">
            <div className="verdict-label">Not signed</div>
            <div className="verdict-message">
              {r.name}: {r.error}
            </div>
          </div>
        ) : (
          <div key={i}>
            <p className="notice notice-success">
              Signed.{" "}
              <a href={r.url} download={r.filename}>
                Download {r.filename}
              </a>
            </p>
            {r.report && <Report report={r.report} title={r.filename} />}
          </div>
        )
      )}
    </form>
  );
}
