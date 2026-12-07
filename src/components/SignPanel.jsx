import FilePicker from "./FilePicker.jsx";
import { useEffect, useState } from "react";
import { signFile, verifyFile } from "../api.js";
import Report from "./Report.jsx";

export default function SignPanel({ status, apiKey }) {
  const [files, setFiles] = useState([]);
  const [fields, setFields] = useState({ info: "", copyright: "", id: "" });
  const [append, setAppend] = useState(false);
  const [results, setResults] = useState([]);
  const [busy, setBusy] = useState(false);

  // Release download URLs when results change or the panel closes.
  useEffect(() => () => results.forEach((r) => r.url && URL.revokeObjectURL(r.url)), [results]);

  if (!status.signing) {
    return (
      <div className="stack">
        <h2>Sign a file</h2>
        <p className="notice notice-info">
          Signing is turned off on this server. Start it with a key to enable it:
          <code className="block">sealserver -k seal-private.pem -d example.com</code>
        </p>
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
          const signed = await signFile(f, apiKey, { ...fields, append });
          const url = URL.createObjectURL(signed.blob);
          // Check the signed copy straight away, as the server's own page does.
          let report = null;
          try {
            report = await verifyFile(signed.blob, { name: signed.filename, mtime: Date.now() });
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

      <label htmlFor="sign-key">Signing key</label>
      {/* sealserver holds exactly one key, chosen when it starts. */}
      <select id="sign-key" disabled>
        <option>
          {status.domain} · {String(status.ka).toUpperCase()}-{status.key_bits} · {status.da}
        </option>
      </select>

      <label htmlFor="sign-info">Comment (optional)</label>
      <input id="sign-info" type="text" value={fields.info} onChange={set("info")} />

      <label htmlFor="sign-copyright">Copyright (optional)</label>
      <input id="sign-copyright" type="text" value={fields.copyright} onChange={set("copyright")} />

      <label htmlFor="sign-id">User ID (optional)</label>
      <input id="sign-id" type="text" value={fields.id} onChange={set("id")} />

      <label className="check">
        <input type="checkbox" checked={append} onChange={(e) => setAppend(e.target.checked)} />
        Leave room for more signatures (don't finalize the file)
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
