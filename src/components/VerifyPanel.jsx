import FilePicker from "./FilePicker.jsx";
import { useState } from "react";
import { verifyWithFallback } from "../api.js";
import Report from "./Report.jsx";

export default function VerifyPanel({ status }) {
  const [files, setFiles] = useState([]);
  const [dnsTxt, setDnsTxt] = useState("");
  const [results, setResults] = useState([]);
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    if (!files.length) return;
    setBusy(true);
    const out = await Promise.all(
      files.map(async (f) => {
        try {
          return { name: f.name, report: await verifyWithFallback(f, { dnsTxt }, status) };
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
      <h2>Verify a file</h2>
      <p className="muted">
        Check who signed a file and whether it has been changed. Text, JPEG and ZIP files are
        supported.
      </p>

      <label>File</label>
      <FilePicker
        id="verify-file"
        files={files}
        onChange={(f) => {
          setFiles(f);
          setResults([]);
        }}
      />

      {status.dns_override && (
        <details>
          <summary>Verify against a specific public key (optional)</summary>
          <p className="muted small">
            Paste a SEAL DNS TXT record, for example the contents of seal-public.dns, to check the
            file without a DNS lookup.
          </p>
          <textarea
            rows={3}
            placeholder="seal=1 ka=ec kv=1 p=MFkw..."
            value={dnsTxt}
            onChange={(e) => setDnsTxt(e.target.value)}
          />
        </details>
      )}

      <button type="submit" className="btn" disabled={busy || !files.length}>
        {busy ? "Verifying…" : "Verify"}
      </button>

      {results.map((r, i) =>
        r.error ? (
          <div key={i} className="verdict verdict-invalid">
            <div className="verdict-label">Error</div>
            <div className="verdict-message">
              {r.name}: {r.error}
            </div>
          </div>
        ) : (
          <Report key={i} report={r.report} title={r.name} />
        )
      )}
    </form>
  );
}
