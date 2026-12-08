import { useEffect, useState } from "react";
import { getKeys, saveSettings } from "../api.js";

// The "Settings" button in the top bar opens this: sealserver's startup options
// (stored in seal-rs/keys/server-settings.json by the dev helper).

const SIG_FORMATS = [
  ["date:HEX", "date:HEX (default: signed time + hex)"],
  ["date3:HEX", "date3:HEX (time with milliseconds)"],
  ["date:base64", "date:base64 (shorter signature)"],
  ["HEX", "HEX (no signed time)"],
  ["base64", "base64 (no signed time)"],
];

function ServerSettings({ keys, act, apiKey, busy }) {
  const [domain, setDomain] = useState(keys.domain || "");
  const [online, setOnline] = useState(keys.online);
  const [digest, setDigest] = useState(keys.digest);
  const [sf, setSf] = useState(keys.sf);
  const [concurrent, setConcurrent] = useState(keys.concurrent);
  const [workers, setWorkers] = useState(keys.workers);
  const [maxUpload, setMaxUpload] = useState(keys.max_upload_mb);
  const [dnsOverride, setDnsOverride] = useState(keys.dns_override);
  const changed =
    domain.trim() !== (keys.domain || "") ||
    online !== keys.online ||
    digest !== keys.digest ||
    sf !== keys.sf ||
    concurrent !== keys.concurrent ||
    String(workers) !== String(keys.workers) ||
    String(maxUpload) !== String(keys.max_upload_mb) ||
    dnsOverride !== keys.dns_override;
  return (
    <form
      className="stack"
      onSubmit={(e) => {
        e.preventDefault();
        act(
          "settings",
          () =>
            saveSettings(apiKey, {
              domain: domain.trim(),
              online,
              digest,
              sf,
              concurrent,
              workers: concurrent ? String(workers).trim() : "",
              max_upload_mb: String(maxUpload).trim(),
              dns_override: dnsOverride,
            }),
          "Settings saved. The server restarted."
        );
      }}
    >
      <label htmlFor="set-domain">Domain to sign as</label>
      <input id="set-domain" type="text" placeholder="e.g. example.com" value={domain} onChange={(e) => setDomain(e.target.value)} />
      <p className="muted small">
        Applies to whichever key is in use. Publish that key's DNS record under this domain (see "Publish
        the key" on the Revoke / Keys tab), or verifiers can't find it.
      </p>
      <label className="check">
        <input type="checkbox" checked={online} onChange={(e) => setOnline(e.target.checked)} />
        Online mode: look up public keys in real DNS
      </label>
      <p className="muted small">
        Online, you can verify files signed by any domain. Your own keys are still accepted while they
        aren't published. Offline (default), only your own keys are checked and nothing is looked up.
      </p>
      <label htmlFor="set-digest">Digest algorithm (for new signatures)</label>
      <select id="set-digest" value={digest} onChange={(e) => setDigest(e.target.value)}>
        {["sha224", "sha256", "sha384", "sha512"].map((d) => (
          <option key={d} value={d}>
            {d}
            {d === "sha256" ? " (default)" : ""}
          </option>
        ))}
      </select>
      <label htmlFor="set-sf">Signature format (for new signatures)</label>
      <select id="set-sf" value={sf} onChange={(e) => setSf(e.target.value)}>
        {SIG_FORMATS.some(([v]) => v === sf) ? null : <option value={sf}>{sf}</option>}
        {SIG_FORMATS.map(([v, l]) => (
          <option key={v} value={v}>
            {l}
          </option>
        ))}
      </select>
      <label className="check">
        <input type="checkbox" checked={concurrent} onChange={(e) => setConcurrent(e.target.checked)} />
        Concurrent mode: sign and verify several files in parallel
      </label>
      {concurrent && (
        <>
          <label htmlFor="set-workers">Worker threads</label>
          <input
            id="set-workers"
            type="text"
            placeholder="blank = one per CPU core"
            value={workers}
            onChange={(e) => setWorkers(e.target.value)}
          />
        </>
      )}
      <label htmlFor="set-upload">Largest file accepted (MB)</label>
      <input id="set-upload" type="text" value={maxUpload} onChange={(e) => setMaxUpload(e.target.value)} />
      <label className="check">
        <input type="checkbox" checked={dnsOverride} onChange={(e) => setDnsOverride(e.target.checked)} />
        Allow checking against a pasted DNS record (Verify tab)
      </label>
      {!dnsOverride && online && (
        <p className="muted small">
          With this off, online mode can't fall back to your unpublished keys.
        </p>
      )}
      <button type="submit" className="btn" disabled={!changed || busy}>
        {busy ? "Saving…" : "Save and restart server"}
      </button>
    </form>
  );
}

export default function SettingsDialog({ apiKey, onClose, onServerChange }) {
  const [keys, setKeys] = useState(undefined);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  useEffect(() => {
    getKeys(apiKey)
      .then(setKeys)
      .catch((e) => setError(e.message));
  }, [apiKey]);

  useEffect(() => {
    const onKey = (e) => e.key === "Escape" && !busy && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [busy, onClose]);

  async function act(_label, fn, done) {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const data = await fn();
      if (data) setKeys(data);
      if (data?.error) setError(data.error);
      else setMessage(done);
      await onServerChange();
    } catch (e) {
      if (e.data?.digest) setKeys(e.data);
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && !busy && onClose()}>
      <div className="modal" role="dialog" aria-modal="true" aria-labelledby="settings-title">
        <div className="modal-head">
          <h2 id="settings-title">Server settings</h2>
          <button type="button" className="modal-close" aria-label="Close" onClick={onClose} disabled={busy}>
            ×
          </button>
        </div>
        {error && <p className="notice notice-error">{error}</p>}
        {message && <p className="notice notice-success">{message}</p>}
        {busy && <p className="notice notice-info">Saving… the server restarts with the new settings.</p>}
        {keys === undefined && !error && <p className="muted">Loading…</p>}
        {keys && (
          <>
            {keys.settings_problem && <p className="notice notice-error">{keys.settings_problem}</p>}
            <ServerSettings
              key={[keys.domain, keys.online, keys.digest, keys.sf, keys.concurrent, keys.workers, keys.max_upload_mb, keys.dns_override].join("|")}
              keys={keys}
              act={act}
              apiKey={apiKey}
              busy={busy}
            />
            {keys.settings_file && (
              <p className="muted small modal-foot">
                Saved in <code className="path">{keys.settings_file}</code>. You can also edit that file by hand; changes apply the next time the server restarts.
              </p>
            )}
          </>
        )}
      </div>
    </div>
  );
}
