import { useEffect, useState } from "react";
import { createApiKey, deleteApiKey, listApiKeys } from "../api.js";
import NewKeyBox from "./NewKeyBox.jsx";

export default function ApiKeysPanel() {
  const [data, setData] = useState(null);
  const [ownKey, setOwnKey] = useState("");
  const [notice, setNotice] = useState("");
  const [created, setCreated] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    listApiKeys().then(setData).catch((e) => setError(e.message));
  }, []);

  async function act(fn) {
    setError("");
    try {
      const d = await fn();
      setData(d);
      return d;
    } catch (e) {
      if (e.data?.current) setData(e.data);
      setError(e.message);
      return null;
    }
  }

  const fmt = (iso) => (iso ? new Date(iso).toLocaleString() : "never");
  const prefixOf = (id) => data?.keys.find((k) => k.id === id)?.prefix;

  return (
    <div className="stack">
      <h2>API keys</h2>
      <p className="muted">
        API keys sign in to this website. Scripts can also send one as an <code>X-Api-Key</code> header
        to <code>/api/sign</code>. Type your own key or get a random one. Keys are stored hashed in the
        SQLite database, so a lost key can't be recovered: delete it and make a new one.
      </p>

      {error && <p className="notice notice-error">{error}</p>}

      {data && (
        <table className="key-table">
          <thead>
            <tr>
              <th>Key</th>
              <th>Created</th>
              <th>Last used</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {data.keys.map((k) => (
              <tr key={k.id}>
                <td className="mono small">
                  {k.prefix}…
                  {k.current && <span className="badge badge-active">you</span>}
                </td>
                <td className="small">
                  {fmt(k.created)}
                  {k.created_by && prefixOf(k.created_by) && <div className="muted">by {prefixOf(k.created_by)}…</div>}
                </td>
                <td className="small">{fmt(k.last_used)}</td>
                <td className="right">
                  <button
                    type="button"
                    className="btn btn-danger btn-small"
                    onClick={async () => {
                      if (k.current && !window.confirm("This is the key you signed in with. Delete it and sign out?")) return;
                      const d = await act(() => deleteApiKey(k.id));
                      if (d && k.current) window.location.reload();
                    }}
                  >
                    Delete
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <h3>Create an API key</h3>
      <form
        className="inline-form"
        onSubmit={async (e) => {
          e.preventDefault();
          setCreated(null);
          setNotice("");
          const d = await act(() => createApiKey("", ownKey));
          if (d) {
            if (d.created) setCreated(d.created);
            else setNotice("Key added. Sign in with the key you typed.");
            setOwnKey("");
          }
        }}
      >
        <input
          type="password"
          autoComplete="new-password"
          placeholder="Your own key (blank = random)"
          value={ownKey}
          onChange={(e) => setOwnKey(e.target.value)}
        />
        <button type="submit" className="btn">
          Create key
        </button>
      </form>
      {created && <NewKeyBox apiKey={created} />}
      {notice && <p className="notice notice-success">{notice}</p>}
    </div>
  );
}
