import { useEffect, useState } from "react";
import { checkApiKey, getMe, getStatus, loginWithKey, setupFirstKey } from "../api.js";
import NewKeyBox from "./NewKeyBox.jsx";

// Sign in with an API key. Under `npm run dev` the keys are stored (hashed) in the
// SQLite database; the very first visit creates the first key. If sealserver is run
// by hand, the page falls back to the key passed to sealserver --apikey.
export default function Login({ onLogin }) {
  const [status, setStatus] = useState(null);
  const [me, setMe] = useState(undefined); // undefined = loading, null = sign-in not available
  const [loadError, setLoadError] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [ownKey, setOwnKey] = useState("");
  const [created, setCreated] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function load() {
    setLoadError("");
    // `npm run dev` starts sealserver at the same time, so give it a few seconds.
    for (let i = 0; ; i++) {
      try {
        const [st, m] = await Promise.all([getStatus(), getMe()]);
        if (m?.key) return onLogin({ status: st, keyLabel: m.key.label, managed: true });
        setStatus(st);
        setMe(m);
        return;
      } catch (e) {
        if (i >= 10) {
          setLoadError(e.message);
          return;
        }
        await new Promise((r) => setTimeout(r, 500));
      }
    }
  }

  useEffect(() => {
    load();
  }, []);

  const managed = me !== null && me !== undefined;
  const setup = managed && me.setup;
  const legacyNeedsKey = me === null && status?.signing && status?.auth_required;
  const askKey = (managed && !setup) || legacyNeedsKey;

  async function handleSubmit(e) {
    e.preventDefault();
    if (!status) return;
    if (setup && ownKey && ownKey.trim().length < 8) {
      setError("Your API key must be at least 8 characters, or leave it blank.");
      return;
    }
    if (created) return onLogin({ status, keyLabel: created.label, managed: true });
    setError("");
    setBusy(true);
    try {
      if (setup) {
        const r = await setupFirstKey("", ownKey);
        if (r.key) setCreated(r); // a random key: show it once
        else onLogin({ status, keyLabel: r.label, managed: true });
      } else if (managed) {
        const r = await loginWithKey(apiKey);
        onLogin({ status, keyLabel: r.label, managed: true });
      } else {
        if (legacyNeedsKey && !(await checkApiKey(apiKey))) {
          setError("That API key was not accepted.");
          return;
        }
        onLogin({ status, apiKey: legacyNeedsKey ? apiKey : "" });
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-page">
      <form className="login-card" onSubmit={handleSubmit}>
        <div className="login-brand">SEAL-rs</div>
        <h1>{setup ? "Set up" : "Sign in"}</h1>

        {!status && !loadError && <p className="muted center">Connecting to the server…</p>}

        {loadError && (
          <>
            <p className="error spaced">{loadError}</p>
            <button type="button" className="btn btn-secondary" onClick={load}>
              Try again
            </button>
          </>
        )}

        {status && setup && !created && (
          <>
            <p className="muted center spaced">
              No API keys yet. Choose the key you'll sign in with, or leave it blank to get a random one.
            </p>
            <label htmlFor="own-key">Your API key</label>
            <input
              id="own-key"
              type="password"
              autoComplete="new-password"
              placeholder="At least 8 characters, or blank for a random one"
              value={ownKey}
              onChange={(e) => setOwnKey(e.target.value)}
            />
          </>
        )}

        {created && (
          <NewKeyBox apiKey={created.key}>
            <p className="muted small">Use it to sign in next time. You can make more keys on the API keys tab.</p>
          </NewKeyBox>
        )}

        {status && askKey && (
          <>
            <label htmlFor="apikey">API key</label>
            <input
              id="apikey"
              type="password"
              autoComplete="current-password"
              placeholder={managed ? "Your API key" : "The key passed to sealserver --apikey"}
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
            />
          </>
        )}

        {error && <p className="error spaced">{error}</p>}

        {status && (
          <button type="submit" className="btn" disabled={busy || (askKey && !apiKey)}>
            {busy
              ? "Please wait…"
              : created
                ? "I've saved it, continue"
                : setup
                  ? "Create API key"
                  : askKey
                    ? "Sign in"
                    : "Continue"}
          </button>
        )}
      </form>
    </div>
  );
}
