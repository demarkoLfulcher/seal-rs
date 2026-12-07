# SEAL-rs Frontend (React + Vite)

Web UI for the Rust `sealserver` in `../seal-rs`. Sign files, verify them, and
manage key revocation.

## Run it

Requires Node.js 22.13+ (for its built-in SQLite; check with `node -v`) and Rust 1.75+.

```bash
# 1. Build the backend once (from ../seal-rs)
cargo build --release

# 2. Start everything (from this folder)
npm install      # first time only
npm run dev
```

Then open http://localhost:5173 (use `localhost` or `127.0.0.1`). The first visit creates
your first **API key**: type your own (8+ characters) or leave it blank for a random one,
which is shown once, so copy it. After that, sign in with an API key. Create
and delete keys on the **API keys** tab.

`npm run dev` also starts `sealserver` on 127.0.0.1:8080 for you, so you need one window
only. Create keys, switch between them, change the signing domain and revoke keys on the
**Revoke / Keys** tab. Each change restarts the server automatically.

- Signing keys, settings and API keys are stored in the SQLite database
  `../seal-rs/keys/seal.db` (tables `keys`, `settings`, `api_keys`; schema in `seal-db.js`). Private keys are stored
  unencrypted in it, so keep that file private and back it up. When the server starts, the
  active private key is written to `keys/run/` and deleted as soon as sealserver has loaded it.
- On first start, older files are imported into the database and moved to `keys/imported/`:
  `server.json`, `<name>-private.pem` / `<name>-public.dns`, and a key made with
  `sealtool` as `seal-rs/seal-private.pem` (named "default").
- The server runs offline: it checks signatures against every key
  in the database, not real DNS. Revoking a key on the website updates that local copy.
- API keys are stored as SHA-256 hashes, never in plain text, so a lost key can't be shown
  again: delete it and create a new one. The last key can't be deleted. To start over, empty
  the `api_keys` table (for example with DB Browser for SQLite) and reload the page.
- Scripts can sign through the website with an `X-Api-Key: seal_…` header, for example
  `curl -H "X-Api-Key: seal_…" --data-binary @photo.jpg "http://localhost:5173/api/sign?name=photo.jpg" -o photo-seal.jpg`.
- Browser sign-ins last 12 hours, and everyone is signed out when `npm run dev` restarts.
- sealserver itself is started with a random internal API key that only the dev helper
  knows; the helper adds it to requests that carry a valid key from the database.
- To run sealserver yourself instead (Command Prompt): `set SEAL_MANAGE=0 && npm run dev`.
  The Keys tab then shows instructions instead of buttons.

## How the UI maps onto the backend

| UI | Backend |
|---|---|
| Sign in | API keys from the SQLite database, checked by the dev helper (`/auth/*`, session cookie). If you run sealserver yourself, the page falls back to its `--apikey` (checked with `POST /api/remote-sign`, no digest, so nothing is signed), or "Continue" when it has none. |
| API keys | List, create and delete API keys (`/admin/apikeys`). |
| Sign | `POST /api/sign` with the raw file as the body, options in the query string, key in `X-Api-Key`. The signed copy is offered for download and verified right away. |
| Verify | `POST /api/verify`. Optional pasted DNS TXT record goes in `X-Seal-Dns`. |
| Revoke / Keys | Under `npm run dev`: `/admin/*` routes in `seal-dev-server.js` run `sealtool -g` and restart `sealserver` with the chosen key and domain. Without it: shows the server's key and builds the revoked DNS TXT record (`r=<date>` or `r=revoke`). |

## Backend quirks worked around (no backend changes)

- sealserver rejects browser requests whose `Origin` does not match `Host`, and on
  loopback only accepts `localhost` / `127.0.0.1` / `[::1]` hosts. The Vite proxy keeps
  the browser's Host (`changeOrigin: false`) so both match. Opening the dev server via a
  LAN IP (`--host`) will get 403s unless sealserver runs with `--allow-remote-hosts`.
- The default port is 8080, not 8000, and the backend is Rust, not Python
  (`seal-rs/src/main.py` is an empty file and is not used).

## Structure

```
vite.config.js            # dev/preview server; proxies /api to sealserver
seal-dev-server.js        # dev only: starts sealserver, accounts, key create/switch/revoke
seal-db.js                # SQLite storage for signing keys, settings and API keys
src/
  api.js                  # all calls to sealserver
  App.jsx                 # Login, then Dashboard
  components/
    Login.jsx             # server check + API key
    Dashboard.jsx         # top bar and tabs
    SignPanel.jsx         # sign + download + check
    VerifyPanel.jsx       # verify, optional DNS record override
    Report.jsx            # verification report
    ApiKeysPanel.jsx      # list, create and delete API keys
    NewKeyBox.jsx         # shows a new API key once, with Copy
    FilePicker.jsx        # file chooser (only the Browse button opens it)
    RevokePanel.jsx       # key list, create / use / revoke, domain
```

For production, `npm run build` and serve `dist/` from the same origin as sealserver
(a reverse proxy that forwards `/api` and keeps the Host header).
