/************************************************
SEAL: implemented in Rust
See LICENSE

The SEAL web service (new; SEAL-C has no server).

  GET  /                 local verification web page
  GET  /api/status       JSON: what this server can do
  POST /api/verify       body = file; JSON verification report
  POST /api/sign         body = file; returns the signed file
  POST /sign             SEAL remote-signing protocol (form encoded),
                         compatible with `sealtool -S -u http://host/sign`

Concurrency: requests are handled by a pool of worker threads.  With
one worker (the default) requests are strictly serialized; with
`workers > 1` signing and verifying run in parallel.  Nothing is
global: the signing key is an immutable `Arc<SigningKey>` and the DNS
resolver has its own synchronized cache, so parallel requests are
safe (review finding 5.3).

Hardening (this is a signing oracle, so be careful):
  * Binds to 127.0.0.1 by default.
  * Optional API keys (constant-time comparison).
  * Browser requests from other origins are rejected (blocks CSRF),
    and when bound to loopback the Host header must be a loopback name
    (blocks DNS rebinding).
  * Upload size limit; strict response headers (CSP, nosniff).
************************************************/

use std::io::Read;
use std::net::SocketAddr;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, UNIX_EPOCH};

use serde_json::json;
use tiny_http::{Header, Method, Request, Response, Server};

use crate::formats::{sign_bytes, verify_bytes};
use crate::seal_dns::DnsResolver;
use crate::seal_parse::{hex_decode, hex_encode, SigFormat};
use crate::sign::{Result, SealError, SigningKey};
use crate::sign_digest::{double_digest, DigestAlg};
use crate::sign_local::LocalSigner;
use crate::sign_sign::{SignParams, Signer};
use crate::sign_verify::VerifyOptions;

const INDEX_HTML: &str = include_str!("web/index.html");
const APP_JS: &str = include_str!("web/app.js");
const STYLE_CSS: &str = include_str!("web/style.css");

/// Server configuration.
pub struct ServerConfig {
    /// Address to bind, e.g. "127.0.0.1:8080" (port 0 = any free port).
    pub bind: String,
    /// Signing key; None disables signing.
    pub key: Option<Arc<SigningKey>>,
    /// Defaults for new records (domain, kv, da, sf, inline...).
    pub sign_defaults: SignParams,
    pub resolver: Arc<DnsResolver>,
    /// Worker threads; 1 = requests are processed one at a time.
    pub workers: usize,
    /// Accepted API keys; empty = no authentication.
    pub api_keys: Vec<String>,
    /// Maximum request body in bytes.
    pub max_upload: usize,
    /// Allow a per-request DNS TXT override for verification (offline use).
    pub allow_dns_override: bool,
    /// Allow non-loopback Host headers (only set when deliberately exposing the server).
    pub allow_remote_hosts: bool,
}

impl ServerConfig {
    pub fn new(resolver: Arc<DnsResolver>) -> Self {
        ServerConfig {
            bind: "127.0.0.1:8080".into(),
            key: None,
            sign_defaults: SignParams::new("localhost.localdomain"),
            resolver,
            workers: 1,
            api_keys: Vec::new(),
            max_upload: 64 * 1024 * 1024,
            allow_dns_override: true,
            allow_remote_hosts: false,
        }
    }
}

/// A running server.
pub struct ServerHandle {
    pub addr: SocketAddr,
    server: Arc<Server>,
    threads: Vec<JoinHandle<()>>,
}

impl ServerHandle {
    /// Stop accepting requests and wait for the workers to finish.
    pub fn stop(self) {
        for _ in &self.threads {
            self.server.unblock();
        }
        for t in self.threads {
            let _ = t.join();
        }
    }

    /// Block until the server stops.
    pub fn wait(self) {
        for t in self.threads {
            let _ = t.join();
        }
    }
}

struct State {
    cfg: ServerConfig,
    signer: Option<LocalSigner>,
    loopback: bool,
}

/// Start the server in background threads.
pub fn start(cfg: ServerConfig) -> Result<ServerHandle> {
    if cfg.workers == 0 {
        return Err("workers must be at least 1".into());
    }
    if let Some(k) = &cfg.key {
        crate::sign_sign::check_params(&cfg.sign_defaults)?;
        if k.is_weak() {
            return Err("refusing to serve a weak signing key".into());
        }
    }
    let server =
        Server::http(&cfg.bind).map_err(|e| SealError(format!("cannot bind {}: {e}", cfg.bind)))?;
    let addr = server
        .server_addr()
        .to_ip()
        .ok_or("server is not bound to an IP address")?;
    let server = Arc::new(server);
    let signer = cfg.key.clone().map(LocalSigner::new);
    let state = Arc::new(State {
        loopback: addr.ip().is_loopback(),
        signer,
        cfg,
    });
    let mut threads = Vec::new();
    for i in 0..state.cfg.workers {
        let server = server.clone();
        let state = state.clone();
        let t = std::thread::Builder::new()
            .name(format!("seal-worker-{i}"))
            .spawn(move || {
                while let Ok(req) = server.recv() {
                    handle(&state, req);
                }
            })
            .map_err(|e| SealError(e.to_string()))?;
        threads.push(t);
    }
    Ok(ServerHandle {
        addr,
        server,
        threads,
    })
}

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).expect("static header")
}

fn security_headers<R: Read>(mut resp: Response<R>) -> Response<R> {
    for (n, v) in [
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("X-Frame-Options", "DENY"),
        ("Cache-Control", "no-store"),
        (
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
    ] {
        resp.add_header(header(n, v));
    }
    resp
}

fn json_response(status: u16, body: serde_json::Value) -> Response<std::io::Cursor<Vec<u8>>> {
    security_headers(
        Response::from_data(body.to_string().into_bytes())
            .with_status_code(status)
            .with_header(header("Content-Type", "application/json; charset=utf-8")),
    )
}

fn error(status: u16, msg: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    json_response(status, json!({ "error": msg }))
}

fn get_header<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    req.headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

/// Percent-decoding for query strings and form bodies.
fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16)
                {
                    Ok(v) => {
                        out.push(v);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_pairs(s: &str) -> Vec<(String, String)> {
    s.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (url_decode(k), url_decode(v)),
            None => (url_decode(p), String::new()),
        })
        .collect()
}

fn lookup<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// Constant-time byte comparison.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn authorized(state: &State, req: &Request, form_key: Option<&str>) -> bool {
    if state.cfg.api_keys.is_empty() {
        return true;
    }
    let presented = form_key
        .map(str::to_string)
        .or_else(|| get_header(req, "X-Api-Key").map(str::to_string))
        .or_else(|| {
            get_header(req, "Authorization")
                .and_then(|a| a.strip_prefix("Bearer "))
                .map(str::to_string)
        });
    let Some(p) = presented else { return false };
    // Check every key (no early exit on the first match).
    state
        .cfg
        .api_keys
        .iter()
        .fold(false, |ok, k| ct_eq(k.as_bytes(), p.as_bytes()) | ok)
}

/// Reject cross-origin browser requests and DNS-rebinding Host names.
fn origin_ok(state: &State, req: &Request) -> bool {
    let host = get_header(req, "Host").unwrap_or("");
    if state.loopback && !state.cfg.allow_remote_hosts {
        let name = host.rsplit_once(':').map_or(host, |(h, _)| h);
        if !matches!(name, "localhost" | "127.0.0.1" | "[::1]") {
            return false;
        }
    }
    match get_header(req, "Origin") {
        None => true, // not a browser request
        Some(o) => o == format!("http://{host}") || o == format!("https://{host}"),
    }
}

fn read_body(
    state: &State,
    req: &mut Request,
) -> std::result::Result<Vec<u8>, Response<std::io::Cursor<Vec<u8>>>> {
    let max = state.cfg.max_upload;
    if req.body_length().is_some_and(|n| n > max) {
        return Err(error(413, "upload too large"));
    }
    let mut body = Vec::new();
    if req
        .as_reader()
        .take(max as u64 + 1)
        .read_to_end(&mut body)
        .is_err()
    {
        return Err(error(400, "could not read request body"));
    }
    if body.len() > max {
        return Err(error(413, "upload too large"));
    }
    Ok(body)
}

fn handle(state: &State, mut req: Request) {
    let url = req.url().to_string();
    let (path, query) = url.split_once('?').unwrap_or((url.as_str(), ""));
    let query = parse_pairs(query);
    let method = req.method().clone();

    if !origin_ok(state, &req) {
        let _ = req.respond(error(
            403,
            "cross-origin or non-local requests are not allowed",
        ));
        return;
    }

    let resp = match (method, path) {
        (Method::Get, "/") | (Method::Get, "/index.html") => security_headers(
            Response::from_data(INDEX_HTML.as_bytes().to_vec())
                .with_header(header("Content-Type", "text/html; charset=utf-8")),
        ),
        (Method::Get, "/app.js") => security_headers(
            Response::from_data(APP_JS.as_bytes().to_vec())
                .with_header(header("Content-Type", "text/javascript; charset=utf-8")),
        ),
        (Method::Get, "/style.css") => security_headers(
            Response::from_data(STYLE_CSS.as_bytes().to_vec())
                .with_header(header("Content-Type", "text/css; charset=utf-8")),
        ),
        (Method::Get, "/api/status") => status(state),
        (Method::Post, "/api/verify") => match read_body(state, &mut req) {
            Ok(body) => api_verify(state, &req, &query, &body),
            Err(r) => r,
        },
        (Method::Post, "/api/sign") => match read_body(state, &mut req) {
            Ok(body) => api_sign(state, &req, &query, body),
            Err(r) => r,
        },
        (Method::Post, "/sign") | (Method::Post, "/api/remote-sign") => {
            match read_body(state, &mut req) {
                Ok(body) => api_remote_sign(state, &req, &body),
                Err(r) => r,
            }
        }
        (Method::Get, _) => error(404, "not found"),
        _ => error(405, "method not allowed"),
    };
    let _ = req.respond(resp);
}

fn status(state: &State) -> Response<std::io::Cursor<Vec<u8>>> {
    let key = state.signer.as_ref().map(|s| s.key());
    json_response(
        200,
        json!({
            "version": crate::SEAL_VERSION,
            "signing": key.is_some(),
            "domain": key.map(|_| state.cfg.sign_defaults.domain.clone()),
            "ka": key.map(|k| k.ka()),
            "key_bits": key.map(|k| k.bits()),
            "sf": state.cfg.sign_defaults.sf.as_string(),
            "da": state.cfg.sign_defaults.da.name(),
            "workers": state.cfg.workers,
            "concurrent": state.cfg.workers > 1,
            "auth_required": !state.cfg.api_keys.is_empty(),
            "dns_override": state.cfg.allow_dns_override,
            "offline": state.cfg.resolver.is_offline(),
            "max_upload": state.cfg.max_upload,
        }),
    )
}

fn api_verify(
    state: &State,
    req: &Request,
    query: &[(String, String)],
    body: &[u8],
) -> Response<std::io::Cursor<Vec<u8>>> {
    let name = lookup(query, "name").unwrap_or("upload").to_string();
    let mtime = lookup(query, "mtime")
        .and_then(|m| m.parse::<u64>().ok())
        .map(|ms| UNIX_EPOCH + Duration::from_millis(ms));
    // Optional DNS TXT override (e.g. verifying offline with a known key).
    let override_resolver;
    let resolver = match get_header(req, "X-Seal-Dns").filter(|s| !s.trim().is_empty()) {
        Some(txt) if state.cfg.allow_dns_override => match DnsResolver::from_txt(txt) {
            Ok(r) => {
                override_resolver = r;
                &override_resolver
            }
            Err(e) => return error(400, &format!("invalid DNS record: {e}")),
        },
        Some(_) => return error(403, "DNS overrides are disabled on this server"),
        None => state.cfg.resolver.as_ref(),
    };
    let opts = VerifyOptions { resolver };
    let report = verify_bytes(&opts, &name, body, mtime);
    json_response(200, serde_json::to_value(&report).unwrap_or_default())
}

fn api_sign(
    state: &State,
    req: &Request,
    query: &[(String, String)],
    body: Vec<u8>,
) -> Response<std::io::Cursor<Vec<u8>>> {
    let Some(signer) = &state.signer else {
        return error(403, "signing is not enabled on this server");
    };
    if !authorized(state, req, None) {
        return error(401, "missing or invalid API key");
    }
    let name = lookup(query, "name").unwrap_or("upload").to_string();
    let mut params = state.cfg.sign_defaults.clone();
    for (k, slot) in [
        ("info", &mut params.info),
        ("copyright", &mut params.copyright),
        ("comment", &mut params.comment),
        ("id", &mut params.id),
    ] {
        if let Some(v) = lookup(query, k).filter(|v| !v.is_empty()) {
            *slot = Some(v.to_string());
        }
    }
    params.append = matches!(lookup(query, "append"), Some("1" | "true" | "on"));
    if let Some(v) = lookup(query, "inline") {
        params.inline = matches!(v, "1" | "true" | "on");
    }
    if let Err(e) = crate::sign_sign::check_params(&params) {
        return error(400, &e.0);
    }
    let opts = VerifyOptions {
        resolver: &state.cfg.resolver,
    };
    match sign_bytes(&opts, &name, &body, &params, signer) {
        Ok(o) => {
            let out_name = crate::files::make_filename("%b-seal%e", &name);
            let safe: String = out_name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || "._-".contains(c) {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            security_headers(
                Response::from_data(o.output)
                    .with_header(header("Content-Type", "application/octet-stream"))
                    .with_header(header(
                        "Content-Disposition",
                        &format!("attachment; filename=\"{safe}\""),
                    ))
                    .with_header(header("X-Seal-Record", &o.record_number.to_string())),
            )
        }
        Err(e) => error(422, &e.0),
    }
}

/// The SEAL remote-signing protocol (see sign-remote.rs).
fn api_remote_sign(
    state: &State,
    req: &Request,
    body: &[u8],
) -> Response<std::io::Cursor<Vec<u8>>> {
    let Some(signer) = &state.signer else {
        return error(403, "signing is not enabled on this server");
    };
    let form = parse_pairs(&String::from_utf8_lossy(body));
    if !authorized(state, req, lookup(&form, "apikey")) {
        return error(401, "missing or invalid API key");
    }
    if lookup(&form, "seal").is_some_and(|v| v != "1") {
        return error(400, "unsupported SEAL version");
    }
    let key = signer.key();
    if let Some(ka) = lookup(&form, "ka") {
        if !ka.eq_ignore_ascii_case(key.ka()) {
            return error(400, &format!("this signer uses ka={}", key.ka()));
        }
    }
    let defaults = &state.cfg.sign_defaults;
    if let Some(kv) = lookup(&form, "kv") {
        if kv != defaults.kv {
            return error(400, &format!("this signer uses kv={}", defaults.kv));
        }
    }
    let da = match lookup(&form, "da")
        .map(DigestAlg::parse)
        .unwrap_or(Ok(DigestAlg::Sha256))
    {
        Ok(d) => d,
        Err(e) => return error(400, &e),
    };
    let sf = match lookup(&form, "sf")
        .map(SigFormat::parse)
        .unwrap_or(Ok(SigFormat::default()))
    {
        Ok(s) if s.encoding != crate::seal_parse::SigEncoding::Bin => s,
        Ok(_) => return error(400, "sf=bin is not supported"),
        Err(e) => return error(400, &e),
    };
    let mut params = defaults.clone();
    params.da = da;
    params.sf = sf;
    params.id = lookup(&form, "id")
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    if let Some(id) = &params.id {
        if id.chars().any(char::is_control) {
            return error(400, "invalid id");
        }
    }
    let size = match signer.signature_size(&params) {
        Ok(s) => s,
        Err(e) => return error(500, &e.0),
    };
    let Some(digest_hex) = lookup(&form, "digest") else {
        return json_response(200, json!({ "sigsize": size }));
    };
    let digest = match hex_decode(digest_hex.as_bytes()) {
        Ok(d) if d.len() == da.output_len() => d,
        _ => return error(400, "digest must be hex and match the digest algorithm"),
    };
    let now = std::time::SystemTime::now();
    let sig = match signer.sign_at(&digest, &params, now) {
        Ok(s) => s,
        Err(e) => return error(500, &e.0),
    };
    let mut sig = String::from_utf8_lossy(&sig).into_owned();
    while sig.len() < size {
        sig.push(' '); // exact size, as SEAL-C clients require
    }
    let mut reply = json!({ "sigsize": size, "signature": sig });
    if lookup(&form, "verbose").is_some() {
        let date = sig
            .split_once(':')
            .map(|(d, _)| d.to_string())
            .filter(|_| params.sf.date.is_some());
        if let Some(dd) = double_digest(da, date.as_deref(), params.id.as_deref(), &digest) {
            reply["double-digest"] = json!(hex_encode(&dd, false));
        }
    }
    json_response(200, reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_decoding() {
        assert_eq!(url_decode("a+b%20c%3D"), "a b c=");
        assert_eq!(url_decode("bad%zz%"), "bad%zz%");
        let p = parse_pairs("seal=1&id=a%26b&digest=00");
        assert_eq!(lookup(&p, "id"), Some("a&b"));
    }

    #[test]
    fn constant_time_eq() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}
