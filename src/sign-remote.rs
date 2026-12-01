/************************************************
SEAL: implemented in Rust
See LICENSE

Port of sign-remote.cpp: signing through a remote signing service.

Protocol (unchanged, so existing SEAL signing services work):
  POST apiurl, application/x-www-form-urlencoded:
    seal=1 & id= & apikey= & kv= & ka= & da= & sf= [& digest=<hex>]
  Reply (JSON):
    { "sigsize": N }                         without digest
    { "sigsize": N, "signature": "..." }     with digest
    optional "double-digest": "<hex>"
  An "error" field reports a failure.

Fixes compared with SEAL-C:
  * Form values are URL-encoded.  SEAL-C concatenated raw strings, so
    an id or API key containing '&' or '=' could inject parameters.
  * Redirects are not followed, so the API key cannot be forwarded to
    another host.
  * The reply is size-limited JSON, and the returned signature length
    is checked against the size the service announced.
************************************************/

use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;

use crate::seal_parse::hex_encode;
use crate::sign::{Result, SealError};
use crate::sign_sign::{SignParams, Signer};

pub struct RemoteSigner {
    apiurl: String,
    apikey: Option<String>,
    ka: String,
    agent: ureq::Agent,
    /// Cache of the announced signature size per sf/da/kv combination.
    size_cache: Mutex<Vec<(String, usize)>>,
}

impl std::fmt::Debug for RemoteSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the API key.
        f.debug_struct("RemoteSigner")
            .field("apiurl", &self.apiurl)
            .finish()
    }
}

/// True if `url` is http(s).
pub fn is_url(url: &str) -> bool {
    let l = url.to_ascii_lowercase();
    l.starts_with("https://") || l.starts_with("http://")
}

impl RemoteSigner {
    pub fn new(apiurl: &str, apikey: Option<&str>, ka: &str) -> Result<RemoteSigner> {
        if !is_url(apiurl) {
            return Err("apiurl must begin with http:// or https://".into());
        }
        let ka = ka.to_ascii_lowercase();
        if ka != "rsa" && ka != "ec" {
            return Err(format!("unsupported key algorithm (ka={ka})").into());
        }
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(20))
            .timeout(Duration::from_secs(30))
            .redirects(0)
            .build();
        Ok(RemoteSigner {
            apiurl: apiurl.to_string(),
            apikey: apikey.filter(|k| !k.is_empty()).map(str::to_string),
            ka,
            agent,
            size_cache: Mutex::new(Vec::new()),
        })
    }

    /// True when the API key would travel over plain HTTP to a non-local host.
    pub fn insecure_transport(&self) -> bool {
        let l = self.apiurl.to_ascii_lowercase();
        l.starts_with("http://")
            && !(l.starts_with("http://localhost")
                || l.starts_with("http://127.")
                || l.starts_with("http://[::1]"))
    }

    fn post(&self, params: &SignParams, digest: Option<&[u8]>) -> Result<Value> {
        let digest_hex = digest.map(|d| hex_encode(d, false));
        let sf = params.sf.as_string();
        let mut form: Vec<(&str, &str)> = vec![("seal", "1")];
        if let Some(id) = params.id.as_deref().filter(|s| !s.is_empty()) {
            form.push(("id", id));
        }
        if let Some(k) = self.apikey.as_deref() {
            form.push(("apikey", k));
        }
        form.push(("kv", params.kv.as_str()));
        form.push(("ka", self.ka.as_str()));
        form.push(("da", params.da.name()));
        form.push(("sf", sf.as_str()));
        if let Some(d) = digest_hex.as_deref() {
            form.push(("digest", d));
        }
        let resp = self.agent.post(&self.apiurl).send_form(&form);
        let body = match resp {
            Ok(r) => r.into_string(),
            Err(ureq::Error::Status(code, r)) => {
                let text = r.into_string().unwrap_or_default();
                let msg = serde_json::from_str::<Value>(&text)
                    .ok()
                    .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_string))
                    .unwrap_or_else(|| format!("HTTP {code}"));
                return Err(SealError(format!("remote signer refused: {msg}")));
            }
            Err(e) => return Err(SealError(format!("remote signer unreachable: {e}"))),
        }
        .map_err(|e| SealError(format!("remote signer reply unreadable: {e}")))?;
        let v: Value = serde_json::from_str(&body)
            .map_err(|_| SealError("remote signer did not return JSON".into()))?;
        if let Some(e) = v.get("error").and_then(Value::as_str) {
            return Err(SealError(format!("remote signer error: {e}")));
        }
        Ok(v)
    }

    fn sigsize_of(v: &Value) -> Result<usize> {
        let n = match v.get("sigsize") {
            Some(Value::Number(n)) => n.as_u64(),
            Some(Value::String(s)) => s.trim().parse().ok(),
            _ => None,
        }
        .ok_or("remote signer did not report a signature size")?;
        if n == 0 || n > 65536 {
            return Err("remote signer reported an invalid signature size".into());
        }
        Ok(n as usize)
    }
}

impl Signer for RemoteSigner {
    fn ka(&self) -> String {
        self.ka.clone()
    }

    fn signature_size(&self, params: &SignParams) -> Result<usize> {
        let key = format!(
            "{}|{}|{}",
            params.sf.as_string(),
            params.da.name(),
            params.kv
        );
        if let Ok(c) = self.size_cache.lock() {
            if let Some((_, n)) = c.iter().find(|(k, _)| *k == key) {
                return Ok(*n);
            }
        }
        let n = Self::sigsize_of(&self.post(params, None)?)?;
        if let Ok(mut c) = self.size_cache.lock() {
            c.push((key, n));
        }
        Ok(n)
    }

    fn sign(&self, digest: &[u8], params: &SignParams) -> Result<Vec<u8>> {
        let size = self.signature_size(params)?;
        let v = self.post(params, Some(digest))?;
        let sig = v
            .get("signature")
            .and_then(Value::as_str)
            .ok_or("remote signer did not return a signature")?;
        if sig.len() > size {
            return Err("remote signature is larger than announced".into());
        }
        if sig
            .bytes()
            .any(|c| c == b'"' || c == b'\\' || c.is_ascii_control())
        {
            return Err("remote signature contains invalid characters".into());
        }
        Ok(sig.trim_end().as_bytes().to_vec())
    }

    fn public_key_b64(&self) -> Option<String> {
        None
    }
}
