/************************************************
SEAL: implemented in Rust
See LICENSE

Port of sign-local.cpp: signing with a local private key and
generating key pairs / DNS records.

Review finding 5.3: SEAL-C stores the private key in a global
(`EVP_PKEY *PrivateKey`) that is freed and reloaded on demand, which
races when two threads sign at once.  `LocalSigner` owns an
`Arc<SigningKey>`: the key is immutable after loading, so any number
of threads can sign concurrently without locks or globals.
************************************************/

use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::seal_inline::public_key_digest;
use crate::seal_parse::{base64_encode, civil_from_days};
use crate::sign::{KeyAlg, Result, SealError, SigningKey};
use crate::sign_digest::{double_digest, DigestAlg};
use crate::sign_sign::{SignParams, Signer};

/// Signs with a private key held in memory.
#[derive(Clone, Debug)]
pub struct LocalSigner {
    key: Arc<SigningKey>,
}

impl LocalSigner {
    pub fn new(key: Arc<SigningKey>) -> Self {
        LocalSigner { key }
    }

    pub fn key(&self) -> &SigningKey {
        &self.key
    }

    /// Produce the encoded signature for `digest`, applying the signing
    /// date and user id ("double digest") as SEAL requires.
    /// `now` is injectable for testing.
    pub fn sign_at(&self, digest: &[u8], params: &SignParams, now: SystemTime) -> Result<Vec<u8>> {
        let sigdate = params.sf.date.map(|n| format_sigdate(now, n));
        let dd = double_digest(params.da, sigdate.as_deref(), params.id.as_deref(), digest);
        let raw = self
            .key
            .sign_digest(params.da, dd.as_deref().unwrap_or(digest))?;
        let mut out = Vec::new();
        if let Some(d) = &sigdate {
            out.extend_from_slice(d.as_bytes());
            out.push(b':');
        }
        out.extend_from_slice(&params.sf.encode(&raw));
        Ok(out)
    }
}

impl Signer for LocalSigner {
    fn ka(&self) -> String {
        self.key.ka().to_string()
    }

    fn signature_size(&self, params: &SignParams) -> Result<usize> {
        Ok(params.sf.encoded_len(self.key.max_sig_len()))
    }

    fn sign(&self, digest: &[u8], params: &SignParams) -> Result<Vec<u8>> {
        self.sign_at(digest, params, SystemTime::now())
    }

    fn public_key_b64(&self) -> Option<String> {
        Some(base64_encode(&self.key.public_key().to_spki_der()))
    }
}

/// UTC "YYYYMMDDhhmmss[.fff]" with `frac` fractional digits (0-9).
pub fn format_sigdate(t: SystemTime, frac: u8) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() as i64;
    let (y, m, day) = civil_from_days(secs.div_euclid(86400));
    let s = secs.rem_euclid(86400);
    let mut out = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}",
        y.rem_euclid(10000),
        m,
        day,
        s / 3600,
        (s / 60) % 60,
        s % 60
    );
    if frac > 0 {
        let nanos = format!("{:09}", d.subsec_nanos());
        out.push('.');
        out.push_str(&nanos[..(frac.min(9) as usize)]);
    }
    out
}

/// The DNS TXT value for a key.
///   seal=1 kv=1 ka=ec [uid=...] p=<base64 DER>          (normal)
///   seal=1 kv=1 ka=ec [uid=...] pka=sha256 pkd=<digest>  (inline mode)
pub fn dns_txt(
    key: &SigningKey,
    kv: &str,
    uid: Option<&str>,
    inline: Option<DigestAlg>,
) -> Result<String> {
    for (name, v) in [("kv", Some(kv)), ("uid", uid)] {
        if let Some(v) = v {
            if v.is_empty()
                || v.chars()
                    .any(|c| c.is_whitespace() || c == '"' || c == '\'')
            {
                return Err(SealError(format!(
                    "invalid parameter: '{name}' value cannot be empty or contain quotes or spaces"
                )));
            }
        }
    }
    let der = key.public_key().to_spki_der();
    let mut s = format!("seal=1 kv={kv} ka={}", key.ka());
    if let Some(uid) = uid {
        s.push_str(&format!(" uid={uid}"));
    }
    match inline {
        Some(pka) => s.push_str(&format!(
            " pka={} pkd={}",
            pka.name(),
            public_key_digest(&der, pka)
        )),
        None => s.push_str(&format!(" p={}", base64_encode(&der))),
    }
    Ok(s)
}

/// Options for [`generate_keys`].
pub struct KeyGenOptions<'a> {
    pub alg: KeyAlg,
    pub keyfile: &'a Path,
    pub dnsfile: &'a Path,
    pub kv: &'a str,
    pub uid: Option<&'a str>,
    /// Inline mode: publish a digest of the key (pkd) instead of the key.
    pub inline: Option<DigestAlg>,
    pub password: Option<&'a [u8]>,
    pub allow_weak: bool,
}

/// SealGenerateKeys(): create (or reuse) the private key and write the
/// DNS TXT value.  Returns human-readable progress lines.
pub fn generate_keys(o: &KeyGenOptions) -> Result<Vec<String>> {
    let mut log = Vec::new();
    if o.dnsfile.exists() {
        return Err(SealError(format!(
            "dnsfile ({}) already exists. Overwriting prohibited.",
            o.dnsfile.display()
        )));
    }
    let key = if o.keyfile.exists() {
        let k = SigningKey::load(o.keyfile, o.password)?;
        log.push(format!("Private key loaded from: {}", o.keyfile.display()));
        k
    } else {
        if o.alg.is_weak() && !o.allow_weak {
            return Err("refusing to generate a weak key (use --deprecated to override)".into());
        }
        let k = SigningKey::generate(o.alg)?;
        let pem = k.to_pem(o.password)?;
        write_private(o.keyfile, pem.as_bytes())?;
        log.push(format!("Private key written to: {}", o.keyfile.display()));
        k
    };
    if key.is_weak() && !o.allow_weak {
        return Err("refusing to use a weak key (use --deprecated to override)".into());
    }
    let txt = dns_txt(&key, o.kv, o.uid, o.inline)?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(o.dnsfile)
        .map_err(|e| SealError(format!("unable to write {}: {e}", o.dnsfile.display())))?;
    writeln!(f, "{txt}").map_err(|e| SealError(e.to_string()))?;
    log.push(format!(
        "Public DNS TXT value written to: {}",
        o.dnsfile.display()
    ));
    Ok(log)
}

/// Write a private key readable only by the owner (0600 on Unix).
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| {
        SealError(format!(
            "unable to write private key {}: {e}",
            path.display()
        ))
    })?;
    f.write_all(data).map_err(|e| SealError(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn sigdate_format() {
        let t = UNIX_EPOCH + Duration::new(1_735_787_045, 123_456_789); // 2025-01-02 03:04:05
        assert_eq!(format_sigdate(t, 0), "20250102030405");
        assert_eq!(format_sigdate(t, 3), "20250102030405.123");
        assert!(crate::seal_parse::parse_sigdate(&format_sigdate(t, 6)).is_some());
    }

    #[test]
    fn dns_txt_forms() {
        let k = SigningKey::generate(KeyAlg::Ec(crate::sign::Curve::P256)).unwrap();
        let t = dns_txt(&k, "1", None, None).unwrap();
        assert!(t.starts_with("seal=1 kv=1 ka=ec p=MF"));
        let t = dns_txt(&k, "2", Some("abc"), Some(DigestAlg::Sha256)).unwrap();
        assert!(t.contains("uid=abc pka=sha256 pkd="));
        assert!(dns_txt(&k, "1 2", None, None).is_err());
    }
}
