/************************************************
SEAL: implemented in Rust
See LICENSE

Port of sign-sign.cpp: the generic signing step.

SEAL-C writes the output file with a placeholder signature, mmaps it,
computes the digest over the mapped file and then overwrites the
placeholder in place.  Here the output is built in memory, the digest
is computed over that buffer, the placeholder is replaced, and only
then is anything written to disk (atomically, by the caller).  A
failure can therefore never leave a half-signed file behind.
************************************************/

use crate::seal_parse::SigFormat;
use crate::sign::{Result, SealError};
use crate::sign_digest::{seal_digest, DigestAlg};

/// User-controllable parameters of a new SEAL record.
#[derive(Clone, Debug)]
pub struct SignParams {
    /// Domain with the public key (d=).
    pub domain: String,
    /// Key version (kv=).
    pub kv: String,
    /// Digest algorithm (da=).
    pub da: DigestAlg,
    /// Signature format (sf=).
    pub sf: SigFormat,
    /// User identifier at the signing service (id=).
    pub id: Option<String>,
    /// Key identifier (uid=), only needed if the DNS record has one.
    pub uid: Option<String>,
    pub info: Option<String>,
    pub copyright: Option<String>,
    pub comment: Option<String>,
    /// Include the public key inline (pk=).
    pub inline: bool,
    /// Explicit base64 public key for inline signing (defaults to the
    /// signer's own key; required for remote signers).
    pub pk: Option<String>,
    /// Appending signature: do not finalize the file.
    pub append: bool,
}

impl SignParams {
    pub fn new(domain: &str) -> Self {
        SignParams {
            domain: domain.to_string(),
            kv: "1".into(),
            da: DigestAlg::Sha256,
            // Signed timestamps by default (see doc/SECURITY.md).
            sf: SigFormat {
                date: Some(0),
                encoding: crate::seal_parse::SigEncoding::HexUpper,
            },
            id: None,
            uid: None,
            info: None,
            copyright: None,
            comment: None,
            inline: false,
            pk: None,
            append: false,
        }
    }
}

/// Something that can produce SEAL signatures: a local key or a remote
/// signing service.  Implementations must be thread safe.
pub trait Signer: Send + Sync {
    /// "rsa" or "ec".
    fn ka(&self) -> String;
    /// Encoded signature length (including any "date:" prefix and padding).
    fn signature_size(&self, params: &SignParams) -> Result<usize>;
    /// Sign `digest` (the digest of the signed byte ranges).  Returns the
    /// encoded signature, including any "date:" prefix.
    fn sign(&self, digest: &[u8], params: &SignParams) -> Result<Vec<u8>>;
    /// Base64 DER public key for inline signing, if known.
    fn public_key_b64(&self) -> Option<String>;
}

/// SealSign(): compute the digest over `out` and write the signature
/// into the placeholder at `sig` (absolute offsets within `out`).
pub fn seal_sign(
    out: &mut [u8],
    sig: (usize, usize),
    prev: (usize, usize),
    b: &str,
    params: &SignParams,
    signer: &dyn Signer,
) -> Result<()> {
    if sig.0 > sig.1 || sig.1 > out.len() {
        return Err("internal error: signature placeholder out of range".into());
    }
    let dr = seal_digest(b, params.da, out, sig, prev).map_err(SealError)?;
    let enc = signer.sign(&dr.digest, params)?;
    let slot = sig.1 - sig.0;
    if enc.len() > slot {
        return Err(SealError(format!(
            "signature size changed while writing ({} > {slot} bytes)",
            enc.len()
        )));
    }
    let dst = &mut out[sig.0..sig.1];
    dst[..enc.len()].copy_from_slice(&enc);
    for b in &mut dst[enc.len()..] {
        *b = b' '; // space padding, as the spec allows
    }
    Ok(())
}

/// The `b=` range a new record should use (SEAL-C's per-format logic).
pub fn choose_range(prior_starts_at_file: bool, append: bool) -> String {
    let mut b = String::from(if prior_starts_at_file { "P" } else { "F" });
    b.push_str("~S");
    if append {
        b.push_str(",s~s+3"); // 3 for '"/>' or '"?>'
    } else {
        b.push_str(",s~f");
    }
    b
}

/// Validate parameters that end up in the record.
pub fn check_params(params: &SignParams) -> Result<()> {
    if !crate::seal_dns::valid_domain(&params.domain) {
        return Err(format!("invalid domain: '{}'", params.domain).into());
    }
    if params.sf.encoding == crate::seal_parse::SigEncoding::Bin {
        return Err("sf=bin is not supported for signing; use base64, hex or HEX".into());
    }
    let check = |name: &str, v: &str, strict: bool| -> Result<()> {
        if v.chars().any(|c| c.is_control()) {
            return Err(format!("{name} contains control characters").into());
        }
        if strict && v.chars().any(|c| c == ' ' || c == '"' || c == '\'') {
            return Err(format!("{name} cannot contain spaces or quotes").into());
        }
        Ok(())
    };
    check("kv", &params.kv, true)?;
    if let Some(v) = &params.uid {
        check("uid", v, true)?;
    }
    for (n, v) in [
        ("id", &params.id),
        ("info", &params.info),
        ("copyright", &params.copyright),
        ("comment", &params.comment),
    ] {
        if let Some(v) = v {
            check(n, v, false)?;
        }
    }
    Ok(())
}
