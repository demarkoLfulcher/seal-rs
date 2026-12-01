/************************************************
SEAL: implemented in Rust
See LICENSE

Port of sign.hpp plus the OpenSSL key handling scattered through
sign-local.cpp / sign-verify.cpp.

Keys are strongly typed.  A public key is parsed from its DER
SubjectPublicKeyInfo and *its own* algorithm decides how a signature
is checked; the record's `ka=` must agree with it.

Review finding 5.2 (padding bypass on RSA): SEAL-C chose the RSA
padding from the attacker-controlled `ka=` text instead of from the
key itself, so an RSA key labelled `ka=ec` was verified without the
RSA padding being configured.  The current upstream added a type
check for DNS keys but still skips it for inline (`pk=`) keys.
Here there is no way to verify with a key whose type does not match
`ka`, for either source, and RSA always uses PKCS#1 v1.5 with the
DigestInfo for `da`.

Review finding 5.3 (global private key): there is no global key.
A `SigningKey` is an ordinary owned value; share it between threads
with `Arc<SigningKey>` (it is immutable, Send + Sync).
************************************************/

use std::fmt;
use std::path::Path;

use ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use pkcs8::der::Decode;
use pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use spki::ObjectIdentifier;

use crate::sign_digest::DigestAlg;

/// Minimum and recommended bit sizes (as of 2026), matching SEAL-C.
pub const MIN_BITS_RSA: usize = 2048;
pub const REC_BITS_RSA: usize = 3072;
pub const MAX_BITS_RSA: usize = 16384;
pub const MIN_BITS_EC: usize = 256;

const OID_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_EC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");

#[derive(Debug)]
pub struct SealError(pub String);

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SealError {}

impl From<String> for SealError {
    fn from(s: String) -> Self {
        SealError(s)
    }
}

impl From<&str> for SealError {
    fn from(s: &str) -> Self {
        SealError(s.to_string())
    }
}

pub type Result<T> = std::result::Result<T, SealError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    pub fn name(&self) -> &'static str {
        match self {
            Curve::P256 => "P-256",
            Curve::P384 => "P-384",
            Curve::P521 => "P-521",
        }
    }

    pub fn bits(&self) -> usize {
        match self {
            Curve::P256 => 256,
            Curve::P384 => 384,
            Curve::P521 => 521,
        }
    }

    /// Field size in bytes.
    fn field_bytes(&self) -> usize {
        match self {
            Curve::P256 => 32,
            Curve::P384 => 48,
            Curve::P521 => 66,
        }
    }

    /// Maximum DER-encoded ECDSA signature size (OpenSSL's EVP_PKEY_size).
    pub fn max_sig_len(&self) -> usize {
        match self {
            Curve::P256 => 72,
            Curve::P384 => 104,
            Curve::P521 => 139,
        }
    }
}

/// Key algorithm requested for key generation (`-K`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAlg {
    Rsa(usize),
    Ec(Curve),
}

impl KeyAlg {
    /// Accepts: rsa, rsa-NNNN, ec, P-256, P-384, P-521, prime256v1,
    /// secp256r1, secp384r1, secp521r1.
    pub fn parse(s: &str, rsa_bits: usize) -> Result<KeyAlg> {
        let l = s.to_ascii_lowercase();
        let alg = match l.as_str() {
            "rsa" => KeyAlg::Rsa(rsa_bits),
            "ec" | "p-256" | "p256" | "prime256v1" | "secp256r1" => KeyAlg::Ec(Curve::P256),
            "p-384" | "p384" | "secp384r1" => KeyAlg::Ec(Curve::P384),
            "p-521" | "p521" | "secp521r1" => KeyAlg::Ec(Curve::P521),
            _ => match l.strip_prefix("rsa-").and_then(|b| b.parse::<usize>().ok()) {
                Some(bits) => KeyAlg::Rsa(bits),
                None => return Err(format!("unsupported key algorithm '{s}' (see -K list)").into()),
            },
        };
        if let KeyAlg::Rsa(bits) = alg {
            if bits % 8 != 0 || !(1024..=MAX_BITS_RSA).contains(&bits) {
                return Err(format!("unsupported RSA size: {bits} bits").into());
            }
        }
        Ok(alg)
    }

    /// The `ka=` value written into records and DNS.
    pub fn ka(&self) -> &'static str {
        match self {
            KeyAlg::Rsa(_) => "rsa",
            KeyAlg::Ec(_) => "ec",
        }
    }

    pub fn is_weak(&self) -> bool {
        match self {
            KeyAlg::Rsa(bits) => *bits < MIN_BITS_RSA,
            KeyAlg::Ec(c) => c.bits() < MIN_BITS_EC,
        }
    }

    pub fn list() -> &'static str {
        "The following values are supported for -K/--keyalg:\n\
         \n  RSA ciphers:\n\
         \x20   rsa (same as rsa-3072)\n\
         \x20   rsa-2048, rsa-3072, rsa-4096, ... rsa-16384 (multiples of 8)\n\
         \x20     Longer than 2048 bits may not fit in DNS; use --inline.\n\
         \n  Elliptic curve ciphers:\n\
         \x20   ec (same as P-256; default)\n\
         \x20   P-256 (prime256v1 / secp256r1)\n\
         \x20   P-384 (secp384r1)\n\
         \x20   P-521 (secp521r1)\n"
    }
}

/// Left-pad a prehash to the curve's field size.  OpenSSL treats a
/// digest shorter than the order as an integer; RustCrypto rejects
/// prehashes shorter than half the field (e.g. SHA-256 on P-521).
/// Zero-extending on the left yields the same integer.
fn ec_prehash(curve: Curve, digest: &[u8]) -> Vec<u8> {
    let n = curve.field_bytes();
    if digest.len() >= n {
        return digest.to_vec();
    }
    let mut v = vec![0u8; n - digest.len()];
    v.extend_from_slice(digest);
    v
}

fn pkcs1_scheme(da: DigestAlg) -> Pkcs1v15Sign {
    match da {
        DigestAlg::Sha224 => Pkcs1v15Sign::new::<sha2::Sha224>(),
        DigestAlg::Sha256 => Pkcs1v15Sign::new::<sha2::Sha256>(),
        DigestAlg::Sha384 => Pkcs1v15Sign::new::<sha2::Sha384>(),
        DigestAlg::Sha512 => Pkcs1v15Sign::new::<sha2::Sha512>(),
    }
}

/**************************************
Public keys
**************************************/
#[derive(Clone)]
pub enum PublicKey {
    Rsa(RsaPublicKey),
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    P521(p521::ecdsa::VerifyingKey),
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({} {} bits)", self.alg_name(), self.bits())
    }
}

impl PublicKey {
    /// Parse a DER SubjectPublicKeyInfo (the decoded `p=` / `pk=` value).
    pub fn from_spki_der(der: &[u8]) -> Result<PublicKey> {
        if der.is_empty() {
            return Err("empty public key".into());
        }
        let spki = spki::SubjectPublicKeyInfoRef::from_der(der)
            .map_err(|e| SealError(format!("invalid public key: {e}")))?;
        let key_bits = spki
            .subject_public_key
            .as_bytes()
            .ok_or("invalid public key bit string")?;
        if spki.algorithm.oid == OID_RSA {
            let k = rsa::pkcs8::DecodePublicKey::from_public_key_der(der)
                .map_err(|e| SealError(format!("invalid RSA public key: {e}")))?;
            return Ok(PublicKey::Rsa(k));
        }
        if spki.algorithm.oid == OID_EC {
            let curve = spki
                .algorithm
                .parameters_oid()
                .map_err(|_| SealError("EC public key without a named curve".into()))?;
            let bad = |e: ecdsa::Error| SealError(format!("invalid EC public key: {e}"));
            return if curve == OID_P256 {
                Ok(PublicKey::P256(
                    p256::ecdsa::VerifyingKey::from_sec1_bytes(key_bits).map_err(bad)?,
                ))
            } else if curve == OID_P384 {
                Ok(PublicKey::P384(
                    p384::ecdsa::VerifyingKey::from_sec1_bytes(key_bits).map_err(bad)?,
                ))
            } else if curve == OID_P521 {
                Ok(PublicKey::P521(
                    p521::ecdsa::VerifyingKey::from_sec1_bytes(key_bits).map_err(bad)?,
                ))
            } else {
                Err(format!("unsupported elliptic curve ({curve})").into())
            };
        }
        Err(format!("unsupported public key algorithm ({})", spki.algorithm.oid).into())
    }

    pub fn to_spki_der(&self) -> Vec<u8> {
        let doc = match self {
            PublicKey::Rsa(k) => k.to_public_key_der(),
            PublicKey::P256(k) => p256::PublicKey::from(k).to_public_key_der(),
            PublicKey::P384(k) => p384::PublicKey::from(k).to_public_key_der(),
            PublicKey::P521(k) => {
                let ep = k.to_encoded_point(false);
                p521::PublicKey::from_sec1_bytes(ep.as_bytes())
                    .map_err(|_| spki::Error::KeyMalformed)
                    .and_then(|pk| pk.to_public_key_der())
            }
        };
        doc.map(|d| d.as_bytes().to_vec()).unwrap_or_default()
    }

    /// The `ka=` family for this key: "rsa" or "ec".
    pub fn ka(&self) -> &'static str {
        match self {
            PublicKey::Rsa(_) => "rsa",
            _ => "ec",
        }
    }

    /// OpenSSL-style algorithm name, for display.
    pub fn alg_name(&self) -> &'static str {
        match self {
            PublicKey::Rsa(_) => "RSA",
            _ => "EC",
        }
    }

    pub fn bits(&self) -> usize {
        match self {
            PublicKey::Rsa(k) => k.n().bits(),
            PublicKey::P256(_) => 256,
            PublicKey::P384(_) => 384,
            PublicKey::P521(_) => 521,
        }
    }

    pub fn is_weak(&self) -> bool {
        match self {
            PublicKey::Rsa(_) => self.bits() < MIN_BITS_RSA,
            _ => self.bits() < MIN_BITS_EC,
        }
    }

    /// Does this key belong to the family named by `ka`?
    pub fn matches_ka(&self, ka: &str) -> bool {
        ka.eq_ignore_ascii_case(self.ka())
    }

    /// Verify `sig` over the (already hashed) `digest`.
    ///   RSA: RSASSA-PKCS1-v1_5 with the DigestInfo for `da`.
    ///   EC:  ECDSA, DER-encoded (r,s).
    pub fn verify(&self, da: DigestAlg, digest: &[u8], sig: &[u8]) -> Result<()> {
        if sig.is_empty() {
            return Err("empty signature".into());
        }
        if sig.iter().all(|b| *b == 0) {
            return Err("null signature (all zero bytes)".into());
        }
        if digest.len() != da.output_len() {
            return Err("digest length does not match the digest algorithm".into());
        }
        let mismatch = || SealError("signature mismatch".into());
        match self {
            PublicKey::Rsa(k) => k
                .verify(pkcs1_scheme(da), digest, sig)
                .map_err(|_| mismatch()),
            PublicKey::P256(k) => {
                let s = p256::ecdsa::Signature::from_der(sig).map_err(|_| mismatch())?;
                k.verify_prehash(&ec_prehash(Curve::P256, digest), &s)
                    .map_err(|_| mismatch())
            }
            PublicKey::P384(k) => {
                let s = p384::ecdsa::Signature::from_der(sig).map_err(|_| mismatch())?;
                k.verify_prehash(&ec_prehash(Curve::P384, digest), &s)
                    .map_err(|_| mismatch())
            }
            PublicKey::P521(k) => {
                let s = p521::ecdsa::Signature::from_der(sig).map_err(|_| mismatch())?;
                k.verify_prehash(&ec_prehash(Curve::P521, digest), &s)
                    .map_err(|_| mismatch())
            }
        }
    }
}

/**************************************
Private (signing) keys
**************************************/
pub enum SigningKey {
    Rsa(Box<RsaPrivateKey>),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    P521(p521::ecdsa::SigningKey),
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print key material.
        write!(f, "SigningKey({} {} bits)", self.ka(), self.bits())
    }
}

impl SigningKey {
    pub fn generate(alg: KeyAlg) -> Result<SigningKey> {
        let mut rng = rand_core::OsRng;
        Ok(match alg {
            KeyAlg::Rsa(bits) => SigningKey::Rsa(Box::new(
                RsaPrivateKey::new(&mut rng, bits)
                    .map_err(|e| SealError(format!("RSA key generation failed: {e}")))?,
            )),
            KeyAlg::Ec(Curve::P256) => SigningKey::P256(p256::ecdsa::SigningKey::random(&mut rng)),
            KeyAlg::Ec(Curve::P384) => SigningKey::P384(p384::ecdsa::SigningKey::random(&mut rng)),
            KeyAlg::Ec(Curve::P521) => SigningKey::P521(p521::ecdsa::SigningKey::random(&mut rng)),
        })
    }

    /// Load a PEM private key.  Supports PKCS#8 ("PRIVATE KEY"), encrypted
    /// PKCS#8 ("ENCRYPTED PRIVATE KEY"), PKCS#1 ("RSA PRIVATE KEY") and
    /// SEC1 ("EC PRIVATE KEY") — the formats OpenSSL/SEAL-C produce.
    pub fn from_pem(pem: &str, password: Option<&[u8]>) -> Result<SigningKey> {
        let label = pem
            .lines()
            .find_map(|l| l.trim().strip_prefix("-----BEGIN ")?.strip_suffix("-----"))
            .ok_or("not a PEM private key")?
            .to_string();
        let err = |e: String| SealError(format!("unable to load private key: {e}"));
        match label.as_str() {
            "PRIVATE KEY" => {
                let (_, doc) =
                    pkcs8::SecretDocument::from_pem(pem).map_err(|e| err(e.to_string()))?;
                Self::from_pkcs8_der(doc.as_bytes())
            }
            "ENCRYPTED PRIVATE KEY" => {
                let pw = password.ok_or(
                    "private key is password protected (set SEAL_PASSWORD or use --password-file)",
                )?;
                let (_, doc) = pkcs8::Document::from_pem(pem).map_err(|e| err(e.to_string()))?;
                let enc = pkcs8::EncryptedPrivateKeyInfo::try_from(doc.as_bytes())
                    .map_err(|e| err(e.to_string()))?;
                let dec = enc
                    .decrypt(pw)
                    .map_err(|_| err("wrong password or unsupported encryption".into()))?;
                Self::from_pkcs8_der(dec.as_bytes())
            }
            "RSA PRIVATE KEY" => Ok(SigningKey::Rsa(Box::new(
                RsaPrivateKey::from_pkcs1_pem(pem).map_err(|e| err(e.to_string()))?,
            ))),
            "EC PRIVATE KEY" => {
                if let Ok(k) = p256::SecretKey::from_sec1_pem(pem) {
                    return Ok(SigningKey::P256(k.into()));
                }
                if let Ok(k) = p384::SecretKey::from_sec1_pem(pem) {
                    return Ok(SigningKey::P384(k.into()));
                }
                if let Ok(k) = p521::SecretKey::from_sec1_pem(pem) {
                    return p521::ecdsa::SigningKey::from_bytes(&k.to_bytes())
                        .map(SigningKey::P521)
                        .map_err(|e| err(e.to_string()));
                }
                Err(err(
                    "unsupported EC private key (P-256, P-384, P-521 only)".into()
                ))
            }
            other => Err(err(format!("unsupported PEM type '{other}'"))),
        }
    }

    fn from_pkcs8_der(der: &[u8]) -> Result<SigningKey> {
        let err = |e: String| SealError(format!("unable to load private key: {e}"));
        let info = pkcs8::PrivateKeyInfo::try_from(der).map_err(|e| err(e.to_string()))?;
        if info.algorithm.oid == OID_RSA {
            let k = RsaPrivateKey::from_pkcs8_der(der).map_err(|e| err(e.to_string()))?;
            return Ok(SigningKey::Rsa(Box::new(k)));
        }
        if info.algorithm.oid == OID_EC {
            let curve = info
                .algorithm
                .parameters_oid()
                .map_err(|_| err("EC key without a named curve".into()))?;
            if curve == OID_P256 {
                let k = p256::SecretKey::from_pkcs8_der(der).map_err(|e| err(e.to_string()))?;
                return Ok(SigningKey::P256(k.into()));
            }
            if curve == OID_P384 {
                let k = p384::SecretKey::from_pkcs8_der(der).map_err(|e| err(e.to_string()))?;
                return Ok(SigningKey::P384(k.into()));
            }
            if curve == OID_P521 {
                let k = p521::SecretKey::from_pkcs8_der(der).map_err(|e| err(e.to_string()))?;
                return p521::ecdsa::SigningKey::from_bytes(&k.to_bytes())
                    .map(SigningKey::P521)
                    .map_err(|e| err(e.to_string()));
            }
            return Err(err(format!("unsupported elliptic curve ({curve})")));
        }
        Err(err(format!(
            "unsupported key algorithm ({})",
            info.algorithm.oid
        )))
    }

    pub fn load(path: &Path, password: Option<&[u8]>) -> Result<SigningKey> {
        let pem = std::fs::read_to_string(path).map_err(|e| {
            SealError(format!(
                "unable to open private key file ({}): {e}",
                path.display()
            ))
        })?;
        Self::from_pem(&pem, password)
    }

    /// PKCS#8 PEM, encrypted with PBES2 (PBKDF2-SHA256 + AES-256-CBC)
    /// when a non-empty password is given.
    pub fn to_pem(&self, password: Option<&[u8]>) -> Result<String> {
        let der = match self {
            SigningKey::Rsa(k) => k.to_pkcs8_der(),
            SigningKey::P256(k) => p256::SecretKey::from(k).to_pkcs8_der(),
            SigningKey::P384(k) => p384::SecretKey::from(k).to_pkcs8_der(),
            SigningKey::P521(k) => p521::SecretKey::from_bytes(&k.to_bytes())
                .map_err(|_| pkcs8::Error::KeyMalformed)
                .and_then(|s| s.to_pkcs8_der()),
        }
        .map_err(|e| SealError(format!("unable to encode private key: {e}")))?;

        match password.filter(|p| !p.is_empty()) {
            None => der
                .to_pem("PRIVATE KEY", LineEnding::LF)
                .map(|s| s.to_string())
                .map_err(|e| SealError(e.to_string())),
            Some(pw) => {
                use rand_core::RngCore;
                let mut salt = [0u8; 16];
                let mut iv = [0u8; 16];
                rand_core::OsRng.fill_bytes(&mut salt);
                rand_core::OsRng.fill_bytes(&mut iv);
                let params =
                    pkcs8::pkcs5::pbes2::Parameters::pbkdf2_sha256_aes256cbc(600_000, &salt, &iv)
                        .map_err(|e| SealError(e.to_string()))?;
                let info = pkcs8::PrivateKeyInfo::try_from(der.as_bytes())
                    .map_err(|e| SealError(e.to_string()))?;
                let enc = info
                    .encrypt_with_params(params, pw)
                    .map_err(|e| SealError(e.to_string()))?;
                enc.to_pem("ENCRYPTED PRIVATE KEY", LineEnding::LF)
                    .map(|s| s.to_string())
                    .map_err(|e| SealError(e.to_string()))
            }
        }
    }

    pub fn public_key(&self) -> PublicKey {
        match self {
            SigningKey::Rsa(k) => PublicKey::Rsa(k.to_public_key()),
            SigningKey::P256(k) => PublicKey::P256(*k.verifying_key()),
            SigningKey::P384(k) => PublicKey::P384(*k.verifying_key()),
            SigningKey::P521(k) => PublicKey::P521(p521::ecdsa::VerifyingKey::from(k)),
        }
    }

    pub fn ka(&self) -> &'static str {
        match self {
            SigningKey::Rsa(_) => "rsa",
            _ => "ec",
        }
    }

    pub fn bits(&self) -> usize {
        match self {
            SigningKey::Rsa(k) => k.n().bits(),
            SigningKey::P256(_) => 256,
            SigningKey::P384(_) => 384,
            SigningKey::P521(_) => 521,
        }
    }

    pub fn is_weak(&self) -> bool {
        match self {
            SigningKey::Rsa(_) => self.bits() < MIN_BITS_RSA,
            _ => self.bits() < MIN_BITS_EC,
        }
    }

    /// Maximum raw signature length (OpenSSL EVP_PKEY_size).
    pub fn max_sig_len(&self) -> usize {
        match self {
            SigningKey::Rsa(k) => k.size(),
            SigningKey::P256(_) => Curve::P256.max_sig_len(),
            SigningKey::P384(_) => Curve::P384.max_sig_len(),
            SigningKey::P521(_) => Curve::P521.max_sig_len(),
        }
    }

    /// Sign an already-computed digest.
    pub fn sign_digest(&self, da: DigestAlg, digest: &[u8]) -> Result<Vec<u8>> {
        if digest.len() != da.output_len() {
            return Err("digest length does not match the digest algorithm".into());
        }
        let fail = |e: String| SealError(format!("failed to sign: {e}"));
        match self {
            SigningKey::Rsa(k) => {
                // Blinded RSA signing.
                k.sign_with_rng(&mut rand_core::OsRng, pkcs1_scheme(da), digest)
                    .map_err(|e| fail(e.to_string()))
            }
            SigningKey::P256(k) => {
                let s: p256::ecdsa::Signature = k
                    .sign_prehash(&ec_prehash(Curve::P256, digest))
                    .map_err(|e| fail(e.to_string()))?;
                Ok(s.to_der().as_bytes().to_vec())
            }
            SigningKey::P384(k) => {
                let s: p384::ecdsa::Signature = k
                    .sign_prehash(&ec_prehash(Curve::P384, digest))
                    .map_err(|e| fail(e.to_string()))?;
                Ok(s.to_der().as_bytes().to_vec())
            }
            SigningKey::P521(k) => {
                let s: p521::ecdsa::Signature = k
                    .sign_prehash(&ec_prehash(Curve::P521, digest))
                    .map_err(|e| fail(e.to_string()))?;
                Ok(s.to_der().as_bytes().to_vec())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ec_round_trip_all_curves_and_digests() {
        for curve in [Curve::P256, Curve::P384, Curve::P521] {
            let k = SigningKey::generate(KeyAlg::Ec(curve)).unwrap();
            let pk = PublicKey::from_spki_der(&k.public_key().to_spki_der()).unwrap();
            assert!(pk.matches_ka("ec"));
            assert!(!pk.matches_ka("rsa"));
            for da in [
                DigestAlg::Sha224,
                DigestAlg::Sha256,
                DigestAlg::Sha384,
                DigestAlg::Sha512,
            ] {
                let d = da.hash(&[b"hello"]);
                let sig = k.sign_digest(da, &d).unwrap();
                assert!(sig.len() <= k.max_sig_len());
                pk.verify(da, &d, &sig).unwrap();
                let d2 = da.hash(&[b"hellp"]);
                assert!(pk.verify(da, &d2, &sig).is_err());
            }
        }
    }

    #[test]
    fn pem_round_trip_with_password() {
        let k = SigningKey::generate(KeyAlg::Ec(Curve::P256)).unwrap();
        let pem = k.to_pem(Some(b"secret")).unwrap();
        assert!(pem.contains("ENCRYPTED PRIVATE KEY"));
        assert!(SigningKey::from_pem(&pem, None).is_err());
        assert!(SigningKey::from_pem(&pem, Some(b"wrong")).is_err());
        let k2 = SigningKey::from_pem(&pem, Some(b"secret")).unwrap();
        assert_eq!(k.public_key().to_spki_der(), k2.public_key().to_spki_der());
    }

    #[test]
    fn null_and_empty_signatures_rejected() {
        let k = SigningKey::generate(KeyAlg::Ec(Curve::P256)).unwrap();
        let pk = k.public_key();
        let d = DigestAlg::Sha256.hash(&[b"x"]);
        assert!(pk.verify(DigestAlg::Sha256, &d, &[]).is_err());
        assert!(pk.verify(DigestAlg::Sha256, &d, &[0u8; 72]).is_err());
        // DER ECDSA with r = s = 0 ("psychic signature")
        let zero_rs = [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00];
        assert!(pk.verify(DigestAlg::Sha256, &d, &zero_rs).is_err());
    }

    #[test]
    fn keyalg_parsing() {
        assert_eq!(KeyAlg::parse("ec", 3072).unwrap(), KeyAlg::Ec(Curve::P256));
        assert_eq!(
            KeyAlg::parse("P-521", 3072).unwrap(),
            KeyAlg::Ec(Curve::P521)
        );
        assert_eq!(KeyAlg::parse("rsa-4096", 3072).unwrap(), KeyAlg::Rsa(4096));
        assert!(KeyAlg::parse("rsa-1001", 3072).is_err());
        assert!(KeyAlg::parse("ed25519", 3072).is_err());
        assert!(KeyAlg::Rsa(1024).is_weak());
    }
}
