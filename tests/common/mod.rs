//! Shared helpers for the integration tests.
#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use seal::formats::{sign_bytes, verify_bytes};
use seal::seal_dns::DnsResolver;
use seal::sign::{Curve, KeyAlg, SigningKey};
use seal::sign_local::{dns_txt, LocalSigner};
use seal::sign_sign::{SignParams, Signer};
use seal::sign_verify::{FileReport, RecordStatus, VerifyOptions};

pub const DOMAIN: &str = "example.com";

pub fn fixture(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("regression")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

pub fn fixture_text(name: &str) -> String {
    String::from_utf8(fixture(name)).unwrap()
}

/// Every fixture we can sign.
pub const FIXTURES: &[&str] = &[
    "test-unsigned.jpg",
    "test-unsigned-LF.txt",
    "test-unsigned-CRLF.txt",
    "test-unsigned.zip",
    "test-unsigned-empty.zip",
    "test-unsigned-zip64.zip",
];

pub struct Kit {
    pub key: Arc<SigningKey>,
    pub signer: LocalSigner,
    pub dns: String,
    pub resolver: DnsResolver,
}

impl Kit {
    pub fn new(alg: KeyAlg) -> Kit {
        Self::with_dns_suffix(alg, "")
    }

    /// `extra` is appended to the DNS TXT value (e.g. " r=revoke").
    pub fn with_dns_suffix(alg: KeyAlg, extra: &str) -> Kit {
        let key = Arc::new(SigningKey::generate(alg).unwrap());
        Self::from_key(key, extra)
    }

    pub fn from_key(key: Arc<SigningKey>, extra: &str) -> Kit {
        let dns = format!("{}{extra}", dns_txt(&key, "1", None, None).unwrap());
        let resolver = DnsResolver::from_txt(&dns).unwrap();
        Kit {
            signer: LocalSigner::new(key.clone()),
            key,
            dns,
            resolver,
        }
    }

    pub fn ec() -> Kit {
        Kit::new(KeyAlg::Ec(Curve::P256))
    }

    pub fn params(&self) -> SignParams {
        SignParams::new(DOMAIN)
    }

    pub fn sign(&self, name: &str, data: &[u8], params: &SignParams) -> Vec<u8> {
        let opts = VerifyOptions {
            resolver: &self.resolver,
        };
        sign_bytes(&opts, name, data, params, &self.signer)
            .unwrap_or_else(|e| panic!("signing {name}: {e}"))
            .output
    }

    pub fn try_sign(
        &self,
        name: &str,
        data: &[u8],
        params: &SignParams,
    ) -> Result<Vec<u8>, String> {
        let opts = VerifyOptions {
            resolver: &self.resolver,
        };
        sign_bytes(&opts, name, data, params, &self.signer)
            .map(|o| o.output)
            .map_err(|e| e.0)
    }

    pub fn verify(&self, name: &str, data: &[u8]) -> FileReport {
        verify_with(&self.resolver, name, data)
    }
}

pub fn verify_with(resolver: &DnsResolver, name: &str, data: &[u8]) -> FileReport {
    let opts = VerifyOptions { resolver };
    verify_bytes(&opts, name, data, Some(SystemTime::now()))
}

pub fn statuses(r: &FileReport) -> Vec<RecordStatus> {
    r.records.iter().map(|r| r.status).collect()
}

/// Assert every record is valid and the file is finalized.
pub fn assert_valid(r: &FileReport) {
    assert!(!r.records.is_empty(), "no records: {r:#?}");
    for rec in &r.records {
        assert_eq!(
            rec.status,
            RecordStatus::Valid,
            "record not valid: {rec:#?}"
        );
    }
    assert_eq!(r.return_code, 0, "{r:#?}");
}

/// Replace the first occurrence of `from` with `to` (same length).
pub fn patch(data: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let pos = data
        .windows(from.len())
        .position(|w| w == from)
        .expect("pattern not found");
    let mut out = data.to_vec();
    out[pos..pos + to.len()].copy_from_slice(to);
    out
}

/// Text of the first SEAL record in a buffer.
pub fn record_text(data: &[u8]) -> String {
    let start = data
        .windows(6)
        .position(|w| w == b"<seal ")
        .expect("no record");
    let end = data[start..].windows(2).position(|w| w == b"/>").unwrap() + start + 2;
    String::from_utf8_lossy(&data[start..end]).into_owned()
}

pub fn signer_ref(k: &Kit) -> &dyn Signer {
    &k.signer
}
