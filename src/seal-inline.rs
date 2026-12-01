/************************************************
SEAL: implemented in Rust
See LICENSE

Port of seal-inline.cpp: inline public keys (`pk=` in the record).

With an inline key the signature can be checked offline, but the key
is only *authenticated* if DNS vouches for it, either by publishing
the same key (`p=`) or a digest of it (`pkd=` using `pka=`).

Review finding 5.1 (revoked key bypass): the original code compared
the DNS key and the inline key with `==` on two char pointers, which
is never true for distinct buffers, so the revocation branch was dead
code and a revoked inline key was accepted.  Here the comparison is a
byte comparison of the decoded keys, and the caller (sign-verify.rs)
applies the revocation check to every DNS record that authenticates
the signature, inline or not.
************************************************/

use crate::seal_dns::DnsRecord;
use crate::seal_parse::{base64_decode, base64_encode};
use crate::sign_digest::DigestAlg;

/// Does this DNS record vouch for the inline key `pk_bin` (DER SPKI)?
pub fn inline_authenticate(pk_bin: &[u8], dns: &DnsRecord) -> bool {
    if pk_bin.is_empty() {
        return false;
    }
    // Same key published in DNS.
    if let Some(p) = &dns.p_bin {
        if p.as_slice() == pk_bin {
            return true;
        }
    }
    // Digest of the key published in DNS.
    let Some(pkd) = dns.fields.get_bytes("pkd") else {
        return false;
    };
    // The spec's default for pka is sha256.
    let pka = dns.fields.get_text("pka").unwrap_or("sha256");
    let Ok(alg) = DigestAlg::parse_prefix(pka) else {
        return false;
    };
    let Ok(expected) = base64_decode(pkd) else {
        return false;
    };
    if expected.len() != alg.output_len() {
        return false;
    }
    alg.hash(&[pk_bin]) == expected
}

/// The `pkd=` value for a public key (base64 of its digest).
pub fn public_key_digest(pk_der: &[u8], pka: DigestAlg) -> String {
    base64_encode(&pka.hash(&[pk_der]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seal_dns::DnsSource;

    #[test]
    fn pkd_authentication() {
        let key = b"not-really-a-key-but-bytes";
        let pkd = public_key_digest(key, DigestAlg::Sha256);
        let rec = DnsRecord::parse(
            &format!("seal=1 ka=ec pka=sha256 pkd={pkd}"),
            DnsSource::File,
        )
        .unwrap();
        assert!(inline_authenticate(key, &rec));
        assert!(!inline_authenticate(b"other", &rec));
        assert!(!inline_authenticate(b"", &rec));
        // pka defaults to sha256
        let rec = DnsRecord::parse(&format!("seal=1 ka=ec pkd={pkd}"), DnsSource::File).unwrap();
        assert!(inline_authenticate(key, &rec));
    }
}
