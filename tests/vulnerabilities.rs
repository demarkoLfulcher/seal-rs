//! Regression tests for the SEAL-C issues from the source code review
//! ("Source Code Review of SEAL-C and Proposing a Rust Implementation")
//! and for the null-signature attack.  Each test names the finding.

mod common;

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use common::*;
use seal::formats::verify_bytes;
use seal::seal_dns::DnsResolver;
use seal::seal_parse::{base64_encode, hex_encode};
use seal::sign::{Curve, KeyAlg, SigningKey};
use seal::sign_digest::DigestAlg;
use seal::sign_local::format_sigdate;
use seal::sign_verify::{rc, RecordStatus, VerifyOptions};

const BODY: &str = "The quick brown fox jumps over the lazy dog.\n";

/// Build a text file with a hand-written record whose signature is
/// computed by `key` over the given range (bypassing the signer's checks).
fn forge(key: &SigningKey, body: &str, attrs: &str, b: &str, sig_len_hint: usize) -> Vec<u8> {
    // Two passes: place a placeholder, compute the digest, fill in.
    let placeholder = "A".repeat(sig_len_hint);
    let text = format!("{body}<seal seal=\"1\" ka=\"{}\" {attrs} b=\"{b}\" d=\"example.com\" s=\"{placeholder}\"/>\n", key.ka());
    let mut data = text.into_bytes();
    let s0 = data.windows(4).rposition(|w| w == b"s=\"A").unwrap() + 3;
    let s1 = s0 + sig_len_hint;
    // An attacker hashes whatever the range selects; for an empty range
    // that is the digest of nothing (seal_digest itself refuses to).
    let digest = seal::sign_digest::seal_digest(b, DigestAlg::Sha256, &data, (s0, s1), (0, 0))
        .map(|d| d.digest)
        .unwrap_or_else(|_| DigestAlg::Sha256.hash(&[]));
    let sig = base64_encode(&key.sign_digest(DigestAlg::Sha256, &digest).unwrap());
    assert!(sig.len() <= sig_len_hint);
    let padded = format!("{sig:<width$}", width = sig_len_hint);
    data[s0..s1].copy_from_slice(padded.as_bytes());
    data
}

/* ---------------------------------------------------------------
Null signature attack
--------------------------------------------------------------- */

#[test]
fn null_signatures_are_rejected_without_crashing() {
    // SEAL-C dereferences NULL for "=", "A", "====" (segfault) and
    // accepted other null forms with confusing results.
    let kit = Kit::ec();
    for (sf, s) in [
        ("base64", "="),
        ("base64", "A"),
        ("base64", "===="),
        ("base64", ""),
        ("base64", "    "),
        ("hex", ""),
        ("HEX", "0"),
        ("hex", "00000000000000000000"),
        ("base64", "AAAAAAAAAAAAAAAA"),
        ("date:hex", "20250101000000:"),
        ("date:hex", "20250101000000:00"),
    ] {
        let file = format!("{BODY}<seal seal=\"1\" ka=\"ec\" da=\"sha256\" sf=\"{sf}\" b=\"F~S,s~f\" d=\"example.com\" s=\"{s}\"/>\n");
        let r = kit.verify("n.txt", file.as_bytes());
        assert_eq!(
            statuses(&r),
            vec![RecordStatus::Invalid],
            "sf={sf} s={s:?}: {r:#?}"
        );
        assert_ne!(r.return_code & rc::INVALID, 0);
    }
}

#[test]
fn record_without_signature_is_invalid_not_ignored() {
    // SEAL-C printed "Invalid SEAL record count (0)" and skipped it.
    let kit = Kit::ec();
    let file = format!("{BODY}<seal seal=\"1\" ka=\"ec\" b=\"F~S,s~f\" d=\"example.com\"/>\n");
    let r = kit.verify("n.txt", file.as_bytes());
    assert_eq!(statuses(&r), vec![RecordStatus::Invalid]);
    assert!(r.records[0]
        .message
        .as_deref()
        .unwrap()
        .contains("missing signature"));
}

#[test]
fn null_range_signature_cannot_be_replayed_onto_another_file() {
    // regression/attack-null-range.txt was produced with SEAL-C: a record
    // signed over b="F~F" (no bytes) pasted onto attacker text. SEAL-C
    // reports it valid with exit code 0.
    let res = DnsResolver::from_txt(&fixture_text("attack-null-range.dns")).unwrap();
    let r = verify_with(&res, "attack.txt", &fixture("attack-null-range.txt"));
    assert_eq!(statuses(&r), vec![RecordStatus::Invalid], "{r:#?}");
    assert!(r.records[0]
        .message
        .as_deref()
        .unwrap()
        .contains("covers no data"));

    // Same attack with a fresh key and every empty-range spelling.
    let kit = Kit::ec();
    for b in ["F~F", "S~S", "f~f", "0~0", "s~s,F~F"] {
        let data = forge(&kit.key, "evil content\n", "", b, 120);
        let r = kit.verify("x.txt", &data);
        assert_eq!(statuses(&r), vec![RecordStatus::Invalid], "b={b}");
    }
}

#[test]
fn partial_range_signature_is_not_valid() {
    // b="F~1" signs one byte; the record itself is unsigned.
    let kit = Kit::ec();
    let data = forge(&kit.key, "evil content\n", "", "F~1", 120);
    let r = kit.verify("x.txt", &data);
    assert_eq!(statuses(&r), vec![RecordStatus::Invalid], "{r:#?}");
    assert!(r.records[0]
        .message
        .as_deref()
        .unwrap()
        .contains("SEAL record is excluded"));
}

#[test]
fn unsigned_prefix_makes_record_unauthenticated() {
    // b="5~S,s~f" leaves the first 5 bytes unsigned (prepending attack).
    let kit = Kit::ec();
    let data = forge(&kit.key, "PREFIXthe rest\n", "", "6~S,s~f", 120);
    let r = kit.verify("x.txt", &data);
    assert_eq!(statuses(&r), vec![RecordStatus::Unauthenticated], "{r:#?}");
    assert_ne!(r.return_code & rc::UNAUTHENTICATED, 0);
}

/* ---------------------------------------------------------------
5.1 Revoked key bypass (pointer comparison made revocation dead code)
--------------------------------------------------------------- */

#[test]
fn revoked_inline_key_is_reported_revoked() {
    let key = Arc::new(SigningKey::generate(KeyAlg::Ec(Curve::P256)).unwrap());
    let signer_kit = Kit::from_key(key.clone(), "");
    let mut p = signer_kit.params();
    p.inline = true;
    let signed = signer_kit.sign("a.txt", BODY.as_bytes(), &p);

    for dns in [
        // DNS publishes the same key (p=), revoked.
        format!(
            "{} r=revoke",
            seal::sign_local::dns_txt(&key, "1", None, None).unwrap()
        ),
        // DNS publishes a digest (pkd=), revoked.
        format!(
            "{} r=revoke",
            seal::sign_local::dns_txt(&key, "1", None, Some(DigestAlg::Sha256)).unwrap()
        ),
        // Revoked as of yesterday.
        format!(
            "{} r={}",
            seal::sign_local::dns_txt(&key, "1", None, Some(DigestAlg::Sha256)).unwrap(),
            format_sigdate(SystemTime::now() - Duration::from_secs(86400), 0)
        ),
    ] {
        let res = DnsResolver::from_txt(&dns).unwrap();
        let r = verify_with(&res, "a.txt", &signed);
        assert_eq!(statuses(&r), vec![RecordStatus::Revoked], "{dns}");
        assert_ne!(r.return_code & rc::REVOKED, 0);
    }
}

#[test]
fn revoked_dns_key_and_global_revoke() {
    let kit = Kit::with_dns_suffix(KeyAlg::Ec(Curve::P256), " r=revoke");
    let signed = kit.sign("a.txt", BODY.as_bytes(), &kit.params());
    assert_eq!(
        statuses(&kit.verify("a.txt", &signed)),
        vec![RecordStatus::Revoked]
    );

    // Domain-wide revocation (p=revoke) with no other matching key.
    let res = DnsResolver::from_txt("seal=1 kv=1 ka=ec p=revoke").unwrap();
    let r = verify_with(&res, "a.txt", &signed);
    assert_eq!(statuses(&r), vec![RecordStatus::Revoked]);
}

/* ---------------------------------------------------------------
5.2 Padding bypass on RSA (key type not checked against ka)
--------------------------------------------------------------- */

#[test]
fn rsa_key_labelled_ec_is_rejected_inline() {
    let rsa = SigningKey::generate(KeyAlg::Rsa(2048)).unwrap();
    let pk = base64_encode(&rsa.public_key().to_spki_der());
    let mut data = forge(&rsa, BODY, &format!("pk=\"{pk}\""), "F~S,s~f", 400);
    // Relabel the RSA record as EC (same length so offsets do not move).
    data = patch(&data, b"ka=\"rsa\"", b"ka=\"ec\" ");
    let r = verify_bytes(
        &VerifyOptions {
            resolver: &DnsResolver::offline(),
        },
        "x",
        &data,
        None,
    );
    assert_eq!(statuses(&r), vec![RecordStatus::Invalid]);
    assert!(
        r.records[0]
            .message
            .as_deref()
            .unwrap()
            .contains("inline public key is RSA"),
        "{r:#?}"
    );
}

#[test]
fn rsa_key_labelled_ec_is_rejected_from_dns() {
    let rsa = Arc::new(SigningKey::generate(KeyAlg::Rsa(2048)).unwrap());
    // A DNS record with no ka= holding an RSA key; the record claims ka=ec.
    let p = base64_encode(&rsa.public_key().to_spki_der());
    let res = DnsResolver::from_txt(&format!("seal=1 kv=1 p={p}")).unwrap();
    let mut data = forge(&rsa, BODY, "", "F~S,s~f", 400);
    data = patch(&data, b"ka=\"rsa\"", b"ka=\"ec\" ");
    let r = verify_with(&res, "x", &data);
    assert_ne!(statuses(&r), vec![RecordStatus::Valid]);
    // And a DNS file that mislabels its own key is refused outright.
    assert!(DnsResolver::from_txt(&format!("seal=1 kv=1 ka=ec p={p}")).is_err());
}

/* ---------------------------------------------------------------
5.3 Global private key (thread-unsafe signing)
--------------------------------------------------------------- */

#[test]
fn concurrent_signing_and_verifying_share_one_key_safely() {
    let kit = Arc::new(Kit::ec());
    let rsa_kit = Arc::new(Kit::new(KeyAlg::Rsa(2048)));
    let mut handles = Vec::new();
    for t in 0..8 {
        let kit = if t % 2 == 0 {
            kit.clone()
        } else {
            rsa_kit.clone()
        };
        handles.push(std::thread::spawn(move || {
            for i in 0..5 {
                let name = FIXTURES[(t + i) % FIXTURES.len()];
                let mut p = kit.params();
                p.info = Some(format!("thread {t} iteration {i}"));
                let signed = kit.sign(name, &fixture(name), &p);
                let r = kit.verify(name, &signed);
                assert_valid(&r);
                assert_eq!(r.records[0].info.as_deref(), p.info.as_deref());
            }
        }));
    }
    for h in handles {
        h.join().expect("worker panicked");
    }
}

/* ---------------------------------------------------------------
5.4 Memory leak in SealMove  (see also the Kani proofs in src/seal.rs)
--------------------------------------------------------------- */

#[test]
fn field_rename_semantics() {
    let mut f = seal::seal::SealFields::new();
    f.set_text("a", "1");
    f.set_text("b", "2");
    f.rename("a", "b");
    assert_eq!(f.get_text("b"), Some("1"));
    assert_eq!(f.len(), 1);
    assert!(f.invariant_unique_names());
}

/* ---------------------------------------------------------------
5.5 Null pointer dereference (missing sf= / b=)
--------------------------------------------------------------- */

#[test]
fn missing_optional_fields_use_spec_defaults() {
    // No sf (default base64), no da (sha256), no b (F~S,s~f): crashes SEAL-C.
    let kit = Kit::ec();
    let text = format!(
        "{BODY}<seal seal=\"1\" ka=\"ec\" d=\"example.com\" s=\"{}\"/>\n",
        "A".repeat(120)
    );
    let mut d = text.into_bytes();
    let s0 = d.windows(4).rposition(|w| w == b"s=\"A").unwrap() + 3;
    let dr =
        seal::sign_digest::seal_digest("F~S,s~f", DigestAlg::Sha256, &d, (s0, s0 + 120), (0, 0))
            .unwrap();
    let sig = base64_encode(&kit.key.sign_digest(DigestAlg::Sha256, &dr.digest).unwrap());
    d[s0..s0 + 120].copy_from_slice(format!("{sig:<120}").as_bytes());
    assert_valid(&kit.verify("x", &d));
}

#[test]
fn malformed_fields_are_errors_not_crashes() {
    let kit = Kit::ec();
    for attrs in [
        "sf=\"\"",
        "sf=\"base64junk\"",
        "sf=\"date\"",
        "da=\"md5\"",
        "b=\"F~S,s~f+\"",
        "b=\"F~S,s~f+999999\"",
        "b=\"S~F\"",
        "b=\"~~\"",
        "ka=\"dsa\"",
        "d=\"bad domain\"",
        "pk=\"\"",
        "pk=\"=\"",
        "pk=\"AAAA\"",
    ] {
        let file = format!(
            "{BODY}<seal seal=\"1\" ka=\"ec\" d=\"example.com\" {attrs} s=\"QUJDREVGR0g=\"/>\n"
        );
        let r = kit.verify("m.txt", file.as_bytes());
        assert_eq!(statuses(&r), vec![RecordStatus::Invalid], "{attrs}: {r:#?}");
    }
    // Missing required fields.
    for rec in [
        "<seal ka=\"ec\" d=\"example.com\" s=\"QUJD\"/>",
        "<seal seal=\"1\" d=\"example.com\" s=\"QUJD\"/>",
        "<seal seal=\"1\" ka=\"ec\" s=\"QUJD\"/>",
        "<seal seal=\"1\" ka=\"ec\" d=\"a.com\" d=\"b.com\" s=\"QUJD\"/>",
    ] {
        let r = kit.verify("m.txt", format!("{BODY}{rec}\n").as_bytes());
        assert_eq!(statuses(&r), vec![RecordStatus::Invalid], "{rec}");
    }
}

/* ---------------------------------------------------------------
5.6 Revocation date comparison
--------------------------------------------------------------- */

#[test]
fn revocation_dates_are_compared_as_times() {
    let key = Arc::new(SigningKey::generate(KeyAlg::Ec(Curve::P256)).unwrap());
    let base = seal::sign_local::dns_txt(&key, "1", None, None).unwrap();
    let kit = Kit::from_key(key, "");
    let signed = kit.sign("a.txt", BODY.as_bytes(), &kit.params());
    let now = SystemTime::now();
    let day = Duration::from_secs(86400);
    let iso = |t: SystemTime| {
        let s = format_sigdate(t, 0);
        format!(
            "{}-{}-{}T{}:{}:{}Z",
            &s[0..4],
            &s[4..6],
            &s[6..8],
            &s[8..10],
            &s[10..12],
            &s[12..14]
        )
    };
    for (r, expect) in [
        (format_sigdate(now + day, 0), RecordStatus::Valid), // revoked tomorrow
        (iso(now + day), RecordStatus::Valid),               // different format, same rule
        (format_sigdate(now - day, 0), RecordStatus::Revoked),
        (iso(now - day), RecordStatus::Revoked),
        ("20".to_string(), RecordStatus::Revoked), // unparseable: fail closed
        ("next-tuesday".to_string(), RecordStatus::Revoked),
    ] {
        let res = DnsResolver::from_txt(&format!("{base} r={r}")).unwrap();
        let rep = verify_with(&res, "a.txt", &signed);
        assert_eq!(statuses(&rep), vec![expect], "r={r}");
    }

    // An undated signature cannot prove it predates a dated revocation.
    let mut p = kit.params();
    p.sf = seal::seal_parse::SigFormat::parse("HEX").unwrap();
    let undated = kit.sign("a.txt", BODY.as_bytes(), &p);
    let res = DnsResolver::from_txt(&format!("{base} r={}", format_sigdate(now + day, 0))).unwrap();
    assert_eq!(
        statuses(&verify_with(&res, "a.txt", &undated)),
        vec![RecordStatus::Revoked]
    );

    // A malformed signing date ("20" as in the review) is rejected.
    let file = format!(
        "{BODY}<seal seal=\"1\" ka=\"ec\" sf=\"date:hex\" d=\"example.com\" s=\"20:abcdef\"/>\n"
    );
    assert_eq!(
        statuses(&kit.verify("d.txt", file.as_bytes())),
        vec![RecordStatus::Invalid]
    );
}

/* ---------------------------------------------------------------
4.6 Timestamp alteration
--------------------------------------------------------------- */

#[test]
fn backdated_file_timestamp_is_flagged() {
    let kit = Kit::ec();
    let signed = kit.sign("a.txt", BODY.as_bytes(), &kit.params());
    let opts = VerifyOptions {
        resolver: &kit.resolver,
    };
    let two_hours_ago = SystemTime::now() - Duration::from_secs(7200);
    let r = verify_bytes(&opts, "a.txt", &signed, Some(two_hours_ago));
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("timestamp appears to have been altered")),
        "{r:#?}"
    );
    // The signature itself is still valid (file contents unchanged).
    assert_eq!(statuses(&r), vec![RecordStatus::Valid]);
    let r = verify_bytes(&opts, "a.txt", &signed, Some(SystemTime::now()));
    assert!(!r.warnings.iter().any(|w| w.contains("altered")));
}

/* ---------------------------------------------------------------
Other SEAL-C bugs found while porting
--------------------------------------------------------------- */

#[test]
fn truncated_jpeg_is_not_signed() {
    // SEAL-C wrote the SEAL block at offset 0 when no SOS marker existed.
    let kit = Kit::ec();
    let jpg = fixture("test-unsigned.jpg");
    let sos = jpg.windows(2).position(|w| w == b"\xff\xda").unwrap();
    let err = kit
        .try_sign("t.jpg", &jpg[..sos], &kit.params())
        .unwrap_err();
    assert!(err.contains("truncated"), "{err}");
}

#[test]
fn zip_comment_overflow_is_refused() {
    // SEAL-C checked the 64 KiB limit before adding the record.
    let kit = Kit::ec();
    let comment = vec![b'x'; 0xffff - 100];
    let mut z = b"PK\x05\x06".to_vec();
    z.extend_from_slice(&[0u8; 16]);
    z.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    z.extend_from_slice(&comment);
    let err = kit.try_sign("big.zip", &z, &kit.params()).unwrap_err();
    assert!(err.contains("too long"), "{err}");
}

#[test]
fn hostile_inputs_never_panic() {
    // Truncations and byte flips of signed files of every format.
    let kit = Kit::ec();
    for name in FIXTURES {
        let signed = kit.sign(name, &fixture(name), &kit.params());
        let step = (signed.len() / 97).max(1);
        for cut in (0..signed.len()).step_by(step) {
            let _ = kit.verify(name, &signed[..cut]);
            let mut t = signed.clone();
            t[cut] = t[cut].wrapping_add(0x41);
            let _ = kit.verify(name, &t);
        }
    }
    let _ = hex_encode(&[], false);
}
