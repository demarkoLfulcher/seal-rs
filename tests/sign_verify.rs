//! Signing and verification round trips for every supported format.

mod common;

use common::*;
use seal::formats::{detect, FileFormat};
use seal::seal_parse::SigFormat;
use seal::sign::{Curve, KeyAlg};
use seal::sign_digest::DigestAlg;
use seal::sign_verify::{rc, RecordStatus};

#[test]
fn every_format_signs_and_verifies_with_ec() {
    let kit = Kit::ec();
    for name in FIXTURES {
        let data = fixture(name);
        let signed = kit.sign(name, &data, &kit.params());
        let r = kit.verify(name, &signed);
        assert_valid(&r);
        assert!(r.finalized, "{name} not finalized");
        assert_eq!(r.records[0].signed_by.as_deref(), Some(DOMAIN));
        assert!(r.records[0].signed_on.is_some(), "default format is dated");
        // The format is unchanged by signing.
        assert_eq!(detect(&signed), detect(&data), "{name}");
    }
}

#[test]
fn every_format_signs_and_verifies_with_rsa() {
    let kit = Kit::new(KeyAlg::Rsa(2048));
    let mut p = kit.params();
    p.sf = SigFormat::parse("base64").unwrap();
    p.da = DigestAlg::Sha512;
    for name in FIXTURES {
        let signed = kit.sign(name, &fixture(name), &p);
        let r = kit.verify(name, &signed);
        assert_valid(&r);
        assert_eq!(r.records[0].key_algorithm.as_deref(), Some("RSA"));
    }
}

#[test]
fn other_curves_digests_and_formats() {
    for curve in [Curve::P384, Curve::P521] {
        let kit = Kit::new(KeyAlg::Ec(curve));
        for (sf, da) in [
            ("hex", DigestAlg::Sha224),
            ("date3:base64", DigestAlg::Sha256),
            ("date9:HEX", DigestAlg::Sha384),
            ("HEX", DigestAlg::Sha512),
        ] {
            let mut p = kit.params();
            p.sf = SigFormat::parse(sf).unwrap();
            p.da = da;
            p.id = Some("alice".into());
            let signed = kit.sign("x.txt", &fixture("test-unsigned-LF.txt"), &p);
            let r = kit.verify("x.txt", &signed);
            assert_valid(&r);
            assert_eq!(r.records[0].user_id.as_deref(), Some("alice"));
        }
    }
}

#[test]
fn any_modification_invalidates() {
    let kit = Kit::ec();
    for name in FIXTURES {
        let signed = kit.sign(name, &fixture(name), &kit.params());
        let n = signed.len();
        // Flip a byte at the start, the middle and the end of the file.
        for pos in [0usize, n / 3, n - 1] {
            let mut t = signed.clone();
            t[pos] ^= 0x01;
            let r = kit.verify(name, &t);
            assert_ne!(r.return_code, 0, "{name}: change at {pos} not detected");
        }
        // Appending data is detected (the signature covers to end of file).
        let mut t = signed.clone();
        t.extend_from_slice(b"appended");
        assert_ne!(
            kit.verify(name, &t).return_code,
            0,
            "{name}: append not detected"
        );
    }
}

#[test]
fn record_fields_are_signed() {
    let kit = Kit::ec();
    let mut p = kit.params();
    p.info = Some("original comment".into());
    let signed = kit.sign("a.txt", &fixture("test-unsigned-LF.txt"), &p);
    let t = patch(&signed, b"original", b"modified");
    let r = kit.verify("a.txt", &t);
    assert_eq!(statuses(&r), vec![RecordStatus::Invalid]);
}

#[test]
fn append_mode_builds_a_signature_chain() {
    let kit = Kit::ec();
    for name in [
        "test-unsigned.jpg",
        "test-unsigned-LF.txt",
        "test-unsigned-CRLF.txt",
    ] {
        let mut p = kit.params();
        p.append = true;
        let one = kit.sign(name, &fixture(name), &p);
        let r1 = kit.verify(name, &one);
        assert_eq!(statuses(&r1), vec![RecordStatus::Valid]);
        assert!(!r1.finalized);
        let two = kit.sign(name, &one, &p);
        p.append = false;
        let three = kit.sign(name, &two, &p);
        let r3 = kit.verify(name, &three);
        assert_eq!(
            statuses(&r3),
            vec![RecordStatus::Valid; 3],
            "{name}: {r3:#?}"
        );
        assert!(r3.finalized);
        // Finalized: no more signatures.
        let err = kit.try_sign(name, &three, &p).unwrap_err();
        assert!(err.contains("finalized"), "{err}");
    }
}

#[test]
fn finalized_files_cannot_be_signed_again() {
    let kit = Kit::ec();
    for name in FIXTURES {
        let signed = kit.sign(name, &fixture(name), &kit.params());
        assert!(
            kit.try_sign(name, &signed, &kit.params()).is_err(),
            "{name}"
        );
    }
}

#[test]
fn zip_does_not_support_append() {
    let kit = Kit::ec();
    let mut p = kit.params();
    p.append = true;
    let err = kit
        .try_sign("z.zip", &fixture("test-unsigned.zip"), &p)
        .unwrap_err();
    assert!(err.contains("appending"));
}

#[test]
fn zip_comment_is_preserved_and_extended() {
    let kit = Kit::ec();
    // Empty zip with an existing comment that does not end in a newline.
    let mut z = b"PK\x05\x06".to_vec();
    z.extend_from_slice(&[0u8; 16]);
    z.extend_from_slice(&11u16.to_le_bytes());
    z.extend_from_slice(b"hello world");
    let signed = kit.sign("c.zip", &z, &kit.params());
    assert!(signed[22..].starts_with(b"hello world\n<seal "));
    let clen = u16::from_le_bytes([signed[20], signed[21]]) as usize;
    assert_eq!(22 + clen, signed.len(), "comment length updated");
    assert_valid(&kit.verify("c.zip", &signed));
}

#[test]
fn zip_appended_to_another_file_uses_zip_relative_offsets() {
    // SEAL-C signed this case with whole-file offsets and could not verify it.
    let kit = Kit::ec();
    let mut f = b"#!/bin/sh\necho self-extracting stub\nexit 0\n".to_vec();
    f.extend_from_slice(&fixture("test-unsigned.zip"));
    let signed = kit.sign("sfx.zip", &f, &kit.params());
    let r = kit.verify("sfx.zip", &signed);
    assert_eq!(statuses(&r), vec![RecordStatus::Valid]);
    assert_eq!(r.records[0].embedded_in.as_deref(), Some("embedded zip #1"));
    assert_eq!(
        r.records[0].signed_bytes[0].0, 43,
        "offsets reported in file coordinates"
    );
    // The archive is valid, but the unsigned stub in front of it is flagged.
    assert_eq!(r.return_code, rc::UNAUTHENTICATED);
    assert!(
        r.warnings.iter().any(|w| w.starts_with("43 bytes")),
        "{:?}",
        r.warnings
    );
}

#[test]
fn xml_text_gets_a_processing_instruction_before_the_root() {
    let kit = Kit::ec();
    let svg = b"<?xml version=\"1.0\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"10\" height=\"10\"><rect width=\"5\" height=\"5\"/></svg>\n";
    let signed = kit.sign("a.svg", svg, &kit.params());
    let text = String::from_utf8(signed.clone()).unwrap();
    let pi = text.find("<?seal ").expect("processing instruction");
    assert!(pi < text.find("<svg").unwrap());
    assert!(text[pi..].contains("?>"));
    assert_valid(&kit.verify("a.svg", &signed));
}

#[test]
fn crlf_text_keeps_crlf() {
    let kit = Kit::ec();
    let signed = kit.sign("c.txt", &fixture("test-unsigned-CRLF.txt"), &kit.params());
    assert!(signed.ends_with(b"\"/>\r\n"));
    let lf = kit.sign("l.txt", &fixture("test-unsigned-LF.txt"), &kit.params());
    assert!(lf.ends_with(b"\"/>\n"));
}

#[test]
fn jpeg_record_is_an_app8_block_before_sos() {
    let kit = Kit::ec();
    let data = fixture("test-unsigned.jpg");
    let signed = kit.sign("a.jpg", &data, &kit.params());
    let pos = signed
        .windows(9)
        .position(|w| &w[..2] == b"\xff\xe8" && &w[4..9] == b"SEAL\0")
        .unwrap();
    let sos = signed.windows(2).position(|w| w == b"\xff\xda").unwrap();
    assert!(pos < sos);
    assert_eq!(
        signed.len(),
        data.len() + 2 + u16::from_be_bytes([signed[pos + 2], signed[pos + 3]]) as usize
    );
}

#[test]
fn inline_public_key_verifies_offline_and_authenticates_with_pkd() {
    let kit = Kit::ec();
    let mut p = kit.params();
    p.inline = true;
    let signed = kit.sign("i.txt", &fixture("test-unsigned-LF.txt"), &p);

    // No DNS at all: signature checks, signer is not authenticated.
    let offline = seal::seal_dns::DnsResolver::offline();
    let r = verify_with(&offline, "i.txt", &signed);
    assert_eq!(statuses(&r), vec![RecordStatus::Unauthenticated]);
    assert_eq!(r.return_code, rc::UNAUTHENTICATED);

    // DNS with a digest of the key (pkd): authenticated.
    let pkd = seal::sign_local::dns_txt(&kit.key, "1", None, Some(DigestAlg::Sha256)).unwrap();
    let res = seal::seal_dns::DnsResolver::from_txt(&pkd).unwrap();
    let r = verify_with(&res, "i.txt", &signed);
    assert_valid(&r);
    assert_eq!(
        r.records[0].key_source.as_deref(),
        Some("Inline (confirmed by File)")
    );

    // DNS for a different key: unauthenticated.
    let other = Kit::ec();
    let r = verify_with(&other.resolver, "i.txt", &signed);
    assert_eq!(statuses(&r), vec![RecordStatus::Unauthenticated]);
}

#[test]
fn wrong_key_is_invalid_and_missing_key_is_not_validated() {
    let kit = Kit::ec();
    let signed = kit.sign("a.txt", &fixture("test-unsigned-LF.txt"), &kit.params());
    let other = Kit::ec();
    let r = verify_with(&other.resolver, "a.txt", &signed);
    assert_eq!(statuses(&r), vec![RecordStatus::Invalid]);
    assert_eq!(r.records[0].message.as_deref(), Some("signature mismatch"));
    let r = verify_with(&seal::seal_dns::DnsResolver::offline(), "a.txt", &signed);
    assert_eq!(statuses(&r), vec![RecordStatus::NotValidated]);
    assert_eq!(r.return_code, rc::NOT_VALIDATED);
}

#[test]
fn kv_and_uid_must_match_dns() {
    let kit = Kit::ec();
    let mut p = kit.params();
    p.kv = "2".into();
    let signed = kit.sign("a.txt", &fixture("test-unsigned-LF.txt"), &p);
    // DNS says kv=1 -> no matching key.
    assert_eq!(
        statuses(&kit.verify("a.txt", &signed)),
        vec![RecordStatus::NotValidated]
    );
    let dns2 = seal::sign_local::dns_txt(&kit.key, "2", Some("u1"), None).unwrap();
    let res = seal::seal_dns::DnsResolver::from_txt(&dns2).unwrap();
    // DNS has uid=u1 but the record has no uid -> no match.
    assert_eq!(
        statuses(&verify_with(&res, "a.txt", &signed)),
        vec![RecordStatus::NotValidated]
    );
    p.uid = Some("u1".into());
    let signed = kit.sign("a.txt", &fixture("test-unsigned-LF.txt"), &p);
    assert_valid(&verify_with(&res, "a.txt", &signed));
}

#[test]
fn unsigned_and_unknown_files() {
    let kit = Kit::ec();
    let r = kit.verify("u.txt", &fixture("test-unsigned-LF.txt"));
    assert!(r.records.is_empty());
    assert_eq!(r.return_code, rc::UNSIGNED);
    assert_eq!(r.messages, vec!["No SEAL signatures found.".to_string()]);
    let r = kit.verify("bin", &[0u8, 1, 2, 3, 0xff, 0xfe, 7, 8, 9, 10]);
    assert_eq!(r.return_code, rc::UNSIGNED);
    assert!(detect(&[0u8; 4]).is_none());
    assert_eq!(detect(&fixture("test-unsigned.zip")), Some(FileFormat::Zip));
}

#[test]
fn encrypted_private_key_signs() {
    let kit = Kit::ec();
    let pem = kit.key.to_pem(Some(b"pw")).unwrap();
    let k2 = seal::sign::SigningKey::from_pem(&pem, Some(b"pw")).unwrap();
    let kit2 = Kit::from_key(std::sync::Arc::new(k2), "");
    let signed = kit2.sign("a.txt", &fixture("test-unsigned-LF.txt"), &kit2.params());
    assert_valid(&kit.verify("a.txt", &signed)); // same public key
}
