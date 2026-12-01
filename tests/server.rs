//! Tests for the web service: verification page/API, file signing,
//! the SEAL remote-signing protocol and concurrent operation.

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;

use common::*;
use seal::seal_dns::DnsResolver;
use seal::seal_server::{start, ServerConfig, ServerHandle};
use seal::sign_remote::RemoteSigner;
use seal::sign_verify::{FileReport, RecordStatus, VerifyOptions};
use serde_json::Value;

fn server(kit: Option<&Kit>, workers: usize, api_keys: &[&str]) -> ServerHandle {
    let resolver = match kit {
        Some(k) => DnsResolver::from_txt(&k.dns).unwrap(),
        None => DnsResolver::offline(),
    };
    let mut cfg = ServerConfig::new(Arc::new(resolver));
    cfg.bind = "127.0.0.1:0".into();
    cfg.workers = workers;
    cfg.api_keys = api_keys.iter().map(|s| s.to_string()).collect();
    if let Some(k) = kit {
        cfg.key = Some(k.key.clone());
        cfg.sign_defaults = k.params();
    }
    start(cfg).unwrap()
}

fn url(h: &ServerHandle, path: &str) -> String {
    format!("http://{}{path}", h.addr)
}

fn post_file(h: &ServerHandle, path: &str, body: &[u8]) -> ureq::Response {
    match ureq::post(&url(h, path))
        .set("Content-Type", "application/octet-stream")
        .send_bytes(body)
    {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => panic!("{e}"),
    }
}

fn body_bytes(r: ureq::Response) -> Vec<u8> {
    let mut v = Vec::new();
    r.into_reader().read_to_end(&mut v).unwrap();
    v
}

/// Send a raw HTTP request (to control Host / Origin headers).
fn raw(addr: SocketAddr, request: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(request.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

#[test]
fn status_page_and_assets() {
    let kit = Kit::ec();
    let h = server(Some(&kit), 3, &[]);
    let s: Value = ureq::get(&url(&h, "/api/status"))
        .call()
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(s["signing"], true);
    assert_eq!(s["domain"], DOMAIN);
    assert_eq!(s["concurrent"], true);
    assert_eq!(s["workers"], 3);

    let page = ureq::get(&url(&h, "/")).call().unwrap();
    let csp = page.header("Content-Security-Policy").unwrap().to_string();
    assert!(csp.contains("default-src 'none'"));
    assert!(page.into_string().unwrap().contains("SEAL Verifier"));
    for asset in ["/app.js", "/style.css"] {
        assert_eq!(ureq::get(&url(&h, asset)).call().unwrap().status(), 200);
    }
    h.stop();
}

#[test]
fn verify_endpoint() {
    let kit = Kit::ec();
    let signed = kit.sign("a.jpg", &fixture("test-unsigned.jpg"), &kit.params());
    let h = server(Some(&kit), 1, &[]);
    let r = post_file(&h, "/api/verify?name=a.jpg", &signed);
    assert_eq!(r.status(), 200);
    let v: Value = r.into_json().unwrap();
    assert_eq!(v["records"][0]["status"], "valid");
    assert_eq!(v["return_code"], 0);
    assert_eq!(v["file"], "a.jpg");

    let unsigned = post_file(
        &h,
        "/api/verify?name=u.txt",
        &fixture("test-unsigned-LF.txt"),
    );
    let v: Value = unsigned.into_json().unwrap();
    assert_eq!(v["return_code"], 2);
    h.stop();
}

#[test]
fn verify_with_supplied_dns_record() {
    let kit = Kit::ec();
    let signed = kit.sign("a.txt", &fixture("test-unsigned-LF.txt"), &kit.params());
    let h = server(None, 1, &[]); // offline, no key
    let v: Value = post_file(&h, "/api/verify", &signed).into_json().unwrap();
    assert_eq!(v["records"][0]["status"], "not_validated");
    let v: Value = ureq::post(&url(&h, "/api/verify"))
        .set("X-Seal-Dns", &kit.dns)
        .send_bytes(&signed)
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(v["records"][0]["status"], "valid");
    // Timestamp check via the browser's lastModified.
    let old = (std::time::SystemTime::now() - std::time::Duration::from_secs(7200))
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let v: Value = ureq::post(&url(&h, &format!("/api/verify?mtime={old}")))
        .set("X-Seal-Dns", &kit.dns)
        .send_bytes(&signed)
        .unwrap()
        .into_json()
        .unwrap();
    assert!(v["warnings"].to_string().contains("altered"));
    h.stop();
}

#[test]
fn sign_endpoint_signs_every_format() {
    let kit = Kit::ec();
    let h = server(Some(&kit), 2, &[]);
    for name in FIXTURES {
        let r = post_file(
            &h,
            &format!("/api/sign?name={name}&info=via%20server&copyright=me"),
            &fixture(name),
        );
        assert_eq!(r.status(), 200, "{name}");
        assert!(r.header("Content-Disposition").unwrap().contains("-seal"));
        let out = body_bytes(r);
        let rep = kit.verify(name, &out);
        assert_valid(&rep);
        assert_eq!(rep.records[0].info.as_deref(), Some("via server"));
        assert_eq!(rep.records[0].copyright.as_deref(), Some("me"));
    }
    // Errors are reported, not crashes.
    let r = post_file(
        &h,
        "/api/sign?name=x.bin",
        b"\x00\x01\x02 not a supported format",
    );
    assert_eq!(r.status(), 422);
    h.stop();
}

#[test]
fn signing_requires_a_key_and_the_api_key() {
    let h = server(None, 1, &[]);
    assert_eq!(
        post_file(&h, "/api/sign", b"hello world text\n").status(),
        403
    );
    h.stop();

    let kit = Kit::ec();
    let h = server(Some(&kit), 1, &["s3cret"]);
    assert_eq!(
        post_file(&h, "/api/sign?name=a.txt", b"hello world text\n").status(),
        401
    );
    let r = ureq::post(&url(&h, "/api/sign?name=a.txt"))
        .set("X-Api-Key", "wrong")
        .send_bytes(b"hello world text\n");
    assert!(matches!(r, Err(ureq::Error::Status(401, _))));
    let r = ureq::post(&url(&h, "/api/sign?name=a.txt"))
        .set("Authorization", "Bearer s3cret")
        .send_bytes(b"hello world text\n")
        .unwrap();
    assert_valid(&kit.verify("a.txt", &body_bytes(r)));
    // Verification never needs the key.
    assert_eq!(
        post_file(&h, "/api/verify", b"hello world text\n").status(),
        200
    );
    h.stop();
}

#[test]
fn remote_signing_protocol_with_the_sealtool_client() {
    let kit = Kit::ec();
    let h = server(Some(&kit), 2, &["k1"]);
    let remote = RemoteSigner::new(&url(&h, "/sign"), Some("k1"), "ec").unwrap();
    let opts = VerifyOptions {
        resolver: &kit.resolver,
    };
    for name in FIXTURES {
        let mut p = kit.params();
        // '&' and '=' in the id must not inject form fields.
        p.id = Some("bob&apikey=bogus&ka=rsa".into());
        let out = seal::formats::sign_bytes(&opts, name, &fixture(name), &p, &remote)
            .unwrap()
            .output;
        let rep = kit.verify(name, &out);
        assert_valid(&rep);
        assert_eq!(
            rep.records[0].user_id.as_deref(),
            Some("bob&apikey=bogus&ka=rsa")
        );
    }
    // Wrong API key / key algorithm.
    let bad = RemoteSigner::new(&url(&h, "/sign"), Some("nope"), "ec").unwrap();
    let e = seal::formats::sign_bytes(&opts, "a.txt", BODY_TXT, &kit.params(), &bad)
        .err()
        .unwrap();
    assert!(e.0.contains("API key"), "{e}");
    let rsa = RemoteSigner::new(&url(&h, "/sign"), Some("k1"), "rsa").unwrap();
    let e = seal::formats::sign_bytes(&opts, "a.txt", BODY_TXT, &kit.params(), &rsa)
        .err()
        .unwrap();
    assert!(e.0.contains("ka=ec"), "{e}");
    // Raw protocol: size query, then a malformed digest.
    let v: Value = ureq::post(&url(&h, "/sign"))
        .send_form(&[
            ("seal", "1"),
            ("apikey", "k1"),
            ("ka", "ec"),
            ("sf", "base64"),
        ])
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(v["sigsize"], 96);
    let r = ureq::post(&url(&h, "/sign")).send_form(&[("apikey", "k1"), ("digest", "abcd")]);
    assert!(matches!(r, Err(ureq::Error::Status(400, _))));
    h.stop();
}

const BODY_TXT: &[u8] = b"some text that will be signed\n";

#[test]
fn cross_origin_and_rebinding_requests_are_refused() {
    let kit = Kit::ec();
    let h = server(Some(&kit), 1, &[]);
    let port = h.addr.port();
    let body = "hello world text\n";
    let evil_origin = raw(
        h.addr,
        &format!("POST /api/sign HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://evil.example\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()),
    );
    assert!(evil_origin.starts_with("HTTP/1.1 403"), "{evil_origin}");
    let rebinding = raw(
        h.addr,
        &format!("GET /api/status HTTP/1.1\r\nHost: attacker.example:{port}\r\nConnection: close\r\n\r\n"),
    );
    assert!(rebinding.starts_with("HTTP/1.1 403"), "{rebinding}");
    let same_origin = raw(
        h.addr,
        &format!("POST /api/sign?name=a.txt HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: http://localhost:{port}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()),
    );
    assert!(same_origin.starts_with("HTTP/1.1 200"), "{same_origin}");
    h.stop();
}

#[test]
fn upload_limit_is_enforced() {
    let mut cfg = ServerConfig::new(Arc::new(DnsResolver::offline()));
    cfg.bind = "127.0.0.1:0".into();
    cfg.max_upload = 1000;
    let h = start(cfg).unwrap();
    assert_eq!(
        post_file(&h, "/api/verify", &vec![b'a'; 1001]).status(),
        413
    );
    assert_eq!(post_file(&h, "/api/verify", &vec![b'a'; 999]).status(), 200);
    h.stop();
}

fn hammer(h: &ServerHandle, kit: &Kit, threads: usize, per_thread: usize) {
    std::thread::scope(|s| {
        for t in 0..threads {
            s.spawn(move || {
                for i in 0..per_thread {
                    let name = FIXTURES[(t + i) % FIXTURES.len()];
                    let r = post_file(
                        h,
                        &format!("/api/sign?name={name}&info=t{t}i{i}"),
                        &fixture(name),
                    );
                    assert_eq!(r.status(), 200);
                    let out = body_bytes(r);
                    let v: Value = post_file(h, "/api/verify", &out).into_json().unwrap();
                    assert_eq!(v["records"][0]["status"], "valid", "{v}");
                    assert_eq!(v["records"][0]["info"], format!("t{t}i{i}"));
                    let local: FileReport = kit.verify(name, &out);
                    assert_eq!(local.records[0].status, RecordStatus::Valid);
                }
            });
        }
    });
}

#[test]
fn concurrent_mode_handles_parallel_signing_and_verifying() {
    let kit = Kit::ec();
    let h = server(Some(&kit), 6, &[]);
    hammer(&h, &kit, 12, 4);
    h.stop();
}

#[test]
fn concurrent_mode_with_rsa() {
    let kit = Kit::new(seal::sign::KeyAlg::Rsa(2048));
    let h = server(Some(&kit), 4, &[]);
    hammer(&h, &kit, 8, 2);
    h.stop();
}

#[test]
fn sequential_mode_serves_many_clients() {
    let kit = Kit::ec();
    let h = server(Some(&kit), 1, &[]);
    hammer(&h, &kit, 6, 2);
    h.stop();
}
