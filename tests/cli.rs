//! End-to-end tests of the `sealtool` binary.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use common::*;

fn sealtool() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sealtool"));
    c.env("SEAL_PASSWORD", "");
    c
}

fn workdir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(dir: &Path, args: &[&str]) -> Output {
    sealtool().current_dir(dir).args(args).output().unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn copy_fixtures(dir: &Path) -> Vec<String> {
    FIXTURES
        .iter()
        .map(|f| {
            std::fs::write(dir.join(f), fixture(f)).unwrap();
            f.to_string()
        })
        .collect()
}

#[test]
fn generate_sign_verify_in_parallel() {
    let d = workdir("roundtrip");
    let g = run(&d, &["-g", "-K", "P-256", "-k", "key.pem", "-D", "key.dns"]);
    assert_eq!(code(&g), 0, "{g:?}");
    assert!(std::fs::read_to_string(d.join("key.dns"))
        .unwrap()
        .starts_with("seal=1 kv=1 ka=ec p="));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(d.join("key.pem"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o077,
            0,
            "private key must not be group/world readable"
        );
    }
    // Refuses to overwrite the DNS file.
    assert_eq!(
        code(&run(&d, &["-g", "-k", "key.pem", "-D", "key.dns"])),
        0x80
    );

    let files = copy_fixtures(&d);
    let mut args = vec![
        "-s",
        "-j",
        "4",
        "-d",
        "example.com",
        "-k",
        "key.pem",
        "--info",
        "cli test",
    ];
    args.extend(files.iter().map(String::as_str));
    let s = run(&d, &args);
    assert_eq!(
        code(&s),
        0,
        "{}{}",
        stdout(&s),
        String::from_utf8_lossy(&s.stderr)
    );
    // Output keeps the input order even with -j.
    let out = stdout(&s);
    let positions: Vec<usize> = files
        .iter()
        .map(|f| out.find(f.as_str()).unwrap())
        .collect();
    assert!(positions.windows(2).all(|w| w[0] < w[1]), "{out}");

    let signed: Vec<String> = files
        .iter()
        .map(|f| seal::files::make_filename("./%b-seal%e", f))
        .collect();
    let mut vargs = vec!["-j", "3", "-D", "key.dns"];
    vargs.extend(signed.iter().map(String::as_str));
    let v = run(&d, &vargs);
    assert_eq!(code(&v), 0, "{}", stdout(&v));
    assert_eq!(stdout(&v).matches("is valid").count(), FIXTURES.len());

    // Tampering sets the "invalid" bit.
    let p = d.join("test-unsigned-LF-seal.txt");
    let mut t = std::fs::read(&p).unwrap();
    t[3] ^= 1;
    std::fs::write(&p, t).unwrap();
    let v = run(&d, &["-D", "key.dns", "test-unsigned-LF-seal.txt"]);
    assert_eq!(code(&v) & 0x01, 0x01, "{}", stdout(&v));
}

#[test]
fn exit_codes() {
    let d = workdir("codes");
    copy_fixtures(&d);
    // Unsigned file.
    assert_eq!(code(&run(&d, &["--no-net", "test-unsigned.jpg"])), 0x02);
    // Missing file.
    assert_eq!(code(&run(&d, &["--no-net", "does-not-exist.txt"])), 0x80);
    // Signed, but no key available offline.
    assert_eq!(code(&run(&d, &["-g", "-k", "k.pem", "-D", "k.dns"])), 0);
    assert_eq!(
        code(&run(
            &d,
            &[
                "-s",
                "-d",
                "example.com",
                "-k",
                "k.pem",
                "test-unsigned.zip"
            ]
        )),
        0
    );
    assert_eq!(
        code(&run(&d, &["--no-net", "test-unsigned-seal.zip"])),
        0x04
    );
    // Null-range forgery made with SEAL-C: invalid here (SEAL-C exits 0).
    std::fs::write(d.join("attack.txt"), fixture("attack-null-range.txt")).unwrap();
    std::fs::write(d.join("attack.dns"), fixture("attack-null-range.dns")).unwrap();
    let a = run(&d, &["-D", "attack.dns", "attack.txt"]);
    assert_eq!(code(&a) & 0x01, 0x01, "{}", stdout(&a));
    assert!(stdout(&a).contains("covers no data"));
}

#[test]
fn json_output_and_lists() {
    let d = workdir("json");
    copy_fixtures(&d);
    let o = run(
        &d,
        &[
            "--no-net",
            "--json",
            "test-unsigned-LF.txt",
            "test-unsigned.jpg",
        ],
    );
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 2);
    assert_eq!(v[0]["return_code"], 2);
    assert!(stdout(&run(&d, &["-K", "list"])).contains("P-384"));
    assert!(stdout(&run(&d, &["-A", "list"])).contains("sha512"));
}

#[test]
fn append_option_and_inline() {
    let d = workdir("append");
    copy_fixtures(&d);
    assert_eq!(
        code(&run(&d, &["-g", "-p", "-k", "k.pem", "-D", "k.dns"])),
        0
    );
    assert!(std::fs::read_to_string(d.join("k.dns"))
        .unwrap()
        .contains("pkd="));
    let s = run(
        &d,
        &[
            "-s",
            "-p",
            "-O",
            "append",
            "-d",
            "example.com",
            "-k",
            "k.pem",
            "-o",
            "%b-1%e",
            "test-unsigned.jpg",
        ],
    );
    assert_eq!(code(&s), 0, "{s:?}");
    let s = run(
        &d,
        &[
            "-s",
            "-p",
            "-d",
            "example.com",
            "-k",
            "k.pem",
            "-o",
            "%b-2%e",
            "test-unsigned-1.jpg",
        ],
    );
    assert_eq!(code(&s), 0, "{s:?}");
    let v = run(&d, &["-v", "-D", "k.dns", "test-unsigned-1-2.jpg"]);
    assert_eq!(code(&v), 0, "{}", stdout(&v));
    assert_eq!(stdout(&v).matches("is valid").count(), 2);
    assert!(stdout(&v).contains("Inline (confirmed by File)"));
}

#[test]
fn remote_signing_through_sealserver() {
    let kit = Kit::ec();
    let mut cfg =
        seal::seal_server::ServerConfig::new(Arc::new(seal::seal_dns::DnsResolver::offline()));
    cfg.bind = "127.0.0.1:0".into();
    cfg.key = Some(kit.key.clone());
    cfg.sign_defaults = kit.params();
    cfg.api_keys = vec!["abc".into()];
    let h = seal::seal_server::start(cfg).unwrap();

    let d = workdir("remote");
    copy_fixtures(&d);
    std::fs::write(d.join("k.dns"), &kit.dns).unwrap();
    let api = format!("http://{}/sign", h.addr);
    let s = run(
        &d,
        &[
            "-S",
            "-u",
            &api,
            "-a",
            "abc",
            "-i",
            "carol",
            "-d",
            "example.com",
            "test-unsigned-CRLF.txt",
            "test-unsigned.zip",
        ],
    );
    assert_eq!(
        code(&s),
        0,
        "{}{}",
        stdout(&s),
        String::from_utf8_lossy(&s.stderr)
    );
    let v = run(
        &d,
        &[
            "-D",
            "k.dns",
            "test-unsigned-CRLF-seal.txt",
            "test-unsigned-seal.zip",
        ],
    );
    assert_eq!(code(&v), 0, "{}", stdout(&v));
    assert_eq!(stdout(&v).matches("for user carol").count(), 2);
    h.stop();
}
