//! Interoperability with the C implementation (SEAL-C).
//!
//! Skipped unless SEALC_BIN points at an upstream `sealtool` binary:
//!   git clone https://github.com/hackerfactor/SEAL-C && make -C SEAL-C
//!   SEALC_BIN=$PWD/SEAL-C/bin/sealtool cargo test --test interop_seal_c -- --nocapture
//!
//! Checks both directions: SEAL-C verifies files signed here, and files
//! signed by SEAL-C verify here (EC and RSA, several signature formats).

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::*;

fn sealc() -> Option<PathBuf> {
    let p = PathBuf::from(std::env::var_os("SEALC_BIN")?);
    p.exists().then_some(p)
}

fn workdir() -> PathBuf {
    let d =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("interop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn rust(dir: &Path, args: &[&str]) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_sealtool"))
        .env("SEAL_PASSWORD", "")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
    )
}

fn c(bin: &Path, dir: &Path, args: &[&str]) -> (i32, String) {
    // SEAL-C prompts for a key password on stdin; an empty line means none.
    let mut child = Command::new(bin)
        .current_dir(dir)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    let _ = child.stdin.take().unwrap().write_all(b"\n");
    let o = child.wait_with_output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
    )
}

#[test]
fn interoperates_with_seal_c() {
    let Some(bin) = sealc() else {
        eprintln!("SEALC_BIN not set; skipping SEAL-C interoperability test");
        return;
    };
    let d = workdir();
    for f in [
        "test-unsigned.jpg",
        "test-unsigned-LF.txt",
        "test-unsigned-CRLF.txt",
        "test-unsigned.zip",
        "test-unsigned-empty.zip",
    ] {
        std::fs::write(d.join(f), fixture(f)).unwrap();
    }
    let files = [
        "test-unsigned.jpg",
        "test-unsigned-LF.txt",
        "test-unsigned-CRLF.txt",
        "test-unsigned.zip",
        "test-unsigned-empty.zip",
    ];

    for (ka, sf) in [
        ("ec", "date:HEX"),
        ("ec", "date3:base64"),
        ("rsa", "base64"),
        ("rsa", "hex"),
    ] {
        let key = format!("{ka}.pem");
        let dns = format!("{ka}.dns");
        if !d.join(&key).exists() {
            assert_eq!(c(&bin, &d, &["-g", "-K", ka, "-k", &key, "-D", &dns]).0, 0);
        }
        // Rust signs with the SEAL-C key; SEAL-C verifies.
        let tag_r = format!("-r-{ka}-{}", sf.replace(':', "_"));
        let out_r = format!("%b{tag_r}%e");
        let mut a = vec![
            "-s",
            "-d",
            "example.com",
            "-k",
            &key,
            "--sf",
            sf,
            "-i",
            "user1",
            "-o",
            &out_r,
        ];
        a.extend(files);
        assert_eq!(rust(&d, &a).0, 0);
        for f in files {
            let signed = seal::files::make_filename(&out_r, f);
            let (code, out) = c(&bin, &d, &["--dnsfile", &dns, &signed]);
            assert_eq!(code, 0, "SEAL-C rejected {signed}:\n{out}");
            assert!(out.contains("is valid"), "{out}");
        }
        // SEAL-C signs; Rust verifies.
        let tag_c = format!("-c-{ka}-{}", sf.replace(':', "_"));
        let out_c = format!("%b{tag_c}%e");
        for f in files {
            let (code, out) = c(
                &bin,
                &d,
                &[
                    "-s",
                    "-d",
                    "example.com",
                    "-k",
                    &key,
                    "--sf",
                    sf,
                    "-i",
                    "user2",
                    "-o",
                    &out_c,
                    f,
                ],
            );
            assert_eq!(code, 0, "SEAL-C failed to sign {f}: {out}");
            let signed = seal::files::make_filename(&out_c, f);
            let (code, out) = rust(&d, &["-D", &dns, &signed]);
            assert_eq!(code, 0, "SEAL-rs rejected {signed}:\n{out}");
            assert!(out.contains("for user user2"), "{out}");
        }
    }
}
