# SEAL-rs

A memory-safe Rust implementation of **SEAL** (Secure Evidence Attribution Label), the open
standard for signing media so that anyone can check who signed a file and that it has not
changed since. SEAL-rs is a port of [SEAL-C](https://github.com/hackerfactor/SEAL-C), the
reference implementation in C. Its source files keep the same names and layout as SEAL-C.
It also fixes the vulnerabilities found in our source code review of SEAL-C, plus the
**null signature attack**.

SEAL-rs supports three formats: **plain text, JPEG and ZIP**. It produces and accepts the same
SEAL records as SEAL-C. We tested this in both directions against SEAL-C (EC and RSA keys,
several signature formats); see [Interoperability](#interoperability).

It has three parts:

| Part | What it does |
|---|---|
| `sealtool` | Command-line tool: generate keys, sign, verify. Same flags as SEAL-C's `sealtool`, plus `-j N` to process files in parallel. |
| `sealserver` | Local web page for verifying files, and an optional signing server that signs any file sent to it. Signs and verifies concurrently when `--concurrent` is set. |
| `seal` (library) | The implementation both programs use. |

## Quick start

```sh
cargo build --release
export PATH="$PWD/target/release:$PATH"

# 1. Generate a key pair and the DNS TXT record for it
sealtool -g -K ec -k seal-private.pem -D seal-public.dns

# 2. Sign files (the record names the domain that publishes the key)
sealtool -s -d example.com -k seal-private.pem photo.jpg notes.txt archive.zip
#   -> photo-seal.jpg  notes-seal.txt  archive-seal.zip

# 3. Verify. Without -D the public key is looked up in DNS for example.com.
sealtool -D seal-public.dns photo-seal.jpg notes-seal.txt archive-seal.zip
```

```
[photo-seal.jpg]
 SEAL record #1 is valid
  Signature Spans: Start of file to end of file
  Signed on 2026-12-01 17:42:29 GMT
  Signed By: example.com
```

To publish the key, add the contents of `seal-public.dns` as a DNS TXT record for `example.com`.

`sealtool` will prompt for a password to encrypt the private key. Leave it blank for no password,
or set `SEAL_PASSWORD` / `--password-file` for scripts. Keys are written with mode `0600`.

## Verification web page and signing server

```sh
# Verify only (opens nothing on the network except DNS lookups)
sealserver
# -> open http://127.0.0.1:8080/

# Verify + sign every file sent to it, one request at a time
sealserver -k seal-private.pem -d example.com

# ... signing and verifying in parallel with 8 workers, requiring an API key
sealserver -k seal-private.pem -d example.com --concurrent -w 8 --apikey "$(openssl rand -hex 16)"
```

On the web page you can drop several files at once to verify them. You can also paste a DNS TXT
value to check files against a specific key, without DNS. When signing is enabled, a **Sign** tab
appears: the signed copies download straight away, and each one is verified as it comes back.

The server's HTTP API:

| Method & path | Body | Response |
|---|---|---|
| `GET /api/status` | | JSON: version, whether signing is on, domain, key type, workers |
| `POST /api/verify?name=f.jpg[&mtime=ms]` | the file | JSON verification report. Optional `X-Seal-Dns` header: a DNS TXT value to verify against. |
| `POST /api/sign?name=f.jpg[&info=&copyright=&comment=&id=&append=1]` | the file | the signed file (`Content-Disposition` gives the name) |
| `POST /sign` | form: `seal=1&ka=&kv=&da=&sf=&id=&apikey=[&digest=hex]` | SEAL remote-signing protocol: `{"sigsize":N,"signature":"..."}` |

`/sign` uses the same protocol as remote SEAL signing services. Both SEAL-rs and SEAL-C clients
can therefore sign through it:

```sh
sealtool -S -u http://127.0.0.1:8080/sign -a "$APIKEY" -d example.com -i alice photo.jpg
```

**Concurrency.** By default (`sealserver` without `--concurrent`), requests are handled one
at a time. With `--concurrent`, a pool of worker threads (`-w N`; the default is the number of
CPUs) signs and verifies in parallel. There is no global state: the signing key is an immutable
`Arc<SigningKey>`, and the DNS cache belongs to the resolver and is behind a lock. On the command
line, `sealtool -j N` does the same for a list of files and still prints results in input order.

**Hardening.** The signing server will sign whatever it receives, so it is locked down:
- It listens on `127.0.0.1` by default.
- API keys are optional and compared in constant time.
- Browser requests from another origin get a 403, which blocks CSRF from other sites.
- On loopback, the `Host` header must be `localhost`, `127.0.0.1` or `[::1]`, which blocks DNS rebinding.
- Uploads are size-limited (`--max-upload-mb`).
- The page is served with a strict Content-Security-Policy, and all text is rendered with `textContent`.

## Command-line reference

See [doc/flags.md](doc/flags.md). The most common options:

| Option | Meaning |
|---|---|
| `-g` | generate keys (`-K ec\|P-384\|P-521\|rsa\|rsa-4096`, `-k key.pem`, `-D dns.txt`, `-p` for inline/`pkd` mode) |
| `-s` / `-S` | sign with a local key / a remote signer (`-u url -a apikey`) |
| `-d domain` | domain whose DNS TXT record holds the public key |
| `-D file` | verify against this DNS TXT value instead of DNS (implies `--no-net`) |
| `-O append` | leave room for more signatures (don't finalize the file) |
| `-p` | put the public key in the record (`pk=`); DNS then only needs a digest (`pkd=`) |
| `--sf` | signature format: `[date[N]:](HEX\|hex\|base64)`; default `date:HEX` |
| `-j N` | process N files concurrently |
| `--json` | machine-readable reports |

Exit status bits are the same as SEAL-C's: `0x01` invalid, `0x02` unsigned, `0x04` not validated,
`0x08` unauthenticated, `0x10` revoked, `0x80` error. `0` means every file was valid.

## Security fixes

[doc/SECURITY.md](doc/SECURITY.md) has the details and the test that covers each item. Summary:

| Issue in SEAL-C | SEAL-rs |
|---|---|
| **Null signature attack.** `s="="`, `s="A"` or `s="===="` decode to zero bytes, and SEAL-C crashes dereferencing NULL. A record signed over an empty byte range (`b="F~F"`) can be pasted onto *any* file, and SEAL-C reports it **valid** (exit 0). A record with no `s=` is silently skipped. | Every form is rejected as **invalid**: empty or zero-byte signatures, all-zero signatures, a missing `s=`, and byte ranges that cover nothing. Also, every byte of the record except the signature must be signed. `regression/attack-null-range.txt` is a real SEAL-C forgery. |
| 5.1 Revoked key bypass (pointer comparison made the revocation check dead code) | Keys are compared by bytes, and revocation is checked for every authenticating DNS record, inline keys included. |
| 5.2 RSA padding bypass (the verify path was chosen from `ka=`, not from the key) | Verification is chosen by the key's actual type, which must match `ka=`, for DNS **and** inline keys. Upstream still skips this check for inline keys. |
| 5.3 Global private key (not thread safe) | No globals. Keys and DNS caches are owned values, shared safely with `Arc`. |
| 5.4 Memory leak and logic bug in `SealMove` | An owned field store whose invariants are checked by Kani proofs. |
| 5.5 NULL dereference when `sf=` is missing (also when `b=` is missing) | Missing optional fields take the spec defaults. Malformed ones are errors, never crashes. |
| 5.6 Revocation dates compared with a prefix `strncmp` | Dates are parsed and compared as points in time. An unreadable revocation date counts as revoked. |
| 4.6 Timestamp alteration | Signatures are dated by default (`sf=date:HEX`). The verifier warns when a file's modification time is earlier than its signed time. |

Other SEAL-C bugs found while porting and fixed here:
- Signing a truncated JPEG wrote the record in front of the `FFD8` marker.
- The ZIP comment length could overflow.
- A self-extracting zip got a signature that SEAL-C itself could not verify.
- MPF offsets were compared in the wrong coordinate space.
- Remote-signing form fields were not URL-encoded (parameter injection).
- With a newline-terminated `--dnsfile`, inline signatures could not be authenticated.

## Project layout

File names follow SEAL-C (`seal-parse.cpp` → `src/seal-parse.rs`, and so on):

```
src/
  seal.rs            field store (seal.cpp) + Kani proofs
  seal-parse.rs      record parser, encodings, dates (seal-parse.cpp)
  seal-dns.rs        DNS TXT lookup and cache (seal-dns.cpp)
  seal-inline.rs     inline public keys (seal-inline.cpp)
  sign.rs            key types and crypto (sign.hpp + OpenSSL glue)
  sign-digest.rs     b= ranges and digests (sign-digest.cpp)
  sign-record.rs     building records (sign-record.cpp)
  sign-sign.rs       generic signing step (sign-sign.cpp)
  sign-local.rs      local keys, key generation (sign-local.cpp)
  sign-remote.rs     remote signing client (sign-remote.cpp)
  sign-verify.rs     verification (sign-verify.cpp)
  files.rs           file I/O (files.cpp)
  formats.rs         format detection and dispatch (formats.hpp)
  format-jpeg.rs     JPEG (format-jpeg.cpp)
  format-text.rs     text / XML (format-text.cpp)
  format-zip.rs      ZIP (format-zip.cpp)
  seal-server.rs     web service (new)
  sealtool.rs        CLI (sealtool.cpp)
  sealserver.rs      server binary (new)
  web/               verification page (HTML/CSS/JS, embedded in the binary)
tests/               integration tests (see tests/README.md)
regression/          test files (from SEAL-C) and attack samples
doc/                 flags.md, SECURITY.md
```

There is no `unsafe` code (`#![forbid(unsafe_code)]`). Cryptography uses the pure-Rust RustCrypto
crates (`p256`, `p384`, `p521`, `rsa`, `sha2`, `pkcs8`).

## Testing

```sh
cargo test                     # unit, integration, vulnerability, server and CLI tests
cargo kani --lib               # bounded model checking of the field store (needs Kani)
SEALC_BIN=/path/to/SEAL-C/bin/sealtool cargo test --test interop_seal_c   # cross-check with SEAL-C
```

See [tests/README.md](tests/README.md) for what each suite covers.

### Interoperability

`tests/interop_seal_c.rs` signs every fixture with SEAL-rs and verifies it with SEAL-C, then does
the reverse. It covers EC (P-256) and RSA keys, the `date:HEX`, `date3:base64`, `base64` and `hex`
formats, and records carrying user IDs. The records match SEAL-C's byte offsets exactly. Inline
records (`pk=`/`pkd=`) interoperate too. One SEAL-C caveat: SEAL-C cannot authenticate inline
records against its *own* `--dnsfile` when the file ends with a newline, which `sealtool -g` always
writes. Use real DNS, or strip the newline.

## Limitations

- Only text, JPEG and ZIP files. Other formats SEAL-C supports (PNG, PDF, MP4, ...) are reported
  as unknown.
- SEAL records stored inside JPEG EXIF tags are not scanned. Records in APPn and comment blocks are.
- Sidecar files, `src=`/`srcd=` source references and `ext.*=` external references are not implemented.
- Supported keys are RSA (2048–16384 bits) and EC P-256, P-384 and P-521. SEAL-C also accepts
  other OpenSSL curves.
- The RSA implementation (`rsa` crate) is not constant-time: RUSTSEC-2023-0071, the "Marvin"
  timing side channel. Signing uses blinding, but for a network-facing signing server prefer the
  default EC keys.
- File-system timestamps are not signed. The verifier can only notice a modification time that
  is *earlier* than the signing time (for example a backdated file). It cannot detect a later one.

## License

MIT. See [LICENSE](LICENSE). Portions are derived from SEAL-C, Copyright (c) 2024 Hacker Factor,
Dr. Neal Krawetz (MIT).
