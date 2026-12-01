# Tests

Run everything with `cargo test`.

| Suite | Covers |
|---|---|
| unit tests (`src/*.rs`, `#[cfg(test)]`) | Parser state machine (including a 20,000-case fuzz loop), base64/hex/XML decoding, `sf=` grammar, date parsing, `b=` range evaluation, key round trips on every curve and digest, DNS packet parsing (truncated and looping input), JPEG MPF fix-ups, ZIP discovery, filename templates, server URL decoding |
| `sign_verify.rs` | Sign and verify every fixture in `regression/` with EC (P-256/384/521) and RSA keys, all digests and signature formats. Tamper detection (start, middle, end, appended data, record fields). Append chains and finalization. Inline keys with and without DNS. `kv`/`uid` matching. XML processing-instruction placement. CRLF preservation. Zip comments. Self-extracting zips. Encrypted keys |
| `vulnerabilities.rs` | One or more tests per SEAL-C issue: the null-signature family (including the SEAL-C-generated forgery `regression/attack-null-range.txt`), revoked-key bypass, RSA/EC key confusion, concurrent signing with one shared key, field-store rename, missing and malformed fields, revocation dates, timestamp alteration, truncated JPEG, ZIP comment overflow, and hostile inputs that must never panic |
| `server.rs` | Web page and assets (with CSP), `/api/status`, `/api/verify` (including a pasted DNS key and the mtime check), `/api/sign` for every format, API-key auth, CSRF/DNS-rebinding rejection, upload limit, the remote-signing protocol driven by the real `RemoteSigner` client (including `&` injection in `id`), and load tests in concurrent mode (EC and RSA) and sequential mode |
| `cli.rs` | The `sealtool` binary: generate/sign/verify with `-j`, key file permissions, refusal to overwrite, exit codes, JSON output, append and inline mode, and remote signing against an in-process `sealserver` |
| `interop_seal_c.rs` | Cross-checks against an upstream SEAL-C `sealtool` in both directions. Runs only when `SEALC_BIN` is set (see `BUILD.md`) |

`common/mod.rs` holds shared helpers (`Kit` = a key plus its DNS record and resolver).

Fixtures are in `regression/`; see `regression/SOURCE.txt` for where they came from.
