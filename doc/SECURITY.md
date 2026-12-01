# Security fixes in SEAL-rs

This document describes each SEAL-C vulnerability that SEAL-rs fixes. For each one it gives
the cause in SEAL-C, the fix in SEAL-rs, and the test that guards it. Section numbers match the
review paper *Source Code Review of SEAL-C and Proposing a Rust Implementation*. "SEAL-C" means
upstream commit `fdcdec8` (2026-09-13), which already contains some of the fixes we reported.
Every SEAL-C behaviour described here was reproduced with that build.

Tests live in `tests/vulnerabilities.rs` unless another file is named.

---

## Null signature attack

A family of "signature over nothing" problems:

| Input | SEAL-C | SEAL-rs |
|---|---|---|
| `sf=base64` with `s="="`, `s="A"`, `s="===="` | **Segmentation fault.** `SealBase64Decode` decodes zero bytes, leaves its output buffer `NULL`, and dereferences it. Any file can crash the validator (DoS). | invalid: "signature decodes to zero bytes (null signature)" |
| `s=""`, `s="   "` | invalid | invalid: "empty signature (null signature)" |
| Signature of all zero bytes | goes to OpenSSL | invalid, rejected before any crypto |
| Record without `s=` | prints "Invalid SEAL record count (0)", the record is ignored, and the file counts as *unsigned* | invalid: "missing signature" |
| **`b="F~F"` (or `S~S`, `f~f`, `""`): the signature covers no bytes** | **Valid, exit code 0.** The record signs the digest of the empty string, so it can be copied onto any file and still verify as signed by the victim domain. `_SealVerifyShowRange` returns early when there are no ranges, so even the exclusion warning is skipped. | invalid: "byte range covers no data" |
| `b="F~1"` (record itself unsigned) | valid, plus an exclusion warning | invalid: "part of the SEAL record is excluded" |

`regression/attack-null-range.txt` is a forgery produced with SEAL-C itself. The record was
signed over `b="F~F"` and pasted under attacker text. SEAL-C prints `SEAL record #1 is valid`
and exits 0. SEAL-rs reports it invalid.

**How SEAL-rs closes it**
- Decoders return `Result` (`seal-parse.rs`), and an empty result is an error.
- `sign-verify.rs` requires a non-empty, non-zero signature.
- `sign-digest.rs` refuses range lists that select no bytes.
- `sign-verify.rs::coverage` requires every byte of the SEAL record, except the signature value,
  to be inside the signed ranges.
- At file level (`FileReport::finish`), bytes not covered by any valid signature set the
  "unauthenticated" bit. Examples: data appended after a signed zip, or an unsigned stub in front
  of one.

Tests: `null_signatures_are_rejected_without_crashing`,
`record_without_signature_is_invalid_not_ignored`,
`null_range_signature_cannot_be_replayed_onto_another_file`, `partial_range_signature_is_not_valid`,
`unsigned_prefix_makes_record_unauthenticated`, and `exit_codes` in `tests/cli.rs`.

---

## 5.1 Revoked key bypass

**SEAL-C.** The DNS key and the inline key were compared with `==` on two `char*`, which compares
pointers. The branch that checked revocation was therefore dead code, and a revoked inline key
was accepted. Upstream has since restructured this code.

**SEAL-rs.** `seal-inline.rs` compares decoded key bytes, or the `pkd` digest. `sign-verify.rs`
runs `check_revocation` on *every* DNS record that authenticates a signature, whether the key
came from DNS (`p=`) or inline (`pk=`). Domain-wide revocation (`p=revoke`) is honoured when no
other key matches.

Tests: `revoked_inline_key_is_reported_revoked`, `revoked_dns_key_and_global_revoke`.

---

## 5.2 RSA padding bypass / key-type confusion

**SEAL-C.** RSA padding was configured only when the record's text said `ka=rsa`, so an RSA key
presented as `ka=ec` skipped it. Upstream added `SealCheckKeyKeyAlg` for DNS keys, but the inline
path (`if (!IsInline && ...)`) still skips it.

**SEAL-rs.** `PublicKey` (`sign.rs`) is parsed from the DER SubjectPublicKeyInfo, and the key's own
type decides the algorithm: RSA always uses RSASSA-PKCS1-v1_5 with the `da` DigestInfo, and EC
always uses ECDSA. The key type must also equal `ka=`, for inline keys and for DNS keys. A DNS file
whose key contradicts its own `ka=` is refused when it is loaded.

Tests: `rsa_key_labelled_ec_is_rejected_inline`, `rsa_key_labelled_ec_is_rejected_from_dns`.

---

## 5.3 Global private key (thread safety)

**SEAL-C.** `EVP_PKEY *PrivateKey` is a process-wide global, and `SealLoadPrivateKey` frees and
reloads it. Two threads signing at once can use a freed key. The DNS cache (`DNSCache`) is also an
unsynchronized global.

**SEAL-rs.** Nothing is global:
- `SigningKey` is an immutable value shared through `Arc`.
- `LocalSigner` borrows it.
- `DnsResolver` owns its cache behind a `Mutex`.
- The server's worker pool and `sealtool -j` share these safely. The compiler enforces this
  (`Signer: Send + Sync`).

Tests: `concurrent_signing_and_verifying_share_one_key_safely` here; and in `tests/server.rs`,
`concurrent_mode_handles_parallel_signing_and_verifying`, `concurrent_mode_with_rsa` and
`sequential_mode_serves_many_clients`.

---

## 5.4 Memory leak in `SealMove`

**SEAL-C.** `vfp->Field` was overwritten without being freed. There was also a logic bug: if the
destination field already existed, `SealMove` deleted it and returned *without* moving the source.

**SEAL-rs.** `SealFields` (`seal.rs`) owns its data, so leaks and double frees cannot happen.
`rename` implements the intended behaviour: replace the destination, then move. Every mutating
method preserves the "unique names" invariant. The Kani harnesses in `seal.rs` check it:
`rename_preserves_uniqueness` (the proof from the paper, with symbolic values), `rename_moves_value`,
`delete_removes_only_target` and `set_then_find`.

Tests: `field_rename_semantics`, the `seal::tests` unit tests, and `cargo kani --lib`.

---

## 5.5 Null pointer dereference (`sf=` missing)

**SEAL-C.** `SealGetSF(SealGetText(Rec,"sf"))` calls `strstr(NULL, ...)`. A missing `b=` crashes
the same way, in `strchr(SealGetText(Rec,"b"),'F')`. Both were reproduced: segmentation fault.

**SEAL-rs.** Required fields (`seal`, `d`, `ka`, `s`) are checked explicitly. Optional fields use
the spec defaults: `sf=base64`, `da=sha256`, `b=F~S,s~f`. Malformed values are reported as invalid
records:
- `sf` follows a strict grammar: `[date[N]:](hex|HEX|base64|bin)`.
- `da` must be one of the SHA-2 names.
- `b` is parsed with checked arithmetic.
- `d` must be a valid host name.
- Duplicate fields are rejected.

Tests: `missing_optional_fields_use_spec_defaults`, `malformed_fields_are_errors_not_crashes`,
`hostile_inputs_never_panic`, and the parser fuzz test `seal_parse::tests::parser_never_panics_on_garbage`.

---

## 5.6 Revocation date comparison

**SEAL-C.** `strncmp(SigDate, Revoke, min(len))` compared only the shorter prefix.
`SigDate="20"` matched `Revoke="2023-01-02"`. Upstream now strips non-digits first, but it still
compares prefixes.

**SEAL-rs.**
- The signing date must be exactly `YYYYMMDDhhmmss[.fff]` and a real calendar date.
- The revocation date is parsed from `YYYYMMDD[hhmm[ss]]` or ISO 8601
  (`YYYY-MM-DD[Thh:mm[:ss]][Z|±hh:mm]`) into a UTC instant.
- The two are compared as times; signing on or after the revocation time means revoked.
- Anything unparseable fails closed: the key is treated as revoked.
- An undated signature cannot prove that it predates a dated revocation, so it is revoked too
  (same as SEAL-C).

Tests: `revocation_dates_are_compared_as_times`, plus the `seal_parse` and `sign_verify` unit tests.

---

## 4.6 Timestamp alteration

File-system timestamps are metadata, not content. No content signature can protect them, and
SEAL-rs does not claim to. Two mitigations:
1. New signatures are **dated by default** (`sf=date:HEX`). The signing time is folded into the
   signed digest, so it cannot be changed. (SEAL-C's default is the undated `HEX`.) With a remote
   signer, the date comes from the signing service's clock.
2. The verifier compares the file's modification time (from disk, or the browser's `lastModified`
   on the web page) with the signed time. It warns when the file claims to have been last modified
   *before* it was signed, which is impossible for an untouched file. The paper's "2 hours earlier"
   test triggers this. It allows 10 minutes of clock skew, and it cannot detect a timestamp moved
   *later*.

Tests: `backdated_file_timestamp_is_flagged`, `verify_with_supplied_dns_record` (server).

---

## Other SEAL-C bugs fixed during the port

| Area | SEAL-C | SEAL-rs | Test |
|---|---|---|---|
| JPEG signing | With no `FFDA` marker it printed an error and kept going, writing the SEAL block at offset 0, before `FFD8` | aborts | `truncated_jpeg_is_not_signed` |
| JPEG parsing | block bounds check off by two | bounds include the marker; all reads checked | `hostile_inputs_never_panic` |
| JPEG MPF | MPF-relative offsets compared with an absolute file offset, so trailing images (depth maps) could keep stale offsets | compared in the same coordinates | `format_jpeg::tests::mpf_offsets_shift` |
| ZIP signing | the 64 KiB comment limit was checked *before* the record was added, so the 16-bit length could overflow and corrupt the archive | checked after | `zip_comment_overflow_is_refused` |
| ZIP signing | a zip that ends the file but doesn't start at 0 (self-extracting) was signed with whole-file offsets but verified with zip offsets, so it never verified | zip-relative offsets in both | `zip_appended_to_another_file_uses_zip_relative_offsets` |
| Byte ranges | `F~S,s~f+` silently dropped the last range; `s~` at end of string was rejected but `s~,` accepted; offsets wrapped as `size_t` | dangling operators are errors; `s~` means `s~f` everywhere; checked arithmetic | `sign_digest::tests::*` |
| Remote signing | form fields concatenated without URL encoding, so `id=a&apikey=...` injected parameters; redirects followed | form encoding; redirects disabled; reply size and length checked | `remote_signing_protocol_with_the_sealtool_client` |
| Parser | a malformed attribute left its fields in place, which were merged into the next `<seal` found | the record is discarded | `seal_parse::tests::malformed_attribute_discards_record` |
| Text/XML | a root element at offset 0 was treated as "no root" | `Option<usize>` | `format_text::tests::xml_root_detection` |
| DNS file | `p=revoke` was base64-decoded into a bogus key | treated as revocation | `revoked_dns_key_and_global_revoke` |
| DNS file (SEAL-C only) | a trailing newline became part of `pkd=`, so inline records never authenticated with `--dnsfile` | lines are trimmed | `inline_public_key_verifies_offline_and_authenticates_with_pkd` |
| Output files | written in place through mmap; a failure leaves a partial file | built in memory, written atomically (temp file + rename); private keys created `0600` | `generate_sign_verify_in_parallel` |

## Signing server

`sealserver` is a signing oracle, so it is hardened:
- It binds to loopback by default.
- API keys are optional and compared in constant time.
- Cross-origin browser requests are rejected, which stops another website from making a visitor's
  browser sign files.
- On loopback, the `Host` header must be a loopback name (DNS rebinding).
- Request bodies are size-limited.
- Responses carry a strict CSP (`default-src 'none'`), `nosniff` and `frame-ancestors 'none'`.
- The page inserts untrusted text only with `textContent`.

Tests: `tests/server.rs`.

## Known limitations

- The `rsa` crate is affected by RUSTSEC-2023-0071 (Marvin: a timing side channel in RSA private-key
  operations). Signing uses blinding, but a network-reachable signing server should use the
  default EC keys.
- DNSSEC is only *reported*: SEAL-rs uses the resolver's AD flag, the same as SEAL-C. It does not
  validate DNSSEC itself.
