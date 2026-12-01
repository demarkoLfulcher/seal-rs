/************************************************
SEAL: implemented in Rust
See LICENSE

Port of sign-verify.cpp: verifying SEAL records.

How this differs from SEAL-C (see doc/SECURITY.md for details):

* Required fields are checked, never assumed.  SEAL-C dereferenced
  NULL when `sf=` or `b=` was missing (review finding 5.5) and when a
  signature decoded to zero bytes ("null signature").
* Null signatures fail closed: a missing `s=`, an empty `s=`, an `s=`
  that decodes to no bytes or only zero bytes, and a `b=` that covers
  no bytes are all INVALID.  SEAL-C crashed on the first group and
  reported the last one as *valid* on any file.
* Revocation is checked for every DNS record that authenticates a
  signature, including inline (`pk=`) keys (finding 5.1).
* The key's real type must match `ka=` for both DNS and inline keys
  (finding 5.2).
* Signing and revocation dates are parsed and compared as points in
  time; an unparseable revocation date revokes (finding 5.6).
* Every byte of the SEAL record except the signature itself must be
  covered by the digest, or the record is INVALID.
* No global state: everything needed is passed in (finding 5.3).
************************************************/

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::seal_dns::{valid_domain, DnsRecord, DnsResolver};
use crate::seal_inline::inline_authenticate;
use crate::seal_parse::{
    base64_decode, c_isspace, hex_encode, parse_revocation_date, parse_sigdate, seal_parse,
    ParsedRecord, SealTime, SigFormat,
};
use crate::sign::PublicKey;
use crate::sign_digest::{double_digest, seal_digest, DigestAlg, DEFAULT_RANGE};

/// Return-code bits (same meaning as SEAL-C's exit status).
pub mod rc {
    pub const VALID: u8 = 0x00;
    pub const INVALID: u8 = 0x01;
    pub const UNSIGNED: u8 = 0x02;
    pub const NOT_VALIDATED: u8 = 0x04;
    pub const UNAUTHENTICATED: u8 = 0x08;
    pub const REVOKED: u8 = 0x10;
    pub const ERROR: u8 = 0x80;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordStatus {
    /// Signature checks and the signer is authenticated by DNS.
    Valid,
    /// Signature checks but the signer (or part of the file) is not authenticated.
    Unauthenticated,
    /// No usable public key was found (e.g. offline, no DNS record).
    NotValidated,
    /// The record or its signature is bad.
    Invalid,
    /// The signing key has been revoked.
    Revoked,
}

impl RecordStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            RecordStatus::Valid => "valid",
            RecordStatus::Unauthenticated => "unauthenticated",
            RecordStatus::NotValidated => "not validated",
            RecordStatus::Invalid => "invalid",
            RecordStatus::Revoked => "revoked",
        }
    }

    pub fn code(&self) -> u8 {
        match self {
            RecordStatus::Valid => rc::VALID,
            RecordStatus::Unauthenticated => rc::UNAUTHENTICATED,
            RecordStatus::NotValidated => rc::NOT_VALIDATED,
            RecordStatus::Invalid => rc::INVALID,
            RecordStatus::Revoked => rc::REVOKED,
        }
    }
}

/// Everything learned about one SEAL record.
#[derive(Clone, Debug, Serialize)]
pub struct RecordReport {
    pub number: usize,
    pub status: RecordStatus,
    pub message: Option<String>,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub signed_by: Option<String>,
    pub user_id: Option<String>,
    pub copyright: Option<String>,
    pub info: Option<String>,
    pub comment: Option<String>,
    /// "YYYY-MM-DD hh:mm:ss[.fff] GMT"
    pub signed_on: Option<String>,
    #[serde(skip)]
    pub signed_time: Option<SealTime>,
    pub span: Option<String>,
    pub signed_bytes: Vec<(u64, u64)>,
    /// Location of the signature value (S..s) and of the whole record (R..r).
    pub signature_bytes: Option<(u64, u64)>,
    pub record_bytes: (u64, u64),
    /// The record's range reaches the end of its container.
    pub finalizes: bool,
    pub key_algorithm: Option<String>,
    pub key_bits: Option<usize>,
    pub key_source: Option<String>,
    pub digest_algorithm: Option<String>,
    pub digest: Option<String>,
    pub double_digest: Option<String>,
    pub embedded_in: Option<String>,
    pub return_code: u8,
}

impl RecordReport {
    fn new(number: usize) -> Self {
        RecordReport {
            number,
            status: RecordStatus::Invalid,
            message: None,
            errors: Vec::new(),
            warnings: Vec::new(),
            signed_by: None,
            user_id: None,
            copyright: None,
            info: None,
            comment: None,
            signed_on: None,
            signed_time: None,
            span: None,
            signed_bytes: Vec::new(),
            signature_bytes: None,
            record_bytes: (0, 0),
            finalizes: false,
            key_algorithm: None,
            key_bits: None,
            key_source: None,
            digest_algorithm: None,
            digest: None,
            double_digest: None,
            embedded_in: None,
            return_code: rc::INVALID,
        }
    }

    fn finish(mut self, status: RecordStatus, message: Option<String>) -> Self {
        // An unsigned part of the SEAL record itself makes the record invalid
        // (SEAL-C printed "valid" followed by an error line).
        let (status, message) = if !self.errors.is_empty()
            && matches!(
                status,
                RecordStatus::Valid | RecordStatus::Unauthenticated | RecordStatus::NotValidated
            ) {
            (RecordStatus::Invalid, Some(self.errors[0].clone()))
        } else {
            (status, message)
        };
        self.status = status;
        self.message = message;
        self.return_code |= status.code();
        if status != RecordStatus::Invalid {
            self.return_code &= !rc::INVALID;
        }
        if !self.errors.is_empty() {
            self.return_code |= rc::INVALID;
        }
        self
    }

    fn fail(self, message: impl Into<String>) -> Self {
        self.finish(RecordStatus::Invalid, Some(message.into()))
    }
}

/// Location of an embedded container (e.g. a zip inside a JPEG).
#[derive(Clone, Debug)]
pub struct Embed {
    pub name: String,
    pub offset: u64,
}

/// Verification context.  Holds no mutable global state; the resolver
/// is internally synchronized and may be shared between threads.
pub struct VerifyOptions<'a> {
    pub resolver: &'a DnsResolver,
}

/// State carried from one record to the next within a container.
#[derive(Clone, Debug, Default)]
pub struct ScanState {
    /// Number of records seen.
    pub count: usize,
    /// Previous signature S..s (SEAL-C's @p); (0,0) if none.
    pub prev_sig: (usize, usize),
    /// Accumulated range flags of every record (SEAL-C's @sflags).
    pub sflags: String,
    pub records: Vec<RecordReport>,
}

impl ScanState {
    /// A record covers the end of the file: no more signatures may be added.
    pub fn finalized(&self) -> bool {
        self.sflags.contains('f')
    }

    /// Any prior record starts at the start of file.
    pub fn starts_at_file(&self) -> bool {
        self.sflags.contains('F')
    }
}

/// Scan data[start..end] for SEAL records and verify each one.
pub fn verify_block(
    opts: &VerifyOptions,
    state: &mut ScanState,
    data: &[u8],
    start: usize,
    end: usize,
    embed: Option<&Embed>,
    max_exclude: usize,
) {
    let end = end.min(data.len());
    let mut pos = start;
    while pos < end {
        let Some(parsed) = seal_parse(&data[pos..end], pos) else {
            break;
        };
        state.count += 1;
        let (report, sflags) = verify_record(
            opts,
            &parsed,
            data,
            state.prev_sig,
            state.count,
            embed,
            max_exclude,
        );
        if let Some(sig) = parsed.sig_range {
            state.prev_sig = sig;
        }
        state.sflags.push_str(&sflags);
        state.records.push(report);
        pos += parsed.rec_end.max(1);
    }
}

fn text_of(parsed: &ParsedRecord, name: &str) -> Option<String> {
    parsed
        .fields
        .get_bytes(name)
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .filter(|s| !s.is_empty())
}

/// Verify one parsed record.  Returns the report and the range flags.
pub fn verify_record(
    opts: &VerifyOptions,
    parsed: &ParsedRecord,
    data: &[u8],
    prev_sig: (usize, usize),
    number: usize,
    embed: Option<&Embed>,
    max_exclude: usize,
) -> (RecordReport, String) {
    let f = &parsed.fields;
    let mut rep = RecordReport::new(number);
    rep.signed_by = text_of(parsed, "d");
    rep.user_id = text_of(parsed, "id");
    rep.copyright = text_of(parsed, "copyright");
    rep.info = text_of(parsed, "info");
    rep.comment = text_of(parsed, "comment");
    rep.embedded_in = embed.map(|e| e.name.clone());
    let off = embed.map_or(0, |e| e.offset);
    rep.record_bytes = (
        parsed.rec_range.0 as u64 + off,
        parsed.rec_range.1 as u64 + off,
    );
    let no_flags = String::new();

    /***** Mandatory structure *****/
    if !parsed.duplicates.is_empty() {
        let d = parsed.duplicates.join(", ");
        return (
            rep.fail(format!("field(s) defined more than once: {d}")),
            no_flags,
        );
    }
    let Some(seal_v) = f.get_text("seal").filter(|v| !v.is_empty()) else {
        return (rep.fail("missing SEAL version (seal=)"), no_flags);
    };
    let Some(sig_range) = parsed.sig_range else {
        return (
            rep.fail("missing signature (s=); a record without a signature cannot be validated"),
            no_flags,
        );
    };
    let Some(domain) = f.get_text("d").filter(|d| !d.is_empty()) else {
        return (rep.fail("missing signing domain (d=)"), no_flags);
    };
    if !valid_domain(domain) {
        return (rep.fail("invalid signing domain (d=)"), no_flags);
    }
    let Some(ka) = f.get_text("ka").filter(|k| !k.is_empty()) else {
        return (rep.fail("missing key algorithm (ka=)"), no_flags);
    };
    let ka = ka.to_ascii_lowercase();
    if ka != "rsa" && ka != "ec" {
        return (
            rep.fail(format!("unsupported key algorithm (ka={ka})")),
            no_flags,
        );
    }
    let da = match f.get_text("da") {
        None => DigestAlg::Sha256,
        Some(d) => match DigestAlg::parse(d) {
            Ok(d) => d,
            Err(e) => return (rep.fail(e), no_flags),
        },
    };
    rep.digest_algorithm = Some(da.name().to_string());
    let sf = match f.get("sf") {
        None => SigFormat::default(),
        Some(_) => match f.get_text("sf").map(SigFormat::parse) {
            Some(Ok(sf)) => sf,
            Some(Err(e)) => return (rep.fail(e), no_flags),
            None => return (rep.fail("unsupported signature format"), no_flags),
        },
    };
    let b = match f.get("b") {
        None => DEFAULT_RANGE.to_string(),
        Some(_) => match f.get_text("b") {
            Some(b) => b.to_string(),
            None => return (rep.fail("invalid byte range (b=)"), no_flags),
        },
    };

    // Prepending / insertion warnings (as SEAL-C prints).
    if number == 1 && !b.starts_with('F') && !b.starts_with('~') {
        rep.warnings.push(format!(
            "SEAL record #{number} does not cover the start of file. Vulnerable to prepending attacks."
        ));
    } else if number > 1 && !b.contains('F') && !b.contains('P') {
        rep.warnings.push(format!(
            "SEAL record #{number} does not cover the previous signature. Vulnerable to insertion attacks."
        ));
    }

    /***** Decode the signature (and any timestamp) *****/
    let sig_text = f.get_bytes("s").unwrap_or(&[]);
    if sig_text.iter().all(|c| c_isspace(*c)) {
        return (rep.fail("empty signature (null signature)"), no_flags);
    }
    let mut body = sig_text;
    let mut sigdate: Option<String> = None;
    if sf.date.is_some() {
        let dl = sf.date_len();
        // date + ":" + signature; the signature must be at least 2 characters
        if sig_text.len() <= dl + 2 || sig_text[dl] != b':' {
            return (
                rep.fail("signature date does not match the specified format"),
                no_flags,
            );
        }
        let ds = String::from_utf8_lossy(&sig_text[..dl]).into_owned();
        match parse_sigdate(&ds) {
            Some(t) => {
                rep.signed_time = Some(t);
                rep.signed_on = Some(format_sigdate(&ds));
            }
            None => return (rep.fail("invalid signature date"), no_flags),
        }
        sigdate = Some(ds);
        body = &sig_text[dl + 1..];
    }
    // Remove space padding.
    while body.len() > 1 && c_isspace(body[body.len() - 1]) {
        body = &body[..body.len() - 1];
    }
    let sigbin = match sf.decode(body) {
        Ok(s) => s,
        Err(e) => {
            return (
                rep.fail(format!("signature failed to decode: {e}")),
                no_flags,
            )
        }
    };
    if sigbin.is_empty() {
        return (
            rep.fail("signature decodes to zero bytes (null signature)"),
            no_flags,
        );
    }
    if sigbin.iter().all(|b| *b == 0) {
        return (
            rep.fail("signature is all zero bytes (null signature)"),
            no_flags,
        );
    }

    /***** Digest *****/
    let dr = match seal_digest(&b, da, data, sig_range, prev_sig) {
        Ok(d) => d,
        Err(e) => return (rep.fail(e), no_flags),
    };
    let sflags = format!("{}~{}|", dr.sflags_start, dr.sflags_end);
    rep.finalizes = dr.finalizes();
    rep.signature_bytes = Some((sig_range.0 as u64 + off, sig_range.1 as u64 + off));
    rep.signed_bytes = dr
        .ranges
        .iter()
        .map(|(a, b)| (*a as u64 + off, *b as u64 + off))
        .collect();
    rep.span = Some(describe_span(&dr.sflags_start, &dr.sflags_end, embed));
    rep.digest = Some(hex_encode(&dr.digest, false));
    let dd = double_digest(da, sigdate.as_deref(), rep.user_id.as_deref(), &dr.digest);
    rep.double_digest = dd.as_ref().map(|d| hex_encode(d, false));
    let signed_digest = dd.unwrap_or_else(|| dr.digest.clone());

    /***** Coverage of the record itself and of the file *****/
    let cov = coverage(
        &dr.ranges,
        parsed.rec_range,
        sig_range,
        prev_sig.1,
        max_exclude,
    );
    if cov.record_excluded {
        rep.errors.push(
            "Part of the SEAL record is excluded from the signature and cannot be authenticated."
                .into(),
        );
    }
    if cov.excluded_bytes > 0 {
        rep.warnings.push(format!(
            "Part of the file ({} byte{}) is excluded from the signature and cannot be authenticated.",
            cov.excluded_bytes,
            if cov.excluded_bytes == 1 { "" } else { "s" }
        ));
    }

    /***** Inline public key *****/
    let mut inline_key: Option<(Vec<u8>, PublicKey)> = None;
    if let Some(pk_text) = f.get_bytes("pk") {
        let pk_bin = match base64_decode(pk_text) {
            Ok(b) if !b.is_empty() => b,
            _ => return (rep.fail("invalid inline public key (pk=)"), sflags),
        };
        let pk = match PublicKey::from_spki_der(&pk_bin) {
            Ok(k) => k,
            Err(e) => {
                return (
                    rep.fail(format!("invalid inline public key (pk=): {e}")),
                    sflags,
                )
            }
        };
        if !pk.matches_ka(&ka) {
            return (
                rep.fail(format!(
                    "inline public key is {} but the record says ka={ka}",
                    pk.alg_name()
                )),
                sflags,
            );
        }
        rep.key_algorithm = Some(pk.alg_name().into());
        rep.key_bits = Some(pk.bits());
        if let Err(e) = pk.verify(da, &signed_digest, &sigbin) {
            return (rep.fail(e.0), sflags);
        }
        inline_key = Some((pk_bin, pk));
    }

    /***** DNS *****/
    let rec_kv = f.get_text("kv");
    let rec_uid = f.get_text("uid");
    let dns_records = opts.resolver.lookup(domain);
    let mut revoke_global: Option<String> = None;
    let mut last_error: Option<String> = None;
    let mut matched: Option<(&DnsRecord, Option<String>)> = None;

    for dns in dns_records.iter() {
        let df = &dns.fields;
        // Same SEAL version.
        if df.get_text("seal") != Some(seal_v) {
            continue;
        }
        // If DNS has ka, the record must match.
        if let Some(dka) = df.get_text("ka") {
            if !dka.eq_ignore_ascii_case(&ka) {
                continue;
            }
        }
        // If DNS has a uid, the record must match.
        if let Some(duid) = df.get_text("uid") {
            if rec_uid != Some(duid) {
                continue;
            }
        }
        // kv must match (default "1").
        if rec_kv.unwrap_or("1") != df.get_text("kv").unwrap_or("1") {
            continue;
        }
        // No key, empty key, or p=revoke: global revocation.
        let key_str = df.get_text("p").or_else(|| df.get_text("pkd"));
        match key_str {
            None => {
                revoke_global = Some("domain default revoke".into());
                continue;
            }
            Some(k) if k.is_empty() || k.eq_ignore_ascii_case("revoke") => {
                revoke_global = Some("domain default revoke".into());
                continue;
            }
            _ => {}
        }

        if let Some((pk_bin, _)) = &inline_key {
            // Inline: the key already verified the signature; DNS must vouch for it.
            if !inline_authenticate(pk_bin, dns) {
                continue;
            }
        } else {
            let Some(pk) = &dns.public_key else {
                continue; // pkd-only record or undecodable key
            };
            if !pk.matches_ka(&ka) {
                continue; // key type does not match ka (finding 5.2)
            }
            rep.key_algorithm = Some(pk.alg_name().into());
            rep.key_bits = Some(pk.bits());
            if let Err(e) = pk.verify(da, &signed_digest, &sigbin) {
                last_error = Some(e.0);
                continue;
            }
        }
        // Authenticated by this DNS record.  Now: is it revoked?
        let revoked = check_revocation(dns, rep.signed_time);
        matched = Some((dns, revoked));
        break;
    }

    if let Some(k) = rep.key_bits {
        let weak = match rep.key_algorithm.as_deref() {
            Some("RSA") => k < crate::sign::MIN_BITS_RSA,
            _ => k < crate::sign::MIN_BITS_EC,
        };
        if weak {
            rep.warnings.push(format!(
                "Signed using a weak algorithm: {}, {k} bits",
                rep.key_algorithm.as_deref().unwrap_or("?")
            ));
        }
    }

    let rep = match matched {
        Some((dns, Some(why))) => {
            rep.key_source = Some(key_source(&inline_key, Some(dns)));
            rep.finish(RecordStatus::Revoked, Some(why))
        }
        Some((dns, None)) => {
            rep.key_source = Some(key_source(&inline_key, Some(dns)));
            if cov.excluded_bytes > 0 {
                rep.finish(
                    RecordStatus::Unauthenticated,
                    Some("part of the file is not signed".into()),
                )
            } else {
                rep.finish(RecordStatus::Valid, None)
            }
        }
        None => {
            rep.key_source = Some(key_source(&inline_key, None));
            if let Some(e) = last_error {
                rep.fail(e)
            } else if let Some(why) = revoke_global {
                let mut r = rep.finish(RecordStatus::Revoked, Some(why));
                r.return_code |= rc::INVALID;
                r
            } else if inline_key.is_some() {
                rep.finish(
                    RecordStatus::Unauthenticated,
                    Some("validated, but unauthenticated".into()),
                )
            } else {
                rep.finish(
                    RecordStatus::NotValidated,
                    Some("could not validate".into()),
                )
            }
        }
    };
    (rep, sflags)
}

fn key_source(inline: &Option<(Vec<u8>, PublicKey)>, dns: Option<&DnsRecord>) -> String {
    match (inline.is_some(), dns) {
        (true, Some(d)) => format!("Inline (confirmed by {})", d.source.as_str()),
        (true, None) => "Inline (DNS unavailable)".into(),
        (false, Some(d)) => d.source.as_str().into(),
        (false, None) => "Unavailable".into(),
    }
}

/// Review finding 5.6: compare real timestamps, and fail closed.
pub fn check_revocation(dns: &DnsRecord, signed: Option<SealTime>) -> Option<String> {
    let r = dns.fields.get("r")?;
    let Some(r) = r.as_text() else {
        return Some("public key revoked (unreadable revocation date)".into());
    };
    let r = r.trim();
    if r.is_empty() || r.eq_ignore_ascii_case("revoke") {
        return Some("public key revoked".into());
    }
    let Some(signed) = signed else {
        return Some("public key revoked (signature has no date)".into());
    };
    match parse_revocation_date(r) {
        None => Some(format!(
            "public key revoked (unrecognized revocation date '{r}')"
        )),
        Some(rt) if signed >= rt => Some("public key revoked".into()),
        Some(_) => None,
    }
}

/// Coverage analysis (replaces SEAL-C's _SealVerifyShowRange heuristics).
struct Coverage {
    record_excluded: bool,
    excluded_bytes: usize,
}

fn coverage(
    ranges: &[(usize, usize)],
    rec: (usize, usize),
    sig: (usize, usize),
    scan_from: usize,
    max_exclude: usize,
) -> Coverage {
    // Union of all signed ranges.
    let mut sorted: Vec<(usize, usize)> = ranges.to_vec();
    sorted.sort_unstable();
    let mut union: Vec<(usize, usize)> = Vec::new();
    for (a, b) in sorted {
        match union.last_mut() {
            Some(last) if a <= last.1 => last.1 = last.1.max(b),
            _ => union.push((a, b)),
        }
    }
    let uncovered = |a: usize, b: usize| -> usize {
        if b <= a {
            return 0;
        }
        let mut covered = 0;
        for (x, y) in &union {
            let lo = a.max(*x);
            let hi = b.min(*y);
            if hi > lo {
                covered += hi - lo;
            }
        }
        (b - a) - covered
    };
    // The record outside of S..s must be fully signed.
    let record_excluded = uncovered(rec.0, sig.0) > 0 || uncovered(sig.1, rec.1) > 0;
    // Bytes from the end of the previous signature to the end of this
    // record that are not signed (the signature itself is exempt).
    let total = uncovered(scan_from.min(rec.1), rec.1);
    let sig_gap = if sig.0 >= scan_from {
        uncovered(sig.0, sig.1)
    } else {
        0
    };
    let excluded_bytes = total.saturating_sub(sig_gap).saturating_sub(max_exclude);
    Coverage {
        record_excluded,
        excluded_bytes,
    }
}

fn describe_span(start: &str, end: &str, embed: Option<&Embed>) -> String {
    let what = embed.map_or("file", |e| e.name.as_str());
    let s = if start.contains('F') {
        format!("Start of {what}")
    } else if start.contains('P') {
        "Start of previous signature".into()
    } else if start.contains('p') {
        "End of previous signature".into()
    } else if start.contains('S') {
        "Start of signature".into()
    } else if start.contains('s') {
        "End of signature".into()
    } else if start.contains('f') {
        format!("End of {what}")
    } else {
        "Absolute offset".into()
    };
    let e = if end.contains('f') {
        format!("end of {what}")
    } else if end.contains('s') {
        "end of signature".into()
    } else if end.contains('S') {
        "start of signature".into()
    } else if end.contains('p') {
        "end of previous signature".into()
    } else if end.contains('P') {
        "start of previous signature".into()
    } else if end.contains('F') {
        format!("start of {what}")
    } else {
        "absolute offset".into()
    };
    format!("{s} to {e}")
}

/// "YYYYMMDDhhmmss[.fff]" -> "YYYY-MM-DD hh:mm:ss[.fff] GMT"
pub fn format_sigdate(d: &str) -> String {
    if d.len() < 14 || !d.is_char_boundary(14) {
        return d.to_string();
    }
    format!(
        "{}-{}-{} {}:{}:{}{} GMT",
        &d[0..4],
        &d[4..6],
        &d[6..8],
        &d[8..10],
        &d[10..12],
        &d[12..14],
        &d[14..]
    )
}

/**************************************
File-level report
**************************************/
#[derive(Clone, Debug, Serialize)]
pub struct FileReport {
    pub file: String,
    pub format: Option<String>,
    pub records: Vec<RecordReport>,
    /// File-level notes ("No SEAL signatures found.", format errors, ...).
    pub messages: Vec<String>,
    pub warnings: Vec<String>,
    pub finalized: bool,
    pub return_code: u8,
}

impl FileReport {
    pub fn new(file: &str) -> Self {
        FileReport {
            file: file.to_string(),
            format: None,
            records: Vec::new(),
            messages: Vec::new(),
            warnings: Vec::new(),
            finalized: false,
            return_code: 0,
        }
    }

    /// Compute the final return code and file-level warnings.
    /// `file_len` is the size of the whole file.
    pub fn finish(&mut self, file_len: usize, file_mtime: Option<SystemTime>) {
        if self.records.is_empty() {
            if self.messages.is_empty() {
                self.messages.push("No SEAL signatures found.".into());
            }
            self.return_code |= rc::UNSIGNED;
            return;
        }
        for r in &self.records {
            self.return_code |= r.return_code;
        }
        if !self.finalized {
            self.warnings
                .push("SEAL records do not finalize the file. Data may be appended.".into());
        }
        let uncovered = self.uncovered_bytes(file_len as u64);
        if uncovered > 0 {
            self.warnings.push(format!(
                "{uncovered} byte{} of the file {} not covered by any valid signature.",
                if uncovered == 1 { "" } else { "s" },
                if uncovered == 1 { "is" } else { "are" }
            ));
            self.return_code |= rc::UNAUTHENTICATED;
        }
        // Timestamp alteration check (review section 4.6).  File system
        // times are not signed, but a signed file cannot have been last
        // modified *before* it was signed.  Allow 10 minutes of clock skew.
        let now = SystemTime::now();
        let skew = Duration::from_secs(600);
        if let Some(latest) = self.records.iter().filter_map(|r| r.signed_time).max() {
            let signed = UNIX_EPOCH + Duration::from_secs(latest.secs.max(0) as u64);
            if let Some(m) = file_mtime {
                if m + skew < signed {
                    self.warnings.push(format!(
                        "File modification time ({}) is earlier than the signing time ({}). \
                         The file system timestamp appears to have been altered.",
                        format_system_time(m),
                        format_system_time(signed)
                    ));
                }
            }
            if signed > now + skew {
                self.warnings.push(format!(
                    "Signing time ({}) is in the future.",
                    format_system_time(signed)
                ));
            }
        }
    }
}

impl FileReport {
    /// Bytes of the file that no valid record signs.  Up to the end of the
    /// file if any record finalizes its container, otherwise up to the end
    /// of the last record (appending after a non-final record is allowed).
    /// Catches data appended after a signed zip, an unsigned stub in front
    /// of a signed zip, and similar gaps between containers.
    fn uncovered_bytes(&self, file_len: u64) -> u64 {
        let good: Vec<&RecordReport> = self
            .records
            .iter()
            .filter(|r| {
                matches!(
                    r.status,
                    RecordStatus::Valid | RecordStatus::Unauthenticated
                )
            })
            .collect();
        if good.is_empty() {
            return 0; // nothing valid: the record statuses already say so
        }
        let limit = if good.iter().any(|r| r.finalizes) {
            file_len
        } else {
            self.records
                .iter()
                .map(|r| r.record_bytes.1)
                .max()
                .unwrap_or(0)
                .min(file_len)
        };
        let mut spans: Vec<(u64, u64)> = good
            .iter()
            .flat_map(|r| r.signed_bytes.iter().copied().chain(r.signature_bytes))
            .collect();
        spans.sort_unstable();
        let mut covered = 0u64;
        let mut reach = 0u64;
        for (a, b) in spans {
            let (a, b) = (a.max(reach), b.min(limit));
            if b > a {
                covered += b - a;
                reach = b;
            }
        }
        limit.saturating_sub(covered)
    }
}

/// "YYYY-MM-DD hh:mm:ss GMT"
pub fn format_system_time(t: SystemTime) -> String {
    let secs = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    };
    let (y, m, d) = crate::seal_parse::civil_from_days(secs.div_euclid(86400));
    let s = secs.rem_euclid(86400);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} GMT",
        s / 3600,
        (s / 60) % 60,
        s % 60
    )
}

/// TaintPrint(): make untrusted text safe for a terminal (keeps UTF-8,
/// replaces control characters with spaces).
pub fn taint_clean(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || c == '\u{7f}' {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// Render a report in SEAL-C's text format.
pub fn render_report(rep: &FileReport, verbose: bool) -> String {
    let mut o = String::new();
    o.push_str(&format!("[{}]\n", taint_clean(&rep.file)));
    for r in &rep.records {
        o.push_str(&format!(
            " SEAL record #{} is {}",
            r.number,
            r.status.as_str()
        ));
        if let Some(m) = &r.message {
            o.push_str(&format!(": {m}"));
        }
        o.push('\n');
        for w in &r.warnings {
            o.push_str(&format!("  Warning: {w}\n"));
        }
        for e in &r.errors {
            o.push_str(&format!("  Error: {e}\n"));
        }
        if verbose {
            if let (Some(a), Some(b)) = (&r.key_algorithm, r.key_bits) {
                o.push_str(&format!("  Signature Algorithm: {a}, {b} bits\n"));
            }
            if let Some(d) = &r.digest_algorithm {
                o.push_str(&format!("  Digest Algorithm: {d}\n"));
            }
            if let Some(d) = &r.digest {
                o.push_str(&format!("  Digest: {d}\n"));
            }
            if let Some(d) = &r.double_digest {
                o.push_str(&format!("  Double Digest: {d}\n"));
            }
            if !r.signed_bytes.is_empty() {
                let list: Vec<String> = r
                    .signed_bytes
                    .iter()
                    .map(|(a, b)| format!("{a}-{b}"))
                    .collect();
                o.push_str(&format!("  Signed Bytes: {}\n", list.join(", ")));
            }
            if let Some(s) = &r.key_source {
                o.push_str(&format!("  Public Key Source: {s}\n"));
            }
        }
        if let Some(s) = &r.span {
            o.push_str(&format!("  Signature Spans: {s}\n"));
        }
        let unverified = !matches!(
            r.status,
            RecordStatus::Valid | RecordStatus::Unauthenticated
        );
        let pre = if unverified { "Unverified " } else { "" };
        if let Some(d) = &r.signed_on {
            o.push_str(&format!("  {pre}Signed on {d}\n"));
        }
        if let Some(d) = &r.signed_by {
            o.push_str(&format!("  {pre}Signed By: {}", taint_clean(d)));
            if let Some(id) = &r.user_id {
                o.push_str(&format!(" for user {}", taint_clean(id)));
            }
            o.push('\n');
        }
        if let Some(c) = &r.copyright {
            o.push_str(&format!("  {pre}Copyright: {}\n", taint_clean(c)));
        }
        if let Some(c) = &r.info {
            o.push_str(&format!("  {pre}Comment: {}\n", taint_clean(c)));
        }
    }
    for m in &rep.messages {
        o.push_str(&format!(" {m}\n"));
    }
    for w in &rep.warnings {
        o.push_str(&format!(" WARNING: {w}\n"));
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_full_file() {
        // record 40..100, signature 60..80, file 120
        let c = coverage(&[(0, 60), (80, 120)], (40, 100), (60, 80), 0, 0);
        assert!(!c.record_excluded);
        assert_eq!(c.excluded_bytes, 0);
    }

    #[test]
    fn coverage_tiny_range_excludes_record() {
        let c = coverage(&[(0, 1)], (40, 100), (60, 80), 0, 0);
        assert!(c.record_excluded);
        assert!(c.excluded_bytes > 0);
    }

    #[test]
    fn coverage_prepend_gap() {
        // Starts at 10 instead of F.
        let c = coverage(&[(10, 60), (80, 120)], (40, 100), (60, 80), 0, 0);
        assert!(!c.record_excluded);
        assert_eq!(c.excluded_bytes, 10);
    }

    #[test]
    fn revocation_rules() {
        use crate::seal_dns::DnsSource;
        let t = parse_sigdate("20250601000000");
        let rec = |r: &str| {
            DnsRecord::parse(&format!("seal=1 ka=ec r={r} p=AAAA"), DnsSource::File).unwrap()
        };
        assert!(check_revocation(&rec("revoke"), t).is_some());
        assert!(check_revocation(&rec("2025-07-01"), t).is_none());
        assert!(check_revocation(&rec("2025-05-01"), t).is_some());
        assert!(check_revocation(&rec("20250601"), t).is_some()); // same day: revoked
        assert!(check_revocation(&rec("20"), t).is_some()); // unparseable: revoked
        assert!(check_revocation(&rec("2025-07-01"), None).is_some()); // undated signature
        let none = DnsRecord::parse("seal=1 ka=ec p=AAAA", DnsSource::File).unwrap();
        assert!(check_revocation(&none, None).is_none());
    }
}
