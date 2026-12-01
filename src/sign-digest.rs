/************************************************
SEAL: implemented in Rust
See LICENSE

Port of sign-digest.cpp: computing digests over the byte
ranges described by the `b=` field.

b= is a comma-separated list of start~end ranges. Each endpoint
is a sum of terms:
  F = start of file          f = end of file
  S = start of signature     s = end of signature
  P = start of prev. sig.    p = end of prev. sig.
  digits = absolute offset, joined with + or -
An empty start means F; an empty end means f (per the spec).

Differences from SEAL-C (all fail closed):
  * Arithmetic is checked: an offset that goes negative or past the
    end of the file is an error, never a wrapped size_t.
  * "s~" at the end of the string means s~f (the spec's own example);
    SEAL-C rejected it there but accepted it before a comma.
  * A dangling operator ("F~S,s~f+") is an error; SEAL-C silently
    dropped that final range from the digest.
  * A range list that covers zero bytes ("", "F~F", "S~S") is an error.
    SEAL-C accepted it, which allowed a "null-range" signature to be
    pasted onto any file and reported as valid.
************************************************/

use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestAlg {
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlg {
    /// Parse a `da=` value (case-insensitive exact names).
    pub fn parse(s: &str) -> Result<DigestAlg, String> {
        match s.to_ascii_lowercase().as_str() {
            "sha224" => Ok(DigestAlg::Sha224),
            "sha256" => Ok(DigestAlg::Sha256),
            "sha384" => Ok(DigestAlg::Sha384),
            "sha512" => Ok(DigestAlg::Sha512),
            _ => Err(format!("unsupported digest algorithm (da={s})")),
        }
    }

    /// Parse "alg[:encoding]" forms such as "sha256:base64" (srca/exta/pka).
    pub fn parse_prefix(s: &str) -> Result<DigestAlg, String> {
        DigestAlg::parse(s.split(':').next().unwrap_or(""))
    }

    pub fn name(&self) -> &'static str {
        match self {
            DigestAlg::Sha224 => "sha224",
            DigestAlg::Sha256 => "sha256",
            DigestAlg::Sha384 => "sha384",
            DigestAlg::Sha512 => "sha512",
        }
    }

    pub fn output_len(&self) -> usize {
        match self {
            DigestAlg::Sha224 => 28,
            DigestAlg::Sha256 => 32,
            DigestAlg::Sha384 => 48,
            DigestAlg::Sha512 => 64,
        }
    }

    pub fn hasher(&self) -> Hasher {
        match self {
            DigestAlg::Sha224 => Hasher::Sha224(Sha224::new()),
            DigestAlg::Sha256 => Hasher::Sha256(Sha256::new()),
            DigestAlg::Sha384 => Hasher::Sha384(Sha384::new()),
            DigestAlg::Sha512 => Hasher::Sha512(Sha512::new()),
        }
    }

    pub fn hash(&self, parts: &[&[u8]]) -> Vec<u8> {
        let mut h = self.hasher();
        for p in parts {
            h.update(p);
        }
        h.finalize()
    }
}

pub enum Hasher {
    Sha224(Sha224),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

impl Hasher {
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Hasher::Sha224(h) => h.update(data),
            Hasher::Sha256(h) => h.update(data),
            Hasher::Sha384(h) => h.update(data),
            Hasher::Sha512(h) => h.update(data),
        }
    }

    pub fn finalize(self) -> Vec<u8> {
        match self {
            Hasher::Sha224(h) => h.finalize().to_vec(),
            Hasher::Sha256(h) => h.finalize().to_vec(),
            Hasher::Sha384(h) => h.finalize().to_vec(),
            Hasher::Sha512(h) => h.finalize().to_vec(),
        }
    }
}

/// The default byte range when `b=` is absent.
pub const DEFAULT_RANGE: &str = "F~S,s~f";

/// Result of evaluating `b=` against a buffer.
#[derive(Clone, Debug, Default)]
pub struct DigestResult {
    /// The (single) digest over all ranges, in order.
    pub digest: Vec<u8>,
    /// Each non-empty [start, end) range that was hashed, in `b=` order.
    pub ranges: Vec<(usize, usize)>,
    /// Symbols used at range starts / ends (SEAL-C @sflags0 / @sflags1).
    pub sflags_start: String,
    pub sflags_end: String,
}

impl DigestResult {
    /// True if any range ended at (or started from) the end of file.
    pub fn finalizes(&self) -> bool {
        self.sflags_start.contains('f') || self.sflags_end.contains('f')
    }
}

/// Evaluate the `b=` range string and hash the selected bytes.
///   data = the buffer the offsets refer to
///   sig  = current signature S..s
///   prev = previous signature P..p ((0,0) if none)
pub fn seal_digest(
    b: &str,
    da: DigestAlg,
    data: &[u8],
    sig: (usize, usize),
    prev: (usize, usize),
) -> Result<DigestResult, String> {
    let ranges = parse_ranges(b, data.len(), sig, prev)?;
    let mut h = da.hasher();
    let mut out = DigestResult::default();
    for r in &ranges.ranges {
        h.update(&data[r.0..r.1]);
    }
    if ranges.ranges.is_empty() {
        return Err(format!(
            "byte range b='{b}' covers no data; a signature over nothing can be copied onto any file"
        ));
    }
    out.digest = h.finalize();
    out.ranges = ranges.ranges;
    out.sflags_start = ranges.sflags_start;
    out.sflags_end = ranges.sflags_end;
    Ok(out)
}

struct Ranges {
    ranges: Vec<(usize, usize)>,
    sflags_start: String,
    sflags_end: String,
}

/// Parse `b=` into concrete byte ranges (validated against `len`).
fn parse_ranges(
    b: &str,
    len: usize,
    sig: (usize, usize),
    prev: (usize, usize),
) -> Result<Ranges, String> {
    let bad = |why: &str| Err(format!("invalid range in b='{b}': {why}"));
    let len_i = len as i128;
    let mut out = Ranges {
        ranges: Vec::new(),
        sflags_start: String::new(),
        sflags_end: String::new(),
    };

    for (idx, segment) in b.split(',').enumerate() {
        if segment.is_empty() {
            // "" (whole string empty) or ",," — nothing in this segment.
            if b.is_empty() {
                break;
            }
            return bad(&format!("empty range #{}", idx + 1));
        }
        let mut parts = segment.splitn(2, '~');
        let start_s = parts.next().unwrap_or("");
        let end_s = match parts.next() {
            Some(e) => e,
            None => return bad(&format!("range '{segment}' has no '~'")),
        };
        if end_s.contains('~') {
            return bad(&format!("range '{segment}' has more than one '~'"));
        }
        let start = if start_s.is_empty() {
            out.sflags_start.push('F');
            0
        } else {
            eval_term(start_s, len, sig, prev, &mut out.sflags_start)
                .map_err(|e| format!("invalid range in b='{b}': {e}"))?
        };
        let end = if end_s.is_empty() {
            out.sflags_end.push('f');
            len_i
        } else {
            eval_term(end_s, len, sig, prev, &mut out.sflags_end)
                .map_err(|e| format!("invalid range in b='{b}': {e}"))?
        };
        if start < 0 || end < 0 {
            return bad(&format!("range '{segment}' underflows the start of file"));
        }
        if start > len_i || end > len_i {
            return bad(&format!("range '{segment}' overflows the end of file"));
        }
        if start > end {
            return bad(&format!("range '{segment}' begins after it ends"));
        }
        if end > start {
            out.ranges.push((start as usize, end as usize));
        }
    }
    Ok(out)
}

/// Evaluate one endpoint expression such as "S-5", "s+3", "1024", "f".
fn eval_term(
    expr: &str,
    len: usize,
    sig: (usize, usize),
    prev: (usize, usize),
    flags: &mut String,
) -> Result<i128, String> {
    let mut total: i128 = 0;
    let mut sign: i128 = 1;
    let mut expect_operand = true;
    let mut chars = expr.char_indices().peekable();
    while let Some((_, c)) = chars.next() {
        if expect_operand {
            let value: i128 = match c {
                'F' => 0,
                'f' => len as i128,
                'S' => sig.0 as i128,
                's' => sig.1 as i128,
                'P' => prev.0 as i128,
                'p' => prev.1 as i128,
                '0'..='9' => {
                    let mut v: i128 = c.to_digit(10).unwrap_or(0) as i128;
                    while let Some((_, d)) = chars.peek().copied() {
                        let Some(dv) = d.to_digit(10) else { break };
                        v = v * 10 + dv as i128;
                        if v > len as i128 {
                            return Err("offset too large (overflow)".into());
                        }
                        chars.next();
                    }
                    if v > len as i128 {
                        return Err("offset too large (overflow)".into());
                    }
                    v
                }
                _ => return Err(format!("unexpected '{c}' in '{expr}'")),
            };
            if !c.is_ascii_digit() {
                flags.push(c);
            }
            total += sign * value;
            expect_operand = false;
        } else {
            sign = match c {
                '+' => 1,
                '-' => -1,
                _ => return Err(format!("unexpected '{c}' in '{expr}'")),
            };
            expect_operand = true;
        }
    }
    if expect_operand {
        return Err(format!("'{expr}' ends with an operator"));
    }
    Ok(total)
}

/// SealDoubleDigest(): fold the signing date and/or user id into the digest.
///   hash(date ":" id ":" digest) / hash(date ":" digest) / hash(id ":" digest)
/// Returns None when neither is present (the plain digest is signed).
pub fn double_digest(
    da: DigestAlg,
    sigdate: Option<&str>,
    id: Option<&str>,
    digest: &[u8],
) -> Option<Vec<u8>> {
    let sigdate = sigdate.filter(|s| !s.is_empty());
    let id = id.filter(|s| !s.is_empty());
    if sigdate.is_none() && id.is_none() {
        return None;
    }
    let mut h = da.hasher();
    if let Some(d) = sigdate {
        h.update(d.as_bytes());
        h.update(b":");
    }
    if let Some(i) = id {
        h.update(i.as_bytes());
        h.update(b":");
    }
    h.update(digest);
    Some(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: &[u8] = b"0123456789abcdefghij"; // 20 bytes

    fn ranges(b: &str) -> Result<Vec<(usize, usize)>, String> {
        parse_ranges(b, DATA.len(), (10, 14), (2, 4)).map(|r| r.ranges)
    }

    #[test]
    fn default_range() {
        assert_eq!(ranges("F~S,s~f").unwrap(), vec![(0, 10), (14, 20)]);
        assert_eq!(ranges("~S,s~").unwrap(), vec![(0, 10), (14, 20)]);
        assert_eq!(ranges("P~S,s~s+3").unwrap(), vec![(2, 10), (14, 17)]);
        assert_eq!(
            ranges("F~S-5,S-5~S,s~f").unwrap(),
            vec![(0, 5), (5, 10), (14, 20)]
        );
        assert_eq!(ranges("3~7").unwrap(), vec![(3, 7)]);
    }

    #[test]
    fn invalid_ranges() {
        assert!(ranges("F~S,s~f+").is_err()); // dangling operator
        assert!(ranges("F~S,s~f+1").is_err()); // past EOF
        assert!(ranges("F-1~S").is_err()); // before start
        assert!(ranges("S~F").is_err()); // backwards
        assert!(ranges("F~S,,s~f").is_err());
        assert!(ranges("FS~f").is_err());
        assert!(ranges("F").is_err());
        assert!(ranges("x~f").is_err());
        assert!(ranges("99999999999999999999999~f").is_err());
    }

    #[test]
    fn null_ranges_are_rejected() {
        for b in ["", "F~F", "S~S", "f~f", "s~s,F~F"] {
            let r = seal_digest(b, DigestAlg::Sha256, DATA, (10, 14), (0, 0));
            assert!(r.is_err(), "b='{b}' should be rejected");
        }
    }

    #[test]
    fn digest_matches_manual() {
        let r = seal_digest("F~S,s~f", DigestAlg::Sha256, DATA, (10, 14), (0, 0)).unwrap();
        let manual = DigestAlg::Sha256.hash(&[&DATA[..10], &DATA[14..]]);
        assert_eq!(r.digest, manual);
        assert!(r.finalizes());
        assert_eq!(r.sflags_start, "Fs");
        assert_eq!(r.sflags_end, "Sf");
    }

    #[test]
    fn double_digest_forms() {
        let d = [1u8; 32];
        assert!(double_digest(DigestAlg::Sha256, None, Some(""), &d).is_none());
        let a = double_digest(DigestAlg::Sha256, Some("20250101000000"), Some("bob"), &d).unwrap();
        let b = DigestAlg::Sha256.hash(&[b"20250101000000:bob:", &d]);
        assert_eq!(a, b);
    }
}
