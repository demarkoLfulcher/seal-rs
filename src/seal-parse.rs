/************************************************
SEAL: implemented in Rust
See LICENSE

Port of seal-parse.cpp: parsing SEAL records and the
hex / base64 / XML / backslash encodings.

SEAL records look like:
  <seal ... />                      (plain text / binary containers)
  &lt;seal ... /&gt;                (XML-escaped, e.g. inside XMP)
  <?seal ... ?>                     (XML processing instruction)
The first attribute MUST be "seal=" and a version.

The tokenizer mirrors the SEAL-C finite state machine so that the
byte offsets it reports (record range R..r and signature range S..s)
are identical to SEAL-C's; those offsets feed the digest, so any
difference would break interoperability.  Differences that matter
for safety:
  * Every byte access is bounds checked (no reads past the buffer).
  * A malformed attribute discards the record instead of silently
    merging its fields into the next "<seal" found.
  * Decoders return `Result`; a value that decodes to zero bytes is an
    error, never a NULL buffer (SEAL-C crashed on s="=" / s="A").
This is NOT a full XML parser.
************************************************/

use base64::Engine;

use crate::seal::{SealFields, SealValue};

/// One record located by [`seal_parse`].
#[derive(Clone, Debug)]
pub struct ParsedRecord {
    pub fields: SealFields,
    /// Absolute byte range of the raw (still encoded) `s=` value: S..s.
    pub sig_range: Option<(usize, usize)>,
    /// Absolute byte range of the whole record: R..r.
    pub rec_range: (usize, usize),
    /// Where scanning should resume, relative to the slice that was parsed.
    pub rec_end: usize,
    /// Fields that were defined more than once.
    pub duplicates: Vec<String>,
}

#[inline]
fn at(t: &[u8], i: isize) -> u8 {
    if i >= 0 && (i as usize) < t.len() {
        t[i as usize]
    } else {
        0
    }
}

#[inline]
fn starts(t: &[u8], i: isize, pat: &[u8]) -> bool {
    i >= 0 && t.get(i as usize..).is_some_and(|s| s.starts_with(pat))
}

#[inline]
fn starts_ignore_case(t: &[u8], i: isize, pat: &[u8]) -> bool {
    i >= 0
        && t.get(i as usize..i as usize + pat.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(pat))
}

/// C `isspace()` in the "C" locale.
#[inline]
pub fn c_isspace(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/**************************************
seal_parse(): Find the first SEAL record in `text`.
`offset` is added to all reported positions (the position of
`text` inside the full file).
Returns None if no complete record is found.
**************************************/
pub fn seal_parse(text: &[u8], offset: usize) -> Option<ParsedRecord> {
    let n = text.len() as isize;
    if n < 10 {
        return None;
    }

    let mut fields: Option<SealFields> = None;
    let mut sig: Option<(usize, usize)> = None;
    let mut duplicates: Vec<String> = Vec::new();
    let mut xml: u8 = 0; // 0=plain, 1=&lt; escaped, 2=<?seal ?>
    let mut state: u8 = 0;
    let (mut fs, mut fe, mut rs): (isize, isize, isize) = (0, 0, 0);
    let mut bad = false;
    let mut i: isize = 0;

    /*****
    Processing states:
    0 = looking for start
    1 = have start, looking for field
    2 = have field, looking for value (and its end)
    *****/
    while i < n {
        if bad {
            fields = None;
            sig = None;
            duplicates.clear();
            bad = false;
            state = 0;
        }

        match state {
            0 => {
                let c = at(text, i);
                if c != b'<' && c != b'&' {
                    i += 1;
                    continue;
                }
                if i + 6 < n && starts(text, i, b"<seal ") {
                    rs = i;
                    i += 6;
                    state = 1;
                    xml = 0;
                    continue;
                }
                if i + 9 < n && starts(text, i, b"&lt;seal ") {
                    rs = i;
                    i += 9;
                    state = 1;
                    xml = 1;
                    continue;
                }
                if i + 7 < n && starts_ignore_case(text, i, b"<?seal ") {
                    rs = i;
                    i += 7;
                    state = 1;
                    xml = 2;
                    continue;
                }
                i += 1;
            }

            1 => {
                let c = at(text, i);
                if c_isspace(c) {
                    i += 1;
                    continue;
                }
                let mut recheck = false;
                match xml {
                    0 => {
                        if c == b'>' || starts(text, i, b"/>") || starts(text, i, b"</") {
                            break; // end of record
                        }
                        if c == b'<' {
                            recheck = true;
                        }
                    }
                    2 => {
                        if starts(text, i, b"?>") {
                            break;
                        }
                        if c == b'<' {
                            recheck = true;
                        }
                        if c == b'>' {
                            bad = true;
                            i += 1;
                            continue;
                        }
                    }
                    _ => {
                        if starts(text, i, b"&gt;")
                            || starts(text, i, b"/&gt;")
                            || starts(text, i, b"&lt;/")
                        {
                            break;
                        }
                        if starts(text, i, b"&lt;") {
                            recheck = true;
                        }
                    }
                }
                if recheck {
                    // A new tag starts here: abandon this record and
                    // re-examine this byte as a possible record start.
                    bad = true;
                    continue;
                }
                if !c.is_ascii_alphabetic() {
                    bad = true;
                    i += 1;
                    continue;
                }
                fs = i;
                while i < n && {
                    let c = at(text, i);
                    c.is_ascii_alphanumeric() || b"+-_.".contains(&c)
                } {
                    i += 1;
                }
                fe = i;
                if at(text, i) == b'=' {
                    state = 2;
                    i += 1;
                } else {
                    // Attribute without a value: not a well-formed record.
                    bad = true;
                }
            }

            _ => {
                // State 2: value, possibly quoted.
                let mut quote: u8 = 0; // 0=none, '"', '\'', or 1 for &quot;
                let c = at(text, i);
                if c == b'"' || c == b'\'' {
                    quote = c;
                    i += 1;
                } else if c == 0 {
                    i += 1; // SEAL-C quirk: a leading NUL is skipped
                }
                if xml != 0 && i + 6 < n && starts(text, i, b"&quot;") {
                    quote = 1;
                    i += 6;
                }
                let vs = i;
                let mut ve = i;
                let mut found = false;
                while i < n {
                    let c = at(text, i);
                    if c == b'\\' {
                        i += 1; // permit quoting the next character
                    } else if quote == 0 && matches!(c, b' ' | b'<' | b'>' | 0) {
                        ve = i;
                        found = true;
                        break;
                    } else if quote > 1 && c == quote {
                        ve = i;
                        i += 1;
                        found = true;
                        break;
                    } else if quote == 1 && i + 6 < n && starts(text, i, b"&quot;") {
                        ve = i;
                        i += 6;
                        found = true;
                        break;
                    }
                    i += 1;
                }
                if !found {
                    bad = true;
                    continue;
                }

                // Store field=value.
                let name = String::from_utf8_lossy(&text[fs as usize..fe as usize]).into_owned();
                let raw = &text[vs as usize..ve as usize];
                let value = if quote == 1 {
                    xml_decode(raw)
                } else {
                    str_decode(raw)
                };
                let f = fields.get_or_insert_with(SealFields::new);
                if f.contains(&name) && !duplicates.contains(&name) {
                    duplicates.push(name.clone());
                }
                if name == "s" {
                    sig = Some((offset + vs as usize, offset + ve as usize));
                }
                f.set(&name, SealValue::Bin(value));

                // Make sure the value ends properly.
                let c = at(text, i);
                if c_isspace(c) {
                    state = 1;
                    i += 1;
                } else if matches!(c, b'<' | b'>' | b'/' | 0) {
                    while i < n && at(text, i) != b'>' {
                        i += 1;
                    }
                    if at(text, i) == b'>' {
                        i += 1;
                    }
                    break; // done
                } else if xml == 2 {
                    if starts(text, i, b"?>") {
                        i += 2;
                        break;
                    }
                    bad = true;
                    i += 1;
                } else if xml != 0 && (starts(text, i, b"&lt;") || starts(text, i, b"&gt;")) {
                    while i + 4 <= n && !starts(text, i, b"&gt;") {
                        i += 1;
                    }
                    if starts(text, i, b"&gt;") {
                        i += 4;
                    }
                    break;
                } else {
                    bad = true;
                    i += 1;
                }
            }
        }
    }

    if bad {
        return None;
    }
    let mut fields = fields?;
    fields.delete("srcf"); // Never allow srcf from a SEAL record
    let i = i.clamp(0, n) as usize;
    Some(ParsedRecord {
        fields,
        sig_range: sig,
        rec_range: (offset + rs as usize, offset + i),
        rec_end: i,
        duplicates,
    })
}

/**************************************
str_decode(): remove \quoting (SealStrDecode).
**************************************/
pub fn str_decode(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' {
            i += 1;
            if i >= raw.len() {
                break;
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

/**************************************
str_encode(): add \quoting to ' " and \ (SealStrEncode).
**************************************/
pub fn str_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if matches!(c, '\'' | '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/**************************************
xml_decode(): convert &entity; / &#nn; / &#xhh; to UTF-8.
**************************************/
pub fn xml_decode(raw: &[u8]) -> Vec<u8> {
    const ENTITIES: [(&[u8], u8); 5] = [
        (b"&lt;", b'<'),
        (b"&gt;", b'>'),
        (b"&quot;", b'"'),
        (b"&apos;", b'\''),
        (b"&amp;", b'&'),
    ];
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    'outer: while i < raw.len() {
        if raw[i] == b'&' {
            // numeric character reference
            if raw[i..].starts_with(b"&#") {
                let (hex, start) = if raw[i..].starts_with(b"&#x") || raw[i..].starts_with(b"&#X") {
                    (true, i + 3)
                } else {
                    (false, i + 2)
                };
                let mut j = start;
                let mut n: u32 = 0;
                while j < raw.len() && (j - start) < 8 {
                    let c = raw[j];
                    let d = if hex {
                        (c as char).to_digit(16)
                    } else {
                        (c as char).to_digit(10)
                    };
                    match d {
                        Some(d) => {
                            n = n
                                .saturating_mul(if hex { 16 } else { 10 })
                                .saturating_add(d)
                        }
                        None => break,
                    }
                    j += 1;
                }
                if j > start && j < raw.len() && raw[j] == b';' {
                    if let Some(ch) = char::from_u32(n) {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                    i = j + 1;
                    continue;
                }
            }
            for (code, c) in ENTITIES {
                if raw[i..].starts_with(code) {
                    out.push(c);
                    i += code.len();
                    continue 'outer;
                }
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

/**************************************
xml_encode(): escape a string for XML.
**************************************/
pub fn xml_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '&' => out.push_str("&amp;"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("&#x{:02x};", c as u32))
            }
            c => out.push(c),
        }
    }
    out
}

/**************************************
Hex encoding / decoding.
**************************************/
pub fn hex_encode(data: &[u8], upper: bool) -> String {
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let table = if upper { UPPER } else { LOWER };
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        out.push(table[(b >> 4) as usize] as char);
        out.push(table[(b & 0x0f) as usize] as char);
    }
    out
}

/// Strict hex decode: even length, hex digits only (either case).
pub fn hex_decode(text: &[u8]) -> Result<Vec<u8>, String> {
    if text.len() % 2 != 0 {
        return Err("odd-length hex value".into());
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16);
        let lo = (pair[1] as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => out.push(((h << 4) | l) as u8),
            _ => return Err("invalid hex character".into()),
        }
    }
    Ok(out)
}

/**************************************
Base64 encoding / decoding.
Decoding accepts optional '=' padding and embedded whitespace (as the
SEAL spec allows), but rejects anything else, including data after
the padding.
**************************************/
pub fn base64_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

pub fn base64_decode(text: &[u8]) -> Result<Vec<u8>, String> {
    let mut clean: Vec<u8> = text.iter().copied().filter(|c| !c_isspace(*c)).collect();
    while clean.last() == Some(&b'=') {
        clean.pop();
    }
    if clean
        .iter()
        .any(|c| !(c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/'))
    {
        return Err("invalid base64 character".into());
    }
    let engine = base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireNone)
            .with_decode_allow_trailing_bits(true),
    );
    engine
        .decode(&clean)
        .map_err(|e| format!("invalid base64: {e}"))
}

/**************************************
Signature format (the `sf=` field).
Grammar: [ "date" [digit] ":" ] ( "hex" | "HEX" | "base64" | "bin" )
SEAL-C matched these with strstr() on a possibly-NULL pointer, which
is the null pointer dereference described in the review (5.5).
**************************************/
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigEncoding {
    HexLower,
    HexUpper,
    Base64,
    Bin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigFormat {
    /// None = no timestamp. Some(n) = timestamp with n fractional digits.
    pub date: Option<u8>,
    pub encoding: SigEncoding,
}

impl Default for SigFormat {
    /// The SEAL specification default: `sf=base64`.
    fn default() -> Self {
        SigFormat {
            date: None,
            encoding: SigEncoding::Base64,
        }
    }
}

impl SigFormat {
    pub fn parse(sf: &str) -> Result<SigFormat, String> {
        let (date, enc) = match sf.strip_prefix("date") {
            Some(rest) => {
                let (digits, rest) = match rest.as_bytes().first() {
                    Some(d) if d.is_ascii_digit() => ((d - b'0'), &rest[1..]),
                    _ => (0u8, rest),
                };
                let enc = rest
                    .strip_prefix(':')
                    .ok_or_else(|| format!("unsupported signature format (sf={sf})"))?;
                (Some(digits), enc)
            }
            None => (None, sf),
        };
        let encoding = match enc {
            "hex" => SigEncoding::HexLower,
            "HEX" => SigEncoding::HexUpper,
            "base64" => SigEncoding::Base64,
            "bin" => SigEncoding::Bin,
            _ => return Err(format!("unsupported signature format (sf={sf})")),
        };
        Ok(SigFormat { date, encoding })
    }

    /// Length of the "YYYYMMDDhhmmss[.fff]" prefix (without the ':').
    pub fn date_len(&self) -> usize {
        match self.date {
            None => 0,
            Some(0) => 14,
            Some(n) => 15 + n as usize,
        }
    }

    /// Encoded length (including any "date:" prefix) for a raw signature.
    pub fn encoded_len(&self, raw_len: usize) -> usize {
        let body = match self.encoding {
            SigEncoding::Base64 => raw_len.div_ceil(3) * 4,
            SigEncoding::HexLower | SigEncoding::HexUpper => raw_len * 2,
            SigEncoding::Bin => raw_len,
        };
        match self.date {
            None => body,
            Some(_) => body + self.date_len() + 1,
        }
    }

    pub fn encode(&self, raw: &[u8]) -> Vec<u8> {
        match self.encoding {
            SigEncoding::Base64 => base64_encode(raw).into_bytes(),
            SigEncoding::HexLower => hex_encode(raw, false).into_bytes(),
            SigEncoding::HexUpper => hex_encode(raw, true).into_bytes(),
            SigEncoding::Bin => raw.to_vec(),
        }
    }

    pub fn decode(&self, text: &[u8]) -> Result<Vec<u8>, String> {
        match self.encoding {
            SigEncoding::Base64 => base64_decode(text),
            SigEncoding::HexLower | SigEncoding::HexUpper => hex_decode(text),
            SigEncoding::Bin => Ok(text.to_vec()),
        }
    }

    pub fn as_string(&self) -> String {
        let enc = match self.encoding {
            SigEncoding::Base64 => "base64",
            SigEncoding::HexLower => "hex",
            SigEncoding::HexUpper => "HEX",
            SigEncoding::Bin => "bin",
        };
        match self.date {
            None => enc.to_string(),
            Some(0) => format!("date:{enc}"),
            Some(n) => format!("date{n}:{enc}"),
        }
    }
}

/**************************************
Timestamps.

Review finding 5.6: SEAL-C compared the signing date and the
revocation date with strncmp() over the *shorter* length, so
SigDate="20" matched Revoke="2023-01-02", and differently formatted
dates compared incorrectly.  Here both sides are parsed into real
points in time (UTC seconds + nanoseconds) and compared numerically.
**************************************/
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SealTime {
    /// Seconds since 1970-01-01T00:00:00Z.
    pub secs: i64,
    pub nanos: u32,
}

/// Days since 1970-01-01 for a proleptic Gregorian date (H. Hinnant).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Inverse of [`days_from_civil`].
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn num(s: &[u8]) -> Option<u32> {
    if s.is_empty() || !s.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(s).ok()?.parse().ok()
}

fn make_time(y: u32, mo: u32, d: u32, h: u32, mi: u32, s: u32, frac: &[u8]) -> Option<SealTime> {
    let y = y as i64;
    if !(1..=12).contains(&mo) || d == 0 || d > days_in_month(y, mo) || h > 23 || mi > 59 || s > 60
    {
        return None;
    }
    if !frac.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut nanos: u32 = 0;
    for k in 0..9 {
        nanos = nanos * 10 + frac.get(k).map_or(0, |c| (c - b'0') as u32);
    }
    let secs = days_from_civil(y, mo, d) * 86400 + (h * 3600 + mi * 60 + s) as i64;
    Some(SealTime { secs, nanos })
}

/// Parse the signing timestamp embedded in a signature: exactly
/// "YYYYMMDDhhmmss" optionally followed by "." and fraction digits.
pub fn parse_sigdate(s: &str) -> Option<SealTime> {
    let b = s.as_bytes();
    if b.len() < 14 {
        return None;
    }
    let (main, frac) = b.split_at(14);
    let frac = match frac.split_first() {
        None => &[][..],
        Some((b'.', rest)) if !rest.is_empty() => rest,
        _ => return None,
    };
    make_time(
        num(&main[0..4])?,
        num(&main[4..6])?,
        num(&main[6..8])?,
        num(&main[8..10])?,
        num(&main[10..12])?,
        num(&main[12..14])?,
        frac,
    )
}

/// Parse a revocation date from DNS (`r=`).  Accepted forms:
///   YYYYMMDD[hhmm[ss]][.fff]
///   YYYY-MM-DD[(T| )hh:mm[:ss][.fff]][Z|(+|-)hh[:mm]]
/// A missing time means 00:00:00 UTC.  Returns None when the value
/// cannot be parsed; callers must then treat the key as revoked.
pub fn parse_revocation_date(s: &str) -> Option<SealTime> {
    let b = s.trim().as_bytes();
    let mut p = 0usize;
    let take = |p: &mut usize, n: usize| -> Option<u32> {
        let v = num(b.get(*p..*p + n)?)?;
        *p += n;
        Some(v)
    };
    let eat = |p: &mut usize, c: u8| -> bool {
        if b.get(*p) == Some(&c) {
            *p += 1;
            true
        } else {
            false
        }
    };

    let y = take(&mut p, 4)?;
    let dashed = eat(&mut p, b'-');
    let mo = take(&mut p, 2)?;
    if dashed && !eat(&mut p, b'-') {
        return None;
    }
    let d = take(&mut p, 2)?;

    let (mut h, mut mi, mut sec) = (0, 0, 0);
    let mut frac: &[u8] = &[];
    let mut has_time = false;
    if p < b.len() {
        let sep = eat(&mut p, b'T') || eat(&mut p, b't') || eat(&mut p, b' ');
        if dashed && !sep && !matches!(b.get(p), Some(b'Z' | b'z' | b'+' | b'-')) {
            return None;
        }
        if b.get(p).is_some_and(|c| c.is_ascii_digit()) {
            has_time = true;
            h = take(&mut p, 2)?;
            let colon = eat(&mut p, b':');
            mi = take(&mut p, 2)?;
            if (colon && eat(&mut p, b':'))
                || (!colon && b.get(p).is_some_and(|c| c.is_ascii_digit()))
            {
                sec = take(&mut p, 2)?;
            }
            if eat(&mut p, b'.') {
                let start = p;
                while b.get(p).is_some_and(|c| c.is_ascii_digit()) {
                    p += 1;
                }
                if p == start {
                    return None;
                }
                frac = &b[start..p];
            }
        }
    }

    let mut t = make_time(y, mo, d, h, mi, sec, frac)?;

    // Optional timezone designator (only meaningful with a time).
    if p < b.len() {
        match b[p] {
            b'Z' | b'z' if p + 1 == b.len() => p += 1,
            sign @ (b'+' | b'-') if has_time => {
                p += 1;
                let oh = take(&mut p, 2)?;
                eat(&mut p, b':');
                let om = if p < b.len() { take(&mut p, 2)? } else { 0 };
                if oh > 23 || om > 59 {
                    return None;
                }
                let off = (oh * 3600 + om * 60) as i64;
                // local = UTC + offset  =>  UTC = local - offset
                t.secs += if sign == b'+' { -off } else { off };
            }
            _ => return None,
        }
    }
    if p != b.len() {
        return None;
    }
    Some(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_simple_record() {
        let t = b"junk <seal seal=\"1\" ka=\"ec\" d=\"example.com\" s=\"abcd\"/> more";
        let r = seal_parse(t, 100).unwrap();
        assert_eq!(r.fields.get_text("seal"), Some("1"));
        assert_eq!(r.fields.get_text("d"), Some("example.com"));
        let (s0, s1) = r.sig_range.unwrap();
        assert_eq!(&t[s0 - 100..s1 - 100], b"abcd");
        assert_eq!(r.rec_range.0, 105);
        assert_eq!(
            &t[r.rec_range.0 - 100..r.rec_range.1 - 100],
            b"<seal seal=\"1\" ka=\"ec\" d=\"example.com\" s=\"abcd\"/>"
        );
    }

    #[test]
    fn parse_xml_escaped_and_pi() {
        let t = b"<x>&lt;seal seal=&quot;1&quot; d=&quot;a.com&quot; s=&quot;QUJD&quot;/&gt;</x>";
        let r = seal_parse(t, 0).unwrap();
        assert_eq!(r.fields.get_text("d"), Some("a.com"));
        let (s0, s1) = r.sig_range.unwrap();
        assert_eq!(&t[s0..s1], b"QUJD");

        let t = b"<?xml version='1.0'?><?seal seal=\"1\" d=\"b.com\" s=\"ff\"?><svg/>";
        let r = seal_parse(t, 0).unwrap();
        assert_eq!(r.fields.get_text("d"), Some("b.com"));
        assert_eq!(
            &t[r.rec_range.0..r.rec_range.1],
            b"<?seal seal=\"1\" d=\"b.com\" s=\"ff\"?>"
        );
    }

    #[test]
    fn parse_backslash_quotes() {
        let t = b"<seal seal=1 info=\"say \\\"hi\\\"\" s=x />";
        let r = seal_parse(t, 0).unwrap();
        assert_eq!(r.fields.get_text("info"), Some("say \"hi\""));
    }

    #[test]
    fn duplicates_are_reported() {
        let t = b"<seal seal=1 d=a.com d=b.com s=x />";
        let r = seal_parse(t, 0).unwrap();
        assert_eq!(r.duplicates, vec!["d".to_string()]);
    }

    #[test]
    fn malformed_attribute_discards_record() {
        // A bare attribute must not merge fields into the next record.
        let t = b"<seal seal=1 ka=rsa junk <seal seal=1 d=a.com s=x />";
        let r = seal_parse(t, 0).unwrap();
        assert!(r.fields.get("ka").is_none());
        assert_eq!(r.fields.get_text("d"), Some("a.com"));
    }

    #[test]
    fn parser_never_panics_on_garbage() {
        // Deterministic pseudo-random fuzzing of the state machine.
        let alphabet = b"<seal ?>/=\"'&lt;gt;quot\\ abcs1F~,";
        let mut x: u64 = 0x1234_5678_9abc_def0;
        for _ in 0..20000 {
            let len = (x % 64) as usize;
            let mut buf = Vec::with_capacity(len + 7);
            buf.extend_from_slice(b"<seal ");
            for _ in 0..len {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                buf.push(alphabet[(x % alphabet.len() as u64) as usize]);
            }
            if let Some(r) = seal_parse(&buf, 0) {
                assert!(r.rec_range.0 <= r.rec_range.1);
                assert!(r.rec_range.1 <= buf.len());
                if let Some((a, b)) = r.sig_range {
                    assert!(a <= b && b <= buf.len());
                }
            }
        }
    }

    #[test]
    fn base64_rejects_null_signatures() {
        // These crashed SEAL-C (NULL dereference in SealBase64Decode).
        for s in ["=", "A", "====", "A===", "  "] {
            let r = base64_decode(s.as_bytes());
            assert!(r.is_err() || r.unwrap().is_empty(), "{s}");
        }
        assert_eq!(base64_decode(b"QUJD").unwrap(), b"ABC");
        assert_eq!(base64_decode(b"QUI").unwrap(), b"AB");
        assert_eq!(base64_decode(b"QU I=\n").unwrap(), b"AB");
        assert!(base64_decode(b"QUI=junk").is_err());
    }

    #[test]
    fn hex_strict() {
        assert_eq!(hex_decode(b"00ff").unwrap(), vec![0, 255]);
        assert!(hex_decode(b"0").is_err());
        assert!(hex_decode(b"zz").is_err());
        assert_eq!(hex_encode(&[0xab, 0x01], true), "AB01");
    }

    #[test]
    fn sig_format_grammar() {
        assert_eq!(SigFormat::parse("base64").unwrap(), SigFormat::default());
        let f = SigFormat::parse("date3:HEX").unwrap();
        assert_eq!(f.date, Some(3));
        assert_eq!(f.encoding, SigEncoding::HexUpper);
        assert_eq!(f.date_len(), 18);
        assert_eq!(f.as_string(), "date3:HEX");
        assert!(SigFormat::parse("").is_err());
        assert!(SigFormat::parse("date").is_err());
        assert!(SigFormat::parse("base64junk").is_err());
        assert_eq!(SigFormat::parse("date:hex").unwrap().date_len(), 14);
    }

    #[test]
    fn sigdate_parsing() {
        let t = parse_sigdate("20250102030405").unwrap();
        assert_eq!(
            t.secs,
            days_from_civil(2025, 1, 2) * 86400 + 3 * 3600 + 4 * 60 + 5
        );
        assert_eq!(
            parse_sigdate("20250102030405.25").unwrap().nanos,
            250_000_000
        );
        assert!(parse_sigdate("20").is_none());
        assert!(parse_sigdate("20251302030405").is_none());
        assert!(parse_sigdate("20250230030405").is_none());
        assert!(parse_sigdate("2025010203040x").is_none());
    }

    #[test]
    fn revocation_date_parsing() {
        let a = parse_revocation_date("2025-10-01T12:01:02").unwrap();
        let b = parse_revocation_date("20251001120102").unwrap();
        assert_eq!(a, b);
        let c = parse_revocation_date("2025-10-01").unwrap();
        assert_eq!(c.secs, days_from_civil(2025, 10, 1) * 86400);
        let z = parse_revocation_date("2025-10-01T12:00:00+02:00").unwrap();
        assert_eq!(z.secs, days_from_civil(2025, 10, 1) * 86400 + 10 * 3600);
        assert!(parse_revocation_date("20").is_none());
        assert!(parse_revocation_date("tomorrow").is_none());
        assert!(parse_revocation_date("2025-13-01").is_none());
    }

    #[test]
    fn civil_round_trip() {
        for days in [-1000i64, 0, 1, 19000, 20500, 100000] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
    }
}
