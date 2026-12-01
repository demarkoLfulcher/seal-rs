/************************************************
SEAL: implemented in Rust
See LICENSE

Port of format-text.cpp: plain text (and XML-like text).

Where the record goes:
  * Plain text: appended at the end as  <seal ... />  on its own line,
    using the file's own newline convention (LF or CRLF).
  * XML/HTML/SVG-like text without prior signatures: inserted before
    the root element as an XML processing instruction <?seal ... ?>.
Appending (-O append) always goes at the end.

Fix: SEAL-C stored the root position in a size_t where 0 meant
"not found", so a root element at offset 0 was missed.
************************************************/

use crate::seal_parse::c_isspace;
use crate::sign::{Result, SealError};
use crate::sign_record::prepare_record;
use crate::sign_sign::{choose_range, seal_sign, SignParams, Signer};
use crate::sign_verify::{verify_block, ScanState, VerifyOptions};

/// _isUTF8(): does the start of the file look like UTF-8 text?
/// (Only the first 1000 bytes are checked, as in SEAL-C.)
pub fn is_text(data: &[u8]) -> bool {
    if data.len() < 8 {
        return false;
    }
    let at = |i: usize| data.get(i).copied().unwrap_or(0);
    let cont = |c: u8| (0x80..=0xbf).contains(&c);
    let mut o = 0usize;
    while o + 5 < data.len() && o < 1000 {
        let c = data[o];
        if c_isspace(c) || (0x20..0x7f).contains(&c) {
            o += 1;
        } else if (0x7f..0xa0).contains(&c) {
            // 0x7f-0x9f: discouraged but tolerated (includes U+0085)
            o += 1;
        } else if (0xc2..=0xdf).contains(&c) && cont(at(o + 1)) {
            o += 2;
        } else if (c == 0xe0 && (0xa0..=0xbf).contains(&at(o + 1)) && cont(at(o + 2)))
            || (((0xe1..=0xec).contains(&c) || c == 0xee || c == 0xef)
                && cont(at(o + 1))
                && cont(at(o + 2)))
            || (c == 0xed && (0x80..=0x9f).contains(&at(o + 1)) && cont(at(o + 2)))
        {
            o += 3;
        } else if (c == 0xf0
            && (0x90..=0xbf).contains(&at(o + 1))
            && cont(at(o + 2))
            && cont(at(o + 3)))
            || ((0xf1..=0xf3).contains(&c) && cont(at(o + 1)) && cont(at(o + 2)) && cont(at(o + 3)))
            || (c == 0xf4
                && (0x80..=0x8f).contains(&at(o + 1))
                && cont(at(o + 2))
                && cont(at(o + 3)))
        {
            o += 4;
        } else {
            return false;
        }
    }
    true
}

/// Is this XML-like text, and where is the root element?
fn xml_insert_point(data: &[u8]) -> (bool, Option<usize>) {
    let n = data.len();
    let at = |i: usize| data.get(i).copied().unwrap_or(0);
    let name_start = |c: u8| c.is_ascii_alphabetic() || c == b'_' || c == b':';
    let mut i = 0;
    while i < n && c_isspace(data[i]) {
        i += 1;
    }
    let mut is_xml = at(i) == b'<';
    let mut root: Option<usize> = None;
    while is_xml && root.is_none() && i + 5 < n {
        if c_isspace(data[i]) {
            i += 1;
            continue;
        }
        if data[i..].starts_with(b"<?") || data[i..].starts_with(b"<!") {
            i += 2;
        } else if data[i] == b'<' {
            if name_start(at(i + 1)) {
                root = Some(i);
            }
            i += 1;
        } else {
            is_xml = false;
        }
        if is_xml && root.is_none() {
            // Tag name.
            if !name_start(at(i)) {
                is_xml = false;
                break;
            }
            i += 1;
            while is_xml && i < n {
                let c = data[i];
                if c_isspace(c) || c == b'>' {
                    break;
                }
                if data[i..].starts_with(b"/>") {
                    i += 1;
                    break;
                }
                if !(c.is_ascii_alphanumeric() || b"_:.-".contains(&c)) {
                    is_xml = false;
                }
                i += 1;
            }
            // Attributes up to the end of the tag.
            if is_xml && c_isspace(at(i)) {
                while is_xml && i < n {
                    if data[i] == b'>' {
                        i += 1;
                        break;
                    }
                    if data[i] == b'<' {
                        is_xml = false;
                    }
                    i += 1;
                }
            } else if is_xml && at(i) == b'>' {
                i += 1;
            }
        }
    }
    (is_xml, root)
}

/// The newline convention: the first whitespace character, upgraded to
/// LF or CRLF when a newline is found.
fn newline_style(data: &[u8]) -> Option<u8> {
    let mut first = None;
    for (i, &c) in data.iter().enumerate() {
        if first.is_none() && c_isspace(c) {
            first = Some(c);
        }
        if c == b'\n' {
            return Some(if i > 0 && data[i - 1] == b'\r' {
                b'\r'
            } else {
                b'\n'
            });
        }
    }
    first
}

pub fn scan(opts: &VerifyOptions, data: &[u8]) -> ScanState {
    let mut st = ScanState::default();
    verify_block(opts, &mut st, data, 0, data.len(), None, 0);
    st
}

/// Seal_Textsign()
pub fn sign(
    data: &[u8],
    scan: &ScanState,
    params: &SignParams,
    signer: &dyn Signer,
) -> Result<Vec<u8>> {
    if scan.finalized() {
        return Err(SealError("File is finalized; cannot sign.".into()));
    }
    let (is_xml, root) = xml_insert_point(data);
    let mut insert = data.len();
    if let (true, Some(r), 0) = (is_xml, root, scan.count) {
        insert = r;
    }
    if params.append {
        insert = data.len();
    }
    let nl = newline_style(data);
    let b = choose_range(scan.starts_at_file(), params.append);
    let rec = prepare_record(params, signer, &b)?;

    let mut block: Vec<u8> = Vec::with_capacity(rec.text.len() + 8);
    if !is_xml {
        match nl {
            Some(b'\r') => block.extend_from_slice(b"\r\n"),
            Some(b'\n') => block.push(b'\n'),
            Some(c) => block.push(c),
            None => {}
        }
    }
    let sig_rel = if is_xml {
        // replace "<seal ... />" with "<?seal ... ?>"
        let start = block.len();
        block.extend_from_slice(b"<?");
        block.extend_from_slice(&rec.text[1..rec.text.len() - 2]);
        block.extend_from_slice(b"?>");
        (start + rec.sig.0 + 1, start + rec.sig.1 + 1)
    } else {
        let start = block.len();
        block.extend_from_slice(&rec.text);
        (start + rec.sig.0, start + rec.sig.1)
    };
    match nl {
        Some(b'\r') => block.extend_from_slice(b"\r\n"),
        Some(b'\n') => block.push(b'\n'),
        _ => {}
    }

    let mut out = Vec::with_capacity(data.len() + block.len());
    out.extend_from_slice(&data[..insert]);
    out.extend_from_slice(&block);
    out.extend_from_slice(&data[insert..]);
    let sig = (insert + sig_rel.0, insert + sig_rel.1);
    seal_sign(&mut out, sig, scan.prev_sig, &b, params, signer)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_detection() {
        assert!(is_text(b"hello world\n"));
        assert!(is_text(
            "caf\u{e9} na\u{ef}ve r\u{e9}sum\u{e9}\n".as_bytes()
        ));
        assert!(!is_text(b"\xff\xd8\xff\xe0\x00\x10JFIF"));
        assert!(!is_text(b"short"));
    }

    #[test]
    fn xml_root_detection() {
        assert_eq!(
            xml_insert_point(b"<?xml version=\"1.0\"?>\n<svg width=\"1\"/>\n"),
            (true, Some(22))
        );
        // Root at offset 0 (missed by SEAL-C).
        assert_eq!(
            xml_insert_point(b"<svg xmlns=\"x\">\n</svg>\n"),
            (true, Some(0))
        );
        assert!(!xml_insert_point(b"plain text here\n").0);
    }

    #[test]
    fn newline_detection() {
        assert_eq!(newline_style(b"a\r\nb"), Some(b'\r'));
        assert_eq!(newline_style(b"a\nb"), Some(b'\n'));
        assert_eq!(newline_style(b"ab"), None);
    }
}
