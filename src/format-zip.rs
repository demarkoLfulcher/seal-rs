/************************************************
SEAL: implemented in Rust
See LICENSE

Port of format-zip.cpp: ZIP archives.

The SEAL record lives in the archive comment of the End Of Central
Directory (EOCD) record (the option recommended by the libzip
maintainers).  Archives are located by scanning backwards for EOCD
records, so zips embedded in other files (or several zips in one
file) are found; each is verified independently with offsets
relative to the start of that zip.  Only a zip that ends the file can
be signed, and zip does not support appending signatures.

Fixes compared with SEAL-C:
  * The 64 KiB comment-length limit is checked *after* the record is
    added.  SEAL-C checked before adding it, so a large record could
    overflow the 16-bit comment length and corrupt the archive.
  * A zip that ends the file but does not start at offset 0 (e.g. a
    self-extracting archive) is signed with zip-relative offsets, the
    same offsets the verifier uses.  SEAL-C signed with whole-file
    offsets and so produced signatures it could not verify.
  * All reads are bounds checked; rescans always move backwards.
************************************************/

use crate::sign::{Result, SealError};
use crate::sign_record::prepare_record;
use crate::sign_sign::{seal_sign, SignParams, Signer};
use crate::sign_verify::{verify_block, Embed, ScanState, VerifyOptions};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZipRange {
    /// Inclusive start / exclusive end of the zip inside the file.
    pub start: usize,
    pub end: usize,
    /// Absolute offset and length of the EOCD comment.
    pub comment_off: usize,
    pub comment_len: usize,
}

fn le16(d: &[u8], o: usize) -> Option<u64> {
    Some(u16::from_le_bytes([*d.get(o)?, *d.get(o + 1)?]) as u64)
}

fn le32(d: &[u8], o: usize) -> Option<u64> {
    Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?) as u64)
}

fn le64(d: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(o..o + 8)?.try_into().ok()?))
}

/// _Seal_ZipFind(): find the last zip that ends at or before `limit`.
pub fn zip_find(data: &[u8], limit: usize) -> Option<ZipRange> {
    let mut start = limit.min(data.len());
    loop {
        // Minimum zip: a 22-byte EOCD.
        if start < 22 {
            return None;
        }
        let end0 = start;
        // Search backwards for "PK\5\6" so that the 22-byte EOCD fits.
        let eocd = (0..=end0 - 22)
            .rev()
            .find(|&n| data[n..].starts_with(b"PK\x05\x06"))?;
        let comment_off = eocd + 22;
        let mut comment_len = le16(data, eocd + 20)? as usize;
        if comment_off + comment_len > end0 {
            comment_len = end0 - comment_off; // corrupted comment length
        }
        let end = comment_off + comment_len;

        let zip64 = le32(data, eocd + 8)? == 0xffff_ffff
            && le32(data, eocd + 12)? == 0xffff_ffff
            && le32(data, eocd + 16)? == 0xffff_ffff;
        let zstart = if zip64 {
            let ok = eocd >= 20 + 56
                && data[eocd - 20..].starts_with(b"PK\x06\x07")
                && data[eocd - 76..].starts_with(b"PK\x06\x06");
            let loc = eocd.wrapping_sub(20);
            let eocd64 = loc.wrapping_sub(56);
            match (ok, le64(data, loc + 8)) {
                (true, Some(off)) if off as usize <= eocd64 => Some(eocd64 - off as usize),
                _ => None,
            }
        } else {
            let cdsize = le32(data, eocd + 12)? as usize;
            let cdoff = le32(data, eocd + 16)? as usize;
            if cdsize.checked_add(cdoff).is_some_and(|s| s <= eocd) {
                Some(eocd - cdsize - cdoff)
            } else {
                None
            }
        };
        match zstart {
            Some(s) => {
                return Some(ZipRange {
                    start: s,
                    end,
                    comment_off,
                    comment_len,
                })
            }
            // Not a consistent zip: keep searching before this EOCD.
            None => start = eocd + 21,
        }
    }
}

/// Seal_isZip()
pub fn is_zip(data: &[u8]) -> bool {
    zip_find(data, data.len()).is_some()
}

/// One zip found in the file, with its verification state.
#[derive(Debug)]
pub struct ZipScan {
    pub zip: ZipRange,
    pub state: ScanState,
}

/// Seal_Zip(): verify every zip in the file (last one first).
pub fn scan(opts: &VerifyOptions, data: &[u8]) -> Vec<ZipScan> {
    let mut out = Vec::new();
    let mut limit = data.len();
    let mut count = 0;
    while let Some(z) = zip_find(data, limit) {
        count += 1;
        let sub = &data[z.start..z.end];
        let embedded = z.start != 0 || z.end != data.len();
        let embed = embedded.then(|| Embed {
            name: format!("embedded zip #{count}"),
            offset: z.start as u64,
        });
        let mut st = ScanState::default();
        let c0 = z.comment_off - z.start;
        verify_block(
            opts,
            &mut st,
            sub,
            c0,
            c0 + z.comment_len,
            embed.as_ref(),
            0,
        );
        out.push(ZipScan { zip: z, state: st });
        if z.start == 0 || out.len() > 1024 {
            break;
        }
        limit = z.start;
    }
    out
}

/// Seal_Zipsign(): sign the zip that ends the file.
pub fn sign(
    data: &[u8],
    zs: &ZipScan,
    params: &SignParams,
    signer: &dyn Signer,
) -> Result<Vec<u8>> {
    let z = zs.zip;
    if z.end != data.len() {
        return Err(SealError(
            "Zip data does not end the file; cannot sign.".into(),
        ));
    }
    if params.append {
        return Err(SealError(
            "This format (Zip) does not support appending.".into(),
        ));
    }
    if zs.state.finalized() {
        return Err(SealError("File is finalized; cannot sign.".into()));
    }
    // Zip does not support interlaced signatures: always sign everything.
    let b = "F~S,s~f";
    let rec = prepare_record(params, signer, b)?;

    let mut block = Vec::with_capacity(rec.text.len() + 2);
    if z.comment_len > 0 && !matches!(data[z.comment_off + z.comment_len - 1], b'\r' | b'\n') {
        block.push(b'\n');
    }
    let sig_rel = (block.len() + rec.sig.0, block.len() + rec.sig.1);
    block.extend_from_slice(&rec.text);
    block.push(b'\n');

    let new_len = z.comment_len + block.len();
    if new_len > 0xffff {
        return Err(SealError(if z.comment_len > 0 {
            "The existing comment + signature is too long for Zip files.".into()
        } else {
            "The signature is too long for Zip files.".into()
        }));
    }

    let mut out = Vec::with_capacity(data.len() + block.len());
    out.extend_from_slice(data);
    out.extend_from_slice(&block);
    out[z.comment_off - 2] = (new_len & 0xff) as u8;
    out[z.comment_off - 1] = (new_len >> 8) as u8;

    // Digest offsets are relative to the start of this zip.
    let insert_rel = data.len() - z.start;
    let sig = (insert_rel + sig_rel.0, insert_rel + sig_rel.1);
    seal_sign(
        &mut out[z.start..],
        sig,
        zs.state.prev_sig,
        b,
        params,
        signer,
    )?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_zip(comment: &[u8]) -> Vec<u8> {
        let mut z = b"PK\x05\x06".to_vec();
        z.extend_from_slice(&[0u8; 16]);
        z.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        z.extend_from_slice(comment);
        z
    }

    #[test]
    fn finds_empty_and_embedded_zips() {
        let z = empty_zip(b"");
        assert_eq!(
            zip_find(&z, z.len()),
            Some(ZipRange {
                start: 0,
                end: 22,
                comment_off: 22,
                comment_len: 0
            })
        );
        let mut f = b"prefix data here".to_vec();
        f.extend_from_slice(&empty_zip(b"hi"));
        let r = zip_find(&f, f.len()).unwrap();
        assert_eq!((r.start, r.end, r.comment_len), (16, f.len(), 2));
        assert!(!is_zip(b"PK\x05\x06 too short"));
    }

    #[test]
    fn truncated_inputs_do_not_panic() {
        let z = empty_zip(b"comment");
        for cut in 0..z.len() {
            let _ = zip_find(&z[..cut], cut);
        }
        let mut z64 = vec![0u8; 100];
        z64.extend_from_slice(b"PK\x05\x06");
        z64.extend_from_slice(&[0xff; 16]);
        z64.extend_from_slice(&[0, 0]);
        let _ = zip_find(&z64, z64.len());
    }
}
