/************************************************
SEAL: implemented in Rust
See LICENSE

Port of format-jpeg.cpp: JPEG.

JPEG is a series of blocks: 0xFFxx tag + 2-byte big-endian length
(which includes itself).  0xFFD8 starts the image, 0xFFDA starts the
compressed stream, 0xFFD9 ends the image.

Verifying: every APPn block (except known binary/nested ones such
as EXIF, MPF, ICC) and every comment (0xFFFE) block is scanned for SEAL
records.  (Records inside EXIF tags are not scanned; see README.)

Signing: the record goes in a new APP8 block ("SEAL\0" header), or
APP9 if the last block is already APP8, right before 0xFFDA.  If the
image has an MPF (multi-picture) block, its offsets to data after
the insertion point are shifted.

Fixes compared with SEAL-C:
  * Signing a truncated JPEG (no 0xFFDA) aborts.  SEAL-C printed an
    error but kept going and wrote the SEAL block at offset 0, in
    front of the 0xFFD8 marker, producing a broken file.
  * Block bounds include the 2-byte marker (SEAL-C was off by two).
  * MPF entry offsets are relative to the MPF header; SEAL-C compared
    them with an absolute file offset, so images stored after the
    main image (e.g. depth maps) could keep stale offsets.
  * All reads are bounds checked.
************************************************/

use crate::sign::{Result, SealError};
use crate::sign_record::prepare_record;
use crate::sign_sign::{choose_range, seal_sign, SignParams, Signer};
use crate::sign_verify::{verify_block, ScanState, VerifyOptions};

fn be16(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*d.get(o)?, *d.get(o + 1)?]))
}

/// Seal_isJPEG()
pub fn is_jpeg(data: &[u8]) -> bool {
    if data.len() < 20 {
        return false;
    }
    // FFD8 followed by a tag (0xFFC0-0xFFFF).
    match (be16(data, 0), be16(data, 2)) {
        (Some(0xffd8), Some(t)) if t & 0xffc0 == 0xffc0 => {}
        _ => return false,
    }
    // The first block must point to another block.
    let Some(len) = be16(data, 4) else {
        return false;
    };
    let next = len as usize + 4;
    if next + 4 >= data.len() {
        return false;
    }
    match (be16(data, next), be16(data, next + 2)) {
        (Some(t), Some(l)) => t & 0xffc0 == 0xffc0 && (l as usize) + 4 < data.len(),
        _ => false,
    }
}

/// Result of scanning a JPEG.
#[derive(Debug, Default)]
pub struct JpegScan {
    pub state: ScanState,
    /// Offset of the 0xFFDA marker (the insertion point).
    pub ffda: Option<usize>,
    /// MPF block [start of length field, end of block).
    pub mpf: Option<(usize, usize)>,
    pub prev_block: u16,
    pub error: Option<String>,
}

/// APP block labels that hold binary or nested data, not SEAL text.
const KNOWN_LABELS: &[&[u8]] = &[
    b"JP\0",
    b"JPN\0",
    b"HPQ-",
    b"DP2\0",
    b"PIC\0",
    b"AROT\0",
    b"JFIF\0",
    b"JFXX\0",
    b"HPSC\0",
    b"H3X0\0",
    b"FPXR\0",
    b"MOTO\0",
    b"XMTH\0",
    b"Adobe\0",
    b"Ducky\0",
    b"AJPEG\0",
    b"SCRNAIL",
    b"MMIMETA",
    b"Ocad$Rev",
    b"Qualcomm",
    b"ssuniqueid",
    b"HPQ-Capture",
    b"ICC_PROFILE\0",
    b"Photoshop 3.0\0",
    b"GenaPhotoStamperd",
];

/// Seal_JPEG(): walk the blocks and verify any SEAL records.
pub fn scan(opts: &VerifyOptions, data: &[u8]) -> JpegScan {
    let mut js = JpegScan::default();
    let mut offset = 2usize;
    let mut prev: u16 = 0;
    while offset + 4 < data.len() {
        let Some(tag) = be16(data, offset) else { break };
        if tag & 0xffc0 != 0xffc0 {
            offset += 1; // JPEG permits junk between blocks
            continue;
        }
        if tag == 0xffda {
            js.ffda = Some(offset);
            break;
        }
        if tag == 0xffd9 {
            break;
        }
        let Some(size) = be16(data, offset + 2).map(|s| s as usize) else {
            break;
        };
        let end = offset + 2 + size;
        if size < 2 || end > data.len() {
            js.error = Some("JPEG is corrupted.".into());
            break;
        }
        let payload = &data[offset + 4..end];
        if tag & 0xfff0 == 0xffe0 {
            if tag == prev {
                // continuation block
            } else if size > 8 && payload.starts_with(b"MPF\0") {
                if js.mpf.is_none() {
                    js.mpf = Some((offset + 2, end));
                }
            } else if size > 8 && payload.starts_with(b"Exif\0\0") {
                // EXIF holds nested thumbnails; not scanned.
            } else if KNOWN_LABELS
                .iter()
                .any(|l| l.len() + 2 < size && payload.starts_with(l))
            {
                // known binary block
            } else {
                verify_block(opts, &mut js.state, data, offset + 2, end, None, 0);
            }
        } else if tag == 0xfffe {
            verify_block(opts, &mut js.state, data, offset + 2, end, None, 0);
        }
        offset = end;
        prev = tag;
    }
    js.prev_block = prev;
    js
}

/// Seal_JPEGsign()
pub fn sign(
    data: &[u8],
    js: &JpegScan,
    params: &SignParams,
    signer: &dyn Signer,
    warnings: &mut Vec<String>,
) -> Result<Vec<u8>> {
    let Some(ffda) = js.ffda else {
        return Err(SealError(
            "JPEG is truncated (no start of scan); cannot sign.".into(),
        ));
    };
    if js.state.finalized() {
        return Err(SealError("JPEG is finalized; cannot sign.".into()));
    }
    let tag: u8 = if js.prev_block == 0xffe8 { 0xe9 } else { 0xe8 };
    let mut mpf = js.mpf;
    if mpf.is_some() && js.state.count > 0 {
        warnings.push("JPEG's MPF metadata cannot be updated for multiple signatures.".into());
        mpf = None;
    }
    let b = choose_range(js.state.starts_at_file(), params.append);
    let rec = prepare_record(params, signer, &b)?;

    // APPn block: FF En | length | "SEAL\0" | record
    let size = rec.text.len() + 2 + 5;
    if size > 0xfffe {
        return Err(SealError("SEAL record is too large for JPEG.".into()));
    }
    let mut block = Vec::with_capacity(size + 2);
    block.extend_from_slice(&[0xff, tag, (size >> 8) as u8, (size & 0xff) as u8]);
    block.extend_from_slice(b"SEAL\0");
    let header = block.len();
    block.extend_from_slice(&rec.text);

    let mut out = Vec::with_capacity(data.len() + block.len());
    match mpf {
        None => out.extend_from_slice(&data[..ffda]),
        Some((m0, m1)) => {
            out.extend_from_slice(&data[..m0]);
            match fix_mpf(&data[m0..m1], m0, block.len(), ffda) {
                Ok(fixed) => out.extend_from_slice(&fixed),
                Err(e) => {
                    warnings.push(format!("Invalid MPF metadata block; not fixing ({e})."));
                    out.extend_from_slice(&data[m0..m1]);
                }
            }
            out.extend_from_slice(&data[m1..ffda]);
        }
    }
    let at = out.len();
    out.extend_from_slice(&block);
    out.extend_from_slice(&data[ffda..]);
    let sig = (at + header + rec.sig.0, at + header + rec.sig.1);
    seal_sign(&mut out, sig, js.state.prev_sig, &b, params, signer)?;
    Ok(out)
}

/// Update an MPF block for `inc` bytes inserted at `ffda`.
/// `mpf` starts at the block's length field; `mpf_start` is its file offset.
fn fix_mpf(
    mpf: &[u8],
    mpf_start: usize,
    inc: usize,
    ffda: usize,
) -> std::result::Result<Vec<u8>, String> {
    let mut m = mpf.to_vec();
    // length(2) "MPF\0"(4) then the TIFF-style header; offsets are relative to it.
    let base = 6usize;
    let le = match m.get(base..base + 4) {
        Some(b"II*\0") => true,
        Some(b"MM\0*") => false,
        _ => return Err("unknown byte order".into()),
    };
    let r32 = |m: &[u8], o: usize| -> std::result::Result<u32, String> {
        let b: [u8; 4] = m
            .get(o..o + 4)
            .ok_or("overflow")?
            .try_into()
            .map_err(|_| "overflow")?;
        Ok(if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    };
    let r16 = |m: &[u8], o: usize| -> std::result::Result<u16, String> {
        let b: [u8; 2] = m
            .get(o..o + 2)
            .ok_or("overflow")?
            .try_into()
            .map_err(|_| "overflow")?;
        Ok(if le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        })
    };
    let w32 = |m: &mut [u8], o: usize, v: u32| -> std::result::Result<(), String> {
        let dst = m.get_mut(o..o + 4).ok_or("overflow")?;
        dst.copy_from_slice(&if le { v.to_le_bytes() } else { v.to_be_bytes() });
        Ok(())
    };
    let header_abs = mpf_start + base; // file offset that MPF offsets are relative to
    let inc32 = u32::try_from(inc).map_err(|_| "too large")?;

    let mut ifd = r32(&m, base + 4)? as usize + base;
    let mut seen = 0;
    while ifd > base && seen < 16 {
        seen += 1;
        let count = r16(&m, ifd)? as usize;
        let mut entries = 0usize;
        let mut entries_off: Option<usize> = None;
        for c in 0..count.min(64) {
            let e = ifd + 2 + c * 12;
            let ty = r16(&m, e)?;
            if ty == 0xb001 {
                entries = r32(&m, e + 8)? as usize;
            } else if ty == 0xb002 {
                entries_off = Some(r32(&m, e + 8)? as usize + base);
            }
        }
        if let Some(eo) = entries_off {
            for k in 0..entries.min(256) {
                let ent = eo + k * 16;
                if ent + 16 > m.len() {
                    break;
                }
                let size = r32(&m, ent + 4)?;
                let off = r32(&m, ent + 8)?;
                // Offset 0 means "this (first) image", which starts at file offset 0.
                let abs = if off == 0 {
                    0
                } else {
                    header_abs + off as usize
                };
                if abs + (size as usize) < ffda {
                    // entirely before the insertion point
                } else if abs <= ffda {
                    w32(&mut m, ent + 4, size.checked_add(inc32).ok_or("overflow")?)?;
                } else {
                    w32(&mut m, ent + 8, off.checked_add(inc32).ok_or("overflow")?)?;
                }
            }
        }
        let next = r32(&m, ifd + 2 + count * 12)? as usize;
        if next == 0 || next + base <= ifd {
            break; // end of chain, or a backwards pointer (no loops)
        }
        ifd = next + base;
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jpeg_detection() {
        assert!(!is_jpeg(b"not a jpeg at all, nope"));
        let mut j = vec![0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10];
        j.extend_from_slice(b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
        j.extend_from_slice(&[0xff, 0xdb, 0x00, 0x04, 0x00, 0x00, 0xff, 0xd9]);
        assert!(is_jpeg(&j));
    }

    #[test]
    fn mpf_offsets_shift() {
        // MPF block: len, "MPF\0", "II*\0", IFD offset 8,
        // IFD: count=2, b001 (2 images), b002 (entries at 50), next=0,
        // entries: [img0: size 1000 off 0], [img1: size 200 off 900]
        let mut m = vec![0u8; 2];
        m.extend_from_slice(b"MPF\0II*\0");
        m.extend_from_slice(&8u32.to_le_bytes());
        m.extend_from_slice(&2u16.to_le_bytes());
        m.extend_from_slice(&0xb001u16.to_le_bytes());
        m.extend_from_slice(&[4, 0, 1, 0, 0, 0]);
        m.extend_from_slice(&2u32.to_le_bytes());
        m.extend_from_slice(&0xb002u16.to_le_bytes());
        m.extend_from_slice(&[7, 0, 32, 0, 0, 0]);
        m.extend_from_slice(&50u32.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        while m.len() < 56 {
            m.push(0);
        }
        for (size, off) in [(1000u32, 0u32), (200, 900)] {
            m.extend_from_slice(&[0, 0, 0, 0]);
            m.extend_from_slice(&size.to_le_bytes());
            m.extend_from_slice(&off.to_le_bytes());
            m.extend_from_slice(&[0, 0, 0, 0]);
        }
        // MPF block at file offset 20; header at 26; image 1 at 926 (after ffda=500)
        let fixed = fix_mpf(&m, 20, 100, 500).unwrap();
        let r = |o: usize| u32::from_le_bytes(fixed[o..o + 4].try_into().unwrap());
        assert_eq!(r(56 + 4), 1100); // first image grew
        assert_eq!(r(56 + 8), 0);
        assert_eq!(r(72 + 4), 200); // second image moved
        assert_eq!(r(72 + 8), 1000);
    }
}
