/************************************************
SEAL: implemented in Rust
See LICENSE

Port of formats.hpp and the per-file dispatch in sealtool.cpp.
Supported formats: JPEG, ZIP and text (checked in that order).
As in SEAL-C, any file is also checked for embedded zip archives
when verifying.
************************************************/

use std::time::SystemTime;

use crate::format_jpeg;
use crate::format_text;
use crate::format_zip;
use crate::sign::{Result, SealError};
use crate::sign_sign::{SignParams, Signer};
use crate::sign_verify::{FileReport, RecordReport, VerifyOptions};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileFormat {
    Jpeg,
    Zip,
    Text,
}

impl FileFormat {
    pub fn name(&self) -> &'static str {
        match self {
            FileFormat::Jpeg => "JPEG",
            FileFormat::Zip => "ZIP",
            FileFormat::Text => "Text",
        }
    }
}

pub fn detect(data: &[u8]) -> Option<FileFormat> {
    if format_jpeg::is_jpeg(data) {
        Some(FileFormat::Jpeg)
    } else if format_zip::is_zip(data) {
        Some(FileFormat::Zip)
    } else if format_text::is_text(data) {
        Some(FileFormat::Text)
    } else {
        None
    }
}

fn push_zip_records(report: &mut FileReport, data: &[u8], opts: &VerifyOptions) {
    let mut scans = format_zip::scan(opts, data);
    // Report in file order (scan runs backwards).
    scans.reverse();
    for zs in scans {
        if zs.zip.end == data.len() && zs.state.finalized() {
            report.finalized = true;
        }
        report.records.extend(zs.state.records);
    }
}

/// Verify a file held in memory.
pub fn verify_bytes(
    opts: &VerifyOptions,
    name: &str,
    data: &[u8],
    mtime: Option<SystemTime>,
) -> FileReport {
    let mut report = FileReport::new(name);
    let Some(fmt) = detect(data) else {
        report.messages.push("ERROR: Unknown file format.".into());
        report.finish(data.len(), mtime);
        return report;
    };
    report.format = Some(fmt.name().into());
    match fmt {
        FileFormat::Jpeg => {
            let js = format_jpeg::scan(opts, data);
            if let Some(e) = js.error {
                report.messages.push(format!("ERROR: {e}"));
            }
            report.finalized = js.state.finalized();
            report.records = js.state.records;
            push_zip_records(&mut report, data, opts);
        }
        FileFormat::Zip => push_zip_records(&mut report, data, opts),
        FileFormat::Text => {
            let st = format_text::scan(opts, data);
            report.finalized = st.finalized();
            report.records = st.records;
        }
    }
    report.finish(data.len(), mtime);
    report
}

/// Result of signing.
pub struct SignOutcome {
    /// Verification report of the signatures already in the input.
    pub existing: FileReport,
    /// The signed file.
    pub output: Vec<u8>,
    /// Number of the new record.
    pub record_number: usize,
    pub warnings: Vec<String>,
}

/// Sign a file held in memory.
pub fn sign_bytes(
    opts: &VerifyOptions,
    name: &str,
    data: &[u8],
    params: &SignParams,
    signer: &dyn Signer,
) -> Result<SignOutcome> {
    let fmt = detect(data).ok_or_else(|| SealError("Unknown file format.".into()))?;
    let mut existing = FileReport::new(name);
    existing.format = Some(fmt.name().into());
    let mut warnings = Vec::new();
    let (output, prior): (Vec<u8>, Vec<RecordReport>) = match fmt {
        FileFormat::Jpeg => {
            let js = format_jpeg::scan(opts, data);
            if let Some(e) = &js.error {
                return Err(SealError(e.clone()));
            }
            let out = format_jpeg::sign(data, &js, params, signer, &mut warnings)?;
            (out, js.state.records)
        }
        FileFormat::Zip => {
            let scans = format_zip::scan(opts, data);
            let last = scans
                .into_iter()
                .find(|z| z.zip.end == data.len())
                .ok_or_else(|| SealError("Zip data does not end the file; cannot sign.".into()))?;
            let out = format_zip::sign(data, &last, params, signer)?;
            (out, last.state.records)
        }
        FileFormat::Text => {
            let st = format_text::scan(opts, data);
            let out = format_text::sign(data, &st, params, signer)?;
            (out, st.records)
        }
    };
    let record_number = prior.len() + 1;
    existing.records = prior;
    existing.finalized = false;
    if !existing.records.is_empty() {
        existing.finish(data.len(), None);
        existing.warnings.retain(|w| !w.contains("do not finalize"));
    }
    Ok(SignOutcome {
        existing,
        output,
        record_number,
        warnings,
    })
}
