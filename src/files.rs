/************************************************
SEAL: implemented in Rust
See LICENSE

Port of files.cpp: file access helpers.

SEAL-C memory-maps input and output files and writes the output in
place.  Here files are read into memory and written atomically
(temporary file + rename), so a crash or a signing error never leaves
a truncated or half-signed output behind, and signing a file onto
itself is safe.
************************************************/

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Largest file sealtool will load (2 GiB).
pub const MAX_FILE_SIZE: u64 = 2 * 1024 * 1024 * 1024;

/// Read a whole file, refusing anything larger than `max` bytes.
pub fn read_file(path: &Path, max: u64) -> io::Result<(Vec<u8>, Option<SystemTime>)> {
    let f = fs::File::open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if meta.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file is too large",
        ));
    }
    let mut data = Vec::with_capacity(meta.len() as usize);
    f.take(max + 1).read_to_end(&mut data)?;
    if data.len() as u64 > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file is too large",
        ));
    }
    Ok((data, meta.modified().ok()))
}

/// Write `data` to `path` atomically.
pub fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid output filename"))?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".seal-tmp-{}", std::process::id()));
    let tmp = dir.join(tmp_name);
    let result = (|| {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        // Keep the permissions of a file we replace.
        if let Ok(m) = fs::metadata(path) {
            fs::set_permissions(&tmp, m.permissions())?;
        }
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// MakeFilename(): expand an output template.
///   %d = directory of the input (no trailing '/'; "." if none)
///   %b = base filename without extension
///   %e = extension including the '.'
///   %% = '%'
pub fn make_filename(template: &str, input: &str) -> String {
    let p = Path::new(input);
    let dir = match p.parent().map(|d| d.to_string_lossy().to_string()) {
        Some(d) if !d.is_empty() => d,
        _ => ".".to_string(),
    };
    let file = p
        .file_name()
        .map(|f| f.to_string_lossy().to_string())
        .unwrap_or_default();
    let (base, ext) = match file.rfind('.') {
        Some(i) if i > 0 => (file[..i].to_string(), file[i..].to_string()),
        _ => (file.clone(), String::new()),
    };
    let mut out = String::new();
    let mut chars = template.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('d') => out.push_str(&dir),
            Some('b') => out.push_str(&base),
            Some('e') => out.push_str(&ext),
            Some('%') => out.push('%'),
            Some(o) => {
                out.push('%');
                out.push(o);
            }
            None => out.push('%'),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filename_templates() {
        assert_eq!(
            make_filename("./%b-seal%e", "dir/photo.jpg"),
            "./photo-seal.jpg"
        );
        assert_eq!(
            make_filename("%d/%b.signed%e", "dir/a.b.txt"),
            "dir/a.b.signed.txt"
        );
        assert_eq!(make_filename("%d/%b%e", "noext"), "./noext");
        assert_eq!(make_filename("100%%-%b", "x.zip"), "100%-x");
    }
}
