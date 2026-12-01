//! SEAL-rs: a memory-safe Rust implementation of SEAL
//! (Secure Evidence Attribution Label), limited to text, JPEG and ZIP.
//!
//! Source files mirror SEAL-C's layout (`seal-parse.cpp` → `seal-parse.rs`,
//! `sign-verify.cpp` → `sign-verify.rs`, ...).  Rust module names cannot
//! contain '-', so each module maps its hyphenated file with `#[path]`.

#![forbid(unsafe_code)]

pub mod seal;

#[path = "seal-parse.rs"]
pub mod seal_parse;

#[path = "sign-digest.rs"]
pub mod sign_digest;

pub mod sign;

#[path = "seal-dns.rs"]
pub mod seal_dns;

#[path = "seal-inline.rs"]
pub mod seal_inline;

#[path = "sign-record.rs"]
pub mod sign_record;

#[path = "sign-local.rs"]
pub mod sign_local;

#[path = "sign-remote.rs"]
pub mod sign_remote;

#[path = "sign-sign.rs"]
pub mod sign_sign;

#[path = "sign-verify.rs"]
pub mod sign_verify;

pub mod files;
pub mod formats;

#[path = "format-jpeg.rs"]
pub mod format_jpeg;

#[path = "format-text.rs"]
pub mod format_text;

#[path = "format-zip.rs"]
pub mod format_zip;

#[path = "seal-server.rs"]
pub mod seal_server;

/// Version of this implementation.
pub const SEAL_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use sign::{Result, SealError};
