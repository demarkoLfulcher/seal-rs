/************************************************
SEAL: implemented in Rust
See LICENSE

Port of sign-record.cpp: building the text of a new SEAL record
with a placeholder signature.

Output: <seal seal="1" kv="1" ka="ec" da="sha256" sf="..." ... b="..." d="..." [pk="..."] s="PLACEHOLDER"/>
The signature must be the last attribute (spec requirement).
************************************************/

use crate::seal_parse::{base64_decode, str_encode};
use crate::sign::{PublicKey, Result, SealError};
use crate::sign_sign::{check_params, SignParams, Signer};

/// A record ready to be inserted.
#[derive(Clone, Debug)]
pub struct RecordTemplate {
    /// Full record text: `<seal ... s="..."/>`.
    pub text: Vec<u8>,
    /// Placeholder position within `text`: S..s.
    pub sig: (usize, usize),
}

/// SealRecord(): generate the record with a placeholder signature of
/// `sig_len` bytes.
pub fn seal_record(
    params: &SignParams,
    ka: &str,
    b: &str,
    pk: Option<&str>,
    sig_len: usize,
) -> Result<RecordTemplate> {
    check_params(params)?;
    let sf = params.sf.as_string();
    let da = params.da.name();
    let fields: [(&str, Option<&str>); 10] = [
        ("seal", Some("1")),
        ("kv", Some(params.kv.as_str())),
        ("ka", Some(ka)),
        ("da", Some(da)),
        ("sf", Some(sf.as_str())),
        ("comment", params.comment.as_deref()),
        ("copyright", params.copyright.as_deref()),
        ("info", params.info.as_deref()),
        ("id", params.id.as_deref()),
        ("b", Some(b)),
    ];
    let mut rec = String::from("<seal");
    for (name, value) in fields {
        if let Some(v) = value.filter(|v| !v.is_empty()) {
            rec.push_str(&format!(" {name}=\"{}\"", str_encode(v)));
        }
    }
    if let Some(uid) = params.uid.as_deref().filter(|u| !u.is_empty()) {
        rec.push_str(&format!(" uid=\"{}\"", str_encode(uid)));
    }
    rec.push_str(&format!(" d=\"{}\"", str_encode(&params.domain)));
    if let Some(pk) = pk {
        rec.push_str(&format!(" pk=\"{}\"", str_encode(pk)));
    }
    rec.push_str(" s=\"");
    let s0 = rec.len();

    // Placeholder (overwritten when signed).
    let mut placeholder = String::with_capacity(sig_len);
    let date_len = params.sf.date_len();
    if params.sf.date.is_some() {
        placeholder.push_str(&"2".repeat(14));
        if date_len > 14 {
            placeholder.push('.');
            placeholder.push_str(&"3".repeat(date_len - 15));
        }
        placeholder.push(':');
    }
    let pattern = b"abcdef";
    let mut k = 0;
    while placeholder.len() < sig_len {
        placeholder.push(pattern[k % pattern.len()] as char);
        k += 1;
    }
    rec.push_str(&placeholder);
    let s1 = rec.len();
    rec.push_str("\"/>");
    Ok(RecordTemplate {
        text: rec.into_bytes(),
        sig: (s0, s1),
    })
}

/// Build the record for `signer` (signature size, ka, inline key).
pub fn prepare_record(params: &SignParams, signer: &dyn Signer, b: &str) -> Result<RecordTemplate> {
    let ka = signer.ka();
    let pk = if params.inline {
        let pk = params
            .pk
            .clone()
            .or_else(|| signer.public_key_b64())
            .ok_or("inline signing needs the public key (--pk) when using a remote signer")?;
        // The inline key must be a real key of the signer's type.
        let der =
            base64_decode(pk.as_bytes()).map_err(|e| SealError(format!("invalid --pk: {e}")))?;
        let key = PublicKey::from_spki_der(&der)?;
        if !key.matches_ka(&ka) {
            return Err(SealError(format!(
                "--pk is a {} key but the signer uses ka={ka}",
                key.alg_name()
            )));
        }
        Some(pk)
    } else {
        None
    };
    let size = signer.signature_size(params)?;
    seal_record(params, &ka, b, pk.as_deref(), size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seal_parse::seal_parse;

    #[test]
    fn record_round_trips_through_parser() {
        let mut p = SignParams::new("example.com");
        p.info = Some("he said \"hi\" \\ bye".into());
        let r = seal_record(&p, "ec", "F~S,s~f", None, 100).unwrap();
        let parsed = seal_parse(&r.text, 0).unwrap();
        assert_eq!(parsed.sig_range.unwrap(), r.sig);
        assert_eq!(parsed.fields.get_text("info"), p.info.as_deref());
        assert_eq!(parsed.fields.get_text("d"), Some("example.com"));
        assert_eq!(r.sig.1 - r.sig.0, 100);
        assert_eq!(parsed.rec_range, (0, r.text.len()));
    }

    #[test]
    fn rejects_bad_params() {
        let p = SignParams::new("bad domain");
        assert!(seal_record(&p, "ec", "F~S,s~f", None, 10).is_err());
        let mut p = SignParams::new("example.com");
        p.info = Some("line\nbreak".into());
        assert!(seal_record(&p, "ec", "F~S,s~f", None, 10).is_err());
    }
}
