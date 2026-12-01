/************************************************
SEAL: implemented in Rust
See LICENSE

Port of seal-dns.cpp: retrieving and caching the DNS TXT records
that hold SEAL public keys.

SEAL-C keeps a process-global linked list (DNSCache) that is not
thread safe.  Here each `DnsResolver` owns its cache behind a Mutex,
so a resolver can be shared (`Arc<DnsResolver>`) by concurrent
verifiers, and nothing is global.

The network lookup is a small, self-contained DNS client:
  * Asks for DNSSEC (EDNS0 + DO bit) and reports the AD flag, the
    same "DNS" vs "DNSSEC" distinction SEAL-C makes.
  * Falls back to TCP when the UDP reply is truncated.
  * Parses replies with bounds-checked readers and a cap on
    compression-pointer jumps (no loops, no out-of-bounds reads).
************************************************/

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::seal::SealFields;
use crate::seal_parse::{base64_decode, seal_parse};
use crate::sign::{PublicKey, Result, SealError};

/// Where a key record came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsSource {
    File,
    Dns,
    Dnssec,
}

impl DnsSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            DnsSource::File => "File",
            DnsSource::Dns => "DNS",
            DnsSource::Dnssec => "DNSSEC",
        }
    }
}

/// One parsed SEAL TXT record.
#[derive(Clone, Debug)]
pub struct DnsRecord {
    pub fields: SealFields,
    pub txt: String,
    pub source: DnsSource,
    /// Decoded `p=` (DER SubjectPublicKeyInfo) if present and decodable.
    pub p_bin: Option<Vec<u8>>,
    /// Parsed `p=` key if it is a supported key.
    pub public_key: Option<PublicKey>,
}

impl DnsRecord {
    /// Parse "seal=1 ka=... p=..." text.  Returns None for anything that is
    /// not a SEAL key record.
    pub fn parse(txt: &str, source: DnsSource) -> Option<DnsRecord> {
        let t = txt.trim();
        // Must begin with "seal=<digit>" (as SEAL-C requires for DNS).
        let rest = t.strip_prefix("seal=")?;
        let first = rest.trim_start_matches(['"', '\'']).bytes().next()?;
        if !first.is_ascii_digit() {
            return None;
        }
        let wrapped = format!("<seal {t} />");
        let parsed = seal_parse(wrapped.as_bytes(), 0)?;
        let fields = parsed.fields;
        fields.get("seal")?;
        if let Some(ka) = fields.get_text("ka") {
            if !matches!(ka.to_ascii_lowercase().as_str(), "rsa" | "ec") {
                return None; // unknown key algorithm
            }
        }
        // "p=" and "p=revoke" mean "no key" (revocation), not key bytes.
        let p_bin = fields
            .get_bytes("p")
            .filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case(b"revoke"))
            .and_then(|p| base64_decode(p).ok())
            .filter(|b| !b.is_empty());
        let public_key = p_bin
            .as_deref()
            .and_then(|b| PublicKey::from_spki_der(b).ok());
        Some(DnsRecord {
            fields,
            txt: t.to_string(),
            source,
            p_bin,
            public_key,
        })
    }
}

/// Validate a domain name used as `d=` (and for DNS queries).
pub fn valid_domain(d: &str) -> bool {
    let d = d.strip_suffix('.').unwrap_or(d);
    if d.is_empty() || d.len() > 253 {
        return false;
    }
    d.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    })
}

type RecordList = Arc<Vec<Arc<DnsRecord>>>;

/// Thread-safe SEAL key resolver with a per-instance cache.
pub struct DnsResolver {
    no_net: bool,
    /// Records loaded from a DNS file; used for any domain (SEAL-C "@default").
    default_records: Option<RecordList>,
    cache: Mutex<HashMap<String, RecordList>>,
    nameservers: Vec<SocketAddr>,
    timeout: Duration,
}

impl std::fmt::Debug for DnsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsResolver")
            .field("no_net", &self.no_net)
            .field("has_dnsfile", &self.default_records.is_some())
            .finish()
    }
}

impl DnsResolver {
    /// Resolver that uses the system's nameservers (/etc/resolv.conf).
    pub fn system() -> DnsResolver {
        DnsResolver {
            no_net: false,
            default_records: None,
            cache: Mutex::new(HashMap::new()),
            nameservers: read_resolv_conf(Path::new("/etc/resolv.conf")),
            timeout: Duration::from_secs(3),
        }
    }

    /// Resolver that never touches the network.
    pub fn offline() -> DnsResolver {
        DnsResolver {
            no_net: true,
            ..DnsResolver::system_empty()
        }
    }

    fn system_empty() -> DnsResolver {
        DnsResolver {
            no_net: false,
            default_records: None,
            cache: Mutex::new(HashMap::new()),
            nameservers: Vec::new(),
            timeout: Duration::from_secs(3),
        }
    }

    /// Use explicit nameservers (e.g. for testing).
    pub fn with_nameservers(nameservers: Vec<SocketAddr>, timeout: Duration) -> DnsResolver {
        DnsResolver {
            nameservers,
            timeout,
            ..DnsResolver::system_empty()
        }
    }

    /// Load TXT values (one per line) as the default record set.
    /// Like SEAL-C's --dnsfile this implies no network access.
    pub fn from_txt(text: &str) -> Result<DnsResolver> {
        let mut records = Vec::new();
        for line in text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            if line.len() > 8192 {
                return Err("DNS record is too long".into());
            }
            let rec = DnsRecord::parse(line, DnsSource::File)
                .ok_or_else(|| SealError(format!("not a SEAL DNS record: {line}")))?;
            if let (Some(pk), Some(ka)) = (&rec.public_key, rec.fields.get_text("ka")) {
                if !pk.matches_ka(ka) {
                    return Err(SealError(
                        "DNS record contains a key that does not match its ka= value".into(),
                    ));
                }
            }
            if rec.p_bin.is_some() && rec.public_key.is_none() {
                return Err("DNS record contains an unsupported or corrupt public key".into());
            }
            records.push(Arc::new(rec));
        }
        if records.is_empty() {
            return Err("no SEAL DNS records found".into());
        }
        Ok(DnsResolver {
            no_net: true,
            default_records: Some(Arc::new(records)),
            ..DnsResolver::system_empty()
        })
    }

    pub fn from_file(path: &Path) -> Result<DnsResolver> {
        let meta = std::fs::metadata(path)
            .map_err(|e| SealError(format!("cannot read DNS file {}: {e}", path.display())))?;
        if meta.len() > 64 * 1024 {
            return Err("DNS file is too large".into());
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| SealError(format!("cannot read DNS file {}: {e}", path.display())))?;
        Self::from_txt(&text)
    }

    pub fn set_no_net(&mut self, no_net: bool) {
        self.no_net = no_net;
    }

    pub fn is_offline(&self) -> bool {
        self.no_net
    }

    /// All SEAL key records for `domain` (possibly empty).
    pub fn lookup(&self, domain: &str) -> RecordList {
        let key = domain.trim_end_matches('.').to_ascii_lowercase();
        if let Ok(cache) = self.cache.lock() {
            if let Some(r) = cache.get(&key) {
                return r.clone();
            }
        }
        if let Some(def) = &self.default_records {
            return def.clone();
        }
        if self.no_net || !valid_domain(&key) {
            return Arc::new(Vec::new());
        }
        let records: RecordList =
            Arc::new(match query_txt(&key, &self.nameservers, self.timeout) {
                Ok(reply) => {
                    let src = if reply.authenticated {
                        DnsSource::Dnssec
                    } else {
                        DnsSource::Dns
                    };
                    reply
                        .txt
                        .iter()
                        .filter_map(|t| std::str::from_utf8(t).ok())
                        .filter_map(|t| DnsRecord::parse(t, src))
                        .map(Arc::new)
                        .collect()
                }
                Err(_) => Vec::new(),
            });
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(key, records.clone());
        }
        records
    }
}

fn read_resolv_conf(path: &Path) -> Vec<SocketAddr> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            if it.next()? != "nameserver" {
                return None;
            }
            // Strip any IPv6 zone id ("fe80::1%eth0").
            let ip: IpAddr = it.next()?.split('%').next()?.parse().ok()?;
            Some(SocketAddr::new(ip, 53))
        })
        .collect()
}

/**************************************
Minimal DNS client (TXT only).
**************************************/
pub struct TxtReply {
    pub txt: Vec<Vec<u8>>,
    /// AD (Authenticated Data) flag: the resolver validated DNSSEC.
    pub authenticated: bool,
}

const T_TXT: u16 = 16;
const T_OPT: u16 = 41;

pub fn build_query(id: u16, domain: &str) -> Result<Vec<u8>> {
    if !valid_domain(domain) {
        return Err(format!("invalid domain name: {domain}").into());
    }
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0120u16.to_be_bytes()); // RD + AD
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    q.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    q.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    q.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT (OPT)
    for label in domain.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&T_TXT.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes()); // IN
                                              // EDNS0 OPT: root name, type 41, UDP size 4096, DO bit set.
    q.push(0);
    q.extend_from_slice(&T_OPT.to_be_bytes());
    q.extend_from_slice(&4096u16.to_be_bytes());
    q.extend_from_slice(&[0, 0, 0x80, 0]);
    q.extend_from_slice(&0u16.to_be_bytes());
    Ok(q)
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.buf.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        let b = self.buf.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let b = self.buf.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(b)
    }
    /// Skip a (possibly compressed) domain name.
    fn skip_name(&mut self) -> Option<()> {
        let mut hops = 0;
        loop {
            let len = self.u8()?;
            match len & 0xc0 {
                0x00 => {
                    if len == 0 {
                        return Some(());
                    }
                    self.bytes(len as usize)?;
                    hops += 1;
                    if hops > 128 {
                        return None;
                    }
                }
                0xc0 => {
                    self.u8()?; // pointer: the name ends here
                    return Some(());
                }
                _ => return None,
            }
        }
    }
}

/// Parse a DNS reply.  `expect_id` must match the query id.
pub fn parse_reply(buf: &[u8], expect_id: u16) -> Result<(TxtReply, bool)> {
    let bad = || SealError("malformed DNS reply".into());
    let mut r = Reader { buf, pos: 0 };
    let id = r.u16().ok_or_else(bad)?;
    let flags = r.u16().ok_or_else(bad)?;
    if id != expect_id || flags & 0x8000 == 0 {
        return Err("unexpected DNS reply".into());
    }
    let truncated = flags & 0x0200 != 0;
    let authenticated = flags & 0x0020 != 0;
    let rcode = flags & 0x000f;
    let qd = r.u16().ok_or_else(bad)?;
    let an = r.u16().ok_or_else(bad)?;
    r.u16().ok_or_else(bad)?;
    r.u16().ok_or_else(bad)?;
    let mut reply = TxtReply {
        txt: Vec::new(),
        authenticated,
    };
    if rcode != 0 {
        // NXDOMAIN, SERVFAIL (including DNSSEC validation failures): no records.
        return Ok((reply, truncated));
    }
    for _ in 0..qd {
        r.skip_name().ok_or_else(bad)?;
        r.bytes(4).ok_or_else(bad)?;
    }
    for _ in 0..an {
        r.skip_name().ok_or_else(bad)?;
        let rtype = r.u16().ok_or_else(bad)?;
        let _class = r.u16().ok_or_else(bad)?;
        let _ttl = r.u32().ok_or_else(bad)?;
        let rdlen = r.u16().ok_or_else(bad)? as usize;
        let rdata = r.bytes(rdlen).ok_or_else(bad)?;
        if rtype != T_TXT {
            continue;
        }
        // TXT RDATA: one or more <len><bytes> character-strings, concatenated.
        let mut txt = Vec::with_capacity(rdlen);
        let mut tr = Reader { buf: rdata, pos: 0 };
        while tr.pos < rdata.len() {
            let n = tr.u8().ok_or_else(bad)? as usize;
            txt.extend_from_slice(tr.bytes(n).ok_or_else(bad)?);
        }
        reply.txt.push(txt);
    }
    Ok((reply, truncated))
}

fn random_id() -> u16 {
    use rand_core::RngCore;
    (rand_core::OsRng.next_u32() & 0xffff) as u16
}

fn query_udp(ns: SocketAddr, query: &[u8], id: u16, timeout: Duration) -> Result<(TxtReply, bool)> {
    let bind: SocketAddr = if ns.is_ipv4() {
        "0.0.0.0:0".parse().map_err(|_| SealError("bind".into()))?
    } else {
        "[::]:0".parse().map_err(|_| SealError("bind".into()))?
    };
    let sock = UdpSocket::bind(bind).map_err(|e| SealError(e.to_string()))?;
    sock.connect(ns).map_err(|e| SealError(e.to_string()))?;
    sock.send(query).map_err(|e| SealError(e.to_string()))?;
    let deadline = Instant::now() + timeout;
    let mut buf = vec![0u8; 65535];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("DNS timeout".into());
        }
        sock.set_read_timeout(Some(left))
            .map_err(|e| SealError(e.to_string()))?;
        let n = sock.recv(&mut buf).map_err(|e| SealError(e.to_string()))?;
        // Ignore stray datagrams with the wrong id (spoofing / late replies).
        if let Ok(reply) = parse_reply(&buf[..n], id) {
            return Ok(reply);
        }
    }
}

fn query_tcp(ns: SocketAddr, query: &[u8], id: u16, timeout: Duration) -> Result<TxtReply> {
    let mut s = TcpStream::connect_timeout(&ns, timeout).map_err(|e| SealError(e.to_string()))?;
    s.set_read_timeout(Some(timeout))
        .map_err(|e| SealError(e.to_string()))?;
    s.set_write_timeout(Some(timeout))
        .map_err(|e| SealError(e.to_string()))?;
    let mut msg = (query.len() as u16).to_be_bytes().to_vec();
    msg.extend_from_slice(query);
    s.write_all(&msg).map_err(|e| SealError(e.to_string()))?;
    let mut len = [0u8; 2];
    s.read_exact(&mut len)
        .map_err(|e| SealError(e.to_string()))?;
    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut buf)
        .map_err(|e| SealError(e.to_string()))?;
    parse_reply(&buf, id).map(|(r, _)| r)
}

/// Query TXT records for `domain`, trying each nameserver in turn.
pub fn query_txt(domain: &str, nameservers: &[SocketAddr], timeout: Duration) -> Result<TxtReply> {
    let mut last = SealError("no nameservers configured".into());
    for ns in nameservers {
        let id = random_id();
        let query = build_query(id, domain)?;
        match query_udp(*ns, &query, id, timeout) {
            Ok((reply, false)) => return Ok(reply),
            Ok((_, true)) => match query_tcp(*ns, &query, id, timeout) {
                Ok(reply) => return Ok(reply),
                Err(e) => last = e,
            },
            Err(e) => last = e,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_validation() {
        assert!(valid_domain("example.com"));
        assert!(valid_domain("_seal.example.com."));
        assert!(!valid_domain(""));
        assert!(!valid_domain("a..b"));
        assert!(!valid_domain("bad domain.com"));
        assert!(!valid_domain(&"a".repeat(64)));
    }

    #[test]
    fn dns_record_parsing() {
        let r = DnsRecord::parse("seal=1 kv=1 ka=ec p=revoke", DnsSource::File).unwrap();
        assert_eq!(r.fields.get_text("p"), Some("revoke"));
        assert!(r.public_key.is_none());
        assert!(DnsRecord::parse("v=spf1 -all", DnsSource::Dns).is_none());
        assert!(DnsRecord::parse("seal=1 ka=dsa p=x", DnsSource::Dns).is_none());
    }

    fn reply_with_txt(id: u16, flags: u16, txt: &[&[u8]]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&id.to_be_bytes());
        m.extend_from_slice(&flags.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m.extend_from_slice(&0u16.to_be_bytes());
        m.extend_from_slice(&0u16.to_be_bytes());
        m.extend_from_slice(b"\x07example\x03com\x00\x00\x10\x00\x01");
        m.extend_from_slice(&[0xc0, 0x0c]); // pointer to question name
        m.extend_from_slice(&T_TXT.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m.extend_from_slice(&300u32.to_be_bytes());
        let mut rd = Vec::new();
        for t in txt {
            rd.push(t.len() as u8);
            rd.extend_from_slice(t);
        }
        m.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        m.extend_from_slice(&rd);
        m
    }

    #[test]
    fn reply_parsing() {
        let m = reply_with_txt(7, 0x81a0, &[b"seal=1 ka=ec ", b"p=abc"]);
        let (r, tc) = parse_reply(&m, 7).unwrap();
        assert!(!tc);
        assert!(r.authenticated);
        assert_eq!(r.txt, vec![b"seal=1 ka=ec p=abc".to_vec()]);
        assert!(parse_reply(&m, 8).is_err()); // wrong id
    }

    #[test]
    fn reply_parsing_is_bounds_checked() {
        let m = reply_with_txt(7, 0x8180, &[b"seal=1 ka=ec p=abc"]);
        for cut in 0..m.len() {
            let _ = parse_reply(&m[..cut], 7); // must not panic
        }
        // A compression pointer loop must not hang.
        let mut evil = m.clone();
        let qname = 12;
        evil[qname] = 0xc0;
        evil[qname + 1] = 0x0c;
        let _ = parse_reply(&evil, 7);
    }

    #[test]
    fn query_layout() {
        let q = build_query(0x1234, "example.com").unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert!(q.windows(13).any(|w| w == b"\x07example\x03com\x00"));
        assert!(build_query(1, "bad domain").is_err());
    }
}
