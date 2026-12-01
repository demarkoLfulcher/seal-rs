/************************************************
SEAL: implemented in Rust
See LICENSE

sealserver: local SEAL verification web page and signing server.

  Verify only:
    sealserver
  Verify + sign every file sent to it:
    sealserver -k seal-private.pem -d example.com
  Parallel signing/verifying (N workers):
    sealserver -k seal-private.pem -d example.com --concurrent [-w N]
************************************************/

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;

use seal::seal_dns::DnsResolver;
use seal::seal_parse::SigFormat;
use seal::seal_server::{start, ServerConfig};
use seal::sign::SigningKey;
use seal::sign_digest::DigestAlg;
use seal::sign_sign::SignParams;

#[derive(Parser, Debug)]
#[command(
    name = "sealserver",
    version,
    about = "SEAL verification web page and signing server"
)]
struct Cli {
    /// Address to listen on
    #[arg(short = 'b', long, default_value = "127.0.0.1:8080")]
    bind: String,

    /// Private key (PEM); enables signing
    #[arg(short = 'k', long)]
    keyfile: Option<PathBuf>,

    /// Read the private-key password from this file (default: $SEAL_PASSWORD or prompt)
    #[arg(long)]
    password_file: Option<PathBuf>,

    /// Domain whose DNS holds the public key (required for signing)
    #[arg(short = 'd', long)]
    domain: Option<String>,

    /// Key version written into records
    #[arg(long, default_value = "1")]
    kv: String,

    /// Key identifier written into records
    #[arg(long)]
    uid: Option<String>,

    /// Digest algorithm for files signed via /api/sign
    #[arg(short = 'A', long, default_value = "sha256")]
    digestalg: String,

    /// Signature format for files signed via /api/sign
    #[arg(long, default_value = "date:HEX")]
    sf: String,

    /// Include the public key in records signed via /api/sign
    #[arg(short = 'p', long)]
    inline: bool,

    /// DNS TXT file to verify against (implies --no-net)
    #[arg(short = 'D', long)]
    dnsfile: Option<PathBuf>,

    /// Disable network DNS lookups
    #[arg(long)]
    no_net: bool,

    /// Process requests concurrently (parallel signing and verifying)
    #[arg(long)]
    concurrent: bool,

    /// Number of worker threads when --concurrent (default: number of CPUs)
    #[arg(short = 'w', long)]
    workers: Option<usize>,

    /// Require this API key for signing (repeatable). Also read from $SEAL_API_KEYS (comma separated).
    #[arg(long = "apikey")]
    apikeys: Vec<String>,

    /// Maximum upload size in MiB
    #[arg(long, default_value_t = 64)]
    max_upload_mb: usize,

    /// Do not accept per-request DNS records from the web page
    #[arg(long)]
    no_dns_override: bool,

    /// Accept any Host header (needed when binding to a non-loopback address behind a proxy)
    #[arg(long)]
    allow_remote_hosts: bool,
}

fn run(cli: Cli) -> Result<(), String> {
    let resolver = match &cli.dnsfile {
        Some(p) => DnsResolver::from_file(p).map_err(|e| e.0)?,
        None if cli.no_net => DnsResolver::offline(),
        None => DnsResolver::system(),
    };
    let mut cfg = ServerConfig::new(Arc::new(resolver));
    cfg.bind = cli.bind.clone();
    cfg.max_upload = cli.max_upload_mb.max(1) * 1024 * 1024;
    cfg.allow_dns_override = !cli.no_dns_override;
    cfg.allow_remote_hosts = cli.allow_remote_hosts;
    cfg.workers = if cli.concurrent {
        cli.workers
            .unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get()))
            .max(1)
    } else {
        if cli.workers.is_some_and(|w| w > 1) {
            return Err("--workers needs --concurrent".into());
        }
        1
    };
    cfg.api_keys = cli.apikeys.clone();
    if let Ok(env) = std::env::var("SEAL_API_KEYS") {
        cfg.api_keys.extend(
            env.split(',')
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .map(str::to_string),
        );
    }

    if let Some(kf) = &cli.keyfile {
        let domain = cli.domain.as_deref().ok_or("signing requires --domain")?;
        let pem = std::fs::read_to_string(kf)
            .map_err(|e| format!("cannot read {}: {e}", kf.display()))?;
        let pw = if pem.contains("ENCRYPTED") {
            if let Some(p) = &cli.password_file {
                Some(
                    std::fs::read_to_string(p)
                        .map_err(|e| e.to_string())?
                        .trim_end()
                        .as_bytes()
                        .to_vec(),
                )
            } else if let Ok(p) = std::env::var("SEAL_PASSWORD") {
                Some(p.into_bytes())
            } else if std::io::stdin().is_terminal() {
                Some(
                    rpassword::prompt_password("Private key password: ")
                        .map_err(|e| e.to_string())?
                        .into_bytes(),
                )
            } else {
                None
            }
        } else {
            None
        };
        let key = SigningKey::from_pem(&pem, pw.as_deref()).map_err(|e| e.0)?;
        let mut p = SignParams::new(domain);
        p.kv = cli.kv.clone();
        p.uid = cli.uid.clone();
        p.da = DigestAlg::parse(&cli.digestalg)?;
        p.sf = SigFormat::parse(&cli.sf)?;
        p.inline = cli.inline;
        cfg.sign_defaults = p;
        cfg.key = Some(Arc::new(key));
    } else if cli.domain.is_some() {
        return Err("--domain needs --keyfile".into());
    }

    let signing = cfg.key.is_some();
    let open = cfg.api_keys.is_empty();
    let workers = cfg.workers;
    let handle = start(cfg).map_err(|e| e.0)?;
    let ip = handle.addr.ip();
    if !ip.is_loopback() && signing && open {
        eprintln!("WARNING: signing is enabled on a non-loopback address without an API key.");
    }
    println!(
        "SEAL server {} listening on http://{}/",
        seal::SEAL_VERSION,
        handle.addr
    );
    println!(
        "  verification page: http://{}/   signing: {}   workers: {} ({})",
        handle.addr,
        if signing { "enabled" } else { "disabled" },
        workers,
        if workers > 1 {
            "concurrent"
        } else {
            "sequential"
        }
    );
    handle.wait();
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ERROR: {e}");
            ExitCode::from(0x80)
        }
    }
}
