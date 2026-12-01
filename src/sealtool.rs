/************************************************
SEAL: implemented in Rust
See LICENSE

Port of sealtool.cpp: the command-line tool.

  Verify:          sealtool [-D dnsfile] file...
  Generate keys:   sealtool -g [-K ec|rsa|P-384...] [-k key.pem] [-D seal.dns]
  Sign (local):    sealtool -s -d domain [-k key.pem] file...
  Sign (remote):   sealtool -S -d domain -u apiurl [-a apikey] [-i id] file...
  Parallel:        add -j N to process N files at once

Exit code bits (same as SEAL-C):
  0x00 valid, 0x01 invalid, 0x02 unsigned, 0x04 not validated,
  0x08 unauthenticated, 0x10 revoked, 0x80 error
************************************************/

use std::collections::{BTreeMap, HashSet};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};

use clap::Parser;

use seal::files::{make_filename, read_file, write_atomic, MAX_FILE_SIZE};
use seal::formats::{sign_bytes, verify_bytes};
use seal::seal_dns::DnsResolver;
use seal::seal_parse::SigFormat;
use seal::sign::{KeyAlg, SigningKey, REC_BITS_RSA};
use seal::sign_digest::DigestAlg;
use seal::sign_local::{generate_keys, KeyGenOptions, LocalSigner};
use seal::sign_remote::RemoteSigner;
use seal::sign_sign::{SignParams, Signer};
use seal::sign_verify::{rc, render_report, taint_clean, VerifyOptions};

#[derive(Parser, Debug)]
#[command(
    name = "sealtool",
    version,
    about = "SEAL (Secure Evidence Attribution Label) for text, JPEG and ZIP files",
    after_help = "Return code bits:\n  0x00 All files have valid signatures.\n  0x01 At least one signature is invalid.\n  0x02 At least one file without a signature.\n  0x04 At least one file could not be validated.\n  0x08 At least one file could not be authenticated.\n  0x10 At least one file is revoked.\n  0x80 Error"
)]
struct Cli {
    /// Files to verify or sign
    files: Vec<String>,

    /// Verbose output (show digests, key source, byte ranges)
    #[arg(short = 'v', action = clap::ArgAction::Count)]
    verbose: u8,

    /// Disable all network access
    #[arg(long)]
    no_net: bool,

    /// Text file with the DNS TXT value (verify: implies --no-net; generate: output file)
    #[arg(short = 'D', long)]
    dnsfile: Option<PathBuf>,

    /// Output reports as JSON
    #[arg(long)]
    json: bool,

    /// Process up to N files concurrently (default 1 = sequential)
    #[arg(short = 'j', long, default_value_t = 1)]
    jobs: usize,

    // ---- Key generation ----
    /// Generate a key pair and DNS record
    #[arg(short = 'g', long)]
    generate: bool,

    /// Private key file (PEM)
    #[arg(short = 'k', long, default_value = "./seal-private.pem")]
    keyfile: PathBuf,

    /// Key algorithm: ec, P-256, P-384, P-521, rsa, rsa-NNNN ('-K list' for all)
    #[arg(short = 'K', long, default_value = "ec")]
    keyalg: String,

    /// RSA key size in bits
    #[arg(long, default_value_t = REC_BITS_RSA)]
    keybits: usize,

    /// Key version
    #[arg(long, default_value = "1")]
    kv: String,

    /// Unique key identifier
    #[arg(long)]
    uid: Option<String>,

    /// Read the private-key password from this file (default: $SEAL_PASSWORD or prompt)
    #[arg(long)]
    password_file: Option<PathBuf>,

    /// Allow weak (deprecated) key sizes
    #[arg(long)]
    deprecated: bool,

    // ---- Signing ----
    /// Sign with a local private key
    #[arg(short = 's', long)]
    sign: bool,

    /// Sign using a remote signing service
    #[arg(short = 'S', long = "Sign")]
    remote_sign: bool,

    /// Remote signer URL
    #[arg(short = 'u', long)]
    apiurl: Option<String>,

    /// Remote signer API key
    #[arg(short = 'a', long)]
    apikey: Option<String>,

    /// User identifier at the signing service
    #[arg(short = 'i', long)]
    id: Option<String>,

    /// Domain whose DNS holds the public key
    #[arg(short = 'd', long, default_value = "localhost.localdomain")]
    domain: String,

    /// Output filename template (%d dir, %b base name, %e extension, %% percent)
    #[arg(short = 'o', long, default_value = "./%b-seal%e")]
    outfile: String,

    /// Signing options, comma separated (append)
    #[arg(short = 'O', long, default_value = "")]
    options: String,

    /// Digest algorithm: sha224, sha256, sha384, sha512 ('-A list')
    #[arg(short = 'A', long, default_value = "sha256")]
    digestalg: String,

    /// Include the public key in the SEAL record
    #[arg(short = 'p', long)]
    inline: bool,

    /// Public key (base64 DER) for inline remote signing
    #[arg(long)]
    pk: Option<String>,

    /// Signature format: [date[N]:](hex|HEX|base64)
    #[arg(long, default_value = "date:HEX")]
    sf: String,

    /// Copyright text
    #[arg(short = 'C', long)]
    copyright: Option<String>,

    /// Generic comment text
    #[arg(short = 'c', long)]
    comment: Option<String>,

    /// Informational comment text
    #[arg(long)]
    info: Option<String>,
}

fn password(cli: &Cli, prompt_new: bool) -> Result<Option<Vec<u8>>, String> {
    if let Some(p) = &cli.password_file {
        let s =
            std::fs::read_to_string(p).map_err(|e| format!("cannot read password file: {e}"))?;
        return Ok(Some(s.trim_end_matches(['\r', '\n']).as_bytes().to_vec()));
    }
    if let Ok(s) = std::env::var("SEAL_PASSWORD") {
        return Ok(Some(s.into_bytes()));
    }
    if std::io::stdin().is_terminal() {
        let msg = if prompt_new {
            "Enter a password for the private key (blank for none): "
        } else {
            "Private key password: "
        };
        let p = rpassword::prompt_password(msg).map_err(|e| e.to_string())?;
        return Ok(Some(p.into_bytes()));
    }
    Ok(None)
}

fn load_key(cli: &Cli) -> Result<SigningKey, String> {
    let pem = std::fs::read_to_string(&cli.keyfile).map_err(|e| {
        format!(
            "unable to open private key file ({}): {e}",
            cli.keyfile.display()
        )
    })?;
    let pw = if pem.contains("ENCRYPTED") {
        password(cli, false)?
    } else {
        None
    };
    let key = SigningKey::from_pem(&pem, pw.as_deref()).map_err(|e| e.0)?;
    if key.is_weak() && !cli.deprecated {
        return Err(format!(
            "Signing with a weak {}-{} key. Use --deprecated for weak ciphers.",
            key.ka(),
            key.bits()
        ));
    }
    Ok(key)
}

fn run(cli: Cli) -> Result<u8, String> {
    if cli.keyalg == "list" {
        print!("{}", KeyAlg::list());
        return Ok(0);
    }
    if cli.digestalg == "list" {
        println!("The following values are supported for -A/--digestalg:");
        println!("  sha512\n  sha384\n  sha256 (default)\n  sha224");
        return Ok(0);
    }
    if cli.jobs == 0 {
        return Err("-j must be at least 1".into());
    }

    if cli.generate {
        let alg = KeyAlg::parse(&cli.keyalg, cli.keybits).map_err(|e| e.0)?;
        let dnsfile = cli
            .dnsfile
            .clone()
            .unwrap_or_else(|| PathBuf::from("./seal-public.dns"));
        let pw = if cli.keyfile.exists() {
            let pem = std::fs::read_to_string(&cli.keyfile).map_err(|e| e.to_string())?;
            if pem.contains("ENCRYPTED") {
                password(&cli, false)?
            } else {
                None
            }
        } else {
            password(&cli, true)?
        };
        let inline = if cli.inline {
            Some(DigestAlg::parse(&cli.digestalg)?)
        } else {
            None
        };
        let log = generate_keys(&KeyGenOptions {
            alg,
            keyfile: &cli.keyfile,
            dnsfile: &dnsfile,
            kv: &cli.kv,
            uid: cli.uid.as_deref(),
            inline,
            password: pw.as_deref(),
            allow_weak: cli.deprecated,
        })
        .map_err(|e| e.0)?;
        for l in log {
            println!("{l}");
        }
        return Ok(0);
    }

    if cli.sign && cli.remote_sign {
        return Err("use either -s (local) or -S (remote), not both".into());
    }
    let signing = cli.sign || cli.remote_sign;

    // DNS / key lookup
    let resolver = match &cli.dnsfile {
        Some(p) if !signing || p.exists() => DnsResolver::from_file(p).map_err(|e| e.0)?,
        _ if cli.no_net => DnsResolver::offline(),
        _ => DnsResolver::system(),
    };
    let resolver = Arc::new(resolver);

    let signer: Option<Arc<dyn Signer>> = if cli.sign {
        let key = load_key(&cli)?;
        Some(Arc::new(LocalSigner::new(Arc::new(key))))
    } else if cli.remote_sign {
        if cli.no_net {
            return Err("--no-net is set; cannot do remote signing".into());
        }
        let url = cli
            .apiurl
            .as_deref()
            .ok_or("remote signing requires --apiurl")?;
        let ka = KeyAlg::parse(&cli.keyalg, cli.keybits)
            .map_err(|e| e.0)?
            .ka();
        let r = RemoteSigner::new(url, cli.apikey.as_deref(), ka).map_err(|e| e.0)?;
        if r.insecure_transport() && cli.apikey.is_some() {
            eprintln!("WARNING: sending the API key over unencrypted HTTP.");
        }
        Some(Arc::new(r))
    } else {
        None
    };

    let params = if signing {
        let mut p = SignParams::new(&cli.domain);
        p.kv = cli.kv.clone();
        p.uid = cli.uid.clone();
        p.da = DigestAlg::parse(&cli.digestalg)?;
        p.sf = SigFormat::parse(&cli.sf)?;
        p.id = cli.id.clone().filter(|s| !s.is_empty());
        p.info = cli.info.clone();
        p.copyright = cli.copyright.clone();
        p.comment = cli.comment.clone();
        p.inline = cli.inline;
        p.pk = cli.pk.clone();
        p.append = cli.options.split(',').any(|o| o.trim() == "append");
        seal::sign_sign::check_params(&p).map_err(|e| e.0)?;
        Some(p)
    } else {
        None
    };

    if cli.files.is_empty() {
        return Err("no files specified (see --help)".into());
    }

    // Output names must be unique when signing (parallel writes).
    if signing {
        let mut seen = HashSet::new();
        for f in &cli.files {
            let out = make_filename(&cli.outfile, f);
            if !seen.insert(out.clone()) {
                return Err(format!(
                    "output filename '{out}' would be used more than once; adjust -o"
                ));
            }
        }
    }

    let ctx = Arc::new(Ctx {
        resolver,
        signer,
        params,
        outfile: cli.outfile.clone(),
        verbose: cli.verbose > 0,
        json: cli.json,
    });

    // Ordered, optionally parallel processing.
    let files = Arc::new(cli.files.clone());
    let next = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = mpsc::channel::<(usize, String, u8)>();
    let workers = cli.jobs.min(files.len());
    let mut code: u8 = 0;
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let tx = tx.clone();
            let files = files.clone();
            let next = next.clone();
            let ctx = ctx.clone();
            scope.spawn(move || loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                if i >= files.len() {
                    break;
                }
                let (out, c) = process_file(&ctx, &files[i]);
                if tx.send((i, out, c)).is_err() {
                    break;
                }
            });
        }
        drop(tx);
        let mut pending = BTreeMap::new();
        let mut want = 0;
        let mut json_out = Vec::new();
        for (i, out, c) in rx {
            pending.insert(i, (out, c));
            while let Some((out, c)) = pending.remove(&want) {
                code |= c;
                if ctx.json {
                    json_out.push(out);
                } else {
                    print!("{out}");
                }
                want += 1;
            }
        }
        if ctx.json {
            println!("[{}]", json_out.join(",\n"));
        }
    });
    Ok(code)
}

struct Ctx {
    resolver: Arc<DnsResolver>,
    signer: Option<Arc<dyn Signer>>,
    params: Option<SignParams>,
    outfile: String,
    verbose: bool,
    json: bool,
}

fn process_file(ctx: &Ctx, name: &str) -> (String, u8) {
    let opts = VerifyOptions {
        resolver: &ctx.resolver,
    };
    let (data, mtime) = match read_file(Path::new(name), MAX_FILE_SIZE) {
        Ok(d) => d,
        Err(e) => {
            let msg = format!(
                "[{}]\n ERROR: Unknown file '{}': {e}. Skipping.\n",
                taint_clean(name),
                taint_clean(name)
            );
            return (json_error(ctx, name, &msg, msg.clone()), rc::ERROR);
        }
    };
    match (&ctx.signer, &ctx.params) {
        (Some(signer), Some(params)) => {
            let out_name = make_filename(&ctx.outfile, name);
            match sign_bytes(&opts, name, &data, params, signer.as_ref()) {
                Ok(o) => {
                    let mut text = render_report(&o.existing, ctx.verbose);
                    if o.existing.records.is_empty() {
                        text = format!("[{}]\n", taint_clean(name));
                    }
                    for w in &o.warnings {
                        text.push_str(&format!(" WARNING: {w}\n"));
                    }
                    match write_atomic(Path::new(&out_name), &o.output) {
                        Ok(()) => {
                            text.push_str(&format!(
                                " Signature record #{} added: {}\n",
                                o.record_number,
                                taint_clean(&out_name)
                            ));
                            let json = serde_json::json!({
                                "file": name, "signed": true, "output": out_name,
                                "record": o.record_number, "existing": o.existing,
                            });
                            (if ctx.json { json.to_string() } else { text }, 0)
                        }
                        Err(e) => {
                            text.push_str(&format!(
                                " ERROR: Cannot write {}: {e}\n",
                                taint_clean(&out_name)
                            ));
                            (json_error(ctx, name, &e.to_string(), text), rc::ERROR)
                        }
                    }
                }
                Err(e) => {
                    let text = format!("[{}]\n ERROR: {}. Skipping.\n", taint_clean(name), e.0);
                    (json_error(ctx, name, &e.0, text), rc::ERROR)
                }
            }
        }
        _ => {
            let report = verify_bytes(&opts, name, &data, mtime);
            let c = report.return_code;
            if ctx.json {
                (serde_json::to_string_pretty(&report).unwrap_or_default(), c)
            } else {
                (render_report(&report, ctx.verbose), c)
            }
        }
    }
}

fn json_error(ctx: &Ctx, name: &str, err: &str, text: String) -> String {
    if ctx.json {
        serde_json::json!({ "file": name, "error": err }).to_string()
    } else {
        text
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!(" ERROR: {e}");
            ExitCode::from(rc::ERROR)
        }
    }
}
