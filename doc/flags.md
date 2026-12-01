# Command-line flags

## `sealtool`

```
sealtool [options] file [file...]
```

The mode is chosen by flags: none means **verify**, `-g` generates keys, `-s` signs locally,
and `-S` signs with a remote signer.

### General

| Flag | Default | Meaning |
|---|---|---|
| `-v` | | Verbose: show the key algorithm, digests, signed byte ranges and the public key's source |
| `--json` | | Print reports as a JSON array |
| `-j, --jobs N` | `1` | Process up to N files at once (output stays in input order) |
| `--no-net` | | No network access: no DNS lookups, no remote signing |
| `-D, --dnsfile FILE` | | Verify: use this DNS TXT value for every domain (implies `--no-net`). Generate: where to write the DNS TXT value |
| `-V, --version` | | Print the version |
| `-h, --help` | | Help |

### Key generation (`-g`)

| Flag | Default | Meaning |
|---|---|---|
| `-k, --keyfile FILE` | `./seal-private.pem` | Private key (PKCS#8 PEM, mode 0600). Reused if it already exists |
| `-D, --dnsfile FILE` | `./seal-public.dns` | DNS TXT value; never overwritten |
| `-K, --keyalg ALG` | `ec` | `ec` / `P-256`, `P-384`, `P-521`, `rsa`, `rsa-NNNN`; `-K list` lists them all |
| `--keybits N` | `3072` | RSA key size for `-K rsa` |
| `--kv V` | `1` | Key version |
| `--uid ID` | | Key identifier (`uid=`) |
| `-p, --inline` | | Publish a digest of the key (`pka=`/`pkd=`) instead of the key, for inline signing |
| `-A ALG` | `sha256` | With `-p`: the digest algorithm for `pkd` |
| `--password-file FILE` | | Private-key password. Otherwise `$SEAL_PASSWORD`, or a prompt when interactive (blank = none) |
| `--deprecated` | | Allow weak keys (RSA < 2048 bits) |

### Signing (`-s` local, `-S` remote)

| Flag | Default | Meaning |
|---|---|---|
| `-d, --domain D` | `localhost.localdomain` | Domain whose DNS TXT record holds the public key (`d=`) |
| `-k, --keyfile FILE` | `./seal-private.pem` | `-s`: the private key |
| `-u, --apiurl URL` | | `-S`: remote signer URL (e.g. `http://127.0.0.1:8080/sign`) |
| `-a, --apikey KEY` | | `-S`: API key |
| `-i, --id ID` | | Your identity at the signing service (`id=`); it is signed too |
| `-K, --keyalg ALG` | `ec` | `-S`: the remote key's algorithm (`ec` or `rsa`) |
| `-o, --outfile TPL` | `./%b-seal%e` | Output name: `%d` directory, `%b` base name, `%e` extension, `%%` percent |
| `-O, --options LIST` | | Comma-separated. `append`: don't finalize, so more signatures can be added later (not for ZIP) |
| `-A, --digestalg ALG` | `sha256` | `sha224`, `sha256`, `sha384`, `sha512`; `-A list` |
| `--sf FMT` | `date:HEX` | Signature format `[date[N]:](HEX\|hex\|base64)`. `date` signs the time, `dateN` adds N fractional digits |
| `-p, --inline` | | Put the public key in the record (`pk=`) |
| `--pk BASE64` | | With `-S -p`: the remote signer's public key |
| `--kv V`, `--uid ID` | | Must match the DNS record |
| `-C, --copyright TEXT` | | `copyright=` |
| `-c, --comment TEXT` | | `comment=` |
| `--info TEXT` | | `info=` (shown as "Comment") |

### Exit status

A bitwise OR over all files:

| Bit | Meaning |
|---|---|
| `0x00` | every file has valid signatures |
| `0x01` | at least one signature is invalid |
| `0x02` | at least one file has no signature (or is an unknown format) |
| `0x04` | at least one signature could not be validated (no public key found) |
| `0x08` | at least one file could not be authenticated (inline key not confirmed by DNS, or unsigned bytes) |
| `0x10` | at least one signing key is revoked |
| `0x80` | error (bad arguments, unreadable file, signing failure) |

## `sealserver`

```
sealserver [options]
```

| Flag | Default | Meaning |
|---|---|---|
| `-b, --bind ADDR` | `127.0.0.1:8080` | Listen address |
| `-k, --keyfile FILE` | | Private key; enables signing |
| `-d, --domain D` | | Required with `-k` |
| `--password-file FILE` | | Key password (else `$SEAL_PASSWORD`, else a prompt) |
| `--kv`, `--uid`, `-A`, `--sf`, `-p` | as `sealtool` | Defaults for files signed through `/api/sign` |
| `-D, --dnsfile FILE` | | Verify against this DNS TXT value (implies `--no-net`) |
| `--no-net` | | No DNS lookups |
| `--concurrent` | off | Handle requests in parallel |
| `-w, --workers N` | number of CPUs | Worker threads (needs `--concurrent`) |
| `--apikey KEY` | | Require an API key to sign (repeatable; also `$SEAL_API_KEYS`, comma separated) |
| `--max-upload-mb N` | `64` | Request size limit |
| `--no-dns-override` | | Ignore the `X-Seal-Dns` header (a key pasted on the web page) |
| `--allow-remote-hosts` | | Accept any `Host` header (only when deliberately exposed, e.g. behind a reverse proxy) |
