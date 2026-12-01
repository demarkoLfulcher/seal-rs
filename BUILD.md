# Building SEAL-rs

## Requirements

- Rust 1.75 or newer (`rustup` recommended). Tested with Rust 1.93.
- Nothing else: no OpenSSL, libcurl or C compiler is needed. All dependencies are pure Rust crates.

## Build

```sh
cargo build --release
# binaries: target/release/sealtool  target/release/sealserver
```

Install into `~/.cargo/bin`:

```sh
cargo install --path .
```

## Test

```sh
cargo test
```

Debug builds compile dependencies with optimizations (see `[profile.dev.package."*"]` in
`Cargo.toml`). Without that, generating RSA keys in the tests would take minutes.

### Formal verification (optional)

The field store in `src/seal.rs` carries [Kani](https://github.com/model-checking/kani) proof
harnesses:

```sh
cargo install --locked kani-verifier && cargo kani setup
cargo kani --lib
```

### Interoperability with SEAL-C (optional)

```sh
git clone https://github.com/hackerfactor/SEAL-C
make -C SEAL-C            # needs libssl-dev and libcurl-dev
SEALC_BIN=$PWD/SEAL-C/bin/sealtool cargo test --test interop_seal_c -- --nocapture
```

Without `SEALC_BIN`, the interop test prints a note and passes.
