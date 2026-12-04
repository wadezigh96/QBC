# QBC Rust Core (Prototype)

Rust is the **primary implementation language** of QBC. This crate owns:

- **QBC-HBS v1** key generation, signing, and verification (the original
  experimental hash-based signature scheme);
- **persistent signer state** with atomic saves, a high-water-mark
  anti-rollback check, and burn-before-release leaf handling
  (`src/state.rs`);
- typed vault intents, ABI-compatible digest encoding, and calldata
  payload building (`src/lib.rs`);
- **agent-session policy evaluation** mirroring the vault's rules
  off-chain (`src/policy.rs`);
- research benchmark helpers: signature sizes, verify/keygen hash
  counts, calldata gas estimates, and measured timings
  (`src/bench.rs`);
- the **`qbc` CLI** (`src/cli.rs`, `src/main.rs`).

Solidity remains only the on-chain adapter that BNB EVM requires: the
vault contract and its signature verifier in `../../src`. Python is a
secondary client locked to the same golden vectors. No external Rust
dependencies; Keccak-256 is implemented locally.

**Status:** experimental. QBC-HBS v1 is not standardized or audited and
is not proven quantum-proof forever. The mock signer is not
post-quantum cryptography. Do not secure real funds. See
`../../docs/QBC-HBS-V1.md`.

## CLI

```sh
cd clients/rust
cargo run -- keygen --state ./signer.state --height 8
cargo run -- inspect --state ./signer.state
cargo run -- remaining --state ./signer.state
cargo run -- sign-intent --state ./signer.state --digest-hex <64 hex>
cargo run -- verify --public-key-hex <hex> --digest-hex <64 hex> --signature-hex <hex>
cargo run -- rotate-plan --state ./signer.state --threshold 8
cargo run -- bench --height 4 --iterations 8
```

The state file contains the seed (private key) and is written with
`0600` permissions on Unix. Signing burns a one-time leaf in persisted
state before releasing the signature; a signature in a reverted or
unincluded transaction still burns its leaf. Never restore an old
state backup over a newer one: the high-water-mark check rejects it,
but copying only the state file to a new machine loses that evidence.

## Test

```sh
cd clients/rust
cargo test
cargo fmt --check
```

## Library use

```rust
use qbc_client::PersistentSigner;

let (mut signer, _report) = PersistentSigner::load(path)?;
let (leaf_index, signature) = signer.sign_next(&intent.digest())?;
```

Rotate to a fresh root key well before the tree is exhausted
(`signer.remaining()`, `qbc rotate-plan`).
