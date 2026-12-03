# QBC Rust Client (Prototype)

Typed QBC vault intents, ABI-compatible intent digest encoding, calldata
payload building, and the original experimental **QBC-HBS v0** hash-based
signer. No external dependencies; Keccak-256 is implemented locally.

**Status:** experimental. QBC-HBS v0 is not standardized or audited and is
not proven quantum-proof forever. The mock signer is not post-quantum
cryptography. Do not secure real funds. See `../../docs/QBC-HBS-V0.md`.

## Test

```sh
cd clients/rust
cargo test
cargo fmt --check
```

## Use

```rust
use qbc_client::{QbcHbsKeyPair, QbcHbsSigner};

let keypair = QbcHbsKeyPair::from_seed(seed_32_bytes, 4)?; // seed = private key
let mut signer = QbcHbsSigner::new(keypair); // persist signer.next_leaf_index()
let signature = signer.sign_next(&intent.digest())?;
```

Rotate to a fresh root key well before the tree is exhausted
(`signer.remaining()`).
