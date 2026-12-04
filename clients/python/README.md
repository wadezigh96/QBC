# QBC Python Client (Prototype)

Typed QBC vault intents, ABI-compatible intent digest encoding, calldata
payload building, and the original experimental **QBC-HBS v1** hash-based
signer. Standard library only; Keccak-256 is implemented locally because
`hashlib.sha3_256` is NIST SHA3, not Ethereum Keccak.

**Status:** experimental. QBC-HBS v1 is not standardized or audited and is
not proven quantum-proof forever. The mock signer is not post-quantum
cryptography. Do not secure real funds. See `../../docs/QBC-HBS-V1.md`.

## Test

```sh
cd clients/python
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Use

```python
from qbc_client import Action, Intent, QBCHBSKeyPair, QBCHBSSigner, calldata_hash

keypair = QBCHBSKeyPair.from_seed(seed_32_bytes, height=4)  # seed = private key
signer = QBCHBSSigner(keypair)  # persist signer.next_leaf_index with the seed
intent = Intent(...)            # typed vault intent
signature = signer.sign_next(intent.digest())
```

Rotate to a fresh root key well before the tree is exhausted
(`signer.remaining`).
