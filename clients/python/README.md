# QBC Python Client (Prototype)

Typed QBC vault intents, ABI-compatible intent digest encoding, calldata
payload building, and the original experimental **QBC-HBS v2** hash-based
signer. Standard library only; Keccak-256 is implemented locally because
`hashlib.sha3_256` is NIST SHA3, not Ethereum Keccak.

**Status:** experimental. QBC-HBS v2 is not standardized or audited and is
not proven quantum-proof forever. The mock signer is not post-quantum
cryptography. Do not secure real funds. See `../../docs/QBC-HBS-V2.md`.

## Test

```sh
cd clients/python
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Use

```python
from qbc_client import Action, Intent, QBCHBSPersistentSigner, calldata_hash

# Seed and identifier are independent CSPRNG output; the persistent
# signer burns each leaf in state before releasing its signature and
# refuses to load without its high-water-mark sidecar.
signer = QBCHBSPersistentSigner.create(
    "signer.state", seed_32_bytes, identifier_32_bytes, height=4
)
intent = Intent(...)            # typed vault intent
vault_next_leaf_index = read_vault_mark_from_trusted_chain_source()
leaf_index, signature = signer.sign_next(
    intent.digest(), external_next_leaf_index=vault_next_leaf_index
)
```

The external mark is the vault `nextLeafIndex` read from a trusted
chain source. The signer skips forward to it and persists that state
before signing, never moves backward for a lower mark, and fails
closed at or beyond the leaf count. Local code cannot authenticate the
mark. Rotate to a fresh root key well before the tree is exhausted
(`signer.remaining`).
