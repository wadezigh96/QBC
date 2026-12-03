# QBC-HBS v0 — Experimental Hash-Based Authorization

QBC-HBS v0 is an original experimental signature construction designed for
this prototype from first principles. It was not copied from another
implementation.

## Honest status

- This is an **experiment**, not a standardized algorithm.
- Security rests on Keccak-256 preimage resistance and on never reusing a
  one-time leaf.
- It is **not proven quantum-proof forever** and has had no independent
  cryptanalysis or audit.
- **Do not secure real funds with it.**
- A standardized verifier such as ML-DSA (NIST FIPS 204) remains a possible
  future production option behind the same `IQBCVerifier` seam. The current
  prototype center is QBC-HBS v0; the grant proposal's production path is
  separate future work.

## Construction

Parameters: tree height `h` (1–16), giving `2^h` one-time leaves.

Each leaf holds 67 hash chains. A 32-byte intent digest is split into 64
nibbles; a checksum `sum(15 - nibble)` is appended as 3 more nibbles, for
67 digits total. Each chain has 15 steps:

- chain start: `keccak256("QBC_HBS_SECRET_V0" || seed || height:u8 || leafIndex:u32be || chainIndex:u16be)`
- chain step: `keccak256("QBC_HBS_CHAIN_V0" || value)`
- signing reveals the chain value advanced by the digit
- verification advances the revealed value by `15 - digit` and compares
  against the committed chain end inside the leaf hash

The checksum makes it infeasible to forge by only hashing revealed values
forward: decreasing any digest nibble increases the checksum, which would
require going backward on a checksum chain.

Leaf commitment:
`keccak256("QBC_HBS_LEAF_V0" || leafIndex:u32be || chainEnd[0..67])`

Merkle node: `keccak256("QBC_HBS_NODE_V0" || left || right)`, leaves paired
in index order.

Public key (96 bytes, ABI): `(uint8 version=0, uint8 height, bytes32 root)`.

Signature (ABI): `(uint256 leafIndex, bytes32[67] revealed, bytes32[] path)`.
At height 4 a signature is 2,368 bytes; verification costs roughly
67 × ~7.5 average chain hashes plus `h` Merkle hashes.

## State rules

- Each leaf index may be used **exactly once**, in order.
- `QBCVault` persists `nextLeafIndex` and `leafCount` per root key and
  rejects reused, out-of-order, and exhausted indices. The index advances
  only inside a successful authorized intent; a reverting dispatch rolls
  the increment back.
- Clients must persist `next_leaf_index` with the seed. Restoring an old
  state would reuse leaves off-chain; the vault still rejects reuse, but
  revealed chain values from two signatures under one leaf weaken security.
- A signature revealed in a reverted or unincluded transaction still burns
  its leaf: chain values are public once revealed, even though vault state
  rolls back. Never sign a second digest with the same index.
- Never reuse one seed across trees, heights, or vaults. Height is bound
  into secret derivation, but the same seed and height in two vaults would
  share identical leaf secrets.
- **Rotate to a fresh root key well before exhaustion.** An exhausted key
  cannot authorize its own rotation; only guardian recovery remains.
- The seed is the private key. Generate it with a CSPRNG, keep it secret,
  and never reuse a seed across trees.

## Implementations

- Solidity verifier: `src/QBCHBSVerifier.sol` in https://github.com/wadezigh96/QBC-contracts
- Python client: `clients/python` (`QBCHBSKeyPair`, `QBCHBSSigner`, `verify_hbs`)
- Rust client: `crates/qbc` (`QbcHbsKeyPair`, `QbcHbsSigner`, `verify_hbs`)

All three are locked to the same golden vectors in tests: the fixed intent
digest `0fb3a38c…01ae6` and, for seed `0x00..0x1f` at height 2, root
`5d23064e…068c9c`.

## Known limitations

- Stateful: leaf state must be backed up and never rolled back.
- Large signatures (~2.3 KB) and verification gas versus classical schemes.
- Pure-Python key generation is slow at larger heights (height 2 takes a
  few seconds); the Rust client is fast.
- No side-channel, fault-injection, or formal analysis.
- Parameter choices (nibble chains, checksum width, domain strings) are
  prototype choices, not reviewed standards.
