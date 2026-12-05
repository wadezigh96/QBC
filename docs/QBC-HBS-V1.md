# QBC-HBS v1 — Experimental Hash-Based Authorization (superseded)

> Superseded by QBC-HBS v2 (see `QBC-HBS-V2.md` and
> `QBC-HBS-V2-SECURITY-ANALYSIS.md`). This document is kept as the record
> of the v1 construction. v1 keys, signatures, and state files are
> invalid under v2 and must not be migrated.

QBC-HBS v1 is an original experimental signature construction designed for
this prototype from first principles. It was not copied from another
implementation. It supersedes QBC-HBS v0 (see `QBC-HBS-V0.md`) after public
review found two defects in v0: a burned leaf could deadlock the vault, and
the hash-chain step bound no context. The construction changed
incompatibly, so the version, algorithm ID, and domain strings all moved;
v0 keys, signatures, and signer state files are invalid under v1 and must
not be migrated. Generate a fresh seed and tree.

## Honest status

- This is an **experiment**, not a standardized algorithm. In particular
  it is **not LMS** (RFC 8554 / NIST SP 800-208); it only borrows the
  context-binding pattern described below.
- Security rests on Keccak-256 preimage resistance and on never reusing a
  one-time leaf.
- It is **not proven quantum-proof forever** and has had no independent
  cryptanalysis or audit.
- **Do not secure real funds with it.**
- A standardized verifier such as ML-DSA (NIST FIPS 204) remains a possible
  future production option behind the same `IQBCVerifier` seam. At the
  time of v1 it was the prototype center; QBC-HBS v2 has since superseded
  it, and the grant proposal's production path is separate future work.

## Construction

Parameters: tree height `h` (1–16), giving `2^h` one-time leaves.

Each key has a public **key identifier**, derived one-way from the seed so
key generation stays deterministic:

- key identifier: `keccak256("QBC_HBS_KEY_ID_V1" || seed || height:u8)`

The identifier is public data carried in the public key. It plays the role
of the LMS `I` value: it separates one key's hash inputs from another's.
It is not secret, and deriving it from the seed does not make seed reuse
safe (see State rules).

Each leaf holds 67 hash chains. A 32-byte intent digest is split into 64
nibbles; a checksum `sum(15 - nibble)` is appended as 3 more nibbles, for
67 digits total. Each chain has 15 steps:

- chain start: `keccak256("QBC_HBS_SECRET_V1" || seed || height:u8 || leafIndex:u32be || chainIndex:u16be)`
- chain step `j` (computing the value at position `j + 1` from position
  `j`): `keccak256("QBC_HBS_CHAIN_V1" || keyIdentifier || leafIndex:u32be || chainIndex:u16be || step:u8 || value)`
- signing reveals the chain value advanced by the digit
- verification advances the revealed value from step `digit` by
  `15 - digit` steps and compares against the committed chain end inside
  the leaf hash

Binding key identifier, leaf, chain, and step into every chain step means
a revealed chain value cannot be transplanted into another key, leaf,
chain, or step position; each context hashes forward along a different
path. This mirrors the LMS `I || q || i || j` pattern without adopting
LMS parameters, encodings, or test vectors.

The checksum makes it infeasible to forge by only hashing revealed values
forward: decreasing any digest nibble increases the checksum, which would
require going backward on a checksum chain.

Leaf commitment:
`keccak256("QBC_HBS_LEAF_V1" || keyIdentifier || leafIndex:u32be || chainEnd[0..67])`

Merkle node at level `l` (0 = leaf pairs) and left-node position `p`:
`keccak256("QBC_HBS_NODE_V1" || keyIdentifier || level:u8 || position:u32be || left || right)`,
leaves paired in index order.

Public key (128 bytes, ABI):
`(uint8 version=1, uint8 height, bytes32 keyIdentifier, bytes32 root)`.
The old v0 96-byte format is rejected, not reinterpreted.

Algorithm ID registered in the vault: `keccak256("QBC-HBS-V1")`, verifier
version 2.

Version numbers, to avoid apparent inconsistency: construction **v1**,
public-key version **1**, vault verifier-registry version **2** (the v0
verifier was registry version 1), signer-state headers
`QBC_HBS_STATE_V2` / `QBC_HBS_HWM_V2` with checksum domain
`QBC_HBS_STATE_CHECKSUM_V1` (state headers were already V1 under v0), and
client package version **0.2.0**.

Signature (ABI): `(uint256 leafIndex, bytes32[67] revealed, bytes32[] path)`.
At height 4 a signature is 2,368 bytes; verification costs roughly
67 × ~7.5 average chain hashes plus `h` Merkle hashes, each over a longer
preimage than v0 because of the bound context.

## State rules

- Each leaf index may be used **exactly once**. Clients hand leaves out in
  order; the vault accepts any index at or above its high-water mark.
- `QBCVault` persists `nextLeafIndex` as a high-water mark and
  `leafCount` per root key. It rejects indices below the mark (reuse) and
  indices at or beyond `leafCount` (exhaustion), and **accepts gaps**:
  after a successful intent at leaf `k`, the mark becomes `k + 1`. The
  mark advances only inside a successful authorized intent; a reverting
  dispatch rolls the increment back.
- Gaps exist because clients persist `next_leaf_index` **before**
  releasing a signature, so a crash burns a leaf instead of reusing it,
  and a signature revealed in a reverted or unincluded transaction burns
  its leaf too: chain values are public once revealed, even though vault
  state rolls back. The next intent simply uses a later leaf, which still
  requires the seed. Never sign a second digest with the same index.
- Clients must persist `next_leaf_index` with the seed. Restoring an old
  state would reuse leaves off-chain; the vault still rejects indices
  below its mark, but revealed chain values from two signatures under one
  leaf weaken security.
- Never reuse one seed across trees, heights, or vaults. Height is bound
  into secret and identifier derivation, but the same seed and height in
  two vaults would share identical leaf secrets and identifier.
- **Rotate to a fresh root key well before exhaustion.** An exhausted key
  cannot authorize its own rotation; only guardian recovery remains.
- The seed is the private key. Generate it with a CSPRNG, keep it secret,
  and never reuse a seed across trees.

## Implementations

- Solidity verifier: `src/QBCHBSVerifier.sol` in https://github.com/wadezigh96/QBC-contracts
- Python client: `clients/python` (`QBCHBSKeyPair`, `QBCHBSSigner`, `verify_hbs`)
- Rust client: `crates/qbc` (`QbcHbsKeyPair`, `QbcHbsSigner`, `verify_hbs`)

All three are locked to the same golden vectors in tests: the fixed intent
digest `0fb3a38c…01ae6` and, for seed `0x00..0x1f` at height 2, key
identifier `15f4b91a…c3907` and root `1b1b0e3a…72c38`.

## Known limitations

- Stateful: leaf state must be backed up and never rolled back.
- Large signatures (~2.3 KB) and verification gas versus classical schemes.
- Pure-Python key generation is slow at larger heights (height 2 takes a
  few seconds); the Rust client is fast.
- No side-channel, fault-injection, or formal analysis.
- Parameter choices (nibble chains, checksum width, domain strings,
  identifier derivation) are prototype choices, not reviewed standards.
- The key identifier is derived from the seed and height only; it does not
  bind a vault address or chain ID. Intent digests already bind chain ID
  and vault, and seed reuse across vaults remains forbidden above.
