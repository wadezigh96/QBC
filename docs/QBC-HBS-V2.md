# QBC-HBS v2 — Experimental Hash-Based Authorization

QBC-HBS v2 is an original experimental signature construction designed for
this prototype from first principles. It was not copied from another
implementation. It supersedes QBC-HBS v1 (see `QBC-HBS-V1.md`) after a
security analysis (`QBC-HBS-V2-SECURITY-ANALYSIS.md`) found that the hash
parameters were not the weak point, but state handling and key identity
were: loading signer state without its high-water-mark sidecar silently
allowed leaf reuse, the Python signer had no persistent state, and the
seed-derived key identifier gave anyone a cheap offline seed-guessing
oracle while tying identical seeds to identical leaves. The construction
changed incompatibly, so the version, algorithm ID, and domain strings all
moved; v1 keys, signatures, and signer state files are invalid under v2
and must not be migrated. Generate a fresh seed, identifier, and tree.

## Honest status

- This is an **experiment**, not a standardized algorithm. In particular
  it is **not LMS** (RFC 8554 / NIST SP 800-208), not SLH-DSA (FIPS 205),
  and not ML-DSA (FIPS 204); standards are used only as comparison
  benchmarks and for the context-binding pattern described below.
- Security rests on Keccak-256 preimage resistance and on never reusing a
  one-time leaf. The analysis document measures the generic margins:
  about 2^128 idealized quantum queries for seed search, chain-step
  inversion, and second-preimage attacks, with collision attacks lower.
  Those are query bounds in a stated threat model, not a NIST category
  claim.
- It is **not proven quantum-proof forever** and has had no independent
  cryptanalysis or audit.
- **Do not secure real funds with it.**
- A standardized verifier such as ML-DSA remains a possible future
  production option behind the same `IQBCVerifier` seam.

## Construction

Parameters: tree height `h` (1–16), giving `2^h` one-time leaves. Hash
parameters are unchanged from v1: Keccak-256, 67 chains, base 16, 15
steps, 3-nibble checksum.

Each key has a public **key identifier**: 32 random bytes generated with a
CSPRNG alongside the seed and stored in signer state. It is not derived
from the seed, so the public key carries no cheap seed oracle, and the
same seed with a fresh identifier yields independent leaves. It plays the
role of the LMS `I` value: it separates one key's hash inputs from
another's. It is public data carried in the public key, but the
seed+identifier pair must never be reused.

Each leaf holds 67 hash chains. Signing first computes a randomized,
context-bound message hash, splits it into 64 nibbles, and appends a
checksum `sum(15 - nibble)` as 3 more nibbles, for 67 digits total:

- message hash: `keccak256("QBC_HBS_MESG_V2" || keyIdentifier || height:u8 || leafIndex:u32be || randomizer || intentDigest)`,
  where `randomizer` is fresh CSPRNG output per signature, carried in the
  signature and never derived from the seed
- chain start: `keccak256("QBC_HBS_SECRET_V2" || seed || keyIdentifier || height:u8 || leafIndex:u32be || chainIndex:u16be)`
- chain step `j` (computing the value at position `j + 1` from position
  `j`): `keccak256("QBC_HBS_CHAIN_V2" || keyIdentifier || height:u8 || leafIndex:u32be || chainIndex:u16be || step:u8 || value)`
- signing reveals the chain value advanced by the digit
- verification recomputes the message hash from the carried randomizer,
  advances each revealed value from step `digit` by `15 - digit` steps,
  and compares against the committed chain end inside the leaf hash

Binding key identifier, height, leaf, chain, and step into every chain
step means a revealed chain value cannot be transplanted into another
key, tree, leaf, chain, or step position. The randomizer means digit
patterns cannot be precomputed for a shaped intent before signing.

The checksum makes it infeasible to forge by only hashing revealed values
forward: decreasing any message nibble increases the checksum, which
would require going backward on a checksum chain. See the analysis
document for the dominance argument.

Leaf commitment:
`keccak256("QBC_HBS_LEAF_V2" || keyIdentifier || height:u8 || leafIndex:u32be || chainEnd[0..67])`

Merkle node at level `l` (0 = leaf pairs) and left-node position `p`:
`keccak256("QBC_HBS_NODE_V2" || keyIdentifier || height:u8 || level:u8 || position:u32be || left || right)`,
leaves paired in index order.

Public key (128 bytes, ABI):
`(uint8 version=2, uint8 height, bytes32 keyIdentifier, bytes32 root)`.
Older formats are rejected, not reinterpreted.

Algorithm ID registered in the vault: `keccak256("QBC-HBS-V2")`, verifier
version 3.

Version numbers, to avoid apparent inconsistency: construction **v2**,
public-key version **2**, vault verifier-registry version **3**,
signer-state headers `QBC_HBS_STATE_V3` / `QBC_HBS_HWM_V3` with checksum
domain `QBC_HBS_STATE_CHECKSUM_V2`, and client package version **0.3.0**.

Signature (ABI):
`(uint256 leafIndex, bytes32 randomizer, bytes32[67] revealed, bytes32[] path)`.
At height 4 a signature is 2,400 bytes; verification costs one message
hash plus roughly 67 × ~7.5 average chain hashes and `h` Merkle hashes.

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
- Persistent signers in Rust and Python share one on-disk format and fail
  closed: loading without the high-water-mark sidecar is an error, and
  loading state below the mark is an error. Copy the `.hwm` sidecar with
  every state backup. Restoring both files from an old backup together
  still rolls local state back, so signers also accept an external
  monotonic anchor: the vault `nextLeafIndex`, supplied by the caller
  before signing (`apply_external_mark` in Rust and Python, the
  `external_next_leaf_index` signing argument in Python, and
  `qbc sign-intent --external-next-leaf-index <n>` in the Rust CLI). If
  the mark is ahead of local state, the signer skips forward to it and
  persists state plus sidecar before any signature is released. If the
  mark is at or behind local state, local state never moves backward. A
  mark at or beyond `leafCount` fails closed and releases no signature.
  Local code cannot prove the mark is authentic: the caller must read it
  from a trusted vault/chain source. A stale or forged low mark gives no
  protection; a forged high mark can only burn leaves. Hardware counters
  remain a possible stronger anchor.
- The in-memory signers keep no durable state and are for tests and
  embedding only; restarting one with the same keypair reuses leaves.
- Never reuse one seed+identifier pair across trees, heights, or vaults.
- **Rotate to a fresh root key well before exhaustion.** An exhausted key
  cannot authorize its own rotation; only guardian recovery remains.
- The seed is the private key. Generate seed and identifier with a CSPRNG,
  keep the seed secret, and never pass it through command-line arguments
  (the CLI removed `--seed-hex` for this reason).

## Implementations

- Solidity verifier: `src/QBCHBSVerifier.sol` in https://github.com/wadezigh96/QBC-contracts
- Python client: `clients/python` (`QBCHBSKeyPair`, `QBCHBSSigner`,
  `QBCHBSPersistentSigner`, `verify_hbs`)
- Rust client: `crates/qbc` (`QbcHbsKeyPair`, `QbcHbsSigner`,
  `PersistentSigner`, `verify_hbs`)

All three are locked to the same golden vectors in tests: for seed
`0x00..0x1f`, identifier `0x20..0x3f`, height 2, randomizer `0xa0..0xbf`,
and digest `keccak256("qbc-v2-golden-intent")`, root
`65e2fa34…df53e2` and a 2,336-byte signature.

## Known limitations

- Stateful: leaf state must be backed up (with its sidecar) and never
  rolled back. The external vault-mark anchor closes restored-backup
  reuse only when the caller supplies the current authentic mark before
  signing; without it, restoring state and sidecar together still rolls
  back. This remains the dominant real-world risk.
- Large signatures (~2.4 KB) and verification gas versus classical schemes.
- Pure-Python key generation is slow at larger heights (height 2 takes a
  few seconds); the Rust client is fast.
- No side-channel, fault-injection, or formal analysis.
- Parameter choices (nibble chains, checksum width, domain strings) are
  prototype choices, not reviewed standards.
- The key identifier does not bind a vault address or chain ID. Intent
  digests already bind chain ID and vault, and seed+identifier reuse
  across vaults remains forbidden above.
