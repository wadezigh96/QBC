# QBC-HBS v0 — Superseded

QBC-HBS v0 is **superseded by QBC-HBS v2** (`QBC-HBS-V2.md`), through
the intermediate v1 (`QBC-HBS-V1.md`). Do not use v0 keys, signatures, or
signer state files with current code; the construction changed
incompatibly and old formats are rejected, not reinterpreted. Generate a
fresh seed, identifier, and tree.

Why v0 was replaced, after public review of the QBC proposal:

1. **Burned-leaf deadlock.** The vault required
   `leafIndex == nextLeafIndex`, while clients persist their next index
   before releasing a signature. A crash or a reverting dispatch burned a
   leaf the vault would never skip, leaving only resending the exact
   intent, re-signing a second digest with the burned leaf (forbidden), or
   guardian recovery. V1 accepts gaps: any index at or above the vault's
   high-water mark, which then advances past the used leaf. Indices below
   the mark stay rejected, so reuse is still impossible.
2. **Unbound chain steps.** The v0 chain step
   `keccak256("QBC_HBS_CHAIN_V0" || value)` bound no key, leaf, chain, or
   step context. V1 binds key identifier, leaf index, chain index, and
   step index into every chain step, following the LMS `I || q || i || j`
   pattern without claiming to be LMS, and binds the key identifier into
   leaf and Merkle node hashes as well.

For the historical record, the v0 construction was: 67 nibble chains of
15 steps per leaf; chain start
`keccak256("QBC_HBS_SECRET_V0" || seed || height:u8 || leafIndex:u32be || chainIndex:u16be)`;
chain step `keccak256("QBC_HBS_CHAIN_V0" || value)`; leaf
`keccak256("QBC_HBS_LEAF_V0" || leafIndex:u32be || chainEnd[0..67])`;
Merkle node `keccak256("QBC_HBS_NODE_V0" || left || right)`; public key
96-byte ABI `(uint8 version=0, uint8 height, bytes32 root)`; algorithm ID
`keccak256("QBC-HBS-V0")`, verifier version 1; vault required
`leafIndex == nextLeafIndex`.

QBC-HBS remains an original experiment in all versions: not standardized,
not audited, not proven quantum-proof forever, and not for real funds.
