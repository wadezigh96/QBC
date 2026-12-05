# PQVault Lab — integration with QBC

PQVault Lab ([github.com/wadezigh96/pq-vault](https://github.com/wadezigh96/pq-vault))
is an independent hash-based signature + vault implementation that now
serves as the **reference construction for QBC's hash-based verifier
lane**. This document records how the two fit together, and — just as
importantly — what is *not* merged.

## Why a second construction at all

QBC's production candidate is ML-DSA (FIPS 204) behind a versioned
verifier registry, and its working prototype uses QBC-HBS v2, a custom
experimental scheme. A grant-funded security project should not rest on
a single home-grown construction. PQVault provides the conservative
baseline: Winternitz hash chains plus a Merkle tree, built only from
SHA-256, whose forgery resistance reduces directly to hash preimage
resistance — the most heavily analysed post-quantum assumption that
exists. If QBC-HBS v2 were ever broken, the registry seam lets a vault
rotate to the PQVault construction (or to ML-DSA) without changing the
vault's intent format.

## Concept mapping

| PQVault Lab | QBC |
|---|---|
| Intent digest binding chain id, vault, owner, action, target, amount, leaf index | Signed-intent binding (chain ID, vault, action, target/calldata hash, value, nonce, expiry, algorithm + key IDs) |
| One-time leaf + on-chain spent-leaf bitmap | One-time QBC-HBS leaf + persistent signer state with anti-rollback |
| Signer burns the leaf to disk (fsync, atomic rename) *before* signing; corrupt state = refusal | Signer persists state atomically with anti-rollback checks; fail-closed loading |
| Root rotation authorized by a signature from the current tree | Root-key rotation under the current root key |
| `PQVault.sol` standalone vault, deployer EOA cannot move funds | QBCVault with verifier registry; sensitive ops require PQ authorization |
| Self-audit (AUDIT.md): experimental, unaudited, not for real funds | Same status language for QBC-HBS v2 |

## What is shared, what is not

- **Shared:** the security rules (fail-closed state, one-time keys,
  context-bound intents, honest status) and the evaluation harness —
  both codebases carry attack tests, not just happy-path tests, and
  Milestone 1 benchmarks will measure both verifiers' gas and calldata
  behind the same intent format.
- **Not merged:** the codebases stay in separate repositories. QBC-HBS
  remains the primary in-repo experiment; PQVault is not renamed,
  vendored, or presented as a QBC invention — it is a companion
  reference implementation, linked, with its own history.
- **Not claimed:** neither construction is standardized or audited.
  PQVault joining the proposal changes the *evidence* behind
  Milestone 1 (a second working end-to-end system), not the security
  claims. ML-DSA remains the production track.

## Cross-check plan (Milestone 1)

1. Golden-vector exchange: one fixed intent, signed under both schemes,
   verified by both Solidity verifiers in one test run.
2. Gas/calldata comparison table (PQVault signature ≈ 2.5 KB calldata,
   ~500 SHA-256 steps on-chain) against QBC-HBS v2 and the projected
   ML-DSA verifier, feeding the benchmark deliverable.
3. A single threat-model document covering both constructions, with the
   state-rollback and leaf-reuse analysis written once and applied to
   both signers.
