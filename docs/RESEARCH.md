# QBC-HBS Research Roadmap

QBC-HBS v2 is an original experimental hash-based authorization scheme
designed for this prototype. The v1-to-v2 analysis, threat model, and
measured generic margins live in `QBC-HBS-V2-SECURITY-ANALYSIS.md`. This roadmap describes how it can be
researched and improved over time for the quantum era. Nothing here is a
claim that QBC-HBS is standardized, audited, proven quantum-proof forever,
or safe for real funds today.

## Security assumptions

1. Keccak-256 preimage resistance, including against quantum search
   (Grover-style speedups reduce effective preimage security; parameter
   sizes must keep a comfortable margin).
2. Each one-time leaf signs at most one digest, ever, across all devices,
   backups, vaults, and transaction outcomes.
3. The seed stays secret and is generated with a CSPRNG; the key
   identifier is independent CSPRNG output, never reused with the same
   seed, and per-signature randomizers are fresh CSPRNG output.
4. The vault's persisted `nextLeafIndex` high-water mark is authoritative
   for reuse: indices below it are rejected, gaps from burned leaves are
   accepted, and clients persist their next index before revealing a
   signature. Clients can apply that mark as an external monotonic anchor
   before signing; the caller must read it from a trusted vault/chain
   source because local code cannot authenticate it.
5. Domain separation strings and bound context (key identifier, height,
   leaf, chain, step) prevent cross-protocol and cross-position hash
   reuse.

If any assumption fails, the scheme must be treated as broken for affected
keys and rotated or sunset.

## Parameter choices to study

- Chain base and length: nibble chains (base 16, 15 steps, 67 chains)
  versus larger bases (fewer, longer chains; smaller signatures, more
  hashing) or smaller bases (more chains, larger signatures).
- Checksum width and construction under each base.
- Digest size and truncation trade-offs against quantum preimage margins.
- Tree height versus key-generation time, signature size, and rotation
  frequency; multi-tree (layered) designs for very large leaf counts.
- Hash function agility: Keccak-256 today; evaluate alternatives only with
  published analysis and fresh domain separation per version.

## State-reuse failure mode

The dominant failure mode is leaf reuse: two signatures under one leaf
reveal chain values at two positions per chain, letting an attacker hash
forward from the lower position and forge digests whose digits dominate
both. Research tasks:

- Client state persistence: atomic persist-before-reveal, encrypted state
  backup, monotonic counters in secure hardware where available.
- Recovery from lost state without reuse (skip-ahead is implemented
  vault-side since v1, fail-closed sidecar loading since v2, and the
  client-side external vault-mark anchor now skips restored state forward
  and persists it before signing; guardian-assisted resync and hardware
  counters remain future work).
- Detection: monitoring for duplicate leaf indices on-chain and in mempools.
- Burned-leaf accounting for reverted or unincluded transactions.

## Cryptanalysis questions

- Formalize the one-time security argument (checksum dominance) and its
  exact forgery probability under preimage-only assumptions.
- Multi-target and multi-signature attacks across many leaves/keys.
- Quantum query complexity for chain inversion and Merkle path forgery.
- Related-seed and cross-tree derivation safety; seed compromise blast radius.
- Side channels in client signing (timing, cache, fault injection) and
  constant-time implementation needs.
- Interaction with intent encoding: digest collisions across actions,
  chains, and vaults.

## Testing program

- Invariant tests: leaf index monotonicity, no reuse, exhaustion and
  rotation behavior, nonce/leaf coupling, guardian recovery interplay.
- Fuzzing: malformed public keys/signatures, non-canonical ABI, boundary
  heights, tampered paths and chain values, client/vault state desync.
  A deterministic seeded mutation set now runs in Rust, Python, and
  Solidity; broader coverage-guided campaigns remain future work.
- Cross-language golden vectors for every parameter/version change.
- Differential testing between Python, Rust, and Solidity verifiers,
  started with the shared golden vector and seeded malformed-input set.
- Formal verification targets: verifier acceptance implies leaf commitment
  under the registered root; vault state transitions preserve invariants.

## Gas and size benchmarks

- Verification gas versus height and digit distribution (average/worst).
- Signature calldata cost at height 4 (~2.4 KB) and alternatives.
- Key registration and rotation costs; batching strategies.
- Benchmarks on BNB Smart Chain testnet and BNB New L1 devnet/public
  testnet when available, with reproducible snapshots.

## Key backup and rotation

- Seed backup formats, Shamir-style splitting research, and restore drills
  that cannot resurrect used leaves.
- Rotation thresholds (for example at 50% and 90% leaf consumption),
  automated warnings, and guardian recovery when rotation is missed.
- Hardware-backed seed storage evaluation.

## Algorithm migration and sunset

- Versioned verifier registry already supports adding, deprecating, and
  disabling algorithms without replacing the vault.
- Define sunset triggers: published cryptanalysis, hash-function weakness,
  parameter margin erosion, or a superior standardized option.
- Migration path: register new root key under the new verifier, rotate,
  then deprecate the old verifier; emergency disable plus guardian
  recovery for active compromise.
- ML-DSA (NIST FIPS 204) or another standardized scheme remains a possible
  future verifier behind the same seam if research favors it.

## Independent audit gates

No real-funds claim before all of these pass:

1. Public specification frozen for the audited version, with test vectors.
2. Independent cryptanalysis review of the construction and parameters.
3. Independent smart-contract audit of vault and verifier.
4. Client security review (state handling, seed storage, RNG).
5. Fuzz/invariant campaign results published with coverage.
6. Bug bounty or public review period with findings addressed.
7. Documented incident-response and sunset procedure, rehearsed on testnet.

## Criteria before any real-funds claim

- All audit gates above passed for the exact deployed bytecode and clients.
- Leaf-state backup/restore proven in drills without reuse.
- Rotation and recovery exercised end-to-end on a public testnet.
- Monitoring for reuse, exhaustion, and verifier-state changes in place.
- Honest public documentation of residual risks, including quantum
  uncertainty. "Quantum-proof forever" is never an acceptable claim.
