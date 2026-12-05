# QBC for BNB New L1

**Post-quantum authorization for BNB New L1 vaults and AI agents.**

## Grant Proposal

**Applicant:** wkamz — Independent security researcher and builder  
**GitHub:** wadezigh96  
**Requested amount:** US$44,000  
**Duration:** 5 months  
**Project type:** Open-source developer infrastructure / smart-account security  
**Target networks:** BNB New L1 devnet and public testnet when available; BNB Smart Chain testnet as an EVM-compatible testing fallback

## Executive Summary

QBC is an open-source vault and authorization layer for BNB New L1 that protects high-value assets and AI-agent operations with post-quantum signatures.

Assets held by the vault will not be movable by a classical wallet signature alone. Withdrawals and other sensitive executions will require a valid post-quantum authorization, initially using ML-DSA, the digital-signature standard specified in NIST FIPS 204. The verifier architecture will be modular and versioned so that algorithms can be replaced or disabled as cryptographic standards and security research evolve.

The project is designed for two related use cases:

1. **Long-term asset protection:** users who want a vault whose spending authorization does not depend only on secp256k1, P-256, or WebAuthn.
2. **AI-agent safety:** autonomous agents receive narrowly scoped session permissions with spending limits, target restrictions, expiry, and revocation, while high-value actions still require post-quantum root authorization and a timelock.

This proposal does not claim to make the entire BNB New L1 quantum-proof. A smart contract cannot change the chain's consensus signatures or the native account root key. QBC protects assets and permissions placed inside the vault by adding a post-quantum authorization layer at the contract level.

## Problem

BNB New L1 introduces native account abstraction, delegated keys, passkey signing, batching, and gas sponsorship. These features are valuable for payments and AI agents, but the currently documented account signature schemes are secp256k1, P-256, and WebAuthn. Those schemes are not post-quantum signature schemes.

A future cryptographically relevant quantum computer would therefore create a long-term risk for accounts and protocols whose authorization depends only on classical elliptic-curve signatures. The risk is especially important for:

- long-lived treasuries and vaults;
- AI agents with persistent on-chain permissions;
- protocol admin and recovery keys;
- users who cannot rotate assets quickly during a cryptographic transition.

Post-quantum migration cannot be solved by choosing one algorithm forever. A durable system also needs crypto-agility: versioned verifiers, key rotation, algorithm sunset procedures, recovery paths, and clear limits on what each key may do.

## Proposed Solution

QBC will provide the following components.

### 1. Post-Quantum Vault

The vault will hold BNB and BEP-20 tokens. Sensitive operations, including withdrawals, arbitrary execution, key rotation, and policy changes, will require a signed intent authorized by a registered post-quantum key.

Each intent will bind at least:

- chain ID;
- vault address;
- action type;
- target and calldata hash;
- value and token amount where applicable;
- nonce;
- expiry;
- algorithm and key identifiers.

This prevents replay across chains, vaults, actions, and expired intents.

### 2. ML-DSA Authorization

The first production-oriented verifier target is ML-DSA under NIST FIPS 204. The project will evaluate parameter sets, signature and public-key sizes, calldata costs, verification gas, and integration constraints on BNB New L1 and BNB Smart Chain testnet.

The implementation will be tested against official NIST ACVP-style vectors where available, including valid signatures and signatures that must be rejected.

### 3. Crypto-Agile Verifier Registry

Verifiers will sit behind a versioned interface. A vault policy can identify which algorithm versions are active, deprecated, or disabled.

This design allows:

- migration from one parameter set to another;
- addition of a future verifier, such as an SLH-DSA-based option under NIST FIPS 205;
- disabling a weakened algorithm;
- key rotation without replacing the vault;
- explicit sunset periods for old keys.

Algorithm changes and other sensitive policy updates will be timelocked and will require post-quantum authorization. A single classical key will not be able to upgrade the vault or replace its security policy.

### 4. AI-Agent Session Permissions

AI agents and automation services will not receive unrestricted vault control. They may receive session permissions limited by:

- maximum amount per action;
- maximum amount per period;
- allowed target contracts;
- allowed function selectors;
- expiry time;
- revocation status.

Actions above the configured threshold will require post-quantum root approval and, where configured, a timelock delay.

### 5. Recovery and Emergency Controls

The design will include a delayed recovery process using guardian approvals. Recovery will not provide instant unilateral control. It will include:

- a public delay period;
- cancellation by the current post-quantum root key;
- guardian threshold requirements;
- event emission for monitoring;
- rate limits and pause controls for abnormal activity.

### 6. SDK and Developer Documentation

The project will include a TypeScript SDK and documentation for:

- generating and registering post-quantum keys;
- constructing and signing vault intents;
- submitting executions;
- rotating keys;
- configuring agent session permissions;
- monitoring vault events;
- migrating between verifier versions.

Private keys will remain off-chain. The contracts will store only public-key material or commitments required for verification.

## Why BNB New L1

BNB New L1 is being designed for high-frequency trading, payments, private finance, and autonomous AI agents. Its native account abstraction and delegated-key model make agent authorization a first-class concern.

QBC complements that direction by adding:

- post-quantum root authorization for high-value vaults;
- safer long-lived agent permissions;
- crypto-agile migration paths;
- open-source reference contracts and SDK tooling for other BNB Chain builders.

Because BNB New L1 is still in devnet and public testnet/mainnet have not launched, the contracts will be developed as EVM-compatible code and tested on BNB Smart Chain testnet as well as BNB New L1 devnet when access is available. Mainnet deployment should occur only after public testnet validation and independent security review.

## Relevant Prior Work: QPCL1 and Zcash Experiment

Over recent months, I have also been developing **QPCL1**, an experimental post-quantum and agentic contract project. QPCL1 explores hash-based authorization, agent registries, EIP-712-style intents, timelocks, guardian controls, rate limiting, and client libraries.

As part of that work, I have been building and testing a Zcash adapter for shielded-note synchronization in a regtest environment. This QPCL1/Zcash work is still in development and should be understood as experimental research and prototyping, not as a production system or an audited product.

The experience is relevant to QBC because it covers the same core engineering problems:

- separating agent permissions from root authority;
- designing replay-resistant signed intents;
- combining timelocks, guardians, and rate limits;
- testing cryptographic authorization paths;
- documenting security boundaries honestly instead of overstating what a contract can guarantee.

QBC is a new, BNB-focused, open-source deliverable. It is not a request to fund QPCL1 itself, and no grant funds will be used to duplicate work already funded elsewhere.

## Scope

### In Scope

- QBC vault contracts.
- ML-DSA verifier integration and benchmarking.
- Versioned verifier registry and algorithm sunset policy.
- Post-quantum key registration and rotation.
- Timelocked sensitive operations.
- AI-agent session permissions with limits and revocation.
- Delayed guardian recovery.
- TypeScript SDK.
- Deployment and demo on BNB Smart Chain testnet and BNB New L1 devnet when accessible.
- Unit, fuzz, and invariant tests.
- Threat model, security documentation, and developer guides.

### Out of Scope

- Changing BNB New L1 consensus.
- Replacing the chain's native account signatures.
- Claiming that the entire BNB Chain ecosystem becomes quantum-proof.
- Custody of user private keys.
- Mainnet deployment with real user funds before independent audit and public testnet validation.
- A consumer wallet application.

## Milestones and Budget

Total request: **US$44,000 over 5 months**.

### Milestone 1 — Research, Specification, and Benchmarks

**Timeline:** Month 1  
**Budget:** US$7,000

Deliverables:

- Public repository and project roadmap.
- Threat model and security-boundary document.
- ML-DSA parameter-set evaluation.
- Gas and calldata benchmark plan.
- Vault intent format and replay-protection specification.
- Initial verifier interface design.
- A working hash-based reference implementation (PQVault Lab, already
  public) demonstrating the intent format, fail-closed signer state, and
  vault authorization end-to-end ahead of the ML-DSA track, with gas and
  calldata measurements feeding the benchmark plan.

Acceptance criteria:

- Specification and threat model published.
- Benchmark methodology documented.
- Security assumptions and non-goals stated explicitly.

### Milestone 2 — ML-DSA Verifier

**Timeline:** Month 2  
**Budget:** US$10,000

Deliverables:

- ML-DSA verifier implementation or integration.
- Official-vector and negative-test coverage.
- Gas benchmarks on BNB Smart Chain testnet and, when accessible, BNB New L1 devnet.
- Key-registration format and storage-cost analysis.

Acceptance criteria:

- Valid test vectors pass.
- Invalid signatures and malformed inputs are rejected.
- Verification and key-registration gas costs are published with reproducible commands.

### Milestone 3 — Vault, Key Rotation, and Timelock

**Timeline:** Month 3  
**Budget:** US$11,000

Deliverables:

- Vault contract for BNB and BEP-20 assets.
- Post-quantum authorized withdrawal and execution.
- Key registration, rotation, deprecation, and revocation.
- Timelocked policy changes.
- Replay protection using chain ID, vault address, nonce, and expiry.

Acceptance criteria:

- Classical signature alone cannot withdraw vault assets.
- Expired, replayed, wrong-chain, and wrong-vault intents are rejected.
- Key rotation and algorithm sunset flows are covered by tests.

### Milestone 4 — Agent Permissions, Recovery, SDK, and Demo

**Timeline:** Month 4  
**Budget:** US$9,000

Deliverables:

- AI-agent session permissions with amount, target, selector, and expiry limits.
- Delayed guardian recovery.
- TypeScript SDK.
- Public demo deployment and walkthrough.
- Developer integration guide.

Acceptance criteria:

- Agent session keys cannot exceed configured limits.
- Revoked or expired sessions cannot execute.
- Recovery cannot complete before the delay expires.
- Demo shows deposit, agent-limited execution, post-quantum withdrawal, and key rotation.

### Milestone 5 — Hardening, Documentation, and Release

**Timeline:** Month 5  
**Budget:** US$7,000

Deliverables:

- Fuzz and invariant test expansion.
- Security review and remediation of findings within scope.
- Final documentation and deployment guide.
- Release candidate with versioned contracts and SDK.
- Public report covering gas costs, limitations, and migration guidance.

Acceptance criteria:

- Test suite passes in CI.
- Known limitations and residual risks are documented.
- Release artifacts, contract addresses, and verification instructions are published.

## Security Model

QBC is designed around the following principles:

1. **No classical-only withdrawal path.** A compromised secp256k1, P-256, or WebAuthn key must not by itself move vault assets.
2. **Least privilege for agents.** Session keys are limited by amount, target, selector, period, and expiry.
3. **Crypto-agility.** Algorithms and keys can be rotated, deprecated, or disabled.
4. **Delayed sensitive changes.** Policy changes and recovery require time for detection and cancellation.
5. **Replay resistance.** Intents bind chain, vault, action, nonce, and expiry.
6. **No hidden upgrade authority.** Upgrade or policy authority must not rest with one classical key.
7. **Honest boundaries.** The vault protects assets inside it; it does not make native BNB accounts, validators, bridges, or external protocols quantum-proof.

## Testing and Quality Assurance

The project will use Foundry-based testing, including:

- unit tests;
- fuzz tests;
- invariant tests;
- negative cryptographic tests;
- replay and expiry tests;
- permission-boundary tests;
- recovery-delay tests;
- gas snapshots and benchmarks.

The final month includes security hardening and remediation. A separate independent audit is recommended before any mainnet deployment holding meaningful user funds.

## Open Source and Ecosystem Value

All grant-funded contracts, SDK code, tests, and documentation will be released under a permissive open-source license, such as MIT or Apache-2.0.

The ecosystem value is not limited to one vault product. Other BNB Chain builders will be able to reuse:

- the verifier interface;
- signed-intent format;
- agent permission model;
- key-rotation and algorithm-sunset patterns;
- gas benchmarks;
- SDK signing and submission flows.

## Risks and Mitigations

### BNB New L1 launch timing

**Risk:** Public testnet or mainnet timing may change.  
**Mitigation:** Build EVM-compatible contracts, test on BNB Smart Chain testnet, and validate on BNB New L1 devnet/public testnet when available.

### Post-quantum verification gas cost

**Risk:** ML-DSA verification and key registration may be expensive.  
**Mitigation:** Benchmark early, target high-value vault and agent-root operations rather than micropayments, and publish gas results before finalizing the design.

### Cryptographic implementation risk

**Risk:** A verifier bug could weaken authorization.  
**Mitigation:** Use standard algorithms, official test vectors, negative tests, fuzzing, conservative parsing, and independent review before mainnet use.

### Algorithm or standard changes

**Risk:** Future research may weaken an algorithm or parameter set.  
**Mitigation:** Use versioned verifiers, key rotation, algorithm deprecation, and timelocked migration.

### Solo-builder execution risk

**Risk:** The project is being built by a solo developer.  
**Mitigation:** The five-month schedule is intentionally conservative, milestones are independently reviewable, and scope excludes a consumer wallet and consensus changes.

## Success Metrics

The project will be considered successful if it delivers:

- a public open-source repository;
- reproducible ML-DSA verification benchmarks;
- a working vault whose assets cannot be withdrawn with a classical signature alone;
- key rotation and algorithm-sunset flows;
- enforceable AI-agent session limits;
- delayed recovery;
- a usable TypeScript SDK;
- testnet/devnet deployments and a public demo;
- documentation that clearly states both capabilities and limitations.

## BNB Chain Wishlist Fit

QBC directly addresses three BNB Chain grant priorities:

1. **Developer tooling and infrastructure:** reusable verifier interfaces, signed-intent formats, SDK, benchmarks, and integration documentation.
2. **Decentralized AI:** enforceable spending limits, target restrictions, expiry, and revocation for autonomous agents.
3. **Privacy and long-term security:** post-quantum root authorization for vaults and treasuries that must remain credible over long time horizons.

## Technical Evidence and Cost Boundary

ML-DSA-44, the first target parameter set, uses a 1,312-byte public key and a 2,420-byte signature under NIST FIPS 204. Published EVM research by Fireblocks measured a fully FIPS 204-compliant ML-DSA-44 verifier at approximately 1.23 million gas per verification, plus roughly 4.1 million gas one time to deploy its 20,545-byte expanded public key as contract code. That implementation is research code and has not been audited, so QBC will independently reproduce benchmarks on BNB Smart Chain testnet and BNB New L1 devnet/public testnet when available.

These costs define the product boundary honestly: QBC is for high-value vault withdrawals, treasury policy changes, key rotation, recovery, and agent-root approvals. It is not designed for micropayments or high-frequency agent actions. Routine agent activity stays inside narrow session limits; only sensitive actions pay the post-quantum verification cost.

## Technical Specification Summary

### Signed intent

Every sensitive action is authorized by a domain-separated intent containing:

- protocol and intent version;
- chain ID and vault address;
- action type;
- target contract and calldata hash;
- token, amount, and native value where applicable;
- nonce and expiry;
- algorithm ID, verifier version, and key ID.

The vault rejects expired, replayed, wrong-chain, wrong-vault, deprecated-algorithm, and revoked-key intents.

### Verifier interface

Verifiers sit behind a versioned interface equivalent to:

```solidity
interface IQBCVerifier {
    function algorithmId() external view returns (bytes32);
    function version() external view returns (uint32);
    function verify(
        bytes calldata publicKey,
        bytes calldata intentHash,
        bytes calldata signature
    ) external view returns (bool);
}
```

The registry records active, deprecated, and disabled verifier versions. Adding, deprecating, or disabling a verifier is timelocked and requires current post-quantum root authorization.

### Agent session policy

Each agent session is bounded by:

- maximum amount per action and per period;
- allowed token, target contract, and function selector;
- start time, expiry, and revocation status;
- optional requirement for post-quantum approval above a threshold.

Session keys cannot rotate root keys, change verifier policy, disable timelocks, or withdraw above their configured limits.

### Recovery

Guardian recovery is delayed, threshold-based, publicly observable through events, rate-limited, and cancellable by the current post-quantum root key before the delay expires. Recovery cannot silently replace the root key or bypass the delay.

### Testing

Acceptance testing includes official ML-DSA vectors, malformed signature and public-key rejection, replay and expiry tests, wrong-chain and wrong-vault tests, key rotation and algorithm-sunset tests, agent-limit boundary tests, recovery-delay tests, fuzzing, invariant testing, and reproducible gas snapshots.

## Funding Disclosure

No funding has been received for QBC. This request is for the new BNB-focused open-source work described above.

I also have separate experimental work, including QPCL1 and its Zcash regtest adapter, which remains in development. That work is relevant experience but is not the deliverable being funded by this proposal. Any future funding that overlaps with QBC's scope will be disclosed.

## Closing

BNB New L1 is being built for fast payments, private finance, and autonomous agents. Those use cases need authorization systems that remain credible over long time horizons.

QBC will give BNB Chain builders an open-source, crypto-agile vault layer with post-quantum root authorization and tightly limited agent permissions. The requested **US$44,000 over five months** will fund a careful solo build: specification, verifier, vault, agent controls, SDK, testing, documentation, and a public demo.

## Prototype Status

An experimental prototype now lives in this repository:

- [QBC-contracts](https://github.com/wadezigh96/QBC-contracts) — the
  Solidity on-chain adapter: persistent native/BEP-20 vault with
  signed-intent binding, replay and expiry protection, a versioned
  verifier registry, root-key rotation and revocation, timelocked policy
  changes, limited AI-agent sessions, delayed guardian recovery, and the
  **QBC-HBS v2** verifier. See `docs/QBC-HBS-V2.md` and the research
  roadmap in `docs/RESEARCH.md`.
- `crates/qbc` — the **primary implementation**: QBC-HBS key generation,
  signing, and verification; persistent signer state with atomic saves and
  anti-rollback checks; typed intent builders; agent-session policy
  evaluation; research benchmarks; and the `qbc` CLI
  (`keygen`/`inspect`/`remaining`/`intent-digest`/`sign-intent`/`verify`/
  `rotate-plan`/`bench`). Solidity is only the on-chain adapter that BNB
  EVM requires, kept in the separate QBC-contracts repository.
- `clients/python` — secondary client with typed intent builders plus
  QBC-HBS key generation and signing, locked to the same golden vectors
  as the Rust core and the Solidity verifier.
- [pq-vault](https://github.com/wadezigh96/pq-vault) — **PQVault Lab**: an
  independent second hash-based implementation, built as a conservative
  cross-check of the same design space. Winternitz hash chains (w=16,
  67 chains) over a height-10 Merkle tree, SHA-256 only, a fail-closed
  stateful Python signer, and a standalone EVM vault whose withdrawals
  and root rotations are authorized solely by scheme signatures
  (spent-leaf bitmap on-chain; the deployer EOA cannot move funds). It
  ships 14 Python tests — including chain-climbing forgery and
  cross-context replay attacks — 5 Foundry end-to-end tests, and a
  written self-audit under the same honesty rules as this repo:
  experimental, unaudited, not for real funds. Inside QBC it is the
  reference construction for the hash-based verifier lane; see
  `docs/PQVAULT.md` for how it maps onto the verifier-registry design.

**Important:** QBC-HBS v2 is an experiment based on hash preimage
resistance. It is not a standardized or audited algorithm, is not proven
quantum-proof forever, and must not secure real funds without independent
cryptanalysis and audit. Tests also use a clearly named `MockVerifier`
that is not post-quantum cryptography. A standardized verifier such as
ML-DSA remains a possible future production option behind the same
verifier seam, as described in the proposal above; it is not implemented
in the current prototype. This prototype does not make BNB L1
quantum-proof.

Run the tests:

```sh
cd clients/python && PYTHONPATH=src python3 -m unittest discover -s tests -v
cd crates/qbc && cargo test && cargo fmt --check
```
