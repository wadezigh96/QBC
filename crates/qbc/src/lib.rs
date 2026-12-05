//! QBC Rust core: the primary implementation of QBC.
//!
//! Rust owns key generation and signing (QBC-HBS v2), persistent signer
//! state with anti-rollback protection, typed vault intents and digest
//! encoding, agent-session policy evaluation, research benchmarks, and
//! the `qbc` CLI. Solidity remains only the on-chain adapter that BNB
//! EVM requires: the vault contract and its signature verifier. Python
//! is a secondary client locked to the same golden vectors.
//!
//! EXPERIMENTAL: QBC-HBS is not a standardized or audited algorithm; the
//! mock signer is not post-quantum cryptography. Do not use either to
//! secure real funds.

use std::fmt;

pub mod bench;
pub mod cli;
mod hbs;
pub mod hex;
mod keccak;
pub mod policy;
pub mod state;
pub use hbs::{
    algorithm_id, signature_randomizer, verify_hbs, QbcHbsKeyPair, QbcHbsSigner, MAX_HEIGHT,
    PUBLIC_KEY_VERSION, VERIFIER_VERSION,
};
pub use keccak::keccak256;
pub use policy::{
    encode_create_agent_session_data, encode_revoke_agent_session_data, AgentActionRequest,
    AgentSessionPolicy, DenyReason, PolicyDecision,
};
pub use state::{
    rotation_plan, ExternalMarkOutcome, LoadReport, PersistentSigner, PersistentSignerState,
    RotationAction, RotationPlan, StateError,
};

const INTENT_DOMAIN: &[u8] = b"QBC_INTENT_V1";
const EXECUTE_INTENT_SIGNATURE: &[u8] = b"executeIntent((uint256,address,uint8,address,bytes32,address,uint256,uint256,uint256,uint256,bytes32,uint32,bytes32),bytes,bytes)";

/// Mirror of `QBCVault.Action`; discriminants are part of the signed digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Action {
    WithdrawNative = 0,
    WithdrawToken = 1,
    Execute = 2,
    RegisterRootKey = 3,
    RotateRootKey = 4,
    RevokeRootKey = 5,
    SchedulePolicy = 6,
    CreateAgentSession = 7,
    RevokeAgentSession = 8,
    CancelRecovery = 9,
    CancelPolicy = 10,
}

/// Minimal big-endian 256-bit unsigned integer for ABI words.
/// Lexicographic byte order equals numeric order for big-endian words,
/// so the derived `Ord` is the numeric ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct U256(pub [u8; 32]);

impl U256 {
    pub const ZERO: Self = Self([0u8; 32]);
    pub const MAX: Self = Self([0xff; 32]);

    pub fn from_u128(value: u128) -> Self {
        let mut bytes = [0u8; 32];
        bytes[16..].copy_from_slice(&value.to_be_bytes());
        Self(bytes)
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        self.0
    }

    pub fn is_zero(self) -> bool {
        self.0 == [0u8; 32]
    }

    /// Checked addition; `None` on overflow beyond 256 bits.
    pub fn checked_add(self, other: Self) -> Option<Self> {
        let mut out = [0u8; 32];
        let mut carry = 0u16;
        for i in (0..32).rev() {
            let sum = self.0[i] as u16 + other.0[i] as u16 + carry;
            out[i] = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        if carry != 0 {
            None
        } else {
            Some(Self(out))
        }
    }

    /// Checked subtraction; `None` on underflow.
    pub fn checked_sub(self, other: Self) -> Option<Self> {
        if self < other {
            return None;
        }
        let mut out = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let diff = self.0[i] as i16 - other.0[i] as i16 - borrow;
            if diff < 0 {
                out[i] = (diff + 256) as u8;
                borrow = 1;
            } else {
                out[i] = diff as u8;
                borrow = 0;
            }
        }
        Some(Self(out))
    }
}

impl From<u64> for U256 {
    fn from(value: u64) -> Self {
        Self::from_u128(value as u128)
    }
}

impl From<u128> for U256 {
    fn from(value: u128) -> Self {
        Self::from_u128(value)
    }
}

/// Typed mirror of `QBCVault.Intent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intent {
    pub chain_id: U256,
    pub vault: [u8; 20],
    pub action: Action,
    pub target: [u8; 20],
    pub calldata_hash: [u8; 32],
    pub token: [u8; 20],
    pub amount: U256,
    pub value: U256,
    pub nonce: U256,
    pub expiry: U256,
    pub algorithm_id: [u8; 32],
    pub verifier_version: u32,
    pub key_id: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError(pub &'static str);

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ValidationError {}

fn word_u256(value: U256) -> [u8; 32] {
    value.to_be_bytes()
}

fn word_usize(value: usize) -> [u8; 32] {
    U256::from_u128(value as u128).to_be_bytes()
}

fn word_address(address: [u8; 20]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(&address);
    word
}

fn encode_bytes_tail(data: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&word_usize(data.len()));
    out.extend_from_slice(data);
    let padding = (32 - (data.len() % 32)) % 32;
    out.resize(out.len() + padding, 0);
}

/// Hash action data exactly as the vault checks it: `keccak256(data)`.
pub fn calldata_hash(data: &[u8]) -> [u8; 32] {
    keccak256(data)
}

impl Intent {
    fn tuple_words(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&word_u256(self.chain_id));
        out.extend_from_slice(&word_address(self.vault));
        out.extend_from_slice(&word_usize(self.action as usize));
        out.extend_from_slice(&word_address(self.target));
        out.extend_from_slice(&self.calldata_hash);
        out.extend_from_slice(&word_address(self.token));
        out.extend_from_slice(&word_u256(self.amount));
        out.extend_from_slice(&word_u256(self.value));
        out.extend_from_slice(&word_u256(self.nonce));
        out.extend_from_slice(&word_u256(self.expiry));
        out.extend_from_slice(&self.algorithm_id);
        out.extend_from_slice(&word_usize(self.verifier_version as usize));
        out.extend_from_slice(&self.key_id);
    }

    /// ABI-encode the exact preimage hashed by `QBCVault.intentHash`:
    /// `abi.encode("QBC_INTENT_V1", chainId, vault, action, target,
    /// calldataHash, token, amount, value, nonce, expiry, algorithmId,
    /// verifierVersion, keyId)`.
    pub fn encode_abi(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(14 * 32 + 64);
        out.extend_from_slice(&word_usize(14 * 32));
        self.tuple_words(&mut out);
        encode_bytes_tail(INTENT_DOMAIN, &mut out);
        out
    }

    /// Return `QBCVault.intentHash(intent)`.
    pub fn digest(&self) -> [u8; 32] {
        keccak256(&self.encode_abi())
    }

    /// Check client-side invariants the vault enforces on dispatch.
    /// This cannot check nonce, expiry against chain time, root-key state,
    /// or verifier state.
    pub fn validate(&self, data: Option<&[u8]>) -> Result<(), ValidationError> {
        if self.vault == [0u8; 20] {
            return Err(ValidationError("vault must not be the zero address"));
        }
        if self.algorithm_id == [0u8; 32] {
            return Err(ValidationError("algorithm_id must not be zero"));
        }
        if self.key_id == [0u8; 32] {
            return Err(ValidationError("key_id must not be zero"));
        }
        if let Some(data) = data {
            if calldata_hash(data) != self.calldata_hash {
                return Err(ValidationError("calldata_hash does not match data"));
            }
        }
        let empty_data = data.map(|d| d.is_empty()).unwrap_or(true);
        match self.action {
            Action::WithdrawNative => {
                if self.token != [0u8; 20] {
                    return Err(ValidationError(
                        "WithdrawNative requires token = zero address",
                    ));
                }
                if self.amount != self.value {
                    return Err(ValidationError("WithdrawNative requires amount == value"));
                }
                if self.target == [0u8; 20] {
                    return Err(ValidationError("WithdrawNative requires a non-zero target"));
                }
                if !empty_data {
                    return Err(ValidationError("WithdrawNative requires empty data"));
                }
            }
            Action::WithdrawToken => {
                if self.token == [0u8; 20] {
                    return Err(ValidationError("WithdrawToken requires a token address"));
                }
                if !self.value.is_zero() {
                    return Err(ValidationError("WithdrawToken requires value == 0"));
                }
                if self.target == [0u8; 20] {
                    return Err(ValidationError("WithdrawToken requires a non-zero target"));
                }
                if !empty_data {
                    return Err(ValidationError("WithdrawToken requires empty data"));
                }
            }
            Action::Execute => {
                if self.target == [0u8; 20] {
                    return Err(ValidationError("Execute requires a non-zero target"));
                }
                if self.token != [0u8; 20] || !self.amount.is_zero() {
                    return Err(ValidationError(
                        "Execute requires token = zero address and amount == 0",
                    ));
                }
            }
            Action::CancelRecovery => {
                if !empty_data {
                    return Err(ValidationError("CancelRecovery requires empty data"));
                }
                self.require_no_transfer()?;
            }
            Action::SchedulePolicy => {
                self.require_no_transfer()?;
                if data.map(|d| d.is_empty()).unwrap_or(false) {
                    return Err(ValidationError("SchedulePolicy requires non-empty data"));
                }
            }
            _ => self.require_no_transfer()?,
        }
        Ok(())
    }

    fn require_no_transfer(&self) -> Result<(), ValidationError> {
        if self.target != [0u8; 20]
            || self.token != [0u8; 20]
            || !self.amount.is_zero()
            || !self.value.is_zero()
        {
            return Err(ValidationError(
                "this action requires target/token = zero address and amount/value == 0",
            ));
        }
        Ok(())
    }
}

/// TEST ONLY mock signature matching `MockVerifier`.
///
/// This is NOT post-quantum cryptography: anyone who knows the public key
/// can compute it. Never use it to secure real funds.
pub fn mock_sign(public_key: &[u8], digest: &[u8; 32]) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(35 + public_key.len() + 32);
    preimage.extend_from_slice(b"MOCK_QBC_SIGNATURE_ONLY_FOR_TESTS");
    preimage.extend_from_slice(public_key);
    preimage.extend_from_slice(digest);
    keccak256(&preimage)
}

/// Build `executeIntent(intent, data, signature)` calldata.
/// The caller still needs a chain client to submit it.
pub fn build_execute_intent_calldata(
    intent: &Intent,
    data: &[u8],
    signature: &[u8],
) -> Result<Vec<u8>, ValidationError> {
    intent.validate(Some(data))?;
    let selector = keccak256(EXECUTE_INTENT_SIGNATURE);
    let head_size = (13 + 2) * 32;
    let mut data_tail = Vec::new();
    encode_bytes_tail(data, &mut data_tail);
    let mut signature_tail = Vec::new();
    encode_bytes_tail(signature, &mut signature_tail);

    let mut out = Vec::with_capacity(4 + head_size + data_tail.len() + signature_tail.len());
    out.extend_from_slice(&selector[..4]);
    intent.tuple_words(&mut out);
    out.extend_from_slice(&word_usize(head_size));
    out.extend_from_slice(&word_usize(head_size + data_tail.len()));
    out.extend_from_slice(&data_tail);
    out.extend_from_slice(&signature_tail);
    Ok(out)
}

/// ABI-encode RotateRootKey action data:
/// `(bytes32 oldKeyId, bytes32 newKeyId, bytes publicKey,
/// bytes32 algorithmId, uint32 verifierVersion)`.
/// Rotate well before the current tree is exhausted.
pub fn encode_rotate_root_key_data(
    old_key_id: &[u8; 32],
    new_key_id: &[u8; 32],
    new_public_key: &[u8],
    algorithm_id: &[u8; 32],
    verifier_version: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 * 32 + 32 + new_public_key.len() + 32);
    out.extend_from_slice(old_key_id);
    out.extend_from_slice(new_key_id);
    out.extend_from_slice(&word_usize(5 * 32));
    out.extend_from_slice(algorithm_id);
    out.extend_from_slice(&word_usize(verifier_version as usize));
    encode_bytes_tail(new_public_key, &mut out);
    out
}
