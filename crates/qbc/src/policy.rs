//! Off-chain mirror of the vault's AI-agent session policy.
//!
//! The Solidity vault remains the enforcement point. This module lets the
//! Rust core (CLI, agent runtime, research tooling) evaluate the exact
//! same rules before submitting, so an agent can explain *why* an action
//! would be rejected instead of burning gas on a revert. The checks and
//! period-reset semantics mirror `QBCVault.agentExecute` and the
//! `CreateAgentSession` validation in `QBCVault` dispatch.
//!
//! A session can never change root keys, verifiers, guardians, delays, or
//! policies; those actions require post-quantum root authorization.

use crate::{calldata_hash, U256};

/// ERC-20 `transfer(address,uint256)` selector, required for token
/// sessions exactly as in the vault.
pub const ERC20_TRANSFER_SELECTOR: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];

/// Mirror of `QBCVault.AgentSession`. `token == [0; 20]` means native BNB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSessionPolicy {
    pub agent: [u8; 20],
    pub token: [u8; 20],
    pub target: [u8; 20],
    pub selector: [u8; 4],
    pub calldata_hash: [u8; 32],
    pub max_per_action: U256,
    pub max_per_period: U256,
    pub period_duration: u64,
    pub period_start: u64,
    pub spent_in_period: U256,
    pub expiry: u64,
    pub revoked: bool,
    pub exists: bool,
}

/// One attempted agent action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentActionRequest {
    pub agent: [u8; 20],
    pub token: [u8; 20],
    pub target: [u8; 20],
    pub amount: U256,
    pub data: Vec<u8>,
}

/// Why an action was denied. Variants map to the vault's revert reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    /// `AgentUnauthorized`: session missing/revoked/expired, wrong agent,
    /// token, target, selector, calldata, or token-transfer shape.
    Unauthorized,
    /// `AgentLimitExceeded`: per-action or per-period limit.
    LimitExceeded,
}

/// Policy evaluation result. On `Allow`, the caller should persist the
/// updated period accounting if it mirrors session state locally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow {
        spent_in_period_after: U256,
        period_start_after: u64,
        period_reset: bool,
    },
    Deny(DenyReason),
}

impl AgentSessionPolicy {
    /// Validate creation parameters the way vault dispatch does for
    /// `CreateAgentSession` (before it stamps `period_start`/`exists`).
    pub fn validate_creation(&self, now: u64) -> Result<(), &'static str> {
        if self.agent == [0u8; 20] {
            return Err("agent must not be the zero address");
        }
        if self.target == [0u8; 20] {
            return Err("target must not be the zero address");
        }
        if self.max_per_action.is_zero() || self.max_per_period.is_zero() {
            return Err("spending limits must be non-zero");
        }
        if self.max_per_action > self.max_per_period {
            return Err("max_per_action must not exceed max_per_period");
        }
        if self.period_duration == 0 {
            return Err("period_duration must be non-zero");
        }
        if self.expiry <= now {
            return Err("expiry must be in the future");
        }
        if self.revoked || self.exists {
            return Err("new session must not be revoked or already exist");
        }
        if !self.spent_in_period.is_zero() {
            return Err("new session must start with zero period spending");
        }
        Ok(())
    }

    /// Evaluate one action at time `now` (seconds), mirroring
    /// `QBCVault.agentExecute` check order and period reset.
    pub fn evaluate(&self, request: &AgentActionRequest, now: u64) -> PolicyDecision {
        if !self.exists
            || self.revoked
            || request.agent != self.agent
            || now > self.expiry
            || request.token != self.token
            || request.target != self.target
            || request.amount.is_zero()
        {
            return PolicyDecision::Deny(DenyReason::Unauthorized);
        }
        let selector: [u8; 4] = if request.data.len() >= 4 {
            request.data[..4].try_into().expect("four bytes")
        } else {
            [0u8; 4]
        };
        if selector != self.selector || calldata_hash(&request.data) != self.calldata_hash {
            return PolicyDecision::Deny(DenyReason::Unauthorized);
        }
        // Token sessions may only perform the exact ERC-20 transfer shape
        // the vault accepts, with the decoded amount bound to `amount`.
        if self.token != [0u8; 20] {
            if request.target != self.token
                || selector != ERC20_TRANSFER_SELECTOR
                || request.data.len() != 68
            {
                return PolicyDecision::Deny(DenyReason::Unauthorized);
            }
            let decoded_amount = U256(request.data[36..68].try_into().expect("amount word"));
            if decoded_amount != request.amount {
                return PolicyDecision::Deny(DenyReason::Unauthorized);
            }
        }
        if request.amount > self.max_per_action {
            return PolicyDecision::Deny(DenyReason::LimitExceeded);
        }
        let period_reset = now >= self.period_start.saturating_add(self.period_duration);
        let (period_start_after, spent_before) = if period_reset {
            (now, U256::ZERO)
        } else {
            (self.period_start, self.spent_in_period)
        };
        let spent_after = match spent_before.checked_add(request.amount) {
            Some(total) => total,
            None => return PolicyDecision::Deny(DenyReason::LimitExceeded),
        };
        if spent_after > self.max_per_period {
            return PolicyDecision::Deny(DenyReason::LimitExceeded);
        }
        PolicyDecision::Allow {
            spent_in_period_after: spent_after,
            period_start_after,
            period_reset,
        }
    }

    /// Remaining allowance in the current period at time `now`,
    /// accounting for a pending period reset.
    pub fn remaining_in_period(&self, now: u64) -> U256 {
        if !self.exists || self.revoked || now > self.expiry {
            return U256::ZERO;
        }
        if now >= self.period_start.saturating_add(self.period_duration) {
            return self.max_per_period;
        }
        self.max_per_period
            .checked_sub(self.spent_in_period)
            .unwrap_or(U256::ZERO)
    }
}

fn word_address(address: [u8; 20]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(&address);
    word
}

fn word_u64(value: u64) -> [u8; 32] {
    U256::from_u128(value as u128).to_be_bytes()
}

fn word_bool(value: bool) -> [u8; 32] {
    word_u64(value as u64)
}

/// ABI-encode `CreateAgentSession` action data:
/// `(bytes32 sessionId, AgentSession session)`. All session fields are
/// static types, so the encoding is fourteen consecutive words in struct
/// declaration order.
pub fn encode_create_agent_session_data(
    session_id: &[u8; 32],
    policy: &AgentSessionPolicy,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 * 32);
    out.extend_from_slice(session_id);
    out.extend_from_slice(&word_address(policy.agent));
    out.extend_from_slice(&word_address(policy.token));
    out.extend_from_slice(&word_address(policy.target));
    let mut selector_word = [0u8; 32];
    selector_word[..4].copy_from_slice(&policy.selector);
    out.extend_from_slice(&selector_word);
    out.extend_from_slice(&policy.calldata_hash);
    out.extend_from_slice(&policy.max_per_action.to_be_bytes());
    out.extend_from_slice(&policy.max_per_period.to_be_bytes());
    out.extend_from_slice(&word_u64(policy.period_duration));
    out.extend_from_slice(&word_u64(policy.period_start));
    out.extend_from_slice(&policy.spent_in_period.to_be_bytes());
    out.extend_from_slice(&word_u64(policy.expiry));
    out.extend_from_slice(&word_bool(policy.revoked));
    out.extend_from_slice(&word_bool(policy.exists));
    out
}

/// ABI-encode `RevokeAgentSession` action data: `(bytes32 sessionId)`.
pub fn encode_revoke_agent_session_data(session_id: &[u8; 32]) -> Vec<u8> {
    session_id.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn native_policy() -> AgentSessionPolicy {
        AgentSessionPolicy {
            agent: [0xaa; 20],
            token: [0u8; 20],
            target: [0xbb; 20],
            selector: [0x12, 0x34, 0x56, 0x78],
            calldata_hash: calldata_hash(&[0x12, 0x34, 0x56, 0x78]),
            max_per_action: U256::from_u128(10),
            max_per_period: U256::from_u128(25),
            period_duration: 100,
            period_start: 1_000,
            spent_in_period: U256::from_u128(20),
            expiry: 2_000,
            revoked: false,
            exists: true,
        }
    }

    fn request(amount: u128) -> AgentActionRequest {
        AgentActionRequest {
            agent: [0xaa; 20],
            token: [0u8; 20],
            target: [0xbb; 20],
            amount: U256::from_u128(amount),
            data: vec![0x12, 0x34, 0x56, 0x78],
        }
    }

    #[test]
    fn allow_deny_and_period_reset_mirror_vault() {
        let policy = native_policy();
        // 20 already spent + 5 = 25, exactly the period limit.
        assert_eq!(
            policy.evaluate(&request(5), 1_050),
            PolicyDecision::Allow {
                spent_in_period_after: U256::from_u128(25),
                period_start_after: 1_000,
                period_reset: false,
            }
        );
        // One more unit exceeds the period limit.
        assert_eq!(
            policy.evaluate(&request(6), 1_050),
            PolicyDecision::Deny(DenyReason::LimitExceeded)
        );
        // Per-action limit applies even after a period reset.
        assert_eq!(
            policy.evaluate(&request(11), 1_100),
            PolicyDecision::Deny(DenyReason::LimitExceeded)
        );
        // At period boundary the vault resets spending.
        assert_eq!(
            policy.evaluate(&request(10), 1_100),
            PolicyDecision::Allow {
                spent_in_period_after: U256::from_u128(10),
                period_start_after: 1_100,
                period_reset: true,
            }
        );
        assert_eq!(policy.remaining_in_period(1_050), U256::from_u128(5));
        assert_eq!(policy.remaining_in_period(1_100), U256::from_u128(25));
    }

    #[test]
    fn unauthorized_shapes_are_denied() {
        let mut policy = native_policy();
        let mut wrong_agent = request(1);
        wrong_agent.agent = [0xcc; 20];
        assert_eq!(
            policy.evaluate(&wrong_agent, 1_050),
            PolicyDecision::Deny(DenyReason::Unauthorized)
        );
        assert_eq!(
            policy.evaluate(&request(0), 1_050),
            PolicyDecision::Deny(DenyReason::Unauthorized)
        );
        // Expiry is exclusive in the vault: now == expiry still allowed
        // (and the period has reset by then, so this is an Allow).
        assert!(matches!(
            policy.evaluate(&request(1), 2_000),
            PolicyDecision::Allow { .. }
        ));
        assert_eq!(
            policy.evaluate(&request(1), 2_001),
            PolicyDecision::Deny(DenyReason::Unauthorized)
        );
        policy.revoked = true;
        assert_eq!(
            policy.evaluate(&request(1), 1_050),
            PolicyDecision::Deny(DenyReason::Unauthorized)
        );
    }

    #[test]
    fn creation_validation_and_encoding_shape() {
        let mut policy = native_policy();
        policy.exists = false;
        policy.spent_in_period = U256::ZERO;
        policy.period_start = 0;
        assert!(policy.validate_creation(1_500).is_ok());
        policy.max_per_action = U256::from_u128(26);
        assert!(policy.validate_creation(1_500).is_err());
        policy.max_per_action = U256::from_u128(10);
        let encoded = encode_create_agent_session_data(&[0x42; 32], &policy);
        assert_eq!(encoded.len(), 14 * 32);
        assert_eq!(&encoded[..32], &[0x42; 32]);
        assert_eq!(encode_revoke_agent_session_data(&[0x42; 32]).len(), 32);
    }
}
