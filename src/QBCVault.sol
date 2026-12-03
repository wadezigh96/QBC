// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IQBCVerifier, IQBCStatefulVerifier} from "./IQBCVerifier.sol";

interface IERC20Minimal {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

/// @title QBCVault prototype
/// @notice Persistent vault whose sensitive actions require authorization through a
///         registered post-quantum verifier seam.
/// @dev EXPERIMENTAL PROTOTYPE. The prototype verifier is QBC-HBS v0, an
///      original experimental hash-based construction that is not
///      standardized or audited. This vault must not hold real funds until
///      the complete system receives independent cryptanalysis and audit.
///      It does not make BNB L1 quantum-proof; it only protects assets and
///      permissions inside this vault.
contract QBCVault {
    enum VerifierState {
        None,
        Active,
        Deprecated,
        Disabled
    }

    enum Action {
        WithdrawNative,
        WithdrawToken,
        Execute,
        RegisterRootKey,
        RotateRootKey,
        RevokeRootKey,
        SchedulePolicy,
        CreateAgentSession,
        RevokeAgentSession,
        CancelRecovery,
        CancelPolicy
    }

    enum PolicyType {
        AddVerifier,
        SetVerifierState,
        SetGuardians,
        SetDelays
    }

    struct Intent {
        uint256 chainId;
        address vault;
        Action action;
        address target;
        bytes32 calldataHash;
        address token;
        uint256 amount;
        uint256 value;
        uint256 nonce;
        uint256 expiry;
        bytes32 algorithmId;
        uint32 verifierVersion;
        bytes32 keyId;
    }

    struct VerifierRecord {
        address verifier;
        VerifierState state;
        bytes32 codeHash;
    }

    struct RootKey {
        bytes publicKey;
        bytes32 algorithmId;
        uint32 verifierVersion;
        bool active;
        bool revoked;
        uint256 nonce;
        uint256 nextLeafIndex;
        uint256 leafCount;
    }

    struct AgentSession {
        address agent;
        address token; // address(0) means native BNB
        address target;
        bytes4 selector;
        bytes32 calldataHash;
        uint256 maxPerAction;
        uint256 maxPerPeriod;
        uint256 periodDuration;
        uint256 periodStart;
        uint256 spentInPeriod;
        uint256 expiry;
        bool revoked;
        bool exists;
    }

    struct ScheduledPolicy {
        bytes32 payloadHash;
        uint256 eta;
        uint256 expiresAt;
        bool executed;
        bool cancelled;
        bool exists;
    }

    struct Recovery {
        bytes32 newKeyId;
        bytes newPublicKey;
        bytes32 algorithmId;
        uint32 verifierVersion;
        uint256 approvals;
        uint256 eta;
        uint256 expiresAt;
        bool active;
        bool executed;
    }

    uint256 public timelockDelay;
    uint256 public recoveryDelay;
    uint256 public guardianThreshold;
    uint256 public activeRootKeyCount;
    uint256 public policyNonce;
    uint256 public activeVerifierCount;

    mapping(bytes32 => mapping(uint32 => VerifierRecord)) public verifiers;
    mapping(bytes32 => RootKey) private _rootKeys;
    mapping(bytes32 => bytes32) private _rootKeyIdByPublicKeyHash;
    bytes32[] private _rootKeyIds;
    mapping(bytes32 => AgentSession) public agentSessions;
    mapping(uint256 => ScheduledPolicy) public scheduledPolicies;
    mapping(address => bool) public isGuardian;
    address[] private _guardians;
    Recovery public recovery;
    mapping(address => uint256) private _recoveryApprovalEpoch;
    uint256 private _recoveryEpoch;
    uint256 private _reentrancyLock;

    event NativeDeposited(address indexed from, uint256 amount);
    event TokenDeposited(address indexed token, address indexed from, uint256 amount);
    event IntentExecuted(bytes32 indexed keyId, Action indexed action, uint256 nonce, bytes32 intentHash);
    event NativeWithdrawn(address indexed to, uint256 amount);
    event TokenWithdrawn(address indexed token, address indexed to, uint256 amount);
    event Executed(address indexed target, uint256 value, bytes32 calldataHash);
    event VerifierAdded(bytes32 indexed algorithmId, uint32 indexed version, address verifier);
    event VerifierStateChanged(bytes32 indexed algorithmId, uint32 indexed version, VerifierState state);
    event RootKeyRegistered(bytes32 indexed keyId, bytes32 indexed algorithmId, uint32 verifierVersion);
    event RootKeyRotated(bytes32 indexed oldKeyId, bytes32 indexed newKeyId);
    event RootKeyRevoked(bytes32 indexed keyId);
    event PolicyScheduled(uint256 indexed policyId, bytes32 payloadHash, uint256 eta);
    event PolicyExecuted(uint256 indexed policyId, PolicyType policyType);
    event PolicyCancelled(uint256 indexed policyId);
    event AgentSessionCreated(bytes32 indexed sessionId, address indexed agent, address token, address target);
    event AgentSessionRevoked(bytes32 indexed sessionId);
    event AgentExecuted(bytes32 indexed sessionId, address indexed target, address token, uint256 amount);
    event GuardiansChanged(uint256 guardianCount, uint256 threshold);
    event DelaysChanged(uint256 timelockDelay, uint256 recoveryDelay);
    event RecoveryProposed(bytes32 indexed newKeyId, uint256 eta);
    event RecoveryApproved(address indexed guardian, uint256 approvals, uint256 threshold);
    event RecoveryCancelled(bytes32 indexed newKeyId);
    event RecoveryExecuted(bytes32 indexed newKeyId);

    error Reentrant();
    error InvalidConfig();
    error WrongChain();
    error WrongVault();
    error IntentExpired();
    error BadNonce();
    error CalldataHashMismatch();
    error UnknownRootKey();
    error RootKeyInactive();
    error RootKeyMismatch();
    error VerifierNotActive();
    error BadSignature();
    error InvalidActionData();
    error TransferFailed();
    error PolicyNotReady();
    error PolicyUnavailable();
    error AgentUnauthorized();
    error AgentLimitExceeded();
    error RecoveryUnavailable();
    error GuardianUnauthorized();
    error AlreadyApproved();
    error LeafIndexMismatch();
    error LeafExhausted();

    modifier nonReentrant() {
        if (_reentrancyLock != 0) revert Reentrant();
        _reentrancyLock = 1;
        _;
        _reentrancyLock = 0;
    }

    /// @dev Bootstrap trust point: deployment registers the first verifier and root key.
    ///      Every later root/policy change requires the post-quantum authorization path
    ///      or a timelocked policy previously authorized through that path.
    constructor(
        address initialVerifier,
        bytes32 initialAlgorithmId,
        uint32 initialVerifierVersion,
        bytes32 initialKeyId,
        bytes memory initialPublicKey,
        address[] memory guardians_,
        uint256 guardianThreshold_,
        uint256 timelockDelay_,
        uint256 recoveryDelay_
    ) {
        if (
            initialVerifier == address(0) || initialAlgorithmId == bytes32(0) || initialKeyId == bytes32(0)
                || initialPublicKey.length == 0 || timelockDelay_ < 1 days || recoveryDelay_ < 1 days
        ) revert InvalidConfig();
        _checkVerifierIdentity(initialVerifier, initialAlgorithmId, initialVerifierVersion);
        verifiers[initialAlgorithmId][initialVerifierVersion] = VerifierRecord({
            verifier: initialVerifier,
            state: VerifierState.Active,
            codeHash: initialVerifier.codehash
        });
        activeVerifierCount = 1;
        emit VerifierAdded(initialAlgorithmId, initialVerifierVersion, initialVerifier);
        _registerRootKey(initialKeyId, initialPublicKey, initialAlgorithmId, initialVerifierVersion);
        _setGuardians(guardians_, guardianThreshold_);
        timelockDelay = timelockDelay_;
        recoveryDelay = recoveryDelay_;
    }

    receive() external payable {
        emit NativeDeposited(msg.sender, msg.value);
    }

    function depositToken(address token, uint256 amount) external nonReentrant {
        if (token == address(0) || amount == 0) revert InvalidConfig();
        uint256 beforeBalance = IERC20Minimal(token).balanceOf(address(this));
        _safeTokenCall(token, abi.encodeCall(IERC20Minimal.transferFrom, (msg.sender, address(this), amount)));
        uint256 received = IERC20Minimal(token).balanceOf(address(this)) - beforeBalance;
        if (received == 0) revert TransferFailed();
        emit TokenDeposited(token, msg.sender, received);
    }

    function rootKey(bytes32 keyId)
        external
        view
        returns (
            bytes memory publicKey,
            bytes32 algorithmId,
            uint32 verifierVersion,
            bool active,
            bool revoked,
            uint256 nonce,
            uint256 nextLeafIndex,
            uint256 leafCount
        )
    {
        RootKey storage key = _rootKeys[keyId];
        return (
            key.publicKey,
            key.algorithmId,
            key.verifierVersion,
            key.active,
            key.revoked,
            key.nonce,
            key.nextLeafIndex,
            key.leafCount
        );
    }

    /// @notice Remaining one-time leaves for a stateful root key.
    /// @dev Rotate to a fresh root key well before this reaches zero; an
    ///      exhausted key can no longer authorize its own rotation.
    function remainingLeaves(bytes32 keyId) external view returns (uint256) {
        RootKey storage key = _rootKeys[keyId];
        if (key.leafCount == 0 || key.nextLeafIndex >= key.leafCount) return 0;
        return key.leafCount - key.nextLeafIndex;
    }

    function guardians() external view returns (address[] memory) {
        return _guardians;
    }

    function intentHash(Intent calldata intent) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                "QBC_INTENT_V1",
                intent.chainId,
                intent.vault,
                intent.action,
                intent.target,
                intent.calldataHash,
                intent.token,
                intent.amount,
                intent.value,
                intent.nonce,
                intent.expiry,
                intent.algorithmId,
                intent.verifierVersion,
                intent.keyId
            )
        );
    }

    /// @notice Execute a sensitive action. There is deliberately no owner/admin/classical
    ///         withdrawal function. The caller may relay, but cannot authorize.
    function executeIntent(Intent calldata intent, bytes calldata data, bytes calldata signature)
        external
        nonReentrant
    {
        bytes32 digest = _authorize(intent, data, signature);
        _dispatch(intent, data);
        emit IntentExecuted(intent.keyId, intent.action, intent.nonce, digest);
    }

    function executePolicy(uint256 policyId, bytes calldata payload) external nonReentrant {
        ScheduledPolicy storage policy = scheduledPolicies[policyId];
        if (!policy.exists || policy.executed || policy.cancelled) revert PolicyUnavailable();
        if (block.timestamp < policy.eta) revert PolicyNotReady();
        if (block.timestamp > policy.expiresAt) revert PolicyUnavailable();
        if (keccak256(payload) != policy.payloadHash) revert CalldataHashMismatch();
        policy.executed = true;
        PolicyType policyType = abi.decode(payload, (PolicyType));
        if (policyType == PolicyType.AddVerifier) {
            (, address verifier, bytes32 algorithmId, uint32 version) =
                abi.decode(payload, (PolicyType, address, bytes32, uint32));
            if (verifier == address(0) || algorithmId == bytes32(0)) revert InvalidConfig();
            if (verifiers[algorithmId][version].state != VerifierState.None) revert InvalidConfig();
            _checkVerifierIdentity(verifier, algorithmId, version);
            verifiers[algorithmId][version] =
                VerifierRecord({verifier: verifier, state: VerifierState.Active, codeHash: verifier.codehash});
            activeVerifierCount++;
            emit VerifierAdded(algorithmId, version, verifier);
        } else if (policyType == PolicyType.SetVerifierState) {
            (, bytes32 algorithmId, uint32 version, VerifierState state) =
                abi.decode(payload, (PolicyType, bytes32, uint32, VerifierState));
            VerifierRecord storage record = verifiers[algorithmId][version];
            if (record.state == VerifierState.None || state == VerifierState.None) revert InvalidConfig();
            if (record.state == VerifierState.Active && state != VerifierState.Active) {
                if (activeVerifierCount <= 1) revert InvalidConfig();
                activeVerifierCount--;
            } else if (record.state != VerifierState.Active && state == VerifierState.Active) {
                activeVerifierCount++;
            }
            record.state = state;
            emit VerifierStateChanged(algorithmId, version, state);
        } else if (policyType == PolicyType.SetGuardians) {
            (, address[] memory newGuardians, uint256 threshold) =
                abi.decode(payload, (PolicyType, address[], uint256));
            _setGuardians(newGuardians, threshold);
        } else if (policyType == PolicyType.SetDelays) {
            (, uint256 newTimelockDelay, uint256 newRecoveryDelay) =
                abi.decode(payload, (PolicyType, uint256, uint256));
            if (newTimelockDelay < 1 days || newRecoveryDelay < 1 days) revert InvalidConfig();
            timelockDelay = newTimelockDelay;
            recoveryDelay = newRecoveryDelay;
            emit DelaysChanged(newTimelockDelay, newRecoveryDelay);
        } else {
            revert InvalidActionData();
        }
        emit PolicyExecuted(policyId, policyType);
    }

    /// @notice Limited classical session-key path for routine agent actions.
    /// @dev A session cannot change root keys, verifiers, guardians, delays, or policies.
    function agentExecute(bytes32 sessionId, address token, address target, uint256 amount, bytes calldata data)
        external
        nonReentrant
    {
        AgentSession storage session = agentSessions[sessionId];
        if (
            !session.exists || session.revoked || msg.sender != session.agent || block.timestamp > session.expiry
                || token != session.token || target != session.target || amount == 0
        ) revert AgentUnauthorized();
        bytes4 selector = data.length >= 4 ? bytes4(data[:4]) : bytes4(0);
        if (selector != session.selector || keccak256(data) != session.calldataHash) revert AgentUnauthorized();
        if (amount > session.maxPerAction) revert AgentLimitExceeded();
        if (block.timestamp >= session.periodStart + session.periodDuration) {
            session.periodStart = block.timestamp;
            session.spentInPeriod = 0;
        }
        if (session.spentInPeriod + amount > session.maxPerPeriod) revert AgentLimitExceeded();
        session.spentInPeriod += amount;

        if (token == address(0)) {
            (bool ok,) = target.call{value: amount}(data);
            if (!ok) revert TransferFailed();
        } else {
            if (target != token || selector != IERC20Minimal.transfer.selector || data.length != 68) {
                revert AgentUnauthorized();
            }
            (, uint256 decodedAmount) = abi.decode(data[4:], (address, uint256));
            if (decodedAmount != amount) revert AgentUnauthorized();
            (bool ok, bytes memory result) = target.call(data);
            if (!ok || (result.length != 0 && !abi.decode(result, (bool)))) revert TransferFailed();
        }
        emit AgentExecuted(sessionId, target, token, amount);
    }

    function proposeRecovery(
        bytes32 newKeyId,
        bytes calldata newPublicKey,
        bytes32 algorithmId,
        uint32 verifierVersion
    ) external {
        if (!isGuardian[msg.sender]) revert GuardianUnauthorized();
        if (recovery.active && block.timestamp <= recovery.expiresAt) revert RecoveryUnavailable();
        if (newKeyId == bytes32(0) || newPublicKey.length == 0 || _rootKeys[newKeyId].publicKey.length != 0) {
            revert InvalidConfig();
        }
        if (verifiers[algorithmId][verifierVersion].state != VerifierState.Active) revert VerifierNotActive();
        _recoveryEpoch++;
        recovery = Recovery({
            newKeyId: newKeyId,
            newPublicKey: newPublicKey,
            algorithmId: algorithmId,
            verifierVersion: verifierVersion,
            approvals: 0,
            eta: block.timestamp + recoveryDelay,
            expiresAt: block.timestamp + (2 * recoveryDelay),
            active: true,
            executed: false
        });
        emit RecoveryProposed(newKeyId, recovery.eta);
        _approveRecovery(msg.sender);
    }

    function approveRecovery() external {
        if (!isGuardian[msg.sender]) revert GuardianUnauthorized();
        if (!recovery.active || recovery.executed) revert RecoveryUnavailable();
        _approveRecovery(msg.sender);
    }

    function cancelExpiredRecovery() external {
        if (!isGuardian[msg.sender]) revert GuardianUnauthorized();
        if (!recovery.active || block.timestamp <= recovery.expiresAt) revert RecoveryUnavailable();
        recovery.active = false;
        emit RecoveryCancelled(recovery.newKeyId);
    }

    function executeRecovery() external nonReentrant {
        if (!recovery.active || recovery.executed) revert RecoveryUnavailable();
        if (
            block.timestamp < recovery.eta || block.timestamp > recovery.expiresAt
                || recovery.approvals < guardianThreshold
        ) {
            revert RecoveryUnavailable();
        }
        VerifierRecord storage recoveryVerifier = verifiers[recovery.algorithmId][recovery.verifierVersion];
        if (
            recoveryVerifier.state != VerifierState.Active
                || recoveryVerifier.verifier.codehash != recoveryVerifier.codeHash
        ) revert VerifierNotActive();
        recovery.executed = true;
        recovery.active = false;
        for (uint256 i = 0; i < _rootKeyIds.length; i++) {
            RootKey storage oldKey = _rootKeys[_rootKeyIds[i]];
            if (oldKey.active) {
                oldKey.active = false;
                oldKey.revoked = true;
                emit RootKeyRevoked(_rootKeyIds[i]);
            }
        }
        activeRootKeyCount = 0;
        _registerRootKey(recovery.newKeyId, recovery.newPublicKey, recovery.algorithmId, recovery.verifierVersion);
        emit RecoveryExecuted(recovery.newKeyId);
    }

    function _authorize(Intent calldata intent, bytes calldata data, bytes calldata signature)
        internal
        returns (bytes32 digest)
    {
        if (intent.chainId != block.chainid) revert WrongChain();
        if (intent.vault != address(this)) revert WrongVault();
        if (block.timestamp > intent.expiry) revert IntentExpired();
        if (keccak256(data) != intent.calldataHash) revert CalldataHashMismatch();
        RootKey storage key = _rootKeys[intent.keyId];
        if (key.publicKey.length == 0) revert UnknownRootKey();
        if (!key.active || key.revoked) revert RootKeyInactive();
        if (key.algorithmId != intent.algorithmId || key.verifierVersion != intent.verifierVersion) {
            revert RootKeyMismatch();
        }
        if (intent.nonce != key.nonce) revert BadNonce();
        VerifierRecord storage record = verifiers[intent.algorithmId][intent.verifierVersion];
        if (record.state != VerifierState.Active || record.verifier.codehash != record.codeHash) {
            revert VerifierNotActive();
        }
        if (key.leafCount > 0) {
            if (key.nextLeafIndex >= key.leafCount) revert LeafExhausted();
            uint256 leafIndex;
            try IQBCStatefulVerifier(record.verifier).signatureLeafIndex(signature) returns (uint256 parsed) {
                leafIndex = parsed;
            } catch {
                revert BadSignature();
            }
            if (leafIndex != key.nextLeafIndex) revert LeafIndexMismatch();
        }
        digest = intentHash(intent);
        if (!IQBCVerifier(record.verifier).verify(key.publicKey, digest, signature)) revert BadSignature();
        key.nonce++;
        if (key.leafCount > 0) key.nextLeafIndex++;
    }

    function _dispatch(Intent calldata intent, bytes calldata data) internal {
        if (intent.action == Action.WithdrawNative) {
            if (intent.token != address(0) || intent.amount != intent.value || intent.target == address(0) || data.length != 0) {
                revert InvalidActionData();
            }
            (bool ok,) = intent.target.call{value: intent.amount}("");
            if (!ok) revert TransferFailed();
            emit NativeWithdrawn(intent.target, intent.amount);
        } else if (intent.action == Action.WithdrawToken) {
            if (intent.token == address(0) || intent.value != 0 || intent.target == address(0) || data.length != 0) {
                revert InvalidActionData();
            }
            _safeTokenCall(intent.token, abi.encodeCall(IERC20Minimal.transfer, (intent.target, intent.amount)));
            emit TokenWithdrawn(intent.token, intent.target, intent.amount);
        } else if (intent.action == Action.Execute) {
            if (intent.target == address(0) || intent.token != address(0) || intent.amount != 0) {
                revert InvalidActionData();
            }
            (bool ok,) = intent.target.call{value: intent.value}(data);
            if (!ok) revert TransferFailed();
            emit Executed(intent.target, intent.value, intent.calldataHash);
        } else if (intent.action == Action.RegisterRootKey) {
            _requireNoTransfer(intent);
            (bytes32 newKeyId, bytes memory publicKey, bytes32 algorithmId, uint32 version) =
                abi.decode(data, (bytes32, bytes, bytes32, uint32));
            if (verifiers[algorithmId][version].state != VerifierState.Active) revert VerifierNotActive();
            _registerRootKey(newKeyId, publicKey, algorithmId, version);
        } else if (intent.action == Action.RotateRootKey) {
            _requireNoTransfer(intent);
            (bytes32 oldKeyId, bytes32 newKeyId, bytes memory publicKey, bytes32 algorithmId, uint32 version) =
                abi.decode(data, (bytes32, bytes32, bytes, bytes32, uint32));
            RootKey storage oldKey = _rootKeys[oldKeyId];
            if (!oldKey.active || oldKey.revoked) revert RootKeyInactive();
            if (verifiers[algorithmId][version].state != VerifierState.Active) revert VerifierNotActive();
            _registerRootKey(newKeyId, publicKey, algorithmId, version);
            oldKey.active = false;
            oldKey.revoked = true;
            activeRootKeyCount--;
            emit RootKeyRotated(oldKeyId, newKeyId);
            emit RootKeyRevoked(oldKeyId);
        } else if (intent.action == Action.RevokeRootKey) {
            _requireNoTransfer(intent);
            bytes32 targetKeyId = abi.decode(data, (bytes32));
            RootKey storage targetKey = _rootKeys[targetKeyId];
            if (!targetKey.active || targetKey.revoked) revert RootKeyInactive();
            if (activeRootKeyCount <= 1) revert InvalidConfig();
            targetKey.active = false;
            targetKey.revoked = true;
            activeRootKeyCount--;
            emit RootKeyRevoked(targetKeyId);
        } else if (intent.action == Action.SchedulePolicy) {
            _requireNoTransfer(intent);
            if (data.length == 0) revert InvalidActionData();
            uint256 policyId = ++policyNonce;
            uint256 eta = block.timestamp + timelockDelay;
            scheduledPolicies[policyId] = ScheduledPolicy({
                payloadHash: keccak256(data),
                eta: eta,
                expiresAt: eta + 30 days,
                executed: false,
                cancelled: false,
                exists: true
            });
            emit PolicyScheduled(policyId, keccak256(data), eta);
        } else if (intent.action == Action.CreateAgentSession) {
            _requireNoTransfer(intent);
            (bytes32 sessionId, AgentSession memory session) = abi.decode(data, (bytes32, AgentSession));
            if (
                sessionId == bytes32(0) || agentSessions[sessionId].exists || session.agent == address(0)
                    || session.target == address(0) || session.maxPerAction == 0 || session.maxPerPeriod == 0
                    || session.maxPerAction > session.maxPerPeriod || session.periodDuration == 0
                    || session.expiry <= block.timestamp || session.revoked || session.exists
                    || session.spentInPeriod != 0
            ) revert InvalidConfig();
            session.periodStart = block.timestamp;
            session.exists = true;
            agentSessions[sessionId] = session;
            emit AgentSessionCreated(sessionId, session.agent, session.token, session.target);
        } else if (intent.action == Action.RevokeAgentSession) {
            _requireNoTransfer(intent);
            bytes32 sessionId = abi.decode(data, (bytes32));
            AgentSession storage session = agentSessions[sessionId];
            if (!session.exists || session.revoked) revert AgentUnauthorized();
            session.revoked = true;
            emit AgentSessionRevoked(sessionId);
        } else if (intent.action == Action.CancelPolicy) {
            _requireNoTransfer(intent);
            uint256 policyId = abi.decode(data, (uint256));
            ScheduledPolicy storage policy = scheduledPolicies[policyId];
            if (!policy.exists || policy.executed || policy.cancelled) revert PolicyUnavailable();
            policy.cancelled = true;
            emit PolicyCancelled(policyId);
        } else if (intent.action == Action.CancelRecovery) {
            _requireNoTransfer(intent);
            if (data.length != 0 || !recovery.active || recovery.executed) revert RecoveryUnavailable();
            recovery.active = false;
            emit RecoveryCancelled(recovery.newKeyId);
        } else {
            revert InvalidActionData();
        }
    }

    function _safeTokenCall(address token, bytes memory data) internal {
        (bool ok, bytes memory result) = token.call(data);
        if (!ok || (result.length != 0 && !abi.decode(result, (bool)))) revert TransferFailed();
    }

    function _requireNoTransfer(Intent calldata intent) internal pure {
        if (intent.target != address(0) || intent.token != address(0) || intent.amount != 0 || intent.value != 0) {
            revert InvalidActionData();
        }
    }

    function _registerRootKey(bytes32 keyId, bytes memory publicKey, bytes32 algorithmId, uint32 version) internal {
        bytes32 publicKeyHash = keccak256(publicKey);
        if (
            keyId == bytes32(0) || publicKey.length == 0 || _rootKeys[keyId].publicKey.length != 0
                || _rootKeyIdByPublicKeyHash[publicKeyHash] != bytes32(0)
        ) revert InvalidConfig();
        uint256 leafCount = 0;
        address verifier = verifiers[algorithmId][version].verifier;
        if (verifier != address(0)) {
            bool stateful = false;
            try IQBCStatefulVerifier(verifier).isStateful() returns (bool declared) {
                stateful = declared;
            } catch {
                stateful = false;
            }
            if (stateful) {
                // Fail closed: a declared-stateful verifier must yield a
                // positive leaf count for a well-formed public key.
                try IQBCStatefulVerifier(verifier).leafCount(publicKey) returns (uint256 parsed) {
                    leafCount = parsed;
                } catch {
                    revert InvalidConfig();
                }
                if (leafCount == 0) revert InvalidConfig();
            }
        }
        _rootKeyIdByPublicKeyHash[publicKeyHash] = keyId;
        _rootKeys[keyId] = RootKey({
            publicKey: publicKey,
            algorithmId: algorithmId,
            verifierVersion: version,
            active: true,
            revoked: false,
            nonce: 0,
            nextLeafIndex: 0,
            leafCount: leafCount
        });
        _rootKeyIds.push(keyId);
        activeRootKeyCount++;
        emit RootKeyRegistered(keyId, algorithmId, version);
    }

    function _setGuardians(address[] memory newGuardians, uint256 threshold) internal {
        if (newGuardians.length == 0 || threshold == 0 || threshold > newGuardians.length) revert InvalidConfig();
        for (uint256 i = 0; i < _guardians.length; i++) isGuardian[_guardians[i]] = false;
        delete _guardians;
        for (uint256 i = 0; i < newGuardians.length; i++) {
            address guardian = newGuardians[i];
            if (guardian == address(0) || isGuardian[guardian]) revert InvalidConfig();
            isGuardian[guardian] = true;
            _guardians.push(guardian);
        }
        guardianThreshold = threshold;
        if (recovery.active) {
            recovery.active = false;
            emit RecoveryCancelled(recovery.newKeyId);
        }
        emit GuardiansChanged(newGuardians.length, threshold);
    }

    function _approveRecovery(address guardian) internal {
        if (_recoveryApprovalEpoch[guardian] == _recoveryEpoch) revert AlreadyApproved();
        _recoveryApprovalEpoch[guardian] = _recoveryEpoch;
        recovery.approvals++;
        emit RecoveryApproved(guardian, recovery.approvals, guardianThreshold);
    }

    function _checkVerifierIdentity(address verifier, bytes32 algorithmId, uint32 version) internal view {
        IQBCVerifier candidate = IQBCVerifier(verifier);
        if (candidate.algorithmId() != algorithmId || candidate.version() != version) revert InvalidConfig();
    }
}
