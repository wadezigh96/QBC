// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {QBCVault} from "../src/QBCVault.sol";
import {MockVerifier} from "./mocks/MockVerifier.sol";
import {MockERC20} from "./mocks/MockERC20.sol";
import {MockTarget} from "./mocks/MockTarget.sol";

interface Vm {
    function warp(uint256) external;
    function prank(address) external;
    function deal(address, uint256) external;
    function expectRevert(bytes4) external;
    function chainId(uint256) external;
}

contract QBCVaultTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 internal constant ALG = keccak256("MOCK-PQ-ALG");
    bytes32 internal constant ALG2 = keccak256("MOCK-PQ-ALG-2");
    bytes32 internal constant KEY1 = keccak256("root-1");
    bytes32 internal constant KEY2 = keccak256("root-2");
    bytes32 internal constant KEY3 = keccak256("root-3");
    bytes internal constant PK1 = bytes("mock-public-key-1");
    bytes internal constant PK2 = bytes("mock-public-key-2");
    bytes internal constant PK3 = bytes("mock-public-key-3");
    address internal constant RECIPIENT = address(0xBEEF);
    address internal constant AGENT = address(0xA6E17);
    address internal constant GUARDIAN1 = address(0x6001);
    address internal constant GUARDIAN2 = address(0x6002);
    address internal constant GUARDIAN3 = address(0x6003);

    MockVerifier internal verifier;
    MockVerifier internal verifier2;
    MockERC20 internal token;
    MockTarget internal target;
    QBCVault internal vault;

    function setUp() public {
        vm.chainId(97);
        vm.warp(1_000_000);
        verifier = new MockVerifier(ALG, 1);
        verifier2 = new MockVerifier(ALG2, 1);
        token = new MockERC20();
        target = new MockTarget();
        address[] memory guardians = new address[](3);
        guardians[0] = GUARDIAN1;
        guardians[1] = GUARDIAN2;
        guardians[2] = GUARDIAN3;
        vault = new QBCVault(address(verifier), ALG, 1, KEY1, PK1, guardians, 2, 1 days, 2 days);
        vm.deal(address(vault), 10 ether);
        token.mint(address(vault), 1_000 ether);
    }

    function _intent(QBCVault.Action action, address target_, bytes memory data)
        internal
        view
        returns (QBCVault.Intent memory intent)
    {
        (,,,,, uint256 nonce,,) = vault.rootKey(KEY1);
        intent = QBCVault.Intent({
            chainId: block.chainid,
            vault: address(vault),
            action: action,
            target: target_,
            calldataHash: keccak256(data),
            token: address(0),
            amount: 0,
            value: 0,
            nonce: nonce,
            expiry: block.timestamp + 1 hours,
            algorithmId: ALG,
            verifierVersion: 1,
            keyId: KEY1
        });
    }

    function _sign(QBCVault.Intent memory intent) internal view returns (bytes memory) {
        return verifier.mockSignature(PK1, vault.intentHash(intent));
    }

    function _execute(QBCVault.Intent memory intent, bytes memory data) internal {
        vault.executeIntent(intent, data, _sign(intent));
    }

    function test_PersistentNativeAndTokenState() public {
        assert(address(vault).balance == 10 ether);
        assert(token.balanceOf(address(vault)) == 1_000 ether);
        (bytes memory pk, bytes32 alg, uint32 version, bool active, bool revoked, uint256 nonce,,) = vault.rootKey(KEY1);
        assert(keccak256(pk) == keccak256(PK1) && alg == ALG && version == 1 && active && !revoked && nonce == 0);
    }

    function test_WithdrawNativeRequiresValidRootSignature() public {
        bytes memory data = "";
        QBCVault.Intent memory intent = _intent(QBCVault.Action.WithdrawNative, RECIPIENT, data);
        intent.amount = 1 ether;
        intent.value = 1 ether;
        vm.expectRevert(QBCVault.BadSignature.selector);
        vault.executeIntent(intent, data, bytes("bad"));
        _execute(intent, data);
        assert(RECIPIENT.balance == 1 ether);
    }

    function test_WithdrawTokenWithRootSignature() public {
        bytes memory data = "";
        QBCVault.Intent memory intent = _intent(QBCVault.Action.WithdrawToken, RECIPIENT, data);
        intent.token = address(token);
        intent.amount = 25 ether;
        _execute(intent, data);
        assert(token.balanceOf(RECIPIENT) == 25 ether);
    }

    function test_ExecuteBindsCalldataHash() public {
        bytes memory data = abi.encodeCall(MockTarget.ping, ());
        QBCVault.Intent memory intent = _intent(QBCVault.Action.Execute, address(target), data);
        intent.value = 0.1 ether;
        bytes memory sig = _sign(intent);
        vm.expectRevert(QBCVault.CalldataHashMismatch.selector);
        vault.executeIntent(intent, abi.encodeCall(MockTarget.pong, ()), sig);
        _execute(intent, data);
        assert(target.calls() == 1 && target.totalReceived() == 0.1 ether);
    }

    function test_ReplayRejected() public {
        bytes memory data = "";
        QBCVault.Intent memory intent = _intent(QBCVault.Action.WithdrawNative, RECIPIENT, data);
        intent.amount = 1 ether;
        intent.value = 1 ether;
        bytes memory sig = _sign(intent);
        vault.executeIntent(intent, data, sig);
        vm.expectRevert(QBCVault.BadNonce.selector);
        vault.executeIntent(intent, data, sig);
    }

    function test_ExpiryWrongChainWrongVaultRejected() public {
        bytes memory data = "";
        QBCVault.Intent memory intent = _intent(QBCVault.Action.WithdrawNative, RECIPIENT, data);
        intent.amount = 1 ether;
        intent.value = 1 ether;
        intent.expiry = block.timestamp - 1;
        bytes memory sigIntentExpired = _sign(intent);
        vm.expectRevert(QBCVault.IntentExpired.selector);
        vault.executeIntent(intent, data, sigIntentExpired);

        intent = _intent(QBCVault.Action.WithdrawNative, RECIPIENT, data);
        intent.amount = 1 ether;
        intent.value = 1 ether;
        intent.chainId = 56;
        bytes memory sigWrongChain = _sign(intent);
        vm.expectRevert(QBCVault.WrongChain.selector);
        vault.executeIntent(intent, data, sigWrongChain);

        intent = _intent(QBCVault.Action.WithdrawNative, RECIPIENT, data);
        intent.amount = 1 ether;
        intent.value = 1 ether;
        intent.vault = address(0x1234);
        bytes memory sigWrongVault = _sign(intent);
        vm.expectRevert(QBCVault.WrongVault.selector);
        vault.executeIntent(intent, data, sigWrongVault);
    }

    function test_RegisterAndRotateRootKey() public {
        bytes memory data = abi.encode(KEY2, PK2, ALG, uint32(1));
        _execute(_intent(QBCVault.Action.RegisterRootKey, address(0), data), data);
        assert(vault.activeRootKeyCount() == 2);

        data = abi.encode(KEY1, KEY3, PK3, ALG, uint32(1));
        _execute(_intent(QBCVault.Action.RotateRootKey, address(0), data), data);
        (,,, bool active1, bool revoked1,,,) = vault.rootKey(KEY1);
        (,,, bool active3, bool revoked3,,,) = vault.rootKey(KEY3);
        assert(!active1 && revoked1 && active3 && !revoked3);
        assert(vault.activeRootKeyCount() == 2);
    }

    function test_RevokedKeyRejected() public {
        bytes memory data = abi.encode(KEY2, PK2, ALG, uint32(1));
        _execute(_intent(QBCVault.Action.RegisterRootKey, address(0), data), data);
        data = abi.encode(KEY2);
        _execute(_intent(QBCVault.Action.RevokeRootKey, address(0), data), data);

        bytes memory empty = "";
        QBCVault.Intent memory intent = _intent(QBCVault.Action.WithdrawNative, RECIPIENT, empty);
        intent.keyId = KEY2;
        intent.nonce = 0;
        intent.amount = 1 ether;
        intent.value = 1 ether;
        bytes memory sig = verifier.mockSignature(PK2, vault.intentHash(intent));
        vm.expectRevert(QBCVault.RootKeyInactive.selector);
        vault.executeIntent(intent, empty, sig);
    }

    function _schedulePolicy(bytes memory payload) internal returns (uint256 policyId) {
        _execute(_intent(QBCVault.Action.SchedulePolicy, address(0), payload), payload);
        policyId = vault.policyNonce();
    }

    function test_TimelockedAddVerifierAndDeprecation() public {
        bytes memory payload = abi.encode(QBCVault.PolicyType.AddVerifier, address(verifier2), ALG2, uint32(1));
        uint256 policyId = _schedulePolicy(payload);
        vm.expectRevert(QBCVault.PolicyNotReady.selector);
        vault.executePolicy(policyId, payload);
        vm.warp(block.timestamp + 1 days);
        vault.executePolicy(policyId, payload);
        (address added, QBCVault.VerifierState state,) = vault.verifiers(ALG2, 1);
        assert(added == address(verifier2) && state == QBCVault.VerifierState.Active);

        payload = abi.encode(QBCVault.PolicyType.SetVerifierState, ALG, uint32(1), QBCVault.VerifierState.Deprecated);
        policyId = _schedulePolicy(payload);
        vm.warp(block.timestamp + 1 days);
        vault.executePolicy(policyId, payload);
        bytes memory empty = "";
        QBCVault.Intent memory intent = _intent(QBCVault.Action.WithdrawNative, RECIPIENT, empty);
        intent.amount = 1 ether;
        intent.value = 1 ether;
        bytes memory sig = _sign(intent);
        vm.expectRevert(QBCVault.VerifierNotActive.selector);
        vault.executeIntent(intent, empty, sig);
    }

    function test_DisabledVerifierRejected() public {
        bytes memory addPayload = abi.encode(QBCVault.PolicyType.AddVerifier, address(verifier2), ALG2, uint32(1));
        uint256 addPolicyId = _schedulePolicy(addPayload);
        vm.warp(block.timestamp + 1 days);
        vault.executePolicy(addPolicyId, addPayload);
        bytes memory payload =
            abi.encode(QBCVault.PolicyType.SetVerifierState, ALG, uint32(1), QBCVault.VerifierState.Disabled);
        uint256 policyId = _schedulePolicy(payload);
        vm.warp(block.timestamp + 1 days);
        vault.executePolicy(policyId, payload);
        bytes memory empty = "";
        QBCVault.Intent memory intent = _intent(QBCVault.Action.WithdrawNative, RECIPIENT, empty);
        intent.amount = 1 ether;
        intent.value = 1 ether;
        bytes memory sig = _sign(intent);
        vm.expectRevert(QBCVault.VerifierNotActive.selector);
        vault.executeIntent(intent, empty, sig);
    }

    function _createNativeSession(bytes32 sessionId) internal {
        QBCVault.AgentSession memory session = QBCVault.AgentSession({
            agent: AGENT,
            token: address(0),
            target: address(target),
            selector: MockTarget.ping.selector,
            calldataHash: keccak256(abi.encodeCall(MockTarget.ping, ())),
            maxPerAction: 0.2 ether,
            maxPerPeriod: 0.3 ether,
            periodDuration: 1 days,
            periodStart: 0,
            spentInPeriod: 0,
            expiry: block.timestamp + 7 days,
            revoked: false,
            exists: false
        });
        bytes memory data = abi.encode(sessionId, session);
        _execute(_intent(QBCVault.Action.CreateAgentSession, address(0), data), data);
    }

    function test_AgentSessionLimitsSelectorTargetAndPeriod() public {
        bytes32 sessionId = keccak256("session-native");
        _createNativeSession(sessionId);
        bytes memory ping = abi.encodeCall(MockTarget.ping, ());
        vm.prank(AGENT);
        vault.agentExecute(sessionId, address(0), address(target), 0.2 ether, ping);
        assert(target.calls() == 1);

        vm.prank(AGENT);
        vm.expectRevert(QBCVault.AgentLimitExceeded.selector);
        vault.agentExecute(sessionId, address(0), address(target), 0.2 ether, ping);

        vm.prank(AGENT);
        vm.expectRevert(QBCVault.AgentUnauthorized.selector);
        vault.agentExecute(sessionId, address(0), address(target), 0.1 ether, abi.encodeCall(MockTarget.pong, ()));

        vm.warp(block.timestamp + 1 days);
        vm.prank(AGENT);
        vault.agentExecute(sessionId, address(0), address(target), 0.1 ether, ping);
        assert(target.calls() == 2);
    }

    function test_AgentTokenSessionAndRevocation() public {
        bytes32 sessionId = keccak256("session-token");
        QBCVault.AgentSession memory session = QBCVault.AgentSession({
            agent: AGENT,
            token: address(token),
            target: address(token),
            selector: bytes4(keccak256("transfer(address,uint256)")),
            calldataHash: keccak256(abi.encodeWithSignature("transfer(address,uint256)", RECIPIENT, 10 ether)),
            maxPerAction: 10 ether,
            maxPerPeriod: 10 ether,
            periodDuration: 1 days,
            periodStart: 0,
            spentInPeriod: 0,
            expiry: block.timestamp + 7 days,
            revoked: false,
            exists: false
        });
        bytes memory data = abi.encode(sessionId, session);
        _execute(_intent(QBCVault.Action.CreateAgentSession, address(0), data), data);
        bytes memory transfer = abi.encodeWithSignature("transfer(address,uint256)", RECIPIENT, 10 ether);
        vm.prank(AGENT);
        vault.agentExecute(sessionId, address(token), address(token), 10 ether, transfer);
        assert(token.balanceOf(RECIPIENT) == 10 ether);

        data = abi.encode(sessionId);
        _execute(_intent(QBCVault.Action.RevokeAgentSession, address(0), data), data);
        vm.prank(AGENT);
        vm.expectRevert(QBCVault.AgentUnauthorized.selector);
        vault.agentExecute(sessionId, address(token), address(token), 1 ether, transfer);
    }

    function test_AgentCannotUseRootIntentWithoutSignature() public {
        bytes32 sessionId = keccak256("session-native-2");
        _createNativeSession(sessionId);
        bytes memory empty = "";
        QBCVault.Intent memory intent = _intent(QBCVault.Action.WithdrawNative, AGENT, empty);
        intent.amount = 1 ether;
        intent.value = 1 ether;
        vm.prank(AGENT);
        vm.expectRevert(QBCVault.BadSignature.selector);
        vault.executeIntent(intent, empty, bytes("classical-session-key-is-not-root"));
    }

    function test_GuardianRecoveryDelayedThresholdAndExecution() public {
        vm.prank(GUARDIAN1);
        vault.proposeRecovery(KEY2, PK2, ALG, 1);
        vm.expectRevert(QBCVault.RecoveryUnavailable.selector);
        vault.executeRecovery();
        vm.prank(GUARDIAN2);
        vault.approveRecovery();
        vm.expectRevert(QBCVault.RecoveryUnavailable.selector);
        vault.executeRecovery();
        vm.warp(block.timestamp + 2 days);
        vault.executeRecovery();
        (,,, bool active1, bool revoked1,,,) = vault.rootKey(KEY1);
        (,,, bool active2, bool revoked2,,,) = vault.rootKey(KEY2);
        assert(!active1 && revoked1 && active2 && !revoked2);
        assert(vault.activeRootKeyCount() == 1);
    }

    function test_RootCanCancelRecovery() public {
        vm.prank(GUARDIAN1);
        vault.proposeRecovery(KEY2, PK2, ALG, 1);
        bytes memory empty = "";
        _execute(_intent(QBCVault.Action.CancelRecovery, address(0), empty), empty);
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(QBCVault.RecoveryUnavailable.selector);
        vault.executeRecovery();
    }

    function test_DepositTokenPersists() public {
        token.mint(address(this), 5 ether);
        token.approve(address(vault), 5 ether);
        vault.depositToken(address(token), 5 ether);
        assert(token.balanceOf(address(vault)) == 1_005 ether);
    }

    /// @notice Cross-language golden vector shared with clients/python and clients/rust.
    function test_IntentHashGoldenVector() public view {
        QBCVault.Intent memory intent = QBCVault.Intent({
            chainId: 97,
            vault: address(0x1111111111111111111111111111111111111111),
            action: QBCVault.Action.WithdrawNative,
            target: address(0x2222222222222222222222222222222222222222),
            calldataHash: keccak256(""),
            token: address(0),
            amount: 1 ether,
            value: 1 ether,
            nonce: 7,
            expiry: 1_900_000_000,
            algorithmId: bytes32(0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa),
            verifierVersion: 1,
            keyId: bytes32(0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb)
        });
        assert(
            vault.intentHash(intent)
                == bytes32(0x0fb3a38c5cf0cb42a391df049d0d71700ae71ca5051c56bbcb68efef22101ae6)
        );
    }
}
