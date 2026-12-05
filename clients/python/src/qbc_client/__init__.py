"""Prototype Python client for QBC vault intents.

EXPERIMENTAL: this package builds and hashes intents and implements the
original QBC-HBS v2 hash-based signature experiment. QBC-HBS is not a
standardized or audited algorithm; the mock signer is not post-quantum
cryptography. Do not use either to secure real funds.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum

from ._keccak import keccak256
from .hbs import (
    ALGORITHM_ID,
    PUBLIC_KEY_VERSION,
    VERIFIER_VERSION,
    QBCHBSKeyPair,
    QBCHBSPersistentSigner,
    QBCHBSSigner,
    signature_leaf_index,
    signature_randomizer,
    verify_hbs,
)

__all__ = [
    "Action",
    "Intent",
    "build_execute_intent_calldata",
    "calldata_hash",
    "keccak256",
    "mock_sign",
    "QBCHBSKeyPair",
    "QBCHBSPersistentSigner",
    "QBCHBSSigner",
    "signature_leaf_index",
    "signature_randomizer",
    "verify_hbs",
    "ALGORITHM_ID",
    "PUBLIC_KEY_VERSION",
    "VERIFIER_VERSION",
    "encode_rotate_root_key_data",
]

_ZERO_ADDRESS = "0x" + "00" * 20
_UINT256_MAX = (1 << 256) - 1
_UINT32_MAX = (1 << 32) - 1
_INTENT_DOMAIN = b"QBC_INTENT_V1"
_EXECUTE_INTENT_SIGNATURE = (
    b"executeIntent((uint256,address,uint8,address,bytes32,address,"
    b"uint256,uint256,uint256,uint256,bytes32,uint32,bytes32),bytes,bytes)"
)


class Action(IntEnum):
    """Mirror of ``QBCVault.Action``; values are part of the signed digest."""

    WITHDRAW_NATIVE = 0
    WITHDRAW_TOKEN = 1
    EXECUTE = 2
    REGISTER_ROOT_KEY = 3
    ROTATE_ROOT_KEY = 4
    REVOKE_ROOT_KEY = 5
    SCHEDULE_POLICY = 6
    CREATE_AGENT_SESSION = 7
    REVOKE_AGENT_SESSION = 8
    CANCEL_RECOVERY = 9
    CANCEL_POLICY = 10


def _normalize_address(value: str | bytes) -> str:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) != 20:
            raise ValueError("address bytes must be exactly 20 bytes")
        return "0x" + raw.hex()
    if not isinstance(value, str):
        raise TypeError("address must be a 0x-prefixed hex string or 20 bytes")
    text = value.strip().lower()
    if not text.startswith("0x") or len(text) != 42:
        raise ValueError("address must be a 0x-prefixed 20-byte hex string")
    try:
        bytes.fromhex(text[2:])
    except ValueError as exc:
        raise ValueError("address is not valid hex") from exc
    return text


def _normalize_bytes32(value: bytes | str, field: str) -> bytes:
    if isinstance(value, str):
        text = value.strip().lower()
        if text.startswith("0x"):
            text = text[2:]
        try:
            raw = bytes.fromhex(text)
        except ValueError as exc:
            raise ValueError(f"{field} is not valid hex") from exc
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    else:
        raise TypeError(f"{field} must be bytes or a hex string")
    if len(raw) != 32:
        raise ValueError(f"{field} must be exactly 32 bytes")
    return raw


def _check_uint(value: int, field: str, maximum: int = _UINT256_MAX) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{field} must be an int")
    if value < 0 or value > maximum:
        raise ValueError(f"{field} is out of range")
    return value


def _word_uint(value: int) -> bytes:
    return value.to_bytes(32, "big")


def _word_address(address: str) -> bytes:
    return b"\x00" * 12 + bytes.fromhex(address[2:])


def _encode_bytes_tail(data: bytes) -> bytes:
    padding = (-len(data)) % 32
    return _word_uint(len(data)) + data + b"\x00" * padding


def calldata_hash(data: bytes) -> bytes:
    """Hash action data exactly as the vault checks it: ``keccak256(data)``."""
    return keccak256(bytes(data))


@dataclass(frozen=True)
class Intent:
    """Typed mirror of ``QBCVault.Intent``."""

    chain_id: int
    vault: str
    action: Action
    target: str
    calldata_hash: bytes
    token: str
    amount: int
    value: int
    nonce: int
    expiry: int
    algorithm_id: bytes
    verifier_version: int
    key_id: bytes

    def __post_init__(self) -> None:
        object.__setattr__(self, "chain_id", _check_uint(self.chain_id, "chain_id"))
        object.__setattr__(self, "vault", _normalize_address(self.vault))
        object.__setattr__(self, "action", Action(self.action))
        object.__setattr__(self, "target", _normalize_address(self.target))
        object.__setattr__(
            self, "calldata_hash", _normalize_bytes32(self.calldata_hash, "calldata_hash")
        )
        object.__setattr__(self, "token", _normalize_address(self.token))
        object.__setattr__(self, "amount", _check_uint(self.amount, "amount"))
        object.__setattr__(self, "value", _check_uint(self.value, "value"))
        object.__setattr__(self, "nonce", _check_uint(self.nonce, "nonce"))
        object.__setattr__(self, "expiry", _check_uint(self.expiry, "expiry"))
        object.__setattr__(
            self, "algorithm_id", _normalize_bytes32(self.algorithm_id, "algorithm_id")
        )
        object.__setattr__(
            self,
            "verifier_version",
            _check_uint(self.verifier_version, "verifier_version", _UINT32_MAX),
        )
        object.__setattr__(self, "key_id", _normalize_bytes32(self.key_id, "key_id"))

    def encode_abi(self) -> bytes:
        """ABI-encode the exact preimage hashed by ``QBCVault.intentHash``.

        Solidity: ``abi.encode("QBC_INTENT_V1", chainId, vault, action,
        target, calldataHash, token, amount, value, nonce, expiry,
        algorithmId, verifierVersion, keyId)``. The dynamic string is the
        first head word (offset), followed by 13 static words, then the
        string tail.
        """
        head = b"".join(
            [
                _word_uint(14 * 32),
                _word_uint(self.chain_id),
                _word_address(self.vault),
                _word_uint(int(self.action)),
                _word_address(self.target),
                self.calldata_hash,
                _word_address(self.token),
                _word_uint(self.amount),
                _word_uint(self.value),
                _word_uint(self.nonce),
                _word_uint(self.expiry),
                self.algorithm_id,
                _word_uint(self.verifier_version),
                self.key_id,
            ]
        )
        return head + _encode_bytes_tail(_INTENT_DOMAIN)

    def digest(self) -> bytes:
        """Return ``QBCVault.intentHash(intent)``."""
        return keccak256(self.encode_abi())

    def validate(self, data: bytes | None = None) -> None:
        """Check client-side invariants the vault enforces on dispatch.

        Raises ``ValueError`` with a plain reason. This cannot check nonce,
        expiry against chain time, root-key state, or verifier state.
        """
        if self.vault == _ZERO_ADDRESS:
            raise ValueError("vault must not be the zero address")
        if self.algorithm_id == b"\x00" * 32:
            raise ValueError("algorithm_id must not be zero")
        if self.key_id == b"\x00" * 32:
            raise ValueError("key_id must not be zero")
        if data is not None and calldata_hash(data) != self.calldata_hash:
            raise ValueError("calldata_hash does not match data")

        action = self.action
        if action is Action.WITHDRAW_NATIVE:
            if self.token != _ZERO_ADDRESS:
                raise ValueError("WithdrawNative requires token = zero address")
            if self.amount != self.value:
                raise ValueError("WithdrawNative requires amount == value")
            if self.target == _ZERO_ADDRESS:
                raise ValueError("WithdrawNative requires a non-zero target")
            if data:
                raise ValueError("WithdrawNative requires empty data")
        elif action is Action.WITHDRAW_TOKEN:
            if self.token == _ZERO_ADDRESS:
                raise ValueError("WithdrawToken requires a token address")
            if self.value != 0:
                raise ValueError("WithdrawToken requires value == 0")
            if self.target == _ZERO_ADDRESS:
                raise ValueError("WithdrawToken requires a non-zero target")
            if data:
                raise ValueError("WithdrawToken requires empty data")
        elif action is Action.EXECUTE:
            if self.target == _ZERO_ADDRESS:
                raise ValueError("Execute requires a non-zero target")
            if self.token != _ZERO_ADDRESS or self.amount != 0:
                raise ValueError("Execute requires token = zero address and amount == 0")
        elif action is Action.CANCEL_RECOVERY:
            if data:
                raise ValueError("CancelRecovery requires empty data")
            self._require_no_transfer()
        else:
            self._require_no_transfer()
            if action is Action.SCHEDULE_POLICY and data is not None and not data:
                raise ValueError("SchedulePolicy requires non-empty data")

    def _require_no_transfer(self) -> None:
        if (
            self.target != _ZERO_ADDRESS
            or self.token != _ZERO_ADDRESS
            or self.amount != 0
            or self.value != 0
        ):
            raise ValueError(
                "this action requires target/token = zero address and amount/value == 0"
            )


def mock_sign(public_key: bytes, digest: bytes) -> bytes:
    """TEST ONLY mock signature matching ``MockVerifier``.

    This is NOT post-quantum cryptography: anyone who knows the public key
    can compute it. Never use it to secure real funds.
    """
    digest = _normalize_bytes32(digest, "digest")
    return keccak256(b"MOCK_QBC_SIGNATURE_ONLY_FOR_TESTS" + bytes(public_key) + digest)


def build_execute_intent_calldata(intent: Intent, data: bytes, signature: bytes) -> bytes:
    """Build ``executeIntent(intent, data, signature)`` calldata.

    The caller still needs a chain client to submit it; this helper only
    produces the exact ABI payload, with no web3 dependency.
    """
    data = bytes(data)
    signature = bytes(signature)
    intent.validate(data)
    tuple_words = b"".join(
        [
            _word_uint(intent.chain_id),
            _word_address(intent.vault),
            _word_uint(int(intent.action)),
            _word_address(intent.target),
            intent.calldata_hash,
            _word_address(intent.token),
            _word_uint(intent.amount),
            _word_uint(intent.value),
            _word_uint(intent.nonce),
            _word_uint(intent.expiry),
            intent.algorithm_id,
            _word_uint(intent.verifier_version),
            intent.key_id,
        ]
    )
    head_size = (13 + 2) * 32
    data_tail = _encode_bytes_tail(data)
    signature_tail = _encode_bytes_tail(signature)
    selector = keccak256(_EXECUTE_INTENT_SIGNATURE)[:4]
    return (
        selector
        + tuple_words
        + _word_uint(head_size)
        + _word_uint(head_size + len(data_tail))
        + data_tail
        + signature_tail
    )


def encode_rotate_root_key_data(
    old_key_id: bytes,
    new_key_id: bytes,
    new_public_key: bytes,
    algorithm_id: bytes,
    verifier_version: int,
) -> bytes:
    """ABI-encode RotateRootKey action data:
    ``(bytes32 oldKeyId, bytes32 newKeyId, bytes publicKey,
    bytes32 algorithmId, uint32 verifierVersion)``.
    Rotate well before the current tree is exhausted.
    """
    head = b"".join(
        [
            _normalize_bytes32(old_key_id, "old_key_id"),
            _normalize_bytes32(new_key_id, "new_key_id"),
            _word_uint(5 * 32),
            _normalize_bytes32(algorithm_id, "algorithm_id"),
            _word_uint(_check_uint(verifier_version, "verifier_version", _UINT32_MAX)),
        ]
    )
    return head + _encode_bytes_tail(bytes(new_public_key))
