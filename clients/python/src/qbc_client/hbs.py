"""QBC-HBS v0: original experimental stateful hash-based signatures.

Design (from first principles for this prototype): each one-time leaf holds
67 Keccak-256 hash chains. A 32-byte digest is split into 64 nibbles plus a
3-nibble checksum of the complements; signing reveals each chain value at
the position named by its nibble, and verification hashes forward to the
committed chain ends. Leaf commitments sit under a Merkle root, which is
the public key together with the tree height. Each leaf index may be used
exactly once; the vault persists the next expected index.

This is an experimental construction based on hash preimage resistance. It
is not a standardized or audited algorithm, is not proven quantum-proof
forever, and must not secure real funds without independent cryptanalysis
and audit.
"""

from __future__ import annotations

from ._keccak import keccak256

CHAIN_COUNT = 67
ALGORITHM_ID = keccak256(b"QBC-HBS-V0")
VERIFIER_VERSION = 1
CHAIN_STEPS = 15
MAX_HEIGHT = 16

_SECRET_DOMAIN = b"QBC_HBS_SECRET_V0"
_CHAIN_DOMAIN = b"QBC_HBS_CHAIN_V0"
_LEAF_DOMAIN = b"QBC_HBS_LEAF_V0"
_NODE_DOMAIN = b"QBC_HBS_NODE_V0"


def _chain_hash(value: bytes) -> bytes:
    return keccak256(_CHAIN_DOMAIN + value)


def _advance(value: bytes, steps: int) -> bytes:
    for _ in range(steps):
        value = _chain_hash(value)
    return value


def _digits(digest: bytes) -> list[int]:
    if len(digest) != 32:
        raise ValueError("digest must be exactly 32 bytes")
    digits: list[int] = []
    for byte in digest:
        digits.append(byte >> 4)
        digits.append(byte & 0x0F)
    checksum = sum(CHAIN_STEPS - digit for digit in digits)
    digits.extend([(checksum >> 8) & 0x0F, (checksum >> 4) & 0x0F, checksum & 0x0F])
    return digits


def _leaf_hash(leaf_index: int, chain_ends: list[bytes]) -> bytes:
    return keccak256(
        _LEAF_DOMAIN + leaf_index.to_bytes(4, "big") + b"".join(chain_ends)
    )


def _node_hash(left: bytes, right: bytes) -> bytes:
    return keccak256(_NODE_DOMAIN + left + right)


def _merkle_root(leaves: list[bytes]) -> bytes:
    level = leaves
    while len(level) > 1:
        level = [
            _node_hash(level[i], level[i + 1]) for i in range(0, len(level), 2)
        ]
    return level[0]


def _merkle_path(leaves: list[bytes], index: int) -> list[bytes]:
    path: list[bytes] = []
    level = leaves
    position = index
    while len(level) > 1:
        sibling = position ^ 1
        path.append(level[sibling])
        level = [
            _node_hash(level[i], level[i + 1]) for i in range(0, len(level), 2)
        ]
        position //= 2
    return path


def encode_public_key(height: int, root: bytes) -> bytes:
    """ABI-encode ``(uint8 version=0, uint8 height, bytes32 root)``."""
    if height < 1 or height > MAX_HEIGHT:
        raise ValueError(f"height must be between 1 and {MAX_HEIGHT}")
    if len(root) != 32:
        raise ValueError("root must be exactly 32 bytes")
    return (0).to_bytes(32, "big") + height.to_bytes(32, "big") + bytes(root)


def encode_signature(leaf_index: int, revealed: list[bytes], path: list[bytes]) -> bytes:
    """ABI-encode ``(uint256 leafIndex, bytes32[67] revealed, bytes32[] path)``."""
    if len(revealed) != CHAIN_COUNT or any(len(v) != 32 for v in revealed):
        raise ValueError("revealed must be 67 values of 32 bytes")
    if any(len(v) != 32 for v in path):
        raise ValueError("path nodes must be 32 bytes")
    head_words = 1 + CHAIN_COUNT + 1
    out = bytearray()
    out += leaf_index.to_bytes(32, "big")
    for value in revealed:
        out += value
    out += (head_words * 32).to_bytes(32, "big")
    out += len(path).to_bytes(32, "big")
    for node in path:
        out += node
    return bytes(out)


class QBCHBSKeyPair:
    """Deterministic QBC-HBS v0 keypair derived from a 32-byte seed.

    The seed is the private key. Keep it secret; anyone with the seed can
    sign. Height ``h`` gives ``2**h`` one-time leaves.
    """

    def __init__(self, seed: bytes, height: int = 4) -> None:
        if len(seed) != 32:
            raise ValueError("seed must be exactly 32 bytes")
        if height < 1 or height > MAX_HEIGHT:
            raise ValueError(f"height must be between 1 and {MAX_HEIGHT}")
        self._seed = bytes(seed)
        self.height = height
        self._leaves = [self._leaf_commitment(i) for i in range(self.leaf_count)]
        self.root = _merkle_root(self._leaves)

    @classmethod
    def from_seed(cls, seed: bytes, height: int = 4) -> "QBCHBSKeyPair":
        return cls(seed, height)

    @property
    def leaf_count(self) -> int:
        return 1 << self.height

    def public_key(self) -> bytes:
        return encode_public_key(self.height, self.root)

    def _chain_start(self, leaf_index: int, chain_index: int) -> bytes:
        return keccak256(
            _SECRET_DOMAIN
            + self._seed
            + self.height.to_bytes(1, "big")
            + leaf_index.to_bytes(4, "big")
            + chain_index.to_bytes(2, "big")
        )

    def _leaf_commitment(self, leaf_index: int) -> bytes:
        ends = [
            _advance(self._chain_start(leaf_index, chain), CHAIN_STEPS)
            for chain in range(CHAIN_COUNT)
        ]
        return _leaf_hash(leaf_index, ends)

    def _sign_leaf(self, digest: bytes, leaf_index: int) -> bytes:
        """Sign with one leaf. Private: go through QBCHBSSigner so leaves
        are handed out exactly once, in order."""
        if leaf_index < 0 or leaf_index >= self.leaf_count:
            raise ValueError("leaf_index out of range (tree exhausted or invalid)")
        digits = _digits(bytes(digest))
        revealed = [
            _advance(self._chain_start(leaf_index, chain), digits[chain])
            for chain in range(CHAIN_COUNT)
        ]
        path = _merkle_path(self._leaves, leaf_index)
        return encode_signature(leaf_index, revealed, path)


class QBCHBSSigner:
    """Stateful signer that hands out leaves in order, exactly once each.

    Persist ``next_leaf_index`` alongside the seed, ideally before
    revealing a signature. Losing this state and restarting from an old
    index would reuse a one-time leaf and weaken security; the vault also
    rejects reused or out-of-order indices. A signature revealed in a
    reverted or unincluded transaction still burns its leaf: never sign a
    second digest with the same index. Never reuse one seed across trees,
    heights, or vaults.
    """

    def __init__(self, keypair: QBCHBSKeyPair, next_leaf_index: int = 0) -> None:
        if next_leaf_index < 0 or next_leaf_index > keypair.leaf_count:
            raise ValueError("next_leaf_index out of range")
        self.keypair = keypair
        self._next_leaf_index = next_leaf_index

    @property
    def next_leaf_index(self) -> int:
        return self._next_leaf_index

    @property
    def remaining(self) -> int:
        return self.keypair.leaf_count - self._next_leaf_index

    def sign_next(self, digest: bytes) -> bytes:
        if self.remaining <= 0:
            raise ValueError("QBC-HBS tree exhausted: rotate to a new root key")
        signature = self.keypair._sign_leaf(digest, self._next_leaf_index)
        self._next_leaf_index += 1
        return signature


def verify_hbs(public_key: bytes, digest: bytes, signature: bytes) -> bool:
    """Verify a QBC-HBS v0 signature off-chain (mirror of the Solidity verifier)."""
    try:
        if len(public_key) != 96 or len(digest) != 32:
            return False
        version = int.from_bytes(public_key[0:32], "big")
        height = int.from_bytes(public_key[32:64], "big")
        root = public_key[64:96]
        if version != 0 or height < 1 or height > MAX_HEIGHT:
            return False
        head_words = 1 + CHAIN_COUNT + 1
        if len(signature) < head_words * 32 + 32:
            return False
        leaf_index = int.from_bytes(signature[0:32], "big")
        if leaf_index >= (1 << height):
            return False
        revealed = [
            signature[(1 + i) * 32:(2 + i) * 32] for i in range(CHAIN_COUNT)
        ]
        offset = int.from_bytes(signature[(head_words - 1) * 32:head_words * 32], "big")
        if offset != head_words * 32:
            return False
        path_length = int.from_bytes(signature[offset:offset + 32], "big")
        if path_length != height:
            return False
        if len(signature) != offset + 32 + path_length * 32:
            return False
        path = [
            signature[offset + 32 + i * 32:offset + 64 + i * 32]
            for i in range(path_length)
        ]
        digits = _digits(bytes(digest))
        ends = [
            _advance(revealed[i], CHAIN_STEPS - digits[i]) for i in range(CHAIN_COUNT)
        ]
        node = _leaf_hash(leaf_index, ends)
        position = leaf_index
        for sibling in path:
            if position % 2 == 0:
                node = _node_hash(node, sibling)
            else:
                node = _node_hash(sibling, node)
            position //= 2
        return node == root
    except (ValueError, IndexError):
        return False
