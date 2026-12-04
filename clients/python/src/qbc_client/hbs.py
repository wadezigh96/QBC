"""QBC-HBS v1: original experimental stateful hash-based signatures.

Design (from first principles for this prototype): each one-time leaf holds
67 Keccak-256 hash chains. A 32-byte digest is split into 64 nibbles plus a
3-nibble checksum of the complements; signing reveals each chain value at
the position named by its nibble, and verification hashes forward to the
committed chain ends. Every chain step binds the key identifier, leaf
index, chain index, and step index (the LMS I||q||i||j pattern, without
claiming to be LMS), and leaf/node hashes bind the key identifier too.
Leaf commitments sit under a Merkle root, which is the public key
together with the tree height and key identifier. Each leaf index may be
used exactly once; the vault persists a high-water mark and accepts gaps
left by burned leaves.

This is an experimental construction based on hash preimage resistance. It
is not a standardized or audited algorithm, is not proven quantum-proof
forever, and must not secure real funds without independent cryptanalysis
and audit.
"""

from __future__ import annotations

from ._keccak import keccak256

CHAIN_COUNT = 67
ALGORITHM_ID = keccak256(b"QBC-HBS-V1")
VERIFIER_VERSION = 2
PUBLIC_KEY_VERSION = 1
CHAIN_STEPS = 15
MAX_HEIGHT = 16

_KEY_ID_DOMAIN = b"QBC_HBS_KEY_ID_V1"
_SECRET_DOMAIN = b"QBC_HBS_SECRET_V1"
_CHAIN_DOMAIN = b"QBC_HBS_CHAIN_V1"
_LEAF_DOMAIN = b"QBC_HBS_LEAF_V1"
_NODE_DOMAIN = b"QBC_HBS_NODE_V1"


def _derive_key_identifier(seed: bytes, height: int) -> bytes:
    """Public key identifier (the LMS ``I`` role), derived one-way from
    the seed so ``from_seed`` stays deterministic. It is public data and
    is carried in the public key; it is not secret key material."""
    return keccak256(_KEY_ID_DOMAIN + seed + height.to_bytes(1, "big"))


def _chain_hash(
    key_identifier: bytes, leaf_index: int, chain_index: int, step: int, value: bytes
) -> bytes:
    return keccak256(
        _CHAIN_DOMAIN
        + key_identifier
        + leaf_index.to_bytes(4, "big")
        + chain_index.to_bytes(2, "big")
        + step.to_bytes(1, "big")
        + value
    )


def _advance(
    key_identifier: bytes,
    leaf_index: int,
    chain_index: int,
    value: bytes,
    start_step: int,
    steps: int,
) -> bytes:
    for step in range(start_step, start_step + steps):
        value = _chain_hash(key_identifier, leaf_index, chain_index, step, value)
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


def _leaf_hash(key_identifier: bytes, leaf_index: int, chain_ends: list[bytes]) -> bytes:
    return keccak256(
        _LEAF_DOMAIN
        + key_identifier
        + leaf_index.to_bytes(4, "big")
        + b"".join(chain_ends)
    )


def _node_hash(
    key_identifier: bytes, level: int, position: int, left: bytes, right: bytes
) -> bytes:
    """Merkle node hash binding the key, tree level (0 = leaf pairs), and
    the left node's position at that level."""
    return keccak256(
        _NODE_DOMAIN
        + key_identifier
        + level.to_bytes(1, "big")
        + position.to_bytes(4, "big")
        + left
        + right
    )


def _merkle_root(key_identifier: bytes, leaves: list[bytes]) -> bytes:
    level = leaves
    depth = 0
    while len(level) > 1:
        level = [
            _node_hash(key_identifier, depth, i, level[i], level[i + 1])
            for i in range(0, len(level), 2)
        ]
        depth += 1
    return level[0]


def _merkle_path(key_identifier: bytes, leaves: list[bytes], index: int) -> list[bytes]:
    path: list[bytes] = []
    level = leaves
    position = index
    depth = 0
    while len(level) > 1:
        sibling = position ^ 1
        path.append(level[sibling])
        level = [
            _node_hash(key_identifier, depth, i, level[i], level[i + 1])
            for i in range(0, len(level), 2)
        ]
        position //= 2
        depth += 1
    return path


def encode_public_key(height: int, key_identifier: bytes, root: bytes) -> bytes:
    """ABI-encode ``(uint8 version=1, uint8 height, bytes32
    key_identifier, bytes32 root)``."""
    if height < 1 or height > MAX_HEIGHT:
        raise ValueError(f"height must be between 1 and {MAX_HEIGHT}")
    if len(key_identifier) != 32:
        raise ValueError("key_identifier must be exactly 32 bytes")
    if len(root) != 32:
        raise ValueError("root must be exactly 32 bytes")
    return (
        PUBLIC_KEY_VERSION.to_bytes(32, "big")
        + height.to_bytes(32, "big")
        + bytes(key_identifier)
        + bytes(root)
    )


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
    """Deterministic QBC-HBS v1 keypair derived from a 32-byte seed.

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
        self.key_identifier = _derive_key_identifier(self._seed, height)
        self._leaves = [self._leaf_commitment(i) for i in range(self.leaf_count)]
        self.root = _merkle_root(self.key_identifier, self._leaves)

    @classmethod
    def from_seed(cls, seed: bytes, height: int = 4) -> "QBCHBSKeyPair":
        return cls(seed, height)

    @property
    def leaf_count(self) -> int:
        return 1 << self.height

    def public_key(self) -> bytes:
        return encode_public_key(self.height, self.key_identifier, self.root)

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
            _advance(
                self.key_identifier,
                leaf_index,
                chain,
                self._chain_start(leaf_index, chain),
                0,
                CHAIN_STEPS,
            )
            for chain in range(CHAIN_COUNT)
        ]
        return _leaf_hash(self.key_identifier, leaf_index, ends)

    def _sign_leaf(self, digest: bytes, leaf_index: int) -> bytes:
        """Sign with one leaf. Private: go through QBCHBSSigner so leaves
        are handed out exactly once, in order."""
        if leaf_index < 0 or leaf_index >= self.leaf_count:
            raise ValueError("leaf_index out of range (tree exhausted or invalid)")
        digits = _digits(bytes(digest))
        revealed = [
            _advance(
                self.key_identifier,
                leaf_index,
                chain,
                self._chain_start(leaf_index, chain),
                0,
                digits[chain],
            )
            for chain in range(CHAIN_COUNT)
        ]
        path = _merkle_path(self.key_identifier, self._leaves, leaf_index)
        return encode_signature(leaf_index, revealed, path)


class QBCHBSSigner:
    """Stateful signer that hands out leaves in order, exactly once each.

    Persist ``next_leaf_index`` alongside the seed, ideally before
    revealing a signature. Losing this state and restarting from an old
    index would reuse a one-time leaf and weaken security; the vault
    rejects indices below its high-water mark and accepts gaps left by
    burned leaves, so a crash or a reverting dispatch does not deadlock
    the key. A signature revealed in a reverted or unincluded
    transaction still burns its leaf: never sign a second digest with
    the same index. Never reuse one seed across trees, heights, or
    vaults.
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
        # Burn the leaf in memory before signing, mirroring the Rust
        # persistent signer: a failure after this point must not make
        # this process hand the same leaf out again.
        leaf_index = self._next_leaf_index
        self._next_leaf_index += 1
        return self.keypair._sign_leaf(digest, leaf_index)


def verify_hbs(public_key: bytes, digest: bytes, signature: bytes) -> bool:
    """Verify a QBC-HBS v1 signature off-chain (mirror of the Solidity verifier)."""
    try:
        if len(public_key) != 128 or len(digest) != 32:
            return False
        version = int.from_bytes(public_key[0:32], "big")
        height = int.from_bytes(public_key[32:64], "big")
        key_identifier = public_key[64:96]
        root = public_key[96:128]
        if version != PUBLIC_KEY_VERSION or height < 1 or height > MAX_HEIGHT:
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
            _advance(
                key_identifier,
                leaf_index,
                i,
                revealed[i],
                digits[i],
                CHAIN_STEPS - digits[i],
            )
            for i in range(CHAIN_COUNT)
        ]
        node = _leaf_hash(key_identifier, leaf_index, ends)
        position = leaf_index
        for level, sibling in enumerate(path):
            left_position = position & ~1
            if position % 2 == 0:
                node = _node_hash(key_identifier, level, left_position, node, sibling)
            else:
                node = _node_hash(key_identifier, level, left_position, sibling, node)
            position //= 2
        return node == root
    except (ValueError, IndexError):
        return False
