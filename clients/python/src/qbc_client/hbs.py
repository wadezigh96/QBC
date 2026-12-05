"""QBC-HBS v2: original experimental stateful hash-based signatures.

Design (from first principles for this prototype): each one-time leaf holds
67 Keccak-256 hash chains. A randomized, context-bound message hash is
split into 64 nibbles plus a 3-nibble checksum of the complements; signing
reveals each chain value at the position named by its nibble, and
verification hashes forward to the committed chain ends. Every chain step
binds the key identifier, tree height, leaf index, chain index, and step
index (the LMS I||q||i||j pattern, without claiming to be LMS), and
leaf/node hashes bind the key identifier and height too. The key
identifier is independent random data generated with the seed, not derived
from it, so the public key carries no cheap seed-guessing oracle and the
same seed with a fresh identifier yields independent leaves. Leaf
commitments sit under a Merkle root, which is the public key together with
the tree height and key identifier. Each leaf index may be used exactly
once; the vault persists a high-water mark and accepts gaps left by burned
leaves.

This is an experimental construction based on hash preimage resistance. It
is not a standardized or audited algorithm, is not proven quantum-proof
forever, and must not secure real funds without independent cryptanalysis
and audit. See docs/QBC-HBS-V2-SECURITY-ANALYSIS.md for the threat model
and measured generic margins.
"""

from __future__ import annotations

import hmac
import os
import secrets

from ._keccak import keccak256

CHAIN_COUNT = 67
ALGORITHM_ID = keccak256(b"QBC-HBS-V2")
VERIFIER_VERSION = 3
PUBLIC_KEY_VERSION = 2
CHAIN_STEPS = 15
MAX_HEIGHT = 16

_SECRET_DOMAIN = b"QBC_HBS_SECRET_V2"
_CHAIN_DOMAIN = b"QBC_HBS_CHAIN_V2"
_LEAF_DOMAIN = b"QBC_HBS_LEAF_V2"
_NODE_DOMAIN = b"QBC_HBS_NODE_V2"
_MESG_DOMAIN = b"QBC_HBS_MESG_V2"

_STATE_HEADER = "QBC_HBS_STATE_V3"
_HWM_HEADER = "QBC_HBS_HWM_V3"
_CHECKSUM_DOMAIN = b"QBC_HBS_STATE_CHECKSUM_V2"


def _chain_hash(
    key_identifier: bytes,
    height: int,
    leaf_index: int,
    chain_index: int,
    step: int,
    value: bytes,
) -> bytes:
    return keccak256(
        _CHAIN_DOMAIN
        + key_identifier
        + height.to_bytes(1, "big")
        + leaf_index.to_bytes(4, "big")
        + chain_index.to_bytes(2, "big")
        + step.to_bytes(1, "big")
        + value
    )


def _advance(
    key_identifier: bytes,
    height: int,
    leaf_index: int,
    chain_index: int,
    value: bytes,
    start_step: int,
    steps: int,
) -> bytes:
    for step in range(start_step, start_step + steps):
        value = _chain_hash(
            key_identifier, height, leaf_index, chain_index, step, value
        )
    return value


def _message_hash(
    key_identifier: bytes, height: int, leaf_index: int, randomizer: bytes, digest: bytes
) -> bytes:
    return keccak256(
        _MESG_DOMAIN
        + key_identifier
        + height.to_bytes(1, "big")
        + leaf_index.to_bytes(4, "big")
        + randomizer
        + digest
    )


def _digits(message_hash: bytes) -> list[int]:
    if len(message_hash) != 32:
        raise ValueError("message hash must be exactly 32 bytes")
    digits: list[int] = []
    for byte in message_hash:
        digits.append(byte >> 4)
        digits.append(byte & 0x0F)
    checksum = sum(CHAIN_STEPS - digit for digit in digits)
    digits.extend([(checksum >> 8) & 0x0F, (checksum >> 4) & 0x0F, checksum & 0x0F])
    return digits


def _leaf_hash(
    key_identifier: bytes, height: int, leaf_index: int, chain_ends: list[bytes]
) -> bytes:
    return keccak256(
        _LEAF_DOMAIN
        + key_identifier
        + height.to_bytes(1, "big")
        + leaf_index.to_bytes(4, "big")
        + b"".join(chain_ends)
    )


def _node_hash(
    key_identifier: bytes,
    height: int,
    level: int,
    position: int,
    left: bytes,
    right: bytes,
) -> bytes:
    """Merkle node hash binding the key, tree height, level (0 = leaf
    pairs), and the left node's position at that level."""
    return keccak256(
        _NODE_DOMAIN
        + key_identifier
        + height.to_bytes(1, "big")
        + level.to_bytes(1, "big")
        + position.to_bytes(4, "big")
        + left
        + right
    )


def _merkle_root(key_identifier: bytes, height: int, leaves: list[bytes]) -> bytes:
    level = leaves
    depth = 0
    while len(level) > 1:
        level = [
            _node_hash(key_identifier, height, depth, i, level[i], level[i + 1])
            for i in range(0, len(level), 2)
        ]
        depth += 1
    return level[0]


def _merkle_path(
    key_identifier: bytes, height: int, leaves: list[bytes], index: int
) -> list[bytes]:
    path: list[bytes] = []
    level = leaves
    position = index
    depth = 0
    while len(level) > 1:
        sibling = position ^ 1
        path.append(level[sibling])
        level = [
            _node_hash(key_identifier, height, depth, i, level[i], level[i + 1])
            for i in range(0, len(level), 2)
        ]
        position //= 2
        depth += 1
    return path


def encode_public_key(height: int, key_identifier: bytes, root: bytes) -> bytes:
    """ABI-encode ``(uint8 version=2, uint8 height, bytes32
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


def encode_signature(
    leaf_index: int, randomizer: bytes, revealed: list[bytes], path: list[bytes]
) -> bytes:
    """ABI-encode ``(uint256 leafIndex, bytes32 randomizer,
    bytes32[67] revealed, bytes32[] path)``."""
    if len(randomizer) != 32:
        raise ValueError("randomizer must be exactly 32 bytes")
    if len(revealed) != CHAIN_COUNT or any(len(v) != 32 for v in revealed):
        raise ValueError("revealed must be 67 values of 32 bytes")
    if any(len(v) != 32 for v in path):
        raise ValueError("path nodes must be 32 bytes")
    head_words = 1 + 1 + CHAIN_COUNT + 1
    out = bytearray()
    out += leaf_index.to_bytes(32, "big")
    out += bytes(randomizer)
    for value in revealed:
        out += value
    out += (head_words * 32).to_bytes(32, "big")
    out += len(path).to_bytes(32, "big")
    for node in path:
        out += node
    return bytes(out)


def signature_leaf_index(signature: bytes) -> int:
    if len(signature) < 32:
        raise ValueError("signature too short")
    return int.from_bytes(signature[0:32], "big")


def signature_randomizer(signature: bytes) -> bytes:
    if len(signature) < 64:
        raise ValueError("signature too short")
    return bytes(signature[32:64])


class QBCHBSKeyPair:
    """Deterministic QBC-HBS v2 keypair from a seed and key identifier.

    The seed is the private key. Keep it secret; anyone with the seed and
    identifier can sign. The identifier is public but must be generated
    with a CSPRNG and never reused with the same seed: it separates keys
    that accidentally share a seed. Height ``h`` gives ``2**h`` one-time
    leaves.
    """

    def __init__(self, seed: bytes, key_identifier: bytes, height: int = 4) -> None:
        if len(seed) != 32:
            raise ValueError("seed must be exactly 32 bytes")
        if len(key_identifier) != 32:
            raise ValueError("key_identifier must be exactly 32 bytes")
        if height < 1 or height > MAX_HEIGHT:
            raise ValueError(f"height must be between 1 and {MAX_HEIGHT}")
        self._seed = bytes(seed)
        self.height = height
        self.key_identifier = bytes(key_identifier)
        self._leaves = [self._leaf_commitment(i) for i in range(self.leaf_count)]
        self.root = _merkle_root(self.key_identifier, self.height, self._leaves)

    @classmethod
    def from_seed_and_identifier(
        cls, seed: bytes, key_identifier: bytes, height: int = 4
    ) -> "QBCHBSKeyPair":
        return cls(seed, key_identifier, height)

    @property
    def leaf_count(self) -> int:
        return 1 << self.height

    def public_key(self) -> bytes:
        return encode_public_key(self.height, self.key_identifier, self.root)

    def _chain_start(self, leaf_index: int, chain_index: int) -> bytes:
        return keccak256(
            _SECRET_DOMAIN
            + self._seed
            + self.key_identifier
            + self.height.to_bytes(1, "big")
            + leaf_index.to_bytes(4, "big")
            + chain_index.to_bytes(2, "big")
        )

    def _leaf_commitment(self, leaf_index: int) -> bytes:
        ends = [
            _advance(
                self.key_identifier,
                self.height,
                leaf_index,
                chain,
                self._chain_start(leaf_index, chain),
                0,
                CHAIN_STEPS,
            )
            for chain in range(CHAIN_COUNT)
        ]
        return _leaf_hash(self.key_identifier, self.height, leaf_index, ends)

    def _sign_leaf(self, digest: bytes, leaf_index: int, randomizer: bytes) -> bytes:
        """Sign with one leaf. Private: go through a signer so leaves are
        handed out exactly once, in order."""
        if len(digest) != 32:
            raise ValueError("digest must be exactly 32 bytes")
        if len(randomizer) != 32:
            raise ValueError("randomizer must be exactly 32 bytes")
        if leaf_index < 0 or leaf_index >= self.leaf_count:
            raise ValueError("leaf_index out of range (tree exhausted or invalid)")
        message_hash = _message_hash(
            self.key_identifier, self.height, leaf_index, randomizer, bytes(digest)
        )
        digits = _digits(message_hash)
        revealed = [
            _advance(
                self.key_identifier,
                self.height,
                leaf_index,
                chain,
                self._chain_start(leaf_index, chain),
                0,
                digits[chain],
            )
            for chain in range(CHAIN_COUNT)
        ]
        path = _merkle_path(self.key_identifier, self.height, self._leaves, leaf_index)
        return encode_signature(leaf_index, randomizer, revealed, path)


def _validate_external_mark(external_next_leaf_index: int, leaf_count: int) -> int:
    if isinstance(external_next_leaf_index, bool) or not isinstance(
        external_next_leaf_index, int
    ):
        raise ValueError("external mark must be an int")
    if external_next_leaf_index < 0:
        raise ValueError("external mark must not be negative")
    if external_next_leaf_index >= leaf_count:
        raise ValueError(
            f"external mark {external_next_leaf_index} is at or beyond "
            f"leaf count {leaf_count}: tree exhausted, rotate to a new root key"
        )
    return external_next_leaf_index


class QBCHBSSigner:
    """In-memory signer that hands out leaves in order, exactly once each.

    Warning: this signer keeps no durable state. Restarting it with the
    same keypair reuses leaves. Prefer QBCHBSPersistentSigner, which
    persists the burned leaf before releasing each signature and refuses
    to load without its high-water-mark sidecar. A signature revealed in
    a reverted or unincluded transaction still burns its leaf: never sign
    a second digest with the same index. Never reuse one seed+identifier
    pair across trees, heights, or vaults.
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

    def apply_external_mark(self, external_next_leaf_index: int) -> int:
        """Apply an external monotonic anchor (vault ``nextLeafIndex``
        read by the caller from a trusted chain source). Skips forward
        only; never moves backward. A mark at or beyond the leaf count
        fails closed. This in-memory signer persists nothing, so prefer
        QBCHBSPersistentSigner for real state handling. Local code cannot
        prove the mark is authentic.
        """
        mark = _validate_external_mark(
            external_next_leaf_index, self.keypair.leaf_count
        )
        if mark > self._next_leaf_index:
            self._next_leaf_index = mark
        return self._next_leaf_index

    def sign_next_with_randomizer(
        self,
        digest: bytes,
        randomizer: bytes,
        external_next_leaf_index: int | None = None,
    ) -> bytes:
        if len(digest) != 32:
            raise ValueError("digest must be exactly 32 bytes")
        if len(randomizer) != 32:
            raise ValueError("randomizer must be exactly 32 bytes")
        if external_next_leaf_index is not None:
            self.apply_external_mark(external_next_leaf_index)
        if self.remaining <= 0:
            raise ValueError("QBC-HBS tree exhausted: rotate to a new root key")
        # Burn the leaf in memory before signing: a failure after this
        # point must not make this process hand the same leaf out again.
        leaf_index = self._next_leaf_index
        self._next_leaf_index += 1
        return self.keypair._sign_leaf(digest, leaf_index, randomizer)

    def sign_next(
        self, digest: bytes, external_next_leaf_index: int | None = None
    ) -> bytes:
        return self.sign_next_with_randomizer(
            digest,
            secrets.token_bytes(32),
            external_next_leaf_index=external_next_leaf_index,
        )


def _checksum(canonical: str) -> bytes:
    return keccak256(_CHECKSUM_DOMAIN + canonical.encode())


def _atomic_write(path: str, contents: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    temp_path = f"{path}.tmp-{os.getpid()}-{secrets.token_hex(8)}"
    fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        data = contents.encode()
        while data:
            written = os.write(fd, data)
            data = data[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temp_path, path)
    try:
        dir_fd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


_STATE_FIELDS = {
    "seed",
    "key_identifier",
    "height",
    "next_leaf_index",
    "generation",
    "root",
    "checksum",
}
_HWM_FIELDS = {"root", "max_next_leaf_index", "generation", "checksum"}


def _parse_fields(text: str, header: str) -> dict[str, str]:
    lines = text.splitlines()
    if not lines or lines[0] != header:
        raise ValueError(f"missing {header} header")
    allowed = _STATE_FIELDS if header == _STATE_HEADER else _HWM_FIELDS
    fields: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            continue
        key, separator, value = line.partition("=")
        if not separator:
            raise ValueError("line without key=value")
        if key not in allowed:
            raise ValueError(f"unknown field {key}")
        if key in fields:
            raise ValueError(f"duplicate field {key}")
        fields[key] = value
    return fields


def _parse_uint(value: str, field: str) -> int:
    if not value or any(c not in "0123456789" for c in value):
        raise ValueError(f"{field} is not a number")
    if len(value) > 1 and value[0] == "0":
        raise ValueError(f"{field} is not canonical")
    return int(value)


class QBCHBSPersistentSigner:
    """Signer bound to a state file, mirroring the Rust persistent signer.

    The on-disk format is identical to the Rust client's: signing burns
    the leaf in persisted state before releasing the signature, saves are
    atomic, and loading refuses to proceed without the high-water-mark
    sidecar or when the sidecar is ahead of the state (rollback). The
    checksum detects corruption; it is not encryption. The seed in the
    state file is the private key.
    """

    def __init__(
        self,
        path: str,
        seed: bytes,
        key_identifier: bytes,
        height: int,
        next_leaf_index: int,
        generation: int,
        root: bytes,
        _internal: bool = False,
    ) -> None:
        if not _internal:
            raise ValueError("use QBCHBSPersistentSigner.create() or .load()")
        if next_leaf_index < 0 or next_leaf_index > (1 << height):
            raise ValueError("next_leaf_index out of range")
        if generation < 0:
            raise ValueError("generation out of range")
        self._path = path
        self._seed = bytes(seed)
        self._key_identifier = bytes(key_identifier)
        self._height = height
        self._next_leaf_index = next_leaf_index
        self._generation = generation
        self._root = bytes(root)
        self._keypair = QBCHBSKeyPair(seed, key_identifier, height)
        if not hmac.compare_digest(self._keypair.root, self._root):
            raise ValueError("root does not match seed, identifier, and height")

    @classmethod
    def create(
        cls, path: str, seed: bytes, key_identifier: bytes, height: int = 4
    ) -> "QBCHBSPersistentSigner":
        if os.path.exists(path):
            raise ValueError("state file already exists; refusing to overwrite")
        keypair = QBCHBSKeyPair(seed, key_identifier, height)
        signer = cls(path, seed, key_identifier, height, 0, 0, keypair.root, _internal=True)
        signer._save()
        return signer


    @staticmethod
    def _parse_state_text(
        text: str,
    ) -> tuple[bytes, bytes, int, int, int, bytes]:
        """Parse and checksum-check signer state text.

        Returns ``(seed, key_identifier, height, next_leaf_index,
        generation, root)``. Shared by load and save so the on-disk
        format cannot drift between them.
        """
        fields = _parse_fields(text, _STATE_HEADER)
        try:
            seed = bytes.fromhex(fields["seed"])
            key_identifier = bytes.fromhex(fields["key_identifier"])
            height = _parse_uint(fields["height"], "height")
            next_leaf_index = _parse_uint(
                fields["next_leaf_index"], "next_leaf_index"
            )
            generation = _parse_uint(fields["generation"], "generation")
            root = bytes.fromhex(fields["root"])
            stored_checksum = bytes.fromhex(fields["checksum"])
        except (KeyError, ValueError) as error:
            raise ValueError(f"corrupt state: {error}") from error
        canonical = (
            f"{_STATE_HEADER}\n"
            f"seed={seed.hex()}\n"
            f"key_identifier={key_identifier.hex()}\n"
            f"height={height}\n"
            f"next_leaf_index={next_leaf_index}\n"
            f"generation={generation}\n"
            f"root={root.hex()}\n"
        )
        if not hmac.compare_digest(_checksum(canonical), stored_checksum):
            raise ValueError("corrupt state: checksum mismatch")
        return seed, key_identifier, height, next_leaf_index, generation, root

    @classmethod
    def load(cls, path: str) -> "QBCHBSPersistentSigner":
        with open(path, "r", encoding="utf-8") as handle:
            (
                seed,
                key_identifier,
                height,
                next_leaf_index,
                generation,
                root,
            ) = cls._parse_state_text(handle.read())
        signer = cls.__new__(cls)
        signer._path = path
        signer._seed = seed
        signer._key_identifier = key_identifier
        signer._height = height
        signer._next_leaf_index = next_leaf_index
        signer._generation = generation
        signer._root = root
        if height < 1 or height > MAX_HEIGHT:
            raise ValueError(f"height must be between 1 and {MAX_HEIGHT}")
        if next_leaf_index < 0 or next_leaf_index > (1 << height):
            raise ValueError("corrupt state: next_leaf_index beyond leaf count")
        signer._keypair = QBCHBSKeyPair(seed, key_identifier, height)
        if not hmac.compare_digest(signer._keypair.root, root):
            raise ValueError("root does not match seed, identifier, and height")
        hwm = cls._load_high_water_mark(path)
        if hwm is None:
            raise ValueError(
                "high-water mark sidecar missing; refusing to load "
                "(possible rollback: copy the .hwm file with the state)"
            )
        cls._check_not_ahead(hwm, root, next_leaf_index, generation)
        return signer

    @property
    def next_leaf_index(self) -> int:
        return self._next_leaf_index

    @property
    def remaining(self) -> int:
        return (1 << self._height) - self._next_leaf_index

    @property
    def root(self) -> bytes:
        return self._root

    def public_key(self) -> bytes:
        return self._keypair.public_key()

    def _canonical(self) -> str:
        return (
            f"{_STATE_HEADER}\n"
            f"seed={self._seed.hex()}\n"
            f"key_identifier={self._key_identifier.hex()}\n"
            f"height={self._height}\n"
            f"next_leaf_index={self._next_leaf_index}\n"
            f"generation={self._generation}\n"
            f"root={self._root.hex()}\n"
        )

    @staticmethod
    def _hwm_canonical(root: bytes, max_next_leaf_index: int, generation: int) -> str:
        return (
            f"{_HWM_HEADER}\n"
            f"root={root.hex()}\n"
            f"max_next_leaf_index={max_next_leaf_index}\n"
            f"generation={generation}\n"
        )

    @classmethod
    def _load_high_water_mark(cls, path: str) -> tuple[bytes, int, int] | None:
        try:
            with open(path + ".hwm", "r", encoding="utf-8") as handle:
                fields = _parse_fields(handle.read(), _HWM_HEADER)
        except FileNotFoundError:
            return None
        try:
            root = bytes.fromhex(fields["root"])
            max_next_leaf_index = _parse_uint(fields["max_next_leaf_index"], "max_next_leaf_index")
            generation = _parse_uint(fields["generation"], "generation")
            stored_checksum = bytes.fromhex(fields["checksum"])
        except (KeyError, ValueError) as error:
            raise ValueError(f"corrupt high-water mark: {error}") from error
        canonical = cls._hwm_canonical(root, max_next_leaf_index, generation)
        if not hmac.compare_digest(_checksum(canonical), stored_checksum):
            raise ValueError("corrupt high-water mark: checksum mismatch")
        return root, max_next_leaf_index, generation

    @staticmethod
    def _check_not_ahead(
        hwm: tuple[bytes, int, int], root: bytes, next_leaf_index: int, generation: int
    ) -> None:
        hwm_root, hwm_index, hwm_generation = hwm
        if not hmac.compare_digest(hwm_root, root):
            raise ValueError("high-water mark belongs to a different root")
        if hwm_index > next_leaf_index:
            raise ValueError(
                f"state rollback detected: high-water mark next_leaf_index "
                f"{hwm_index} is ahead of state {next_leaf_index}"
            )
        if hwm_generation > generation:
            raise ValueError(
                f"state rollback detected: high-water mark generation "
                f"{hwm_generation} is ahead of state {generation}"
            )

    def _save(self) -> None:
        if os.path.exists(self._path):
            with open(self._path, "r", encoding="utf-8") as handle:
                (
                    _seed,
                    _key_identifier,
                    _height,
                    existing_next_leaf_index,
                    existing_generation,
                    existing_root,
                ) = self._parse_state_text(handle.read())
            if hmac.compare_digest(existing_root, self._root) and (
                existing_next_leaf_index > self._next_leaf_index
                or existing_generation > self._generation
            ):
                raise ValueError("state rollback detected: on-disk state is newer")
        hwm = self._load_high_water_mark(self._path)
        if hwm is not None:
            self._check_not_ahead(
                hwm, self._root, self._next_leaf_index, self._generation
            )
        self._generation += 1
        # High-water mark first: a crash between writes fails closed.
        hwm_canonical = self._hwm_canonical(
            self._root, self._next_leaf_index, self._generation
        )
        _atomic_write(
            self._path + ".hwm",
            hwm_canonical + f"checksum={_checksum(hwm_canonical).hex()}\n",
        )
        canonical = self._canonical()
        _atomic_write(
            self._path, canonical + f"checksum={_checksum(canonical).hex()}\n"
        )

    def apply_external_mark(self, external_next_leaf_index: int) -> int:
        """Apply an external monotonic anchor: the vault
        ``nextLeafIndex`` read by the caller from a trusted chain source.

        If the mark is ahead of local state, local state skips forward
        to it and is persisted (state plus sidecar) before this returns,
        so no signature can be released below the mark. If the mark is
        at or behind local state, local state never moves backward. A
        mark at or beyond the leaf count fails closed. Local code
        cannot prove the mark is authentic; a stale or forged low mark
        gives no protection, and a forged high mark can only burn
        leaves. Returns the resulting next leaf index.
        """
        mark = _validate_external_mark(
            external_next_leaf_index, 1 << self._height
        )
        if mark > self._next_leaf_index:
            # Advance in memory first: if persisting fails, this process
            # still cannot hand out a leaf below the external mark.
            self._next_leaf_index = mark
            self._save()
        return self._next_leaf_index

    def sign_next_with_randomizer(
        self,
        digest: bytes,
        randomizer: bytes,
        external_next_leaf_index: int | None = None,
    ) -> tuple[int, bytes]:
        if len(digest) != 32:
            raise ValueError("digest must be exactly 32 bytes")
        if len(randomizer) != 32:
            raise ValueError("randomizer must be exactly 32 bytes")
        if external_next_leaf_index is not None:
            self.apply_external_mark(external_next_leaf_index)
        if self.remaining <= 0:
            raise ValueError("QBC-HBS tree exhausted: rotate to a new root key")
        leaf_index = self._next_leaf_index
        self._next_leaf_index += 1
        self._save()
        signature = self._keypair._sign_leaf(digest, leaf_index, randomizer)
        return leaf_index, signature

    def sign_next(
        self, digest: bytes, external_next_leaf_index: int | None = None
    ) -> tuple[int, bytes]:
        return self.sign_next_with_randomizer(
            digest,
            secrets.token_bytes(32),
            external_next_leaf_index=external_next_leaf_index,
        )


def verify_hbs(public_key: bytes, digest: bytes, signature: bytes) -> bool:
    """Verify a QBC-HBS v2 signature off-chain (mirror of the Solidity verifier)."""
    try:
        if len(public_key) != 128 or len(digest) != 32:
            return False
        version = int.from_bytes(public_key[0:32], "big")
        height = int.from_bytes(public_key[32:64], "big")
        key_identifier = public_key[64:96]
        root = public_key[96:128]
        if version != PUBLIC_KEY_VERSION or height < 1 or height > MAX_HEIGHT:
            return False
        head_words = 1 + 1 + CHAIN_COUNT + 1
        if len(signature) < head_words * 32 + 32:
            return False
        leaf_index = int.from_bytes(signature[0:32], "big")
        if leaf_index >= (1 << height):
            return False
        randomizer = signature[32:64]
        revealed = [
            signature[(2 + i) * 32:(3 + i) * 32] for i in range(CHAIN_COUNT)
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
        message_hash = _message_hash(
            key_identifier, height, leaf_index, randomizer, bytes(digest)
        )
        digits = _digits(message_hash)
        ends = [
            _advance(
                key_identifier,
                height,
                leaf_index,
                i,
                revealed[i],
                digits[i],
                CHAIN_STEPS - digits[i],
            )
            for i in range(CHAIN_COUNT)
        ]
        node = _leaf_hash(key_identifier, height, leaf_index, ends)
        position = leaf_index
        for level, sibling in enumerate(path):
            left_position = position & ~1
            if position % 2 == 0:
                node = _node_hash(
                    key_identifier, height, level, left_position, node, sibling
                )
            else:
                node = _node_hash(
                    key_identifier, height, level, left_position, sibling, node
                )
            position //= 2
        return hmac.compare_digest(node, root)
    except (ValueError, IndexError):
        return False
