"""Keccak-256 (Ethereum variant), implemented with the standard library only.

Note: ``hashlib.sha3_256`` is NIST SHA3-256, which uses different padding and
is NOT Ethereum Keccak-256. This module implements Keccak-f[1600] with the
original Keccak pad10*1 domain byte 0x01.
"""

_MASK64 = (1 << 64) - 1
_RATE = 136  # bytes, for 256-bit output / 512-bit capacity

_ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

# Rotation offsets r[x][y], flattened as index x + 5*y.
_ROTATIONS = (
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
)

# Pi permutation destination index for each lane.
_PI = (
    0, 10, 20, 5, 15,
    16, 1, 11, 21, 6,
    7, 17, 2, 12, 22,
    23, 8, 18, 3, 13,
    14, 24, 9, 19, 4,
)


def _rotl(value: int, shift: int) -> int:
    if shift == 0:
        return value & _MASK64
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f(state: list[int]) -> None:
    for rc in _ROUND_CONSTANTS:
        # Theta
        columns = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        for x in range(5):
            delta = columns[(x - 1) % 5] ^ _rotl(columns[(x + 1) % 5], 1)
            for y in range(5):
                state[x + 5 * y] ^= delta
        # Rho and Pi
        moved = [0] * 25
        for index, lane in enumerate(state):
            moved[_PI[index]] = _rotl(lane, _ROTATIONS[index])
        # Chi
        for y in range(5):
            row = moved[5 * y:5 * y + 5]
            for x in range(5):
                state[x + 5 * y] = (
                    row[x] ^ ((~row[(x + 1) % 5]) & row[(x + 2) % 5])
                ) & _MASK64
        # Iota
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Return the Ethereum Keccak-256 digest of ``data``."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    data = bytes(data)
    state = [0] * 25
    offset = 0
    while offset + _RATE <= len(data):
        block = data[offset:offset + _RATE]
        for lane in range(_RATE // 8):
            state[lane] ^= int.from_bytes(block[lane * 8:lane * 8 + 8], "little")
        _keccak_f(state)
        offset += _RATE
    tail = bytearray(data[offset:])
    tail.append(0x01)
    tail.extend(b"\x00" * (_RATE - len(tail)))
    tail[-1] |= 0x80
    for lane in range(_RATE // 8):
        state[lane] ^= int.from_bytes(tail[lane * 8:lane * 8 + 8], "little")
    _keccak_f(state)
    return b"".join(state[lane].to_bytes(8, "little") for lane in range(4))
