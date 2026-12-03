//! Keccak-256 (Ethereum variant), dependency-free.
//!
//! Note: NIST SHA3-256 uses different padding and is NOT Ethereum
//! Keccak-256. This implements Keccak-f[1600] with the original Keccak
//! pad10*1 domain byte 0x01.

const RATE: usize = 136; // bytes, for 256-bit output / 512-bit capacity

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

// Rotation offsets r[x][y], flattened as index x + 5*y.
const ROTATIONS: [u32; 25] = [
    0, 1, 62, 28, 27, //
    36, 44, 6, 55, 20, //
    3, 10, 43, 25, 39, //
    41, 45, 15, 21, 8, //
    18, 2, 61, 56, 14,
];

// Pi permutation destination index for each lane.
const PI: [usize; 25] = [
    0, 10, 20, 5, 15, //
    16, 1, 11, 21, 6, //
    7, 17, 2, 12, 22, //
    23, 8, 18, 3, 13, //
    14, 24, 9, 19, 4,
];

fn keccak_f(state: &mut [u64; 25]) {
    for rc in ROUND_CONSTANTS {
        // Theta
        let mut columns = [0u64; 5];
        for x in 0..5 {
            columns[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let delta = columns[(x + 4) % 5] ^ columns[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= delta;
            }
        }
        // Rho and Pi
        let mut moved = [0u64; 25];
        for (index, lane) in state.iter().enumerate() {
            moved[PI[index]] = lane.rotate_left(ROTATIONS[index]);
        }
        // Chi
        for y in 0..5 {
            let row = [
                moved[5 * y],
                moved[5 * y + 1],
                moved[5 * y + 2],
                moved[5 * y + 3],
                moved[5 * y + 4],
            ];
            for x in 0..5 {
                state[x + 5 * y] = row[x] ^ ((!row[(x + 1) % 5]) & row[(x + 2) % 5]);
            }
        }
        // Iota
        state[0] ^= rc;
    }
}

fn absorb(state: &mut [u64; 25], block: &[u8]) {
    debug_assert_eq!(block.len(), RATE);
    for lane in 0..RATE / 8 {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&block[lane * 8..lane * 8 + 8]);
        state[lane] ^= u64::from_le_bytes(bytes);
    }
    keccak_f(state);
}

/// Return the Ethereum Keccak-256 digest of `data`.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];
    let mut chunks = data.chunks_exact(RATE);
    for block in &mut chunks {
        absorb(&mut state, block);
    }
    let mut tail = [0u8; RATE];
    let remainder = chunks.remainder();
    tail[..remainder.len()].copy_from_slice(remainder);
    tail[remainder.len()] = 0x01;
    tail[RATE - 1] |= 0x80;
    absorb(&mut state, &tail);

    let mut out = [0u8; 32];
    for lane in 0..4 {
        out[lane * 8..lane * 8 + 8].copy_from_slice(&state[lane].to_le_bytes());
    }
    out
}
