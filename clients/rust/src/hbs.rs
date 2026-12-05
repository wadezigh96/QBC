//! QBC-HBS v2: original experimental stateful hash-based signatures.
//!
//! Each one-time leaf holds 67 Keccak-256 hash chains. A randomized,
//! context-bound message hash is split into 64 nibbles plus a 3-nibble
//! checksum of the complements; signing reveals each chain value at the
//! position named by its nibble, and verification hashes forward to the
//! committed chain ends. Every chain step binds the key identifier, tree
//! height, leaf index, chain index, and step index (the LMS I||q||i||j
//! pattern, without claiming to be LMS), and leaf/node hashes bind the
//! key identifier and height too. The key identifier is independent
//! random data generated with the seed, not derived from it, so the
//! public key carries no cheap seed-guessing oracle and the same seed
//! with a fresh identifier yields independent leaves. Leaf commitments
//! sit under a Merkle root, which is the public key together with the
//! tree height and key identifier. Each leaf index may be used exactly
//! once; the vault persists a high-water mark and accepts gaps left by
//! burned leaves.
//!
//! This is an experimental construction based on hash preimage resistance.
//! It is not a standardized or audited algorithm, is not proven
//! quantum-proof forever, and must not secure real funds without
//! independent cryptanalysis and audit. See
//! docs/QBC-HBS-V2-SECURITY-ANALYSIS.md for the threat model and measured
//! generic margins.

use crate::keccak::keccak256;

pub const CHAIN_COUNT: usize = 67;
pub const CHAIN_STEPS: u8 = 15;
pub const MAX_HEIGHT: u8 = 16;
pub const VERIFIER_VERSION: u32 = 3;
pub const PUBLIC_KEY_VERSION: u8 = 2;

/// Algorithm ID registered in the vault: `keccak256("QBC-HBS-V2")`.
pub fn algorithm_id() -> [u8; 32] {
    keccak256(b"QBC-HBS-V2")
}

const SECRET_DOMAIN: &[u8] = b"QBC_HBS_SECRET_V2";
const CHAIN_DOMAIN: &[u8] = b"QBC_HBS_CHAIN_V2";
const LEAF_DOMAIN: &[u8] = b"QBC_HBS_LEAF_V2";
const NODE_DOMAIN: &[u8] = b"QBC_HBS_NODE_V2";
const MESG_DOMAIN: &[u8] = b"QBC_HBS_MESG_V2";

/// Randomized, context-bound message hash whose nibbles drive the
/// chains. The randomizer is fresh CSPRNG output per signature, never
/// derived from the seed, so revealing it creates no seed oracle and
/// digit patterns cannot be precomputed for a shaped intent.
fn message_hash(
    key_identifier: &[u8; 32],
    height: u8,
    leaf_index: u32,
    randomizer: &[u8; 32],
    digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(MESG_DOMAIN.len() + 32 + 1 + 4 + 32 + 32);
    preimage.extend_from_slice(MESG_DOMAIN);
    preimage.extend_from_slice(key_identifier);
    preimage.push(height);
    preimage.extend_from_slice(&leaf_index.to_be_bytes());
    preimage.extend_from_slice(randomizer);
    preimage.extend_from_slice(digest);
    keccak256(&preimage)
}

/// Fresh 32 bytes from the operating system CSPRNG, failing closed.
pub(crate) fn random_32() -> Result<[u8; 32], &'static str> {
    use std::io::Read;
    let mut bytes = [0u8; 32];
    let mut file =
        std::fs::File::open("/dev/urandom").map_err(|_| "CSPRNG unavailable (/dev/urandom)")?;
    file.read_exact(&mut bytes)
        .map_err(|_| "CSPRNG read failed (/dev/urandom)")?;
    Ok(bytes)
}

fn chain_hash(
    key_identifier: &[u8; 32],
    height: u8,
    leaf_index: u32,
    chain_index: u16,
    step: u8,
    value: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(CHAIN_DOMAIN.len() + 32 + 1 + 4 + 2 + 1 + 32);
    preimage.extend_from_slice(CHAIN_DOMAIN);
    preimage.extend_from_slice(key_identifier);
    preimage.push(height);
    preimage.extend_from_slice(&leaf_index.to_be_bytes());
    preimage.extend_from_slice(&chain_index.to_be_bytes());
    preimage.push(step);
    preimage.extend_from_slice(value);
    keccak256(&preimage)
}

fn advance(
    key_identifier: &[u8; 32],
    height: u8,
    leaf_index: u32,
    chain_index: u16,
    mut value: [u8; 32],
    start_step: u8,
    steps: u8,
) -> [u8; 32] {
    for step in start_step..start_step + steps {
        value = chain_hash(
            key_identifier,
            height,
            leaf_index,
            chain_index,
            step,
            &value,
        );
    }
    value
}

fn digits(digest: &[u8; 32]) -> [u8; CHAIN_COUNT] {
    let mut out = [0u8; CHAIN_COUNT];
    let mut checksum: u16 = 0;
    for (i, byte) in digest.iter().enumerate() {
        out[2 * i] = byte >> 4;
        out[2 * i + 1] = byte & 0x0f;
        checksum += (CHAIN_STEPS - out[2 * i]) as u16;
        checksum += (CHAIN_STEPS - out[2 * i + 1]) as u16;
    }
    out[64] = ((checksum >> 8) & 0x0f) as u8;
    out[65] = ((checksum >> 4) & 0x0f) as u8;
    out[66] = (checksum & 0x0f) as u8;
    out
}

fn leaf_hash(
    key_identifier: &[u8; 32],
    height: u8,
    leaf_index: u32,
    chain_ends: &[[u8; 32]; CHAIN_COUNT],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(LEAF_DOMAIN.len() + 32 + 1 + 4 + CHAIN_COUNT * 32);
    preimage.extend_from_slice(LEAF_DOMAIN);
    preimage.extend_from_slice(key_identifier);
    preimage.push(height);
    preimage.extend_from_slice(&leaf_index.to_be_bytes());
    for end in chain_ends {
        preimage.extend_from_slice(end);
    }
    keccak256(&preimage)
}

/// Merkle node hash binding the key, tree height, level (0 = leaf
/// pairs), and the left node's position at that level.
fn node_hash(
    key_identifier: &[u8; 32],
    height: u8,
    level: u8,
    position: u32,
    left: &[u8; 32],
    right: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(NODE_DOMAIN.len() + 32 + 1 + 1 + 4 + 64);
    preimage.extend_from_slice(NODE_DOMAIN);
    preimage.extend_from_slice(key_identifier);
    preimage.push(height);
    preimage.push(level);
    preimage.extend_from_slice(&position.to_be_bytes());
    preimage.extend_from_slice(left);
    preimage.extend_from_slice(right);
    keccak256(&preimage)
}

fn merkle_root(key_identifier: &[u8; 32], height: u8, leaves: &[[u8; 32]]) -> [u8; 32] {
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    let mut depth: u8 = 0;
    while level.len() > 1 {
        level = level
            .chunks_exact(2)
            .enumerate()
            .map(|(i, pair)| {
                node_hash(
                    key_identifier,
                    height,
                    depth,
                    (i * 2) as u32,
                    &pair[0],
                    &pair[1],
                )
            })
            .collect();
        depth += 1;
    }
    level[0]
}

fn merkle_path(
    key_identifier: &[u8; 32],
    height: u8,
    leaves: &[[u8; 32]],
    index: usize,
) -> Vec<[u8; 32]> {
    let mut path = Vec::new();
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    let mut position = index;
    let mut depth: u8 = 0;
    while level.len() > 1 {
        path.push(level[position ^ 1]);
        level = level
            .chunks_exact(2)
            .enumerate()
            .map(|(i, pair)| {
                node_hash(
                    key_identifier,
                    height,
                    depth,
                    (i * 2) as u32,
                    &pair[0],
                    &pair[1],
                )
            })
            .collect();
        position /= 2;
        depth += 1;
    }
    path
}

fn word_usize(value: usize) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&(value as u64).to_be_bytes());
    word
}

/// Deterministic QBC-HBS v2 keypair from a seed and key identifier.
/// The seed is the private key; keep it secret. The identifier is public
/// but must be generated with a CSPRNG and never reused with the same
/// seed: it separates keys that accidentally share a seed.
pub struct QbcHbsKeyPair {
    seed: [u8; 32],
    height: u8,
    key_identifier: [u8; 32],
    leaves: Vec<[u8; 32]>,
    root: [u8; 32],
}

impl QbcHbsKeyPair {
    pub fn from_seed_and_identifier(
        seed: [u8; 32],
        key_identifier: [u8; 32],
        height: u8,
    ) -> Result<Self, &'static str> {
        if height == 0 || height > MAX_HEIGHT {
            return Err("height must be between 1 and 16");
        }
        let mut keypair = Self {
            seed,
            height,
            key_identifier,
            leaves: Vec::new(),
            root: [0u8; 32],
        };
        keypair.leaves = (0..keypair.leaf_count())
            .map(|i| keypair.leaf_commitment(i as u32))
            .collect();
        keypair.root = merkle_root(&keypair.key_identifier, height, &keypair.leaves);
        Ok(keypair)
    }

    pub fn leaf_count(&self) -> usize {
        1usize << self.height
    }

    pub fn height(&self) -> u8 {
        self.height
    }

    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    pub fn key_identifier(&self) -> [u8; 32] {
        self.key_identifier
    }

    /// ABI-encoded `(uint8 version=2, uint8 height, bytes32
    /// key_identifier, bytes32 root)`.
    pub fn public_key(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&word_usize(PUBLIC_KEY_VERSION as usize));
        out.extend_from_slice(&word_usize(self.height as usize));
        out.extend_from_slice(&self.key_identifier);
        out.extend_from_slice(&self.root);
        out
    }

    fn chain_start(&self, leaf_index: u32, chain_index: u16) -> [u8; 32] {
        let mut preimage = Vec::with_capacity(SECRET_DOMAIN.len() + 32 + 32 + 1 + 4 + 2);
        preimage.extend_from_slice(SECRET_DOMAIN);
        preimage.extend_from_slice(&self.seed);
        preimage.extend_from_slice(&self.key_identifier);
        preimage.push(self.height);
        preimage.extend_from_slice(&leaf_index.to_be_bytes());
        preimage.extend_from_slice(&chain_index.to_be_bytes());
        keccak256(&preimage)
    }

    fn leaf_commitment(&self, leaf_index: u32) -> [u8; 32] {
        let mut ends = [[0u8; 32]; CHAIN_COUNT];
        for (chain, end) in ends.iter_mut().enumerate() {
            *end = advance(
                &self.key_identifier,
                self.height,
                leaf_index,
                chain as u16,
                self.chain_start(leaf_index, chain as u16),
                0,
                CHAIN_STEPS,
            );
        }
        leaf_hash(&self.key_identifier, self.height, leaf_index, &ends)
    }

    /// Sign with one leaf. Crate-private: go through `QbcHbsSigner` so
    /// leaves are handed out exactly once, in order.
    pub(crate) fn sign_leaf(
        &self,
        digest: &[u8; 32],
        leaf_index: usize,
        randomizer: &[u8; 32],
    ) -> Result<Vec<u8>, &'static str> {
        if leaf_index >= self.leaf_count() {
            return Err("leaf_index out of range (tree exhausted or invalid)");
        }
        let message = message_hash(
            &self.key_identifier,
            self.height,
            leaf_index as u32,
            randomizer,
            digest,
        );
        let digits = digits(&message);
        let head_words = 1 + 1 + CHAIN_COUNT + 1;
        let path = merkle_path(&self.key_identifier, self.height, &self.leaves, leaf_index);
        let mut out = Vec::with_capacity((head_words + 1 + path.len()) * 32);
        out.extend_from_slice(&word_usize(leaf_index));
        out.extend_from_slice(randomizer);
        for chain in 0..CHAIN_COUNT {
            let revealed = advance(
                &self.key_identifier,
                self.height,
                leaf_index as u32,
                chain as u16,
                self.chain_start(leaf_index as u32, chain as u16),
                0,
                digits[chain],
            );
            out.extend_from_slice(&revealed);
        }
        out.extend_from_slice(&word_usize(head_words * 32));
        out.extend_from_slice(&word_usize(path.len()));
        for node in &path {
            out.extend_from_slice(node);
        }
        Ok(out)
    }
}

/// In-memory signer that hands out leaves in order, exactly once each.
/// Warning: this signer keeps no durable state; restarting it with the
/// same keypair reuses leaves. Prefer `PersistentSigner`, which persists
/// the burned leaf before releasing each signature and refuses to load
/// without its high-water-mark sidecar. A signature revealed in a
/// reverted or unincluded transaction still burns its leaf. Never reuse
/// one seed+identifier pair across trees, heights, or vaults.
pub struct QbcHbsSigner {
    keypair: QbcHbsKeyPair,
    next_leaf_index: usize,
}

impl QbcHbsSigner {
    pub fn new(keypair: QbcHbsKeyPair) -> Self {
        Self {
            keypair,
            next_leaf_index: 0,
        }
    }

    pub fn with_next_leaf_index(
        keypair: QbcHbsKeyPair,
        next_leaf_index: usize,
    ) -> Result<Self, &'static str> {
        if next_leaf_index > keypair.leaf_count() {
            return Err("next_leaf_index out of range");
        }
        Ok(Self {
            keypair,
            next_leaf_index,
        })
    }

    pub fn next_leaf_index(&self) -> usize {
        self.next_leaf_index
    }

    pub fn remaining(&self) -> usize {
        self.keypair.leaf_count() - self.next_leaf_index
    }

    /// Apply an external monotonic anchor (vault `nextLeafIndex` read by
    /// the caller from a trusted chain source). Skips forward only;
    /// never moves backward. A mark at or beyond the leaf count fails
    /// closed. This in-memory signer persists nothing, so prefer
    /// `PersistentSigner` for real state handling.
    pub fn apply_external_mark(
        &mut self,
        external_next_leaf_index: usize,
    ) -> Result<usize, &'static str> {
        if external_next_leaf_index >= self.keypair.leaf_count() {
            return Err(
                "external mark at or beyond leaf count: tree exhausted, rotate to a new root key",
            );
        }
        if external_next_leaf_index > self.next_leaf_index {
            self.next_leaf_index = external_next_leaf_index;
        }
        Ok(self.next_leaf_index)
    }

    pub fn sign_next_with_randomizer_and_external_mark(
        &mut self,
        digest: &[u8; 32],
        randomizer: &[u8; 32],
        external_next_leaf_index: usize,
    ) -> Result<Vec<u8>, &'static str> {
        self.apply_external_mark(external_next_leaf_index)?;
        self.sign_next_with_randomizer(digest, randomizer)
    }

    pub fn sign_next_with_randomizer(
        &mut self,
        digest: &[u8; 32],
        randomizer: &[u8; 32],
    ) -> Result<Vec<u8>, &'static str> {
        if self.remaining() == 0 {
            return Err("QBC-HBS tree exhausted: rotate to a new root key");
        }
        // Burn the leaf in memory before signing, mirroring the
        // persistent signer: a failure after this point must not make
        // this process hand the same leaf out again.
        let leaf_index = self.next_leaf_index;
        self.next_leaf_index += 1;
        self.keypair.sign_leaf(digest, leaf_index, randomizer)
    }

    /// Sign with a fresh CSPRNG randomizer.
    pub fn sign_next(&mut self, digest: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
        let randomizer = random_32()?;
        self.sign_next_with_randomizer(digest, &randomizer)
    }
}

/// Verify a QBC-HBS v2 signature off-chain (mirror of the Solidity verifier).
pub fn verify_hbs(public_key: &[u8], digest: &[u8; 32], signature: &[u8]) -> bool {
    if public_key.len() != 128 {
        return false;
    }
    let version = word_to_usize(&public_key[0..32]);
    let height = word_to_usize(&public_key[32..64]);
    if version != Some(PUBLIC_KEY_VERSION as usize) {
        return false;
    }
    let height = match height {
        Some(h) if (1..=MAX_HEIGHT as usize).contains(&h) => h,
        _ => return false,
    };
    let mut key_identifier = [0u8; 32];
    key_identifier.copy_from_slice(&public_key[64..96]);
    let mut root = [0u8; 32];
    root.copy_from_slice(&public_key[96..128]);

    let head_words = 1 + 1 + CHAIN_COUNT + 1;
    if signature.len() < head_words * 32 + 32 {
        return false;
    }
    let leaf_index = match word_to_usize(&signature[0..32]) {
        Some(i) if i < (1usize << height) => i,
        _ => return false,
    };
    let mut randomizer = [0u8; 32];
    randomizer.copy_from_slice(&signature[32..64]);
    let offset = match word_to_usize(&signature[(head_words - 1) * 32..head_words * 32]) {
        Some(o) if o == head_words * 32 => o,
        _ => return false,
    };
    let path_length = match word_to_usize(&signature[offset..offset + 32]) {
        Some(n) if n == height => n,
        _ => return false,
    };
    if signature.len() != offset + 32 + path_length * 32 {
        return false;
    }

    let message = message_hash(
        &key_identifier,
        height as u8,
        leaf_index as u32,
        &randomizer,
        digest,
    );
    let digits = digits(&message);
    let mut ends = [[0u8; 32]; CHAIN_COUNT];
    for chain in 0..CHAIN_COUNT {
        let mut revealed = [0u8; 32];
        revealed.copy_from_slice(&signature[(2 + chain) * 32..(3 + chain) * 32]);
        ends[chain] = advance(
            &key_identifier,
            height as u8,
            leaf_index as u32,
            chain as u16,
            revealed,
            digits[chain],
            CHAIN_STEPS - digits[chain],
        );
    }
    let mut node = leaf_hash(&key_identifier, height as u8, leaf_index as u32, &ends);
    let mut position = leaf_index;
    for level in 0..path_length {
        let mut sibling = [0u8; 32];
        sibling.copy_from_slice(&signature[offset + 32 + level * 32..offset + 64 + level * 32]);
        let left_position = (position & !1) as u32;
        node = if position % 2 == 0 {
            node_hash(
                &key_identifier,
                height as u8,
                level as u8,
                left_position,
                &node,
                &sibling,
            )
        } else {
            node_hash(
                &key_identifier,
                height as u8,
                level as u8,
                left_position,
                &sibling,
                &node,
            )
        };
        position /= 2;
    }
    // Constant-time comparison: the root is public, but keep the habit.
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= node[i] ^ root[i];
    }
    diff == 0
}

/// Randomizer carried by a signature, if the encoding is long enough.
pub fn signature_randomizer(signature: &[u8]) -> Option<[u8; 32]> {
    if signature.len() < 64 {
        return None;
    }
    let mut randomizer = [0u8; 32];
    randomizer.copy_from_slice(&signature[32..64]);
    Some(randomizer)
}

fn word_to_usize(word: &[u8]) -> Option<usize> {
    if word.len() != 32 || word[..24] != [0u8; 24] {
        return None;
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&word[24..]);
    usize::try_from(u64::from_be_bytes(bytes)).ok()
}
