//! Persistent QBC-HBS key state with atomic saves and anti-rollback checks.
//!
//! QBC-HBS leaves are one-time: reusing a leaf after restoring an old
//! backup can leak enough chain values to forge signatures. This module
//! therefore treats state handling as part of the security design:
//!
//! * The next leaf index is incremented and **persisted before** a
//!   signature is released, so a crash burns a leaf instead of reusing it.
//! * Saves are atomic (write temp file, fsync, rename, fsync directory).
//! * A sidecar high-water-mark file records the largest next-leaf index
//!   ever saved for a root. Loading without the sidecar, or with an index
//!   below the high-water mark, fails closed with
//!   [`StateError::Rollback`]: copying only the state file must never
//!   silently reuse leaves.
//! * Saving over a newer on-disk state for the same root is refused.
//! * An external monotonic anchor (the vault `nextLeafIndex`, read by the
//!   caller from a trusted chain source) can skip local state forward
//!   before signing. This closes restoring state and sidecar together
//!   from an old backup, provided the supplied mark is authentic; local
//!   code cannot authenticate it.
//! * Files carry a Keccak checksum and are created with `0600`
//!   permissions on Unix. The checksum detects corruption; it is **not**
//!   encryption. The seed in the state file is the private key.
//!
//! EXPERIMENTAL: QBC-HBS v2 is not standardized or audited. Do not secure
//! real funds with this state format or signer. State files written for
//! QBC-HBS v1 or v0 use older headers and fail closed on load; generate a
//! fresh seed, identifier, and tree instead of migrating them.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::hex::{decode_hex_exact, encode_hex};
use crate::keccak::keccak256;
use crate::{QbcHbsKeyPair, MAX_HEIGHT};

const STATE_HEADER: &str = "QBC_HBS_STATE_V3";
const HWM_HEADER: &str = "QBC_HBS_HWM_V3";
const CHECKSUM_DOMAIN: &[u8] = b"QBC_HBS_STATE_CHECKSUM_V2";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateError {
    Io(String),
    Corrupt(String),
    Rollback(String),
    Exhausted,
    ExternalMarkExhausted {
        external_next_leaf_index: usize,
        leaf_count: usize,
    },
    InvalidHeight(u8),
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateError::Io(message) => write!(f, "state I/O error: {message}"),
            StateError::Corrupt(message) => write!(f, "corrupt state: {message}"),
            StateError::Rollback(message) => write!(f, "state rollback detected: {message}"),
            StateError::Exhausted => {
                write!(f, "QBC-HBS tree exhausted: rotate to a new root key")
            }
            StateError::ExternalMarkExhausted {
                external_next_leaf_index,
                leaf_count,
            } => write!(
                f,
                "external mark {external_next_leaf_index} is at or beyond leaf count {leaf_count}: tree exhausted, rotate to a new root key"
            ),
            StateError::InvalidHeight(height) => {
                write!(
                    f,
                    "height {height} outside supported range 1..={MAX_HEIGHT}"
                )
            }
        }
    }
}

impl std::error::Error for StateError {}

fn io_error(error: std::io::Error) -> StateError {
    StateError::Io(error.to_string())
}

fn checksum(canonical: &str) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(CHECKSUM_DOMAIN.len() + canonical.len());
    preimage.extend_from_slice(CHECKSUM_DOMAIN);
    preimage.extend_from_slice(canonical.as_bytes());
    keccak256(&preimage)
}

/// Serializable signer state. `seed` is secret key material; the manual
/// `Debug` implementation redacts it so formatting state cannot leak the
/// private key into logs.
#[derive(Clone, PartialEq, Eq)]
pub struct PersistentSignerState {
    pub seed: [u8; 32],
    pub key_identifier: [u8; 32],
    pub height: u8,
    pub next_leaf_index: usize,
    /// Monotonic save counter; helps detect restored older files.
    pub generation: u64,
    pub root: [u8; 32],
}

impl fmt::Debug for PersistentSignerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersistentSignerState")
            .field("seed", &"<redacted>")
            .field("key_identifier", &self.key_identifier)
            .field("height", &self.height)
            .field("next_leaf_index", &self.next_leaf_index)
            .field("generation", &self.generation)
            .field("root", &self.root)
            .finish()
    }
}

impl PersistentSignerState {
    /// Create fresh state for a seed. Computes the Merkle root, which is
    /// exponential in `height`; keep heights modest for interactive use.
    pub fn new(seed: [u8; 32], key_identifier: [u8; 32], height: u8) -> Result<Self, StateError> {
        let keypair = QbcHbsKeyPair::from_seed_and_identifier(seed, key_identifier, height)
            .map_err(|_| StateError::InvalidHeight(height))?;
        Ok(Self {
            seed,
            key_identifier,
            height,
            next_leaf_index: 0,
            generation: 0,
            root: keypair.root(),
        })
    }

    pub fn leaf_count(&self) -> usize {
        1usize << self.height
    }

    pub fn remaining(&self) -> usize {
        self.leaf_count().saturating_sub(self.next_leaf_index)
    }

    pub fn used_basis_points(&self) -> u32 {
        if self.leaf_count() == 0 {
            return 10_000;
        }
        ((self.next_leaf_index as u64 * 10_000) / self.leaf_count() as u64) as u32
    }

    fn canonical(&self) -> String {
        format!(
            "{STATE_HEADER}\nseed={}\nkey_identifier={}\nheight={}\nnext_leaf_index={}\ngeneration={}\nroot={}\n",
            encode_hex(&self.seed),
            encode_hex(&self.key_identifier),
            self.height,
            self.next_leaf_index,
            self.generation,
            encode_hex(&self.root),
        )
    }

    fn serialize(&self) -> String {
        let canonical = self.canonical();
        format!(
            "{canonical}checksum={}\n",
            encode_hex(&checksum(&canonical))
        )
    }

    fn parse(text: &str) -> Result<Self, StateError> {
        let corrupt = |message: &str| StateError::Corrupt(message.to_string());
        let mut lines = text.lines();
        if lines.next() != Some(STATE_HEADER) {
            return Err(corrupt("missing QBC_HBS_STATE_V3 header"));
        }
        let mut seed = None;
        let mut key_identifier = None;
        let mut height = None;
        let mut next_leaf_index = None;
        let mut generation = None;
        let mut root = None;
        let mut stored_checksum = None;
        let mut seen: Vec<&str> = Vec::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| corrupt("line without key=value"))?;
            if seen.contains(&key) {
                return Err(StateError::Corrupt(format!("duplicate field {key}")));
            }
            seen.push(key);
            match key {
                "seed" => {
                    seed =
                        Some(decode_hex_exact(value, "seed").map_err(|e| StateError::Corrupt(e))?)
                }
                "key_identifier" => {
                    key_identifier = Some(
                        decode_hex_exact(value, "key_identifier")
                            .map_err(|e| StateError::Corrupt(e))?,
                    )
                }
                "height" => {
                    height = Some(
                        value
                            .parse::<u8>()
                            .map_err(|_| corrupt("height is not a number"))?,
                    )
                }
                "next_leaf_index" => {
                    next_leaf_index = Some(
                        value
                            .parse::<usize>()
                            .map_err(|_| corrupt("next_leaf_index is not a number"))?,
                    )
                }
                "generation" => {
                    generation = Some(
                        value
                            .parse::<u64>()
                            .map_err(|_| corrupt("generation is not a number"))?,
                    )
                }
                "root" => {
                    root =
                        Some(decode_hex_exact(value, "root").map_err(|e| StateError::Corrupt(e))?)
                }
                "checksum" => {
                    stored_checksum = Some(
                        decode_hex_exact::<32>(value, "checksum")
                            .map_err(|e| StateError::Corrupt(e))?,
                    )
                }
                other => return Err(StateError::Corrupt(format!("unknown field {other}"))),
            }
        }
        let state = Self {
            seed: seed.ok_or_else(|| corrupt("missing seed"))?,
            key_identifier: key_identifier.ok_or_else(|| corrupt("missing key_identifier"))?,
            height: height.ok_or_else(|| corrupt("missing height"))?,
            next_leaf_index: next_leaf_index.ok_or_else(|| corrupt("missing next_leaf_index"))?,
            generation: generation.ok_or_else(|| corrupt("missing generation"))?,
            root: root.ok_or_else(|| corrupt("missing root"))?,
        };
        let stored = stored_checksum.ok_or_else(|| corrupt("missing checksum"))?;
        if checksum(&state.canonical()) != stored {
            return Err(corrupt("checksum mismatch"));
        }
        if state.height == 0 || state.height > MAX_HEIGHT {
            return Err(StateError::InvalidHeight(state.height));
        }
        if state.next_leaf_index > state.leaf_count() {
            return Err(corrupt("next_leaf_index beyond leaf count"));
        }
        Ok(state)
    }

    /// Recompute the root from seed+identifier+height and confirm it
    /// matches. Catches a state file whose seed or identifier was
    /// swapped under an old root.
    pub fn validate_root(&self) -> Result<QbcHbsKeyPair, StateError> {
        let keypair =
            QbcHbsKeyPair::from_seed_and_identifier(self.seed, self.key_identifier, self.height)
                .map_err(|_| StateError::InvalidHeight(self.height))?;
        if keypair.root() != self.root {
            return Err(StateError::Corrupt(
                "root does not match seed, identifier, and height".to_string(),
            ));
        }
        Ok(keypair)
    }

    /// Path of the high-water-mark sidecar for a state path.
    pub fn high_water_mark_path(state_path: &Path) -> PathBuf {
        let mut os = state_path.as_os_str().to_os_string();
        os.push(".hwm");
        PathBuf::from(os)
    }

    /// Atomically persist state, refusing to roll back a newer on-disk
    /// state or high-water mark for the same root.
    ///
    /// The high-water mark is written first: if the process crashes
    /// between the two writes, the next load fails closed instead of
    /// silently reusing a leaf.
    pub fn save(&mut self, path: &Path) -> Result<(), StateError> {
        if let Ok(existing_text) = fs::read_to_string(path) {
            let existing = Self::parse(&existing_text)?;
            if existing.root == self.root
                && (existing.next_leaf_index > self.next_leaf_index
                    || existing.generation > self.generation)
            {
                return Err(StateError::Rollback(format!(
                    "on-disk state is newer (next_leaf_index {}, generation {}) than this state ({}, {})",
                    existing.next_leaf_index,
                    existing.generation,
                    self.next_leaf_index,
                    self.generation
                )));
            }
        }
        if let Some(hwm) = HighWaterMark::load_if_present(path)? {
            hwm.check_not_ahead(self)?;
        }
        self.generation = self.generation.saturating_add(1);
        let hwm = HighWaterMark {
            root: self.root,
            max_next_leaf_index: self.next_leaf_index,
            generation: self.generation,
        };
        atomic_write(
            &Self::high_water_mark_path(path),
            hwm.serialize().as_bytes(),
        )?;
        atomic_write(path, self.serialize().as_bytes())?;
        Ok(())
    }

    /// Load and fully validate state, including root recomputation and
    /// the high-water-mark anti-rollback check.
    pub fn load(path: &Path) -> Result<(Self, LoadReport), StateError> {
        let text = fs::read_to_string(path).map_err(io_error)?;
        let state = Self::parse(&text)?;
        state.validate_root()?;
        let hwm = HighWaterMark::load_if_present(path)?.ok_or_else(|| {
            StateError::Rollback(
                "high-water mark sidecar missing; refusing to load (possible rollback: copy the .hwm file with the state)"
                    .to_string(),
            )
        })?;
        hwm.check_not_ahead(&state)?;
        let report = LoadReport {
            high_water_mark_present: true,
        };
        Ok((state, report))
    }
}

/// What a load observed. Loading without the high-water-mark sidecar
/// fails closed, so a successful load always reports it present; the
/// field stays for callers that display anti-rollback evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadReport {
    pub high_water_mark_present: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HighWaterMark {
    root: [u8; 32],
    max_next_leaf_index: usize,
    generation: u64,
}

impl HighWaterMark {
    fn canonical(&self) -> String {
        format!(
            "{HWM_HEADER}\nroot={}\nmax_next_leaf_index={}\ngeneration={}\n",
            encode_hex(&self.root),
            self.max_next_leaf_index,
            self.generation,
        )
    }

    fn serialize(&self) -> String {
        let canonical = self.canonical();
        format!(
            "{canonical}checksum={}\n",
            encode_hex(&checksum(&canonical))
        )
    }

    fn load_if_present(state_path: &Path) -> Result<Option<Self>, StateError> {
        let path = PersistentSignerState::high_water_mark_path(state_path);
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(io_error(error)),
        };
        let corrupt = |message: &str| StateError::Corrupt(message.to_string());
        let mut lines = text.lines();
        if lines.next() != Some(HWM_HEADER) {
            return Err(corrupt("missing QBC_HBS_HWM_V3 header"));
        }
        let mut root = None;
        let mut max_next_leaf_index = None;
        let mut generation = None;
        let mut stored_checksum = None;
        let mut seen: Vec<&str> = Vec::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| corrupt("hwm line without key=value"))?;
            if seen.contains(&key) {
                return Err(StateError::Corrupt(format!("duplicate hwm field {key}")));
            }
            seen.push(key);
            match key {
                "root" => {
                    root =
                        Some(decode_hex_exact(value, "root").map_err(|e| StateError::Corrupt(e))?)
                }
                "max_next_leaf_index" => {
                    max_next_leaf_index = Some(
                        value
                            .parse::<usize>()
                            .map_err(|_| corrupt("max_next_leaf_index is not a number"))?,
                    )
                }
                "generation" => {
                    generation = Some(
                        value
                            .parse::<u64>()
                            .map_err(|_| corrupt("generation is not a number"))?,
                    )
                }
                "checksum" => {
                    stored_checksum = Some(
                        decode_hex_exact::<32>(value, "checksum")
                            .map_err(|e| StateError::Corrupt(e))?,
                    )
                }
                other => return Err(StateError::Corrupt(format!("unknown hwm field {other}"))),
            }
        }
        let hwm = Self {
            root: root.ok_or_else(|| corrupt("hwm missing root"))?,
            max_next_leaf_index: max_next_leaf_index
                .ok_or_else(|| corrupt("hwm missing max_next_leaf_index"))?,
            generation: generation.ok_or_else(|| corrupt("hwm missing generation"))?,
        };
        let stored = stored_checksum.ok_or_else(|| corrupt("hwm missing checksum"))?;
        if checksum(&hwm.canonical()) != stored {
            return Err(corrupt("hwm checksum mismatch"));
        }
        Ok(Some(hwm))
    }

    fn check_not_ahead(&self, state: &PersistentSignerState) -> Result<(), StateError> {
        if self.root != state.root {
            return Err(StateError::Rollback(
                "high-water mark belongs to a different root".to_string(),
            ));
        }
        if self.max_next_leaf_index > state.next_leaf_index {
            return Err(StateError::Rollback(format!(
                "high-water mark next_leaf_index {} is ahead of state {}",
                self.max_next_leaf_index, state.next_leaf_index
            )));
        }
        if self.generation > state.generation {
            return Err(StateError::Rollback(format!(
                "high-water mark generation {} is ahead of state {}",
                self.generation, state.generation
            )));
        }
        Ok(())
    }
}

fn atomic_write(path: &Path, contents: &[u8]) -> Result<(), StateError> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        fs::create_dir_all(parent).map_err(io_error)?;
    }
    let mut temp_os = path.as_os_str().to_os_string();
    temp_os.push(format!(".tmp-{}", std::process::id()));
    let temp_path = PathBuf::from(temp_os);
    {
        let mut file = fs::File::create(&temp_path).map_err(io_error)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(io_error)?;
        }
        file.write_all(contents).map_err(io_error)?;
        file.sync_all().map_err(io_error)?;
    }
    fs::rename(&temp_path, path).map_err(io_error)?;
    #[cfg(unix)]
    {
        let dir_path = parent.unwrap_or_else(|| Path::new("."));
        if let Ok(dir) = fs::File::open(dir_path) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Rotation guidance derived from remaining leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationAction {
    Ok,
    RotateSoon,
    RotateNow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationPlan {
    pub remaining: usize,
    pub leaf_count: usize,
    pub used_basis_points: u32,
    pub action: RotationAction,
    /// Suggested height for the successor tree.
    pub suggested_next_height: u8,
}

/// Plan rotation: rotate now at/below `threshold` remaining leaves,
/// soon at/below twice the threshold. Never wait for exhaustion: the
/// rotation intent itself needs a leaf from the current tree.
pub fn rotation_plan(state: &PersistentSignerState, threshold: usize) -> RotationPlan {
    let remaining = state.remaining();
    let action = if remaining <= threshold {
        RotationAction::RotateNow
    } else if remaining <= threshold.saturating_mul(2) {
        RotationAction::RotateSoon
    } else {
        RotationAction::Ok
    };
    let suggested_next_height = if state.used_basis_points() >= 5_000 {
        (state.height + 1).min(MAX_HEIGHT)
    } else {
        state.height
    };
    RotationPlan {
        remaining,
        leaf_count: state.leaf_count(),
        used_basis_points: state.used_basis_points(),
        action,
        suggested_next_height,
    }
}

/// Result of applying an external monotonic anchor to a signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalMarkOutcome {
    pub previous_next_leaf_index: usize,
    pub external_next_leaf_index: usize,
    pub applied_next_leaf_index: usize,
}

/// A signer bound to a state file. Signing persists the burned leaf
/// before releasing the signature.
pub struct PersistentSigner {
    keypair: QbcHbsKeyPair,
    state: PersistentSignerState,
    path: PathBuf,
}

impl PersistentSigner {
    /// Create a new signer and persist its initial state.
    pub fn create(
        path: &Path,
        seed: [u8; 32],
        key_identifier: [u8; 32],
        height: u8,
    ) -> Result<Self, StateError> {
        if path.exists() {
            return Err(StateError::Io(format!(
                "state file {} already exists; refusing to overwrite",
                path.display()
            )));
        }
        let mut state = PersistentSignerState::new(seed, key_identifier, height)?;
        let keypair = state.validate_root()?;
        state.save(path)?;
        Ok(Self {
            keypair,
            state,
            path: path.to_path_buf(),
        })
    }

    /// Load an existing signer, enforcing anti-rollback checks.
    pub fn load(path: &Path) -> Result<(Self, LoadReport), StateError> {
        let (state, report) = PersistentSignerState::load(path)?;
        let keypair = state.validate_root()?;
        Ok((
            Self {
                keypair,
                state,
                path: path.to_path_buf(),
            },
            report,
        ))
    }

    pub fn state(&self) -> &PersistentSignerState {
        &self.state
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.keypair.public_key()
    }

    pub fn root(&self) -> [u8; 32] {
        self.keypair.root()
    }

    pub fn remaining(&self) -> usize {
        self.state.remaining()
    }

    pub fn next_leaf_index(&self) -> usize {
        self.state.next_leaf_index
    }

    /// Apply an external monotonic anchor: the vault `nextLeafIndex`
    /// read by the caller from a trusted chain source.
    ///
    /// If the mark is ahead of local state, local state skips forward to
    /// it and is persisted (state plus sidecar) before this returns, so
    /// no signature can be released below the mark. If the mark is at or
    /// behind local state, local state never moves backward. A mark at
    /// or beyond the leaf count fails closed. Local code cannot prove
    /// the mark is authentic; supplying a stale or forged low mark gives
    /// no protection, and a forged high mark can only burn leaves.
    pub fn apply_external_mark(
        &mut self,
        external_next_leaf_index: usize,
    ) -> Result<ExternalMarkOutcome, StateError> {
        let leaf_count = self.state.leaf_count();
        if external_next_leaf_index >= leaf_count {
            return Err(StateError::ExternalMarkExhausted {
                external_next_leaf_index,
                leaf_count,
            });
        }
        let previous_next_leaf_index = self.state.next_leaf_index;
        if external_next_leaf_index > previous_next_leaf_index {
            // Advance in memory first: if persisting fails, this process
            // still cannot hand out a leaf below the external mark.
            self.state.next_leaf_index = external_next_leaf_index;
            self.state.save(&self.path)?;
        }
        Ok(ExternalMarkOutcome {
            previous_next_leaf_index,
            external_next_leaf_index,
            applied_next_leaf_index: self.state.next_leaf_index,
        })
    }

    /// Sign a digest with the next leaf. The leaf is burned in persisted
    /// state first; if persisting fails, no signature is released and the
    /// in-memory index stays advanced so this process cannot reuse it.
    pub fn sign_next_with_randomizer(
        &mut self,
        digest: &[u8; 32],
        randomizer: &[u8; 32],
    ) -> Result<(usize, Vec<u8>), StateError> {
        if self.state.remaining() == 0 {
            return Err(StateError::Exhausted);
        }
        let leaf_index = self.state.next_leaf_index;
        self.state.next_leaf_index += 1;
        self.state.save(&self.path)?;
        let signature = self
            .keypair
            .sign_leaf(digest, leaf_index, randomizer)
            .map_err(|message| StateError::Corrupt(message.to_string()))?;
        Ok((leaf_index, signature))
    }

    /// Apply an external vault mark, then sign. The skip-ahead state is
    /// persisted before signing, and the signed leaf is burned in
    /// persisted state before the signature is released.
    pub fn sign_next_with_randomizer_and_external_mark(
        &mut self,
        digest: &[u8; 32],
        randomizer: &[u8; 32],
        external_next_leaf_index: usize,
    ) -> Result<(usize, Vec<u8>), StateError> {
        self.apply_external_mark(external_next_leaf_index)?;
        self.sign_next_with_randomizer(digest, randomizer)
    }

    /// Apply an external vault mark, then sign with a fresh CSPRNG
    /// randomizer.
    pub fn sign_next_with_external_mark(
        &mut self,
        digest: &[u8; 32],
        external_next_leaf_index: usize,
    ) -> Result<(usize, Vec<u8>), StateError> {
        self.apply_external_mark(external_next_leaf_index)?;
        self.sign_next(digest)
    }

    /// Sign with a fresh CSPRNG randomizer.
    pub fn sign_next(&mut self, digest: &[u8; 32]) -> Result<(usize, Vec<u8>), StateError> {
        let randomizer =
            crate::hbs::random_32().map_err(|message| StateError::Io(message.to_string()))?;
        self.sign_next_with_randomizer(digest, &randomizer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify_hbs;

    fn temp_state_path(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("qbc-state-test-{}-{}", std::process::id(), name));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("signer.state")
    }

    #[test]
    fn persistent_signer_burns_leaf_before_release_and_reloads() {
        let path = temp_state_path("burn");
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let mut signer = PersistentSigner::create(&path, seed, [0x20; 32], 2).unwrap();
        let public_key = signer.public_key();
        let digest = keccak256(b"intent");
        let (leaf, signature) = signer.sign_next(&digest).unwrap();
        assert_eq!(leaf, 0);
        assert!(verify_hbs(&public_key, &digest, &signature));
        assert_eq!(signer.remaining(), 3);

        let (reloaded, report) = PersistentSigner::load(&path).unwrap();
        assert!(report.high_water_mark_present);
        assert_eq!(reloaded.next_leaf_index(), 1);
        assert_eq!(reloaded.remaining(), 3);
    }

    #[test]
    fn rollback_to_old_state_file_is_rejected() {
        let path = temp_state_path("rollback");
        let seed = [7u8; 32];
        let mut signer = PersistentSigner::create(&path, seed, [0x20; 32], 2).unwrap();
        let stale_copy = fs::read_to_string(&path).unwrap();
        signer.sign_next(&keccak256(b"a")).unwrap();
        signer.sign_next(&keccak256(b"b")).unwrap();
        // Simulate restoring an old backup over the state file; the
        // high-water mark still remembers index 2.
        fs::write(&path, stale_copy).unwrap();
        match PersistentSigner::load(&path) {
            Err(StateError::Rollback(_)) => {}
            Err(other) => panic!("expected rollback error, got {other}"),
            Ok(_) => panic!("expected rollback error, load succeeded"),
        }
    }

    #[test]
    fn corrupted_state_is_rejected() {
        let path = temp_state_path("corrupt");
        let mut state = PersistentSignerState::new([9u8; 32], [0x20; 32], 2).unwrap();
        state.save(&path).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replace("height=2", "height=3")).unwrap();
        assert!(matches!(
            PersistentSignerState::load(&path),
            Err(StateError::Corrupt(_))
        ));
    }

    #[test]
    fn debug_output_redacts_seed() {
        let state = PersistentSignerState::new([0xab; 32], [0x20; 32], 2).unwrap();
        let debug = format!("{state:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("171"));
        assert!(!debug.contains("abab"));
    }

    #[test]
    fn rotation_plan_thresholds() {
        let mut state = PersistentSignerState::new([3u8; 32], [0x20; 32], 3).unwrap();
        assert_eq!(rotation_plan(&state, 1).action, RotationAction::Ok);
        state.next_leaf_index = 6;
        assert_eq!(rotation_plan(&state, 1).action, RotationAction::RotateSoon);
        state.next_leaf_index = 7;
        let plan = rotation_plan(&state, 1);
        assert_eq!(plan.action, RotationAction::RotateNow);
        assert_eq!(plan.remaining, 1);
    }
}
