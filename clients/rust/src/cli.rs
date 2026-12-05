//! Command-line interface for the QBC Rust core.
//!
//! Commands: `keygen`, `inspect`, `remaining`, `intent-digest`,
//! `sign-intent`, `verify`, `rotate-plan`, `bench`, and `help`.
//!
//! Safety notes printed by the CLI itself: the state file contains the
//! seed (private key), signing burns a one-time leaf before the
//! signature is released, and QBC-HBS v2 is experimental and unaudited.

use std::fs;
use std::path::PathBuf;

use crate::bench::{benchmark_hbs, parameter_table, signature_size_bytes};
use crate::hex::{
    decode_hex, encode_hex_prefixed, format_u256_decimal, parse_address, parse_bytes32, parse_u256,
};
use crate::state::{rotation_plan, PersistentSigner, PersistentSignerState, RotationAction};
use crate::{algorithm_id, calldata_hash, verify_hbs, Action, Intent, VERIFIER_VERSION};

pub const USAGE: &str = "\
qbc - QBC Rust core (experimental QBC-HBS v2; not audited; no real funds)

USAGE:
  qbc keygen --state <path> [--height <1-16>] [--force]
  qbc inspect --state <path>
  qbc remaining --state <path>
  qbc intent-digest --chain-id <n> --vault <addr> --action <name> \
--target <addr> --token <addr> --amount <n> --value <n> --nonce <n> \
--expiry <n> --key-id <bytes32> [--data-hex <hex>]
  qbc sign-intent --state <path> --digest-hex <64 hex> \
[--external-next-leaf-index <n>]
  qbc verify --public-key-hex <hex> --digest-hex <64 hex> --signature-hex <hex>
  qbc rotate-plan --state <path> [--threshold <n>]
  qbc bench [--height <1-16>] [--iterations <n>]
  qbc help

Actions: withdraw-native, withdraw-token, execute, register-root-key,
rotate-root-key, revoke-root-key, schedule-policy, create-agent-session,
revoke-agent-session, cancel-recovery, cancel-policy.

The state file contains the seed (private key). Signing burns a
one-time leaf in persisted state before releasing the signature; a
signature in a reverted or unincluded transaction still burns its leaf.
--external-next-leaf-index is the vault nextLeafIndex anchor: read it
from a trusted vault/chain source before signing. The signer skips
forward to it and persists that state first; it never moves backward,
and a mark at or beyond the leaf count fails closed.";

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .map(|pair| pair[1].as_str())
}

fn required_flag<'a>(args: &'a [String], name: &str) -> Result<&'a str, String> {
    flag(args, name).ok_or_else(|| format!("missing required flag {name}\n\n{USAGE}"))
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|arg| arg == name)
}

fn parse_height(args: &[String], default: u8) -> Result<u8, String> {
    match flag(args, "--height") {
        Some(text) => text
            .parse::<u8>()
            .map_err(|_| format!("invalid --height value {text:?}")),
        None => Ok(default),
    }
}

fn state_path(args: &[String]) -> Result<PathBuf, String> {
    Ok(PathBuf::from(required_flag(args, "--state")?))
}

fn random_32() -> Result<[u8; 32], String> {
    crate::hbs::random_32().map_err(|message| message.to_string())
}

/// Strictly parse `sign-intent` flags. Unknown, duplicated, positional,
/// or valueless flags are errors: a typoed external-anchor flag must
/// never silently sign without the anchor.
fn sign_intent_flags(args: &[String]) -> Result<(PathBuf, [u8; 32], Option<usize>), String> {
    let mut state = None;
    let mut digest = None;
    let mut external_mark = None;
    let mut index = 0;
    while index < args.len() {
        let name = args[index].as_str();
        if !matches!(
            name,
            "--state" | "--digest-hex" | "--external-next-leaf-index"
        ) {
            return Err(format!("unknown sign-intent argument {name:?}\n\n{USAGE}"));
        }
        let value = args
            .get(index + 1)
            .filter(|value| !value.starts_with("--"))
            .ok_or_else(|| format!("missing value for {name}"))?;
        match name {
            "--state" => {
                if state.replace(PathBuf::from(value)).is_some() {
                    return Err("duplicate --state flag".to_string());
                }
            }
            "--digest-hex" => {
                if digest.replace(parse_bytes32(value)?).is_some() {
                    return Err("duplicate --digest-hex flag".to_string());
                }
            }
            "--external-next-leaf-index" => {
                let mark = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --external-next-leaf-index value {value:?}"))?;
                if external_mark.replace(mark).is_some() {
                    return Err("duplicate --external-next-leaf-index flag".to_string());
                }
            }
            _ => unreachable!(),
        }
        index += 2;
    }
    Ok((
        state.ok_or_else(|| format!("missing required flag --state\n\n{USAGE}"))?,
        digest.ok_or_else(|| format!("missing required flag --digest-hex\n\n{USAGE}"))?,
        external_mark,
    ))
}

fn action_from_name(name: &str) -> Result<Action, String> {
    Ok(match name {
        "withdraw-native" => Action::WithdrawNative,
        "withdraw-token" => Action::WithdrawToken,
        "execute" => Action::Execute,
        "register-root-key" => Action::RegisterRootKey,
        "rotate-root-key" => Action::RotateRootKey,
        "revoke-root-key" => Action::RevokeRootKey,
        "schedule-policy" => Action::SchedulePolicy,
        "create-agent-session" => Action::CreateAgentSession,
        "revoke-agent-session" => Action::RevokeAgentSession,
        "cancel-recovery" => Action::CancelRecovery,
        "cancel-policy" => Action::CancelPolicy,
        other => return Err(format!("unknown action {other:?}\n\n{USAGE}")),
    })
}

fn inspect_lines(state: &PersistentSignerState, public_key: &[u8]) -> String {
    format!(
        "root={}\nkey_identifier={}\nheight={}\nleaf_count={}\nnext_leaf_index={}\nremaining={}\nused_basis_points={}\ngeneration={}\npublic_key={}\nsignature_bytes={}",
        encode_hex_prefixed(&state.root),
        encode_hex_prefixed(&state.key_identifier),
        state.height,
        state.leaf_count(),
        state.next_leaf_index,
        state.remaining(),
        state.used_basis_points(),
        state.generation,
        encode_hex_prefixed(public_key),
        signature_size_bytes(state.height),
    )
}

/// Run one CLI invocation. Returns the text to print on stdout, or an
/// error message for stderr with a non-zero exit code.
pub fn run(args: &[String]) -> Result<String, String> {
    let Some(command) = args.first().map(|s| s.as_str()) else {
        return Ok(USAGE.to_string());
    };
    let rest = &args[1..];
    match command {
        "help" | "--help" | "-h" => Ok(USAGE.to_string()),
        "keygen" => {
            let path = state_path(rest)?;
            if path.exists() && !has_flag(rest, "--force") {
                return Err(format!(
                    "state file {} already exists; refusing to overwrite (use --force only if its leaves were never used)",
                    path.display()
                ));
            }
            if has_flag(rest, "--seed-hex") {
                return Err(
                    "--seed-hex was removed: seeds must not travel through command-line arguments; keygen always uses the OS CSPRNG"
                        .to_string(),
                );
            }
            if path.exists() && has_flag(rest, "--force") {
                // Explicit operator override: remove old state and its
                // sidecar so create() starts from a clean pair.
                let _ = fs::remove_file(&path);
                let _ = fs::remove_file(PersistentSignerState::high_water_mark_path(&path));
            }
            let height = parse_height(rest, 8)?;
            // Seed and key identifier are independent CSPRNG output.
            let seed = random_32()?;
            let key_identifier = random_32()?;
            let signer = PersistentSigner::create(&path, seed, key_identifier, height)
                .map_err(|e| e.to_string())?;
            Ok(format!(
                "created state={}\n{}\nwarning: state file contains the seed (private key); keep it secret and back it up without rollback",
                path.display(),
                inspect_lines(signer.state(), &signer.public_key())
            ))
        }
        "inspect" => {
            let path = state_path(rest)?;
            let (signer, report) = PersistentSigner::load(&path).map_err(|e| e.to_string())?;
            let mut out = inspect_lines(signer.state(), &signer.public_key());
            out.push_str(&format!(
                "\nhigh_water_mark_present={}",
                report.high_water_mark_present
            ));
            Ok(out)
        }
        "remaining" => {
            let path = state_path(rest)?;
            let (signer, _) = PersistentSigner::load(&path).map_err(|e| e.to_string())?;
            Ok(format!(
                "remaining={}\nnext_leaf_index={}\nleaf_count={}",
                signer.remaining(),
                signer.next_leaf_index(),
                signer.state().leaf_count()
            ))
        }
        "intent-digest" => {
            let data = match flag(rest, "--data-hex") {
                Some(text) => decode_hex(text)?,
                None => Vec::new(),
            };
            let intent = Intent {
                chain_id: parse_u256(required_flag(rest, "--chain-id")?)?,
                vault: parse_address(required_flag(rest, "--vault")?)?,
                action: action_from_name(required_flag(rest, "--action")?)?,
                target: parse_address(
                    flag(rest, "--target").unwrap_or("0x0000000000000000000000000000000000000000"),
                )?,
                calldata_hash: calldata_hash(&data),
                token: parse_address(
                    flag(rest, "--token").unwrap_or("0x0000000000000000000000000000000000000000"),
                )?,
                amount: parse_u256(flag(rest, "--amount").unwrap_or("0"))?,
                value: parse_u256(flag(rest, "--value").unwrap_or("0"))?,
                nonce: parse_u256(flag(rest, "--nonce").unwrap_or("0"))?,
                expiry: parse_u256(flag(rest, "--expiry").unwrap_or("0"))?,
                algorithm_id: algorithm_id(),
                verifier_version: VERIFIER_VERSION,
                key_id: parse_bytes32(required_flag(rest, "--key-id")?)?,
            };
            intent.validate(Some(&data)).map_err(|e| e.to_string())?;
            Ok(format!(
                "digest={}\ncalldata_hash={}\namount={}\nvalue={}",
                encode_hex_prefixed(&intent.digest()),
                encode_hex_prefixed(&intent.calldata_hash),
                format_u256_decimal(intent.amount),
                format_u256_decimal(intent.value),
            ))
        }
        "sign-intent" => {
            let (path, digest, external_mark) = sign_intent_flags(rest)?;
            let (mut signer, _) = PersistentSigner::load(&path).map_err(|e| e.to_string())?;
            let (leaf_index, signature) = match external_mark {
                Some(mark) => signer
                    .sign_next_with_external_mark(&digest, mark)
                    .map_err(|e| e.to_string())?,
                None => signer.sign_next(&digest).map_err(|e| e.to_string())?,
            };
            let external_line = match external_mark {
                Some(mark) => format!("external_next_leaf_index={mark}\n"),
                None => String::new(),
            };
            Ok(format!(
                "{external_line}leaf_index={}\nsignature={}\nremaining={}\nwarning: leaf {leaf_index} is burned even if the transaction reverts or is never included",
                leaf_index,
                encode_hex_prefixed(&signature),
                signer.remaining(),
            ))
        }
        "verify" => {
            let public_key = decode_hex(required_flag(rest, "--public-key-hex")?)?;
            let digest = parse_bytes32(required_flag(rest, "--digest-hex")?)?;
            let signature = decode_hex(required_flag(rest, "--signature-hex")?)?;
            if verify_hbs(&public_key, &digest, &signature) {
                Ok("valid=true".to_string())
            } else {
                Err("valid=false".to_string())
            }
        }
        "rotate-plan" => {
            let path = state_path(rest)?;
            let threshold = match flag(rest, "--threshold") {
                Some(text) => text
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --threshold value {text:?}"))?,
                None => 8,
            };
            let (signer, _) = PersistentSigner::load(&path).map_err(|e| e.to_string())?;
            let plan = rotation_plan(signer.state(), threshold);
            let action = match plan.action {
                RotationAction::Ok => "ok",
                RotationAction::RotateSoon => "rotate-soon",
                RotationAction::RotateNow => "rotate-now",
            };
            Ok(format!(
                "remaining={}\nleaf_count={}\nused_basis_points={}\naction={}\nsuggested_next_height={}",
                plan.remaining,
                plan.leaf_count,
                plan.used_basis_points,
                action,
                plan.suggested_next_height
            ))
        }
        "bench" => {
            let height = parse_height(rest, 4)?;
            let iterations = match flag(rest, "--iterations") {
                Some(text) => text
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --iterations value {text:?}"))?,
                None => 8,
            };
            let mut lines = Vec::new();
            for row in parameter_table(&[2, 4, 6, 8, 10, 12]) {
                lines.push(row.to_table_row());
            }
            // Deterministic benchmark seed: timing only, never a real key.
            let reports =
                benchmark_hbs([0x5a; 32], height, iterations).map_err(|e| e.to_string())?;
            for report in &reports {
                lines.push(report.to_table_row());
            }
            lines.push(format!(
                "signature_bytes={} public_key_bytes={}",
                signature_size_bytes(height),
                crate::bench::public_key_size_bytes()
            ));
            Ok(lines.join("\n"))
        }
        other => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::encode_hex;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    fn temp_state(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("qbc-cli-test-{}-{}", std::process::id(), name));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("signer.state")
    }

    #[test]
    fn keygen_sign_verify_flow() {
        let path = temp_state("flow");
        let path_text = path.to_string_lossy().to_string();
        // Seeds must not travel through command-line arguments.
        assert!(run(&args(&[
            "keygen",
            "--state",
            &path_text,
            "--height",
            "2",
            "--seed-hex",
            &encode_hex(&[11u8; 32]),
        ]))
        .is_err());
        let created = run(&args(&["keygen", "--state", &path_text, "--height", "2"])).unwrap();
        assert!(created.contains("remaining=4"));
        assert!(created.contains("key_identifier=0x"));
        // Refuses to overwrite without --force.
        assert!(run(&args(&["keygen", "--state", &path_text, "--height", "2"])).is_err());

        let digest = crate::keccak256(b"cli intent");
        let signed = run(&args(&[
            "sign-intent",
            "--state",
            &path_text,
            "--digest-hex",
            &encode_hex(&digest),
        ]))
        .unwrap();
        assert!(signed.contains("leaf_index=0"));
        assert!(signed.contains("remaining=3"));
        let signature_hex = signed
            .lines()
            .find_map(|line| line.strip_prefix("signature="))
            .unwrap()
            .to_string();

        let inspected = run(&args(&["inspect", "--state", &path_text])).unwrap();
        let public_key_hex = inspected
            .lines()
            .find_map(|line| line.strip_prefix("public_key="))
            .unwrap()
            .to_string();
        let verified = run(&args(&[
            "verify",
            "--public-key-hex",
            &public_key_hex,
            "--digest-hex",
            &encode_hex(&digest),
            "--signature-hex",
            &signature_hex,
        ]))
        .unwrap();
        assert_eq!(verified, "valid=true");
        // Tampered digest must fail.
        assert!(run(&args(&[
            "verify",
            "--public-key-hex",
            &public_key_hex,
            "--digest-hex",
            &encode_hex(&crate::keccak256(b"other")),
            "--signature-hex",
            &signature_hex,
        ]))
        .is_err());

        let remaining = run(&args(&["remaining", "--state", &path_text])).unwrap();
        assert!(remaining.contains("remaining=3"));
        let plan = run(&args(&[
            "rotate-plan",
            "--state",
            &path_text,
            "--threshold",
            "3",
        ]))
        .unwrap();
        assert!(plan.contains("action=rotate-now"));
    }

    #[test]
    fn sign_intent_external_mark_skips_ahead_and_fails_closed() {
        let path = temp_state("external-mark");
        let path_text = path.to_string_lossy().to_string();
        run(&args(&["keygen", "--state", &path_text, "--height", "2"])).unwrap();
        let digest = crate::keccak256(b"cli external mark");
        let signed = run(&args(&[
            "sign-intent",
            "--state",
            &path_text,
            "--digest-hex",
            &encode_hex(&digest),
            "--external-next-leaf-index",
            "2",
        ]))
        .unwrap();
        assert!(signed.contains("external_next_leaf_index=2"));
        assert!(signed.contains("leaf_index=2"));
        assert!(signed.contains("remaining=1"));
        // Exhausted external mark fails closed; no leaf is burned by it.
        assert!(run(&args(&[
            "sign-intent",
            "--state",
            &path_text,
            "--digest-hex",
            &encode_hex(&digest),
            "--external-next-leaf-index",
            "4",
        ]))
        .is_err());
        // A present anchor flag without a value must fail closed, not
        // silently sign without the anchor.
        assert!(run(&args(&[
            "sign-intent",
            "--state",
            &path_text,
            "--digest-hex",
            &encode_hex(&digest),
            "--external-next-leaf-index",
        ]))
        .is_err());
        // Typoed, duplicated, or unknown sign-intent flags must fail
        // closed instead of silently signing without the anchor.
        for bad_args in [
            vec![
                "sign-intent",
                "--state",
                &path_text,
                "--digest-hex",
                &encode_hex(&digest),
                "--external-next-leaf-indx",
                "3",
            ],
            vec![
                "sign-intent",
                "--state",
                &path_text,
                "--digest-hex",
                &encode_hex(&digest),
                "--external-next-leaf-index",
                "3",
                "--external-next-leaf-index",
                "3",
            ],
            vec![
                "sign-intent",
                "--state",
                &path_text,
                "--digest-hex",
                &encode_hex(&digest),
                "--unknown-flag",
                "3",
            ],
        ] {
            assert!(run(&args(&bad_args)).is_err());
        }
        let remaining = run(&args(&["remaining", "--state", &path_text])).unwrap();
        assert!(remaining.contains("next_leaf_index=3"));
    }

    #[test]
    fn intent_digest_and_bench_and_help() {
        let out = run(&args(&[
            "intent-digest",
            "--chain-id",
            "97",
            "--vault",
            "0x1111111111111111111111111111111111111111",
            "--action",
            "withdraw-native",
            "--target",
            "0x2222222222222222222222222222222222222222",
            "--amount",
            "1000",
            "--value",
            "1000",
            "--nonce",
            "7",
            "--expiry",
            "1900000000",
            "--key-id",
            &encode_hex(&[0xbbu8; 32]),
        ]))
        .unwrap();
        assert!(out.contains("digest=0x"));
        assert!(run(&args(&["bench", "--height", "2", "--iterations", "2"]))
            .unwrap()
            .contains("hbs_verify"));
        assert!(run(&args(&["help"])).unwrap().contains("USAGE"));
        assert!(run(&args(&["nope"])).is_err());
    }
}
