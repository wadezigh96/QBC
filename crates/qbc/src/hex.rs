//! Hex and scalar parsing helpers for the QBC Rust core.
//!
//! These are deliberately dependency-free and strict: malformed input is
//! rejected instead of being silently truncated, because a truncated seed,
//! digest, or address in a signing tool is a safety bug, not a convenience.

use crate::U256;

/// Encode bytes as lowercase hex without a `0x` prefix.
pub fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Encode bytes as lowercase hex with a `0x` prefix.
pub fn encode_hex_prefixed(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2 + 2);
    out.push_str("0x");
    out.push_str(&encode_hex(bytes));
    out
}

fn nibble(ch: u8) -> Result<u8, String> {
    match ch {
        b'0'..=b'9' => Ok(ch - b'0'),
        b'a'..=b'f' => Ok(ch - b'a' + 10),
        b'A'..=b'F' => Ok(ch - b'A' + 10),
        _ => Err(format!("invalid hex character {:?}", ch as char)),
    }
}

/// Decode hex with an optional `0x` prefix. Odd-length input is rejected.
pub fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    let text = input.trim();
    let text = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if text.len() % 2 != 0 {
        return Err("hex input must have an even number of digits".to_string());
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Ok(out)
}

/// Decode hex that must be exactly `N` bytes.
pub fn decode_hex_exact<const N: usize>(input: &str, what: &str) -> Result<[u8; N], String> {
    let decoded = decode_hex(input)?;
    decoded
        .try_into()
        .map_err(|_| format!("{what} must be exactly {N} bytes"))
}

/// Parse a 20-byte EVM address from hex.
pub fn parse_address(input: &str) -> Result<[u8; 20], String> {
    decode_hex_exact(input, "address")
}

/// Parse a 32-byte hash / identifier from hex.
pub fn parse_bytes32(input: &str) -> Result<[u8; 32], String> {
    decode_hex_exact(input, "bytes32 value")
}

/// Parse a `U256` from decimal, or from hex with a `0x` prefix.
/// Overflow beyond 256 bits is rejected.
pub fn parse_u256(input: &str) -> Result<U256, String> {
    let text = input.trim();
    if text.is_empty() {
        return Err("empty numeric input".to_string());
    }
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        if hex.is_empty() || hex.len() > 64 {
            return Err("hex U256 must have between 1 and 64 digits".to_string());
        }
        let padded = format!("{hex:0>64}");
        return Ok(U256(decode_hex_exact(&padded, "U256")?));
    }
    // Decimal: accumulate with overflow checks in base 2^32 limbs.
    let mut limbs = [0u32; 8]; // little-endian limbs
    for ch in text.bytes() {
        if !ch.is_ascii_digit() {
            return Err(format!("invalid decimal character {:?}", ch as char));
        }
        let mut carry = (ch - b'0') as u64;
        for limb in limbs.iter_mut() {
            let value = (*limb as u64) * 10 + carry;
            *limb = (value & 0xffff_ffff) as u32;
            carry = value >> 32;
        }
        if carry != 0 {
            return Err("decimal value exceeds 256 bits".to_string());
        }
    }
    let mut bytes = [0u8; 32];
    for (i, limb) in limbs.iter().enumerate() {
        bytes[28 - i * 4..32 - i * 4].copy_from_slice(&limb.to_be_bytes());
    }
    Ok(U256(bytes))
}

/// Format a `U256` as a decimal string (for CLI display).
pub fn format_u256_decimal(value: U256) -> String {
    if value.is_zero() {
        return "0".to_string();
    }
    let mut limbs = [0u32; 8];
    for i in 0..8 {
        limbs[i] = u32::from_be_bytes([
            value.0[28 - i * 4],
            value.0[29 - i * 4],
            value.0[30 - i * 4],
            value.0[31 - i * 4],
        ]);
    }
    let mut digits = Vec::new();
    while limbs.iter().any(|limb| *limb != 0) {
        let mut remainder = 0u64;
        for limb in limbs.iter_mut().rev() {
            let current = (remainder << 32) | (*limb as u64);
            *limb = (current / 10) as u32;
            remainder = current % 10;
        }
        digits.push(b'0' + remainder as u8);
    }
    digits.reverse();
    String::from_utf8(digits).expect("decimal digits are ASCII")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip_and_rejections() {
        assert_eq!(encode_hex(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(decode_hex("0x00ABff").unwrap(), vec![0x00, 0xab, 0xff]);
        assert!(decode_hex("abc").is_err());
        assert!(decode_hex("zz").is_err());
        assert!(parse_address("0x1234").is_err());
    }

    #[test]
    fn u256_decimal_and_hex() {
        assert_eq!(
            parse_u256("1000000000000000000").unwrap(),
            U256::from_u128(1_000_000_000_000_000_000)
        );
        assert_eq!(parse_u256("0xff").unwrap(), U256::from_u128(255));
        assert_eq!(
            format_u256_decimal(U256::from_u128(1_000_000_000_000_000_000)),
            "1000000000000000000"
        );
        assert!(parse_u256("12a3").is_err());
        // 2^256 must overflow.
        assert!(parse_u256(
            "115792089237316195423570985008687907853269984665640564039457584007913129639936"
        )
        .is_err());
    }
}
