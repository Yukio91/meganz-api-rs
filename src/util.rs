//! Small encoding and serialization helpers shared by the crate.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;

use crate::error::Error;

/// Encodes bytes as URL-safe base64 without padding (MEGA's `a32`/`a64` style).
pub fn base64_url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decodes base64 in any MEGA-accepted form: URL-safe or standard alphabet,
/// optional padding, commas and whitespace are ignored.
pub fn base64_decode(data: &str) -> Result<Vec<u8>, Error> {
    let mut cleaned: String = data
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ',')
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    while cleaned.len() % 4 != 0 {
        cleaned.push('=');
    }
    STANDARD
        .decode(cleaned.as_bytes())
        .map_err(|e| Error::Crypto(format!("invalid base64: {e}")))
}

/// Converts a password into the legacy MEGA byte representation.
///
/// Mirrors MegaApiClient's `ToBytesPassword`: UTF-16 code units are packed
/// into 32-bit big-endian words and only their low byte is kept (which is
/// identical to UTF-8 for ASCII passwords). The result is zero padded to a
/// multiple of four bytes.
pub fn password_bytes(password: &str) -> Vec<u8> {
    let units: Vec<u16> = password.encode_utf16().collect();
    let mut out = vec![0u8; units.len().div_ceil(4) * 4];
    for (i, unit) in units.iter().enumerate() {
        out[i] = (*unit & 0xff) as u8;
    }
    out
}

/// Reads an MPI number: 2-byte big-endian bit length followed by the
/// big-endian integer bytes. Returns the integer bytes and the remainder.
pub fn read_mpi(data: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    if data.len() < 2 {
        return Err(Error::Crypto("truncated MPI number".to_owned()));
    }
    let bits = usize::from(data[0]) * 256 + usize::from(data[1]);
    let len = bits.div_ceil(8);
    let rest = &data[2..];
    if rest.len() < len {
        return Err(Error::Crypto("truncated MPI value".to_owned()));
    }
    Ok(rest.split_at(len))
}

/// MEGA's compact length-prefixed encoding of a non-negative integer used in
/// file fingerprints: one byte with the number of little-endian bytes.
pub fn serialize_long(value: u64) -> Vec<u8> {
    let mut out = vec![0u8];
    let mut v = value;
    while v != 0 {
        out.push((v & 0xff) as u8);
        v >>= 8;
    }
    out[0] = (out.len() - 1) as u8;
    out
}

/// Decodes [`serialize_long`] at `data[offset..]` where the whole remaining
/// slice length is `length` (mirrors MegaApiClient's `DeserializeToLong`).
pub fn deserialize_long(data: &[u8], offset: usize, length: usize) -> Result<u64, Error> {
    if offset >= data.len() || offset >= length {
        return Err(Error::Crypto(
            "truncated length-prefixed integer".to_owned(),
        ));
    }
    let count = usize::from(data[offset]);
    if count > 8 || count + offset >= length || offset + count >= data.len() {
        return Err(Error::Crypto("invalid length-prefixed integer".to_owned()));
    }
    let mut result: u64 = 0;
    for i in (1..=count).rev() {
        result = (result << 8) | u64::from(data[offset + i]);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip_url_safe() {
        let data = [0xfb, 0xff, 0x00, 0x01, 0x02];
        let encoded = base64_url_encode(&data);
        assert!(!encoded.contains('+') && !encoded.contains('/') && !encoded.contains('='));
        assert_eq!(base64_decode(&encoded).expect("decode"), data);
    }

    #[test]
    fn base64_decode_accepts_standard_and_padding() {
        assert_eq!(
            base64_decode("+/8AAQI=").expect("decode"),
            [0xfb, 0xff, 0x00, 0x01, 0x02]
        );
        assert_eq!(
            base64_decode("-_8AAQI").expect("decode"),
            [0xfb, 0xff, 0x00, 0x01, 0x02]
        );
    }

    #[test]
    fn password_bytes_ascii_matches_utf8_padded() {
        assert_eq!(password_bytes("pass"), b"pass");
        assert_eq!(password_bytes("password"), b"password");
        assert_eq!(password_bytes("abc"), b"abc\0");
    }

    #[test]
    fn password_bytes_discards_high_utf16_byte() {
        // 'Я' is U+042F; only the low byte (0x2F) is kept.
        assert_eq!(password_bytes("Я"), [0x2f, 0, 0, 0]);
    }

    #[test]
    fn serialize_long_matches_mega_format() {
        assert_eq!(serialize_long(0), [0]);
        assert_eq!(serialize_long(0x01020304), [4, 0x04, 0x03, 0x02, 0x01]);
        let encoded = serialize_long(1_700_000_000);
        assert_eq!(
            deserialize_long(&encoded, 0, encoded.len()).expect("decode"),
            1_700_000_000
        );
    }

    #[test]
    fn read_mpi_reads_big_endian_value() {
        // 12 bits => 2 bytes 0x0A 0xBC, followed by a trailing marker.
        let data = [0x00, 0x0C, 0x0A, 0xBC, 0x99];
        let (value, rest) = read_mpi(&data).expect("mpi");
        assert_eq!(value, [0x0A, 0xBC]);
        assert_eq!(rest, [0x99]);
    }
}
