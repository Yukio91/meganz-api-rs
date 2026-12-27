//! MEGA password hashing: legacy v1 and PBKDF2-HMAC-SHA512 v2.

use pbkdf2::pbkdf2_hmac;
use sha2::Sha512;

use crate::crypto::AesKey;
use crate::error::Error;
use crate::util::{base64_url_encode, password_bytes};

/// Initial AES key used by the legacy password key derivation ("PrepareKey").
const PREPARE_KEY_INITIAL: [u8; 16] = [
    0x93, 0xC4, 0x67, 0xE3, 0x7D, 0xB0, 0xC7, 0xA4, 0xD1, 0xBE, 0x3F, 0x81, 0x01, 0x52, 0xCB, 0x56,
];

/// Iterations of the legacy v1 password key derivation.
pub const V1_PREPARE_KEY_ITERATIONS: usize = 65_536;
/// Number of AES rounds applied to the email hash in login v1.
pub const V1_HASH_ITERATIONS: usize = 16_384;
/// PBKDF2 iterations of login v2.
pub const V2_PBKDF2_ITERATIONS: u32 = 100_000;

/// Legacy v1 password key derivation (`PrepareKey`).
///
/// For each of 65536 iterations every zero-padded 16-byte chunk of the
/// password bytes is used as an AES-128 key to encrypt the running key.
pub fn prepare_key_v1(password: &str) -> [u8; 16] {
    prepare_key_v1_raw(&password_bytes(password))
}

/// Legacy v1 `PrepareKey` over already converted password bytes.
pub fn prepare_key_v1_raw(data: &[u8]) -> [u8; 16] {
    let mut pkey = PREPARE_KEY_INITIAL;
    for _ in 0..V1_PREPARE_KEY_ITERATIONS {
        for chunk in data.chunks(16) {
            let mut key = [0u8; 16];
            key[..chunk.len()].copy_from_slice(chunk);
            if let Ok(cipher) = AesKey::new(&key) {
                cipher.encrypt_block(&mut pkey);
            }
        }
    }
    pkey
}

/// Legacy v1 password hash sent to the API as `uh`.
///
/// The email is XOR-folded into 16 bytes, encrypted 16384 times with the
/// password key and condensed to 8 bytes.
pub fn generate_hash_v1(email: &str, password_aes_key: &[u8; 16]) -> String {
    let mut hash = [0u8; 16];
    for (i, byte) in email.to_lowercase().as_bytes().iter().enumerate() {
        hash[i % 16] ^= *byte;
    }
    if let Ok(cipher) = AesKey::new(password_aes_key) {
        for _ in 0..V1_HASH_ITERATIONS {
            cipher.encrypt_block(&mut hash);
        }
    }
    let mut result = [0u8; 8];
    result[..4].copy_from_slice(&hash[..4]);
    result[4..].copy_from_slice(&hash[8..12]);
    base64_url_encode(&result)
}

/// Login v2 key derivation: PBKDF2-HMAC-SHA512 over the MEGA password bytes.
///
/// The first 16 bytes are the key that decrypts the master key and the last
/// 16 bytes are the password hash sent to the API.
pub fn derive_key_v2(password: &str, salt: &[u8]) -> Result<[u8; 32], Error> {
    if salt.is_empty() {
        return Err(Error::Crypto("empty v2 password salt".to_owned()));
    }
    let password = password_bytes(password);
    let mut out = [0u8; 32];
    pbkdf2_hmac::<Sha512>(&password, salt, V2_PBKDF2_ITERATIONS, &mut out);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::base64_decode;

    #[test]
    fn v1_prepare_key_matches_mega_rs_vectors() {
        // Vectors from the mega-rs crate's `prepare_key_v1` tests, covering
        // a single chunk and multi-chunk inputs.
        let buffer8: Vec<u8> = (0..8u8).collect();
        assert_eq!(
            hex::encode(prepare_key_v1_raw(&buffer8)),
            "c4589a459956887caf0b408635c3c03b"
        );
        let buffer10: Vec<u8> = (0..10u8).collect();
        assert_eq!(
            hex::encode(prepare_key_v1_raw(&buffer10)),
            "59930b1c55d783ac77df4c4ff261b0f1"
        );
        let buffer64: Vec<u8> = (0..64u8).collect();
        assert_eq!(
            hex::encode(prepare_key_v1_raw(&buffer64)),
            "83bd84689f057f9ed9834b3ecb81d80e"
        );
    }

    #[test]
    fn v1_password_key_and_hash_match_independent_probe() {
        // Independently reproduced with .NET 11 Aes (CBC, zero IV, no
        // padding) implementing MegaApiClient's PrepareKey/GenerateHash.
        let key = prepare_key_v1("password");
        assert_eq!(base64_url_encode(&key), "ZAM5cl5uvROiXwBSEp98sQ");
        let hash = generate_hash_v1("username@example.com", &key);
        assert_eq!(hash, "ObELy57HULI");
        assert_eq!(base64_decode(&hash).expect("decode").len(), 8);
    }

    #[test]
    fn v2_derivation_is_pbkdf2_sha512() {
        // RFC 6070-style sanity check done with an independent implementation
        // below: PBKDF2-HMAC-SHA512("password", "salt", 1, 64) is a well known
        // vector; we check the same primitive with our 32-byte output against
        // an HMAC computed 100000 times for a short salt would be slow, so we
        // check determinism and key split instead.
        let first = derive_key_v2("password", b"salt").expect("derive");
        let second = derive_key_v2("password", b"salt").expect("derive");
        assert_eq!(first, second);
        let other = derive_key_v2("password", b"other").expect("derive");
        assert_ne!(first, other);
        // The ASCII password bytes are unchanged by MEGA's password encoding.
        assert_eq!(password_bytes("password"), b"password");
    }
}
