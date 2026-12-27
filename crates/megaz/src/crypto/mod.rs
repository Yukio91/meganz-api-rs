//! MEGA cryptographic primitives.
//!
//! All block operations mirror MegaApiClient: "AES key decryption" is plain
//! AES-ECB applied to each 16-byte block, attribute strings use AES-CBC with
//! a zero IV and zero padding, and file contents use MEGA's AES-CTR variant
//! with condensed chunk MACs.

pub mod attributes;
pub mod file_cipher;
pub mod fingerprint;
pub mod keys_attribute;
pub mod password;
pub mod rsa;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};

use crate::error::Error;

/// AES block cipher supporting 128, 192 and 256 bit keys.
pub(crate) enum AesKey {
    K128(Aes128),
    K192(Aes192),
    K256(Aes256),
}

impl AesKey {
    pub(crate) fn new(key: &[u8]) -> Result<Self, Error> {
        match key.len() {
            16 => Aes128::new_from_slice(key)
                .map(AesKey::K128)
                .map_err(|_| Error::Crypto("invalid AES key".to_owned())),
            24 => Aes192::new_from_slice(key)
                .map(AesKey::K192)
                .map_err(|_| Error::Crypto("invalid AES key".to_owned())),
            32 => Aes256::new_from_slice(key)
                .map(AesKey::K256)
                .map_err(|_| Error::Crypto("invalid AES key".to_owned())),
            other => Err(Error::Crypto(format!(
                "invalid AES key length {other}; expected 16, 24 or 32 bytes"
            ))),
        }
    }

    pub(crate) fn encrypt_block(&self, block: &mut [u8; 16]) {
        let block = GenericArray::from_mut_slice(block);
        match self {
            AesKey::K128(cipher) => cipher.encrypt_block(block),
            AesKey::K192(cipher) => cipher.encrypt_block(block),
            AesKey::K256(cipher) => cipher.encrypt_block(block),
        }
    }

    pub(crate) fn decrypt_block(&self, block: &mut [u8; 16]) {
        let block = GenericArray::from_mut_slice(block);
        match self {
            AesKey::K128(cipher) => cipher.decrypt_block(block),
            AesKey::K192(cipher) => cipher.decrypt_block(block),
            AesKey::K256(cipher) => cipher.decrypt_block(block),
        }
    }
}

/// Decrypts MEGA node keys: AES-ECB decryption of every 16-byte block.
pub fn decrypt_key(data: &[u8], key: &[u8]) -> Result<Vec<u8>, Error> {
    transform_key_blocks(data, key, false)
}

/// Encrypts MEGA node keys: AES-ECB encryption of every 16-byte block.
pub fn encrypt_key(data: &[u8], key: &[u8]) -> Result<Vec<u8>, Error> {
    transform_key_blocks(data, key, true)
}

fn transform_key_blocks(data: &[u8], key: &[u8], encrypt: bool) -> Result<Vec<u8>, Error> {
    if data.len() % 16 != 0 {
        return Err(Error::Crypto(format!(
            "key data length {} is not a multiple of 16",
            data.len()
        )));
    }
    let cipher = AesKey::new(key)?;
    let mut out = data.to_vec();
    for chunk in out.chunks_exact_mut(16) {
        let block: &mut [u8; 16] = chunk
            .try_into()
            .map_err(|_| Error::Crypto("invalid AES block".to_owned()))?;
        if encrypt {
            cipher.encrypt_block(block);
        } else {
            cipher.decrypt_block(block);
        }
    }
    Ok(out)
}

/// AES-CBC encryption with a zero IV and no padding (data must be block aligned).
pub fn encrypt_cbc_zero_iv(data: &[u8], key: &[u8]) -> Result<Vec<u8>, Error> {
    if data.len() % 16 != 0 {
        return Err(Error::Crypto(
            "AES-CBC data length is not a multiple of 16".to_owned(),
        ));
    }
    let cipher = AesKey::new(key)?;
    let mut out = Vec::with_capacity(data.len());
    let mut previous = [0u8; 16];
    for chunk in data.chunks_exact(16) {
        let mut block = [0u8; 16];
        for (i, byte) in chunk.iter().enumerate() {
            block[i] = *byte ^ previous[i];
        }
        cipher.encrypt_block(&mut block);
        out.extend_from_slice(&block);
        previous = block;
    }
    Ok(out)
}

/// AES-CBC decryption with a zero IV and no padding (data must be block aligned).
pub fn decrypt_cbc_zero_iv(data: &[u8], key: &[u8]) -> Result<Vec<u8>, Error> {
    if data.len() % 16 != 0 {
        return Err(Error::Crypto(
            "AES-CBC data length is not a multiple of 16".to_owned(),
        ));
    }
    let cipher = AesKey::new(key)?;
    let mut out = Vec::with_capacity(data.len());
    let mut previous = [0u8; 16];
    for chunk in data.chunks_exact(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        let ciphertext = block;
        cipher.decrypt_block(&mut block);
        for (i, byte) in block.iter_mut().enumerate() {
            *byte ^= previous[i];
        }
        out.extend_from_slice(&block);
        previous = ciphertext;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s).expect("valid hex")
    }

    #[test]
    fn aes128_ecb_matches_nist_vector() {
        // FIPS-197 Appendix B test vector.
        let key = unhex("2b7e151628aed2a6abf7158809cf4f3c");
        let mut block: [u8; 16] = unhex("3243f6a8885a308d313198a2e0370734")
            .try_into()
            .expect("16 bytes");
        let cipher = AesKey::new(&key).expect("cipher");
        cipher.encrypt_block(&mut block);
        assert_eq!(hex::encode(block), "3925841d02dc09fbdc118597196a0b32");
        cipher.decrypt_block(&mut block);
        assert_eq!(hex::encode(block), "3243f6a8885a308d313198a2e0370734");
    }

    #[test]
    fn cbc_zero_iv_roundtrip() {
        let key = [7u8; 16];
        let data: Vec<u8> = (0..64u8).collect();
        let encrypted = encrypt_cbc_zero_iv(&data, &key).expect("encrypt");
        let decrypted = decrypt_cbc_zero_iv(&encrypted, &key).expect("decrypt");
        assert_eq!(decrypted, data);
    }
}
