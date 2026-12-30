//! The `^!keys` user attribute: encrypted container holding account key
//! material, most importantly the share keys of incoming shared nodes.
//!
//! Layout (mirrors MegaApiClient's `KeysAttribute`):
//!
//! * byte 0: container version (`20`)
//! * byte 1: reserved (`0`)
//! * bytes 2..14: AES-GCM nonce
//! * bytes 14..: AES-128-GCM ciphertext followed by the 16-byte tag
//!
//! The AES key is `HKDF-SHA256(ikm = master key, salt = empty, info = [1], 16)`.
//! Plaintext is a sequence of records: `tag (1 byte) | length (3 bytes BE) | value`.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;

use crate::error::Error;
use crate::util::{base64_decode, base64_url_encode};

const CONTAINER_VERSION: u8 = 20;
const HEADER_SIZE: usize = 2;
const IV_SIZE: usize = 12;
const TAG_SIZE: usize = 16;
const GENERATION_TAG: u8 = 4;
const SHARE_KEYS_TAG: u8 = 48;
const HANDLE_SIZE: usize = 6;
const KEY_SIZE: usize = 16;
const SHARE_KEY_SIZE: usize = HANDLE_SIZE + KEY_SIZE + 1;
const HKDF_INFO: [u8; 1] = [1];

/// Share-key flags stored in the `^!keys` attribute.
pub mod share_key_flags {
    /// The share was accepted by the user.
    pub const TRUSTED: u8 = 0x01;
    /// The share is currently in use.
    pub const IN_USE: u8 = 0x02;
}

/// A single share key stored in the `^!keys` attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareKey {
    /// Base64url node handle (8 characters, 6 bytes), as returned by the API.
    pub node_id: String,
    /// 16-byte AES key protecting the shared node.
    pub key: [u8; 16],
    /// Bitmask of [`share_key_flags`].
    pub flags: u8,
}

impl ShareKey {
    /// Decodes the base64url `node_id` into its raw 6-byte handle.
    pub fn handle_bytes(&self) -> Result<[u8; HANDLE_SIZE], Error> {
        let bytes = base64_decode(&self.node_id)?;
        bytes.try_into().map_err(|_| {
            Error::Crypto(format!(
                "share key handle {:?} does not decode to 6 bytes",
                self.node_id
            ))
        })
    }

    fn serialize(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        out.extend_from_slice(&self.handle_bytes()?);
        out.extend_from_slice(&self.key);
        out.push(self.flags);
        Ok(())
    }
}

/// Decoded `^!keys` user attribute with all unknown records preserved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeysAttribute {
    /// Raw records `(tag, value)` in their original order.
    records: Vec<(u8, Vec<u8>)>,
    /// Monotonically increasing generation counter.
    pub generation: u32,
    /// Share keys known for the account.
    pub share_keys: Vec<ShareKey>,
}

impl KeysAttribute {
    /// Parses and decrypts a `^!keys` container with the account master key.
    pub fn parse(container: &[u8], master_key: &[u8]) -> Result<Self, Error> {
        if container.len() < HEADER_SIZE + IV_SIZE + TAG_SIZE {
            return Err(Error::Crypto("^!keys container is truncated".to_owned()));
        }
        if container[0] != CONTAINER_VERSION {
            return Err(Error::Unsupported(format!(
                "^!keys container version {} is not supported",
                container[0]
            )));
        }

        let iv = &container[HEADER_SIZE..HEADER_SIZE + IV_SIZE];
        let ciphertext = &container[HEADER_SIZE + IV_SIZE..];
        let key = derive_key(master_key)?;
        let cipher = Aes128Gcm::new_from_slice(&key)
            .map_err(|_| Error::Crypto("invalid HKDF output for ^!keys".to_owned()))?;
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(iv),
                Payload {
                    msg: ciphertext,
                    aad: &[],
                },
            )
            .map_err(|_| Error::Crypto("^!keys authentication failed".to_owned()))?;

        let mut records = Vec::new();
        let mut offset = 0usize;
        while offset < plaintext.len() {
            if offset + 4 > plaintext.len() {
                return Err(Error::Crypto(
                    "^!keys record header is truncated".to_owned(),
                ));
            }
            let tag = plaintext[offset];
            let length = (usize::from(plaintext[offset + 1]) << 16)
                | (usize::from(plaintext[offset + 2]) << 8)
                | usize::from(plaintext[offset + 3]);
            offset += 4;
            if offset + length > plaintext.len() {
                return Err(Error::Crypto("^!keys record value is truncated".to_owned()));
            }
            records.push((tag, plaintext[offset..offset + length].to_vec()));
            offset += length;
        }

        let generation_bytes = records
            .iter()
            .find(|(tag, _)| *tag == GENERATION_TAG)
            .map(|(_, value)| value.as_slice())
            .ok_or_else(|| Error::Crypto("^!keys generation record is missing".to_owned()))?;
        if generation_bytes.len() != 4 {
            return Err(Error::Crypto(
                "^!keys generation record has an invalid length".to_owned(),
            ));
        }
        let generation = u32::from_be_bytes([
            generation_bytes[0],
            generation_bytes[1],
            generation_bytes[2],
            generation_bytes[3],
        ]);

        let share_keys_bytes = records
            .iter()
            .find(|(tag, _)| *tag == SHARE_KEYS_TAG)
            .map(|(_, value)| value.as_slice())
            .unwrap_or(&[]);
        if share_keys_bytes.len() % SHARE_KEY_SIZE != 0 {
            return Err(Error::Crypto(
                "^!keys share key record has an invalid length".to_owned(),
            ));
        }
        let mut share_keys = Vec::with_capacity(share_keys_bytes.len() / SHARE_KEY_SIZE);
        for entry in share_keys_bytes.as_chunks::<SHARE_KEY_SIZE>().0 {
            let node_id = base64_url_encode(&entry[..HANDLE_SIZE]);
            let mut key = [0u8; KEY_SIZE];
            key.copy_from_slice(&entry[HANDLE_SIZE..HANDLE_SIZE + KEY_SIZE]);
            share_keys.push(ShareKey {
                node_id,
                key,
                flags: entry[HANDLE_SIZE + KEY_SIZE],
            });
        }

        Ok(Self {
            records,
            generation,
            share_keys,
        })
    }

    /// Encrypts and serializes the attribute, updating existing generation and
    /// share-key records in place and appending a share-key record if absent.
    /// A fresh random nonce is used for every call.
    pub fn serialize(&self, master_key: &[u8]) -> Result<Vec<u8>, Error> {
        let generation = self.generation.to_be_bytes();
        let mut serialized_share_keys = Vec::with_capacity(self.share_keys.len() * SHARE_KEY_SIZE);
        for share_key in &self.share_keys {
            share_key.serialize(&mut serialized_share_keys)?;
        }

        let mut has_share_keys_record = false;
        let mut plaintext = Vec::new();
        for (tag, value) in &self.records {
            let value: &[u8] = match *tag {
                GENERATION_TAG => &generation,
                SHARE_KEYS_TAG => {
                    has_share_keys_record = true;
                    &serialized_share_keys
                }
                _ => value,
            };
            if value.len() > 0xFF_FFFF {
                return Err(Error::Crypto(
                    "^!keys record is too large to serialize".to_owned(),
                ));
            }
            plaintext.push(*tag);
            plaintext.push((value.len() >> 16) as u8);
            plaintext.push((value.len() >> 8) as u8);
            plaintext.push(value.len() as u8);
            plaintext.extend_from_slice(value);
        }
        if !has_share_keys_record {
            let value = &serialized_share_keys;
            plaintext.push(SHARE_KEYS_TAG);
            plaintext.push((value.len() >> 16) as u8);
            plaintext.push((value.len() >> 8) as u8);
            plaintext.push(value.len() as u8);
            plaintext.extend_from_slice(value);
        }

        let mut iv = [0u8; IV_SIZE];
        rand::thread_rng().fill_bytes(&mut iv);
        let key = derive_key(master_key)?;
        let cipher = Aes128Gcm::new_from_slice(&key)
            .map_err(|_| Error::Crypto("invalid HKDF output for ^!keys".to_owned()))?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: &plaintext,
                    aad: &[],
                },
            )
            .map_err(|_| Error::Crypto("^!keys encryption failed".to_owned()))?;

        let mut container = Vec::with_capacity(HEADER_SIZE + IV_SIZE + ciphertext.len());
        container.push(CONTAINER_VERSION);
        container.push(0);
        container.extend_from_slice(&iv);
        container.extend_from_slice(&ciphertext);
        Ok(container)
    }

    /// Finds a share key by node handle.
    pub fn share_key(&self, node_id: &str) -> Option<&ShareKey> {
        self.share_keys.iter().find(|k| k.node_id == node_id)
    }
}

fn derive_key(master_key: &[u8]) -> Result<[u8; 16], Error> {
    let hk = Hkdf::<Sha256>::new(None, master_key);
    let mut key = [0u8; 16];
    hk.expand(&HKDF_INFO, &mut key)
        .map_err(|_| Error::Crypto("HKDF expansion failed".to_owned()))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_container(master_key: &[u8; 16], records: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut plaintext = Vec::new();
        for (tag, value) in records {
            plaintext.push(*tag);
            plaintext.extend_from_slice(&(value.len() as u32).to_be_bytes()[1..]);
            plaintext.extend_from_slice(value);
        }
        let iv = [0x5au8; IV_SIZE];
        let key = derive_key(master_key).expect("derive");
        let cipher = Aes128Gcm::new_from_slice(&key).expect("cipher");
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: &plaintext,
                    aad: &[],
                },
            )
            .expect("encrypt");
        let mut container = vec![CONTAINER_VERSION, 0];
        container.extend_from_slice(&iv);
        container.extend_from_slice(&ciphertext);
        container
    }

    #[test]
    fn hkdf_derivation_matches_rfc5869_test_case_1() {
        // RFC 5869 test case 1 uses SHA-256 with salt 000102...0c, ikm 0b*22,
        // info f0f1...f9. Reimplement the same call shape to validate the crate
        // parameters.
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut okm = [0u8; 42];
        hk.expand(&info, &mut okm).expect("expand");
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn parse_valid_attribute_returns_share_keys() {
        let master_key = [7u8; 16];
        let mut share_keys = Vec::new();
        share_keys.extend_from_slice(&base64_decode("Qy51yRAR").expect("id1"));
        share_keys.extend_from_slice(&[0x11u8; 16]);
        share_keys.push(3);
        share_keys.extend_from_slice(&base64_decode("s7wREBCK").expect("id2"));
        share_keys.extend_from_slice(&[0x22u8; 16]);
        share_keys.push(1);

        let container = make_container(
            &master_key,
            &[
                (1, vec![1]),
                (GENERATION_TAG, vec![0, 0, 1, 2]),
                (SHARE_KEYS_TAG, share_keys),
            ],
        );
        let attr = KeysAttribute::parse(&container, &master_key).expect("parse");
        assert_eq!(attr.generation, 258);
        assert_eq!(attr.share_keys.len(), 2);
        assert_eq!(attr.share_keys[0].node_id, "Qy51yRAR");
        assert_eq!(attr.share_keys[0].key, [0x11u8; 16]);
        assert_eq!(attr.share_keys[0].flags, 3);
        assert_eq!(attr.share_keys[1].node_id, "s7wREBCK");
        assert_eq!(attr.share_keys[1].flags, 1);
    }

    #[test]
    fn parse_rejects_wrong_master_key_and_version() {
        let master_key = [7u8; 16];
        let container = make_container(&master_key, &[(GENERATION_TAG, vec![0, 0, 0, 1])]);
        assert!(KeysAttribute::parse(&container, &[8u8; 16]).is_err());
        let mut unsupported = container.clone();
        unsupported[0] = 21;
        assert!(matches!(
            KeysAttribute::parse(&unsupported, &master_key),
            Err(Error::Unsupported(_))
        ));
    }

    #[test]
    fn serialize_roundtrip_keeps_unknown_records_and_appends_share_keys() {
        let master_key = [9u8; 16];
        let container = make_container(
            &master_key,
            &[
                (1, vec![0xaa]),
                (GENERATION_TAG, vec![0, 0, 0, 5]),
                (200, vec![0xbb; 300]),
            ],
        );
        let mut attr = KeysAttribute::parse(&container, &master_key).expect("parse");
        assert_eq!(attr.generation, 5);
        attr.generation += 1;
        attr.share_keys.push(ShareKey {
            node_id: "s7wREBCK".to_owned(),
            key: [0x33u8; 16],
            flags: share_key_flags::TRUSTED,
        });
        let encoded = attr.serialize(&master_key).expect("serialize");
        let reparsed = KeysAttribute::parse(&encoded, &master_key).expect("reparse");
        assert_eq!(reparsed.generation, 6);
        assert_eq!(reparsed.share_keys, attr.share_keys);
        assert_eq!(reparsed.records[0], (1, vec![0xaa]));
        assert_eq!(reparsed.records[2], (200, vec![0xbb; 300]));
        assert_eq!(reparsed.records[3].0, SHARE_KEYS_TAG);

        // Nonces are random: serializing twice produces different containers.
        assert_ne!(encoded, attr.serialize(&master_key).expect("serialize"));
    }

    #[test]
    fn handle_bytes_decodes_six_bytes() {
        let key = ShareKey {
            node_id: "Qy51yRAR".to_owned(),
            key: [0u8; 16],
            flags: 0,
        };
        assert_eq!(key.handle_bytes().expect("handle").len(), 6);
    }
}
