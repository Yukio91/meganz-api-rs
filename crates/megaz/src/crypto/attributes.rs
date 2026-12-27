//! Node attribute strings (`MEGA{json}` encrypted with AES-CBC).

use serde::{Deserialize, Serialize};

use crate::crypto::{decrypt_cbc_zero_iv, encrypt_cbc_zero_iv};
use crate::error::Error;
use crate::util::deserialize_long;

/// Prefix of the plaintext node attributes.
const ATTRIBUTES_PREFIX: &[u8] = b"MEGA";

/// Decrypted node attributes.
///
/// Unknown JSON fields are ignored; `name` and `fingerprint` are the fields
/// MegaApiClient reads and writes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attributes {
    /// Node name (`n`).
    #[serde(rename = "n", default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Serialized sparse fingerprint (`c`), base64url without padding.
    #[serde(rename = "c", default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

impl Attributes {
    /// Attributes holding only a name.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: Some(name.into()),
            fingerprint: None,
        }
    }

    /// Attributes holding a name and a serialized fingerprint.
    pub fn with_fingerprint(name: impl Into<String>, fingerprint: impl Into<String>) -> Self {
        Self {
            name: Some(name.into()),
            fingerprint: Some(fingerprint.into()),
        }
    }

    /// Modification date encoded in the fingerprint, in seconds since the Unix epoch.
    pub fn modification_date(&self) -> Option<i64> {
        let fingerprint = self.fingerprint.as_deref()?;
        let bytes = crate::util::base64_decode(fingerprint).ok()?;
        if bytes.len() <= 16 {
            return None;
        }
        let value = deserialize_long(&bytes, 16, bytes.len()).ok()?;
        i64::try_from(value).ok()
    }

    /// Serializes and encrypts the attributes with the given node key.
    pub fn encrypt(&self, node_key: &[u8]) -> Result<Vec<u8>, Error> {
        let json = serde_json::to_string(self)?;
        let mut data = Vec::with_capacity(ATTRIBUTES_PREFIX.len() + json.len());
        data.extend_from_slice(ATTRIBUTES_PREFIX);
        data.extend_from_slice(json.as_bytes());
        // MegaApiClient always appends 16 - (len % 16) zero bytes, which adds
        // a full zero block when the length is already block aligned.
        let padding = 16 - (data.len() % 16);
        data.resize(data.len() + padding, 0);
        encrypt_cbc_zero_iv(&data, node_key)
    }

    /// Decrypts node attributes from their binary (already base64-decoded) form.
    pub fn decrypt(encrypted: &[u8], node_key: &[u8]) -> Result<Self, Error> {
        let decrypted = decrypt_cbc_zero_iv(encrypted, node_key)?;
        if !decrypted.starts_with(ATTRIBUTES_PREFIX) {
            return Err(Error::Crypto(
                "node attributes do not start with the MEGA prefix".to_owned(),
            ));
        }
        let json_bytes = &decrypted[ATTRIBUTES_PREFIX.len()..];
        let end = json_bytes
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(json_bytes.len());
        let json = std::str::from_utf8(&json_bytes[..end])
            .map_err(|e| Error::Crypto(format!("node attributes are not UTF-8: {e}")))?;
        if json.is_empty() {
            return Ok(Self::default());
        }
        serde_json::from_str(json)
            .map_err(|e| Error::Crypto(format!("invalid node attributes JSON: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let key = [0x42u8; 16];
        let attributes = Attributes::with_fingerprint("My folder", "AAAA");
        let encrypted = attributes.encrypt(&key).expect("encrypt");
        assert_eq!(encrypted.len() % 16, 0);
        let decrypted = Attributes::decrypt(&encrypted, &key).expect("decrypt");
        assert_eq!(decrypted, attributes);
    }

    #[test]
    fn decrypt_rejects_wrong_key() {
        let encrypted = Attributes::new("Secret")
            .encrypt(&[1u8; 16])
            .expect("encrypt");
        assert!(Attributes::decrypt(&encrypted, &[2u8; 16]).is_err());
    }

    #[test]
    fn modification_date_is_decoded_from_fingerprint() {
        // 16 fingerprint bytes followed by a serialized 4-byte epoch value.
        let mut fp = vec![0u8; 16];
        fp.extend_from_slice(&crate::util::serialize_long(1_700_000_000));
        let attributes = Attributes::with_fingerprint("f", crate::util::base64_url_encode(&fp));
        assert_eq!(attributes.modification_date(), Some(1_700_000_000));
    }
}
