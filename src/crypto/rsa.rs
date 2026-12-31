//! MEGA RSA private key handling and session id decryption.

use num_bigint::BigUint;
use num_traits::Zero;
use zeroize::Zeroize;

use crate::crypto::decrypt_key;
use crate::error::Error;
use crate::util::{base64_url_encode, read_mpi};

/// RSA private key components as stored in the login response.
#[derive(Clone)]
pub struct RsaPrivateKey {
    /// First prime factor `p`.
    pub p: BigUint,
    /// Second prime factor `q`.
    pub q: BigUint,
    /// Private exponent `d`.
    pub d: BigUint,
    /// CRT coefficient `u`.
    #[cfg(test)]
    pub u: BigUint,
}

impl std::fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsaPrivateKey").finish_non_exhaustive()
    }
}

impl RsaPrivateKey {
    /// Decrypts and parses the `privk` field of the login response.
    ///
    /// `encrypted` is the base64-decoded `privk` value; it is padded to a
    /// multiple of 16 bytes with zeroes and decrypted with the master key.
    pub fn parse(encrypted: &[u8], master_key: &[u8]) -> Result<Self, Error> {
        let padding = 16 - (encrypted.len() % 16);
        let mut padded = Vec::with_capacity(encrypted.len() + padding);
        padded.extend_from_slice(encrypted);
        padded.resize(encrypted.len() + padding, 0);
        let mut decrypted = decrypt_key(&padded, master_key)?;
        let result = Self::from_mpi_bytes(&decrypted);
        decrypted.zeroize();
        result
    }

    /// Parses four consecutive MPI values (`p`, `q`, `d`, `u`).
    pub fn from_mpi_bytes(data: &[u8]) -> Result<Self, Error> {
        let (p, rest) = read_mpi(data)?;
        let (q, rest) = read_mpi(rest)?;
        let (d, rest) = read_mpi(rest)?;
        // Parse the fourth MPI even though decryption does not use `u`, so
        // malformed private keys still fail and tests can assert its value.
        let (_u, _) = read_mpi(rest)?;
        Ok(Self {
            p: BigUint::from_bytes_be(p),
            q: BigUint::from_bytes_be(q),
            d: BigUint::from_bytes_be(d),
            #[cfg(test)]
            u: BigUint::from_bytes_be(_u),
        })
    }

    /// Decrypts an MPI-encoded ciphertext and returns the big-endian plaintext.
    pub fn decrypt_mpi(&self, mpi: &[u8]) -> Result<Vec<u8>, Error> {
        let (ciphertext, _) = read_mpi(mpi)?;
        Ok(self.decrypt(ciphertext))
    }

    /// Raw RSA decryption: `m^d mod (p*q)`, returned big-endian without leading zeroes.
    pub fn decrypt(&self, ciphertext: &[u8]) -> Vec<u8> {
        let m = BigUint::from_bytes_be(ciphertext);
        if m.is_zero() {
            return Vec::new();
        }
        let n = &self.p * &self.q;
        m.modpow(&self.d, &n).to_bytes_be()
    }

    /// Decrypts the `csid` login field into the 43-byte session id string.
    pub fn decrypt_session_id(&self, encrypted_mpi: &[u8]) -> Result<String, Error> {
        let sid = self.decrypt_mpi(encrypted_mpi)?;
        if sid.len() < 43 {
            return Err(Error::Crypto(format!(
                "decrypted session id is too short ({} bytes)",
                sid.len()
            )));
        }
        Ok(base64_url_encode(&sid[..43]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_traits::One;

    fn mpi(value: &[u8]) -> Vec<u8> {
        // Bit length is only used for its upper bound on the byte length, so
        // rounding to whole bytes is enough for these helpers.
        let bits = (value.len() * 8) as u16;
        let mut out = bits.to_be_bytes().to_vec();
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn parses_mpi_components_and_encrypts_back() {
        // Tiny RSA-like parameters (not secure, just exercises the parser):
        // p=61, q=53, n=3233, e=17, d=2753.
        let mut blob = Vec::new();
        blob.extend_from_slice(&mpi(&[61]));
        blob.extend_from_slice(&mpi(&[53]));
        blob.extend_from_slice(&mpi(&[0x0a, 0xc1])); // 2753
        blob.extend_from_slice(&mpi(&[0x0e])); // u (unused)
        let key = RsaPrivateKey::from_mpi_bytes(&blob).expect("parse");
        assert_eq!(key.p, BigUint::from(61u32));
        assert_eq!(key.q, BigUint::from(53u32));
        assert_eq!(key.d, BigUint::from(2753u32));
        // 65^2753 mod 3233 = 588 (0x024c), independently checked with
        // .NET BigInteger.ModPow.
        assert_eq!(
            key.decrypt_mpi(&mpi(&[65])).expect("decrypt"),
            vec![0x02, 0x4c]
        );
    }

    #[test]
    fn padding_of_aligned_private_key_keeps_extra_block_ignored() {
        // 16-byte ciphertext (already aligned) is padded to 32 bytes before
        // ECB decryption; the trailing block of zeroes does not affect parsing.
        let master = [0u8; 16];
        let mut mpi_blob = Vec::new();
        mpi_blob.extend_from_slice(&mpi(&[3]));
        mpi_blob.extend_from_slice(&mpi(&[5]));
        mpi_blob.extend_from_slice(&mpi(&[7]));
        mpi_blob.extend_from_slice(&mpi(&[1]));
        mpi_blob.resize(16, 0);
        let encrypted = crate::crypto::encrypt_key(&mpi_blob, &master).expect("encrypt");
        let key = RsaPrivateKey::parse(&encrypted, &master).expect("parse");
        assert_eq!(key.p, BigUint::from(3u32));
        assert_eq!(key.u, BigUint::one());
    }
}
