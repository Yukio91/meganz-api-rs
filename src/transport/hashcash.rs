//! MEGA hashcash challenge parsing and proof-of-work solving.

use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use crate::error::Error;
use crate::util::{base64_decode, base64_url_encode};

/// Size of the hashcash token in bytes.
pub const TOKEN_SIZE: usize = 48;
/// Number of token repetitions in the precomputed hashing buffer.
pub const TOKEN_REPETITIONS: usize = 262_144;
/// Size of the full hashcash buffer (4-byte prefix plus repeated token).
pub const BUFFER_SIZE: usize = 4 + TOKEN_SIZE * TOKEN_REPETITIONS;

/// A parsed MEGA hashcash challenge (`version:easiness:param:token`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashcashChallenge {
    easiness: u32,
    token_string: String,
    token: [u8; TOKEN_SIZE],
}

impl HashcashChallenge {
    /// Parses a hashcash challenge header value.
    ///
    /// Only version 1 is supported. The `param` field is ignored and the
    /// token is decoded with the tolerant MEGA base64 decoder; at least 48
    /// bytes are required and the first 48 are used.
    pub fn parse(challenge: &str) -> Result<Self, Error> {
        let mut parts = challenge.trim().split(':');
        let version = parts
            .next()
            .ok_or_else(|| Error::InvalidInput("invalid hashcash challenge".to_owned()))?;
        let easiness_text = parts
            .next()
            .ok_or_else(|| Error::InvalidInput("invalid hashcash challenge".to_owned()))?;
        let _param = parts
            .next()
            .ok_or_else(|| Error::InvalidInput("invalid hashcash challenge".to_owned()))?;
        let token_string = parts
            .next()
            .ok_or_else(|| Error::InvalidInput("invalid hashcash challenge".to_owned()))?;

        if version != "1" {
            return Err(Error::InvalidInput(
                "unsupported hashcash version".to_owned(),
            ));
        }
        if easiness_text.is_empty() || token_string.is_empty() {
            return Err(Error::InvalidInput("invalid hashcash challenge".to_owned()));
        }
        let easiness = easiness_text
            .parse::<u32>()
            .map_err(|_| Error::InvalidInput("invalid hashcash easiness".to_owned()))?;
        let decoded = base64_decode(token_string)?;
        if decoded.len() < TOKEN_SIZE {
            return Err(Error::InvalidInput(
                "hashcash token shorter than 48 bytes".to_owned(),
            ));
        }
        let mut token = [0u8; TOKEN_SIZE];
        token.copy_from_slice(&decoded[..TOKEN_SIZE]);

        Ok(Self {
            easiness,
            token_string: token_string.to_owned(),
            token,
        })
    }

    /// Returns the decoded challenge easiness value.
    #[cfg(test)]
    pub fn easiness(&self) -> u32 {
        self.easiness
    }

    /// Returns the token text exactly as it appeared in the challenge.
    #[cfg(test)]
    pub fn token_string(&self) -> &str {
        &self.token_string
    }

    /// Returns the first 48 decoded token bytes.
    #[cfg(test)]
    pub fn token(&self) -> &[u8; TOKEN_SIZE] {
        &self.token
    }

    /// Returns the acceptance threshold for this challenge.
    pub fn threshold(&self) -> u64 {
        threshold(self.easiness)
    }

    /// Solves the challenge and returns the `X-Hashcash` header value.
    ///
    /// Cancellation is checked between hash iterations and returns
    /// [`Error::Cancelled`].
    pub fn solve(&self, cancel: &CancellationToken) -> Result<String, Error> {
        self.solve_with_threshold(cancel, self.threshold())
    }

    fn solve_with_threshold(
        &self,
        cancel: &CancellationToken,
        threshold: u64,
    ) -> Result<String, Error> {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let mut buffer = build_buffer(&self.token);
        loop {
            if cancel.is_cancelled() {
                return Err(Error::Cancelled);
            }
            let digest = Sha256::digest(&buffer);
            let mut first = [0u8; 4];
            first.copy_from_slice(&digest[..4]);
            let value = u32::from_be_bytes(first);
            if u64::from(value) <= threshold {
                return Ok(format!(
                    "1:{}:{}",
                    self.token_string,
                    base64_url_encode(&buffer[..4])
                ));
            }
            increment_counter(&mut buffer[..4]);
        }
    }
}

/// Computes the acceptance threshold for a hashcash `easiness` value.
///
/// Uses overflow-safe saturating arithmetic: values above `u64::MAX` behave
/// as `u64::MAX` (every digest is accepted).
pub fn threshold(easiness: u32) -> u64 {
    let base = u128::from((easiness & 63) * 2 + 1);
    let shift = u64::from(easiness >> 6) * 7 + 3;
    if shift >= 64 {
        return u64::MAX;
    }
    let value = base << shift;
    value.min(u128::from(u64::MAX)) as u64
}

fn build_buffer(token: &[u8; TOKEN_SIZE]) -> Vec<u8> {
    let mut buffer = vec![0u8; BUFFER_SIZE];
    for chunk in buffer[4..].as_chunks_mut::<TOKEN_SIZE>().0.iter_mut() {
        chunk.copy_from_slice(token);
    }
    buffer
}

fn increment_counter(counter: &mut [u8]) {
    for byte in counter.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_token() -> ([u8; TOKEN_SIZE], String) {
        let bytes = [0xABu8; TOKEN_SIZE];
        let encoded = base64_url_encode(&bytes);
        (bytes, encoded)
    }

    fn test_challenge() -> HashcashChallenge {
        let (token, token_string) = test_token();
        HashcashChallenge {
            easiness: 0,
            token_string,
            token,
        }
    }

    #[test]
    fn parse_accepts_valid_challenge() {
        let (token, token_string) = test_token();
        let challenge = format!("1:5:ignored:{token_string}");
        let parsed = HashcashChallenge::parse(&challenge).expect("valid challenge");
        assert_eq!(parsed.easiness(), 5);
        assert_eq!(parsed.token_string(), token_string);
        assert_eq!(parsed.token(), &token);
        assert_eq!(parsed.threshold(), threshold(5));
    }

    #[test]
    fn parse_ignores_param_and_extra_fields() {
        let (token, token_string) = test_token();
        let challenge = format!("1:7::{token_string}:future-field");
        let parsed = HashcashChallenge::parse(&challenge).expect("valid challenge");
        assert_eq!(parsed.easiness(), 7);
        assert_eq!(parsed.token_string(), token_string);
        assert_eq!(parsed.token(), &token);
    }

    #[test]
    fn parse_uses_only_first_48_token_bytes() {
        let mut bytes = vec![0x11u8; 60];
        bytes[..48].fill(0x22);
        let token_string = base64_url_encode(&bytes);
        let parsed =
            HashcashChallenge::parse(&format!("1:0:x:{token_string}")).expect("valid challenge");
        assert_eq!(parsed.token(), &[0x22u8; TOKEN_SIZE]);
    }

    #[test]
    fn parse_rejects_invalid_challenges() {
        let short_token = base64_url_encode(&[0xABu8; 47]);
        let cases = [
            String::new(),
            "2:0:x:token".to_owned(),
            "1::x:token".to_owned(),
            "1:0:x:".to_owned(),
            "1:abc:x:token".to_owned(),
            "1:0:x".to_owned(),
            format!("1:0:x:{short_token}"),
            "1:0:x:!!!!".to_owned(),
        ];
        for case in cases {
            let error = HashcashChallenge::parse(&case).expect_err("invalid challenge");
            assert!(
                matches!(error, Error::InvalidInput(_) | Error::Crypto(_)),
                "unexpected error for {case:?}: {error}"
            );
        }
    }

    #[test]
    fn threshold_matches_formula_at_boundaries() {
        assert_eq!(threshold(0), 8);
        assert_eq!(threshold(1), 24);
        assert_eq!(threshold(63), 1016);
        assert_eq!(threshold(64), 1024);
        assert_eq!(threshold(65), 3072);
        assert_eq!(threshold(128), 131_072);
        assert_eq!(threshold(511), 127u64 << 52);
        assert_eq!(threshold(512), 1u64 << 59);
        assert_eq!(threshold(575), u64::MAX);
        assert_eq!(threshold(u32::MAX), u64::MAX);
    }

    #[test]
    fn solver_accepts_first_digest_when_threshold_is_max() {
        let challenge = test_challenge();
        let cancel = CancellationToken::new();
        let solution = challenge
            .solve_with_threshold(&cancel, u64::MAX)
            .expect("threshold max accepts the first digest");
        assert_eq!(
            solution,
            format!(
                "1:{}:{}",
                challenge.token_string(),
                base64_url_encode(&[0, 0, 0, 0])
            )
        );
    }

    #[test]
    fn solver_returns_cancelled_for_pre_cancelled_token() {
        let challenge = test_challenge();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let error = challenge
            .solve_with_threshold(&cancel, u64::MAX)
            .expect_err("cancelled solver");
        assert!(matches!(error, Error::Cancelled));
    }

    #[test]
    fn counter_increments_little_endian() {
        let mut counter = [0u8; 4];
        increment_counter(&mut counter);
        assert_eq!(counter, [1, 0, 0, 0]);

        let mut counter = [0xffu8, 0, 0, 0];
        increment_counter(&mut counter);
        assert_eq!(counter, [0, 1, 0, 0]);

        let mut counter = [0xffu8; 4];
        increment_counter(&mut counter);
        assert_eq!(counter, [0, 0, 0, 0]);
    }

    #[test]
    fn buffer_repeats_token_after_zero_prefix() {
        let (token, _) = test_token();
        let buffer = build_buffer(&token);
        assert_eq!(buffer.len(), BUFFER_SIZE);
        assert_eq!(&buffer[..4], &[0, 0, 0, 0]);
        assert_eq!(&buffer[4..4 + TOKEN_SIZE], &token);
        assert_eq!(&buffer[BUFFER_SIZE - TOKEN_SIZE..], &token);
    }
}
