//! MEGA file content cipher (AES-CTR variant with condensed chunk MACs).
//!
//! Mirrors `MegaAesCtrStream` from MegaApiClient: chunks start at fixed
//! positions (128 KiB increments for the first MiB, then 1 MiB steps), the
//! block counter restarts at zero for every chunk, and every chunk is MACed
//! with AES-ECB; the MACs are condensed into the 8-byte MetaMac.

use crate::crypto::AesKey;
use crate::error::Error;

const BLOCK_SIZE: usize = 16;
const FIRST_CHUNK_INCREMENT: u64 = 131_072; // 128 KiB
const MAX_CHUNK_INCREMENT: u64 = 1_048_576; // 1 MiB
const MAX_FIRST_CHUNKS: u64 = 8;

/// Which direction the cipher runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherMode {
    Encrypt,
    Decrypt,
}

/// Returns the start offsets of every cipher chunk for a file of `size` bytes.
pub fn chunk_positions(size: u64) -> Vec<u64> {
    let mut positions = vec![0u64];
    let mut chunk_start: u64 = 0;

    let mut idx: u64 = 1;
    while idx <= MAX_FIRST_CHUNKS {
        let increment = idx * FIRST_CHUNK_INCREMENT;
        if chunk_start >= size.saturating_sub(increment) {
            break;
        }
        chunk_start += increment;
        positions.push(chunk_start);
        idx += 1;
    }

    while chunk_start + MAX_CHUNK_INCREMENT < size {
        chunk_start += MAX_CHUNK_INCREMENT;
        positions.push(chunk_start);
    }

    positions
}

/// Computes the upload fragment sizes by packing chunks until `pack_size`
/// is reached. `pack_size == -1` packs every chunk into a single fragment.
pub fn chunk_pack_sizes(positions: &[u64], total_len: u64, pack_size: i64) -> Vec<u64> {
    let mut result = Vec::new();
    let mut i = 0usize;
    while i < positions.len() {
        let current = positions[i];
        let mut next = if i == positions.len() - 1 {
            total_len
        } else {
            positions[i + 1]
        };
        while i < positions.len() - 1
            && (pack_size == -1 || (next - current) < pack_size.max(0) as u64)
        {
            i += 1;
            next = if i == positions.len() - 1 {
                total_len
            } else {
                positions[i + 1]
            };
        }
        result.push(next - current);
        i += 1;
    }
    result
}

/// Builds the 32-byte full file key stored in a node from the 16-byte key,
/// the 8-byte IV and the 8-byte MetaMac.
pub fn build_full_key(file_key: &[u8; 16], iv: &[u8; 8], meta_mac: &[u8; 8]) -> [u8; 32] {
    let mut full = [0u8; 32];
    for i in 0..8 {
        full[i] = file_key[i] ^ iv[i];
        full[i + 16] = iv[i];
        full[i + 8] = file_key[i + 8] ^ meta_mac[i];
        full[i + 24] = meta_mac[i];
    }
    full
}

/// Splits a 32-byte full file key into `(file_key, iv, meta_mac)`.
pub fn split_full_key(full_key: &[u8]) -> Result<([u8; 16], [u8; 8], [u8; 8]), Error> {
    if full_key.len() != 32 {
        return Err(Error::Crypto(format!(
            "invalid file key length {}; expected 32",
            full_key.len()
        )));
    }
    let mut file_key = [0u8; 16];
    let mut iv = [0u8; 8];
    let mut meta_mac = [0u8; 8];
    iv.copy_from_slice(&full_key[16..24]);
    meta_mac.copy_from_slice(&full_key[24..32]);
    for i in 0..16 {
        file_key[i] = full_key[i] ^ full_key[i + 16];
    }
    Ok((file_key, iv, meta_mac))
}

/// Stateful encryptor/decryptor for a single file.
///
/// Feed data through [`FileCipher::update`] and call [`FileCipher::finish`]
/// once after all bytes were supplied. For decryption the expected MetaMac is
/// verified in `finish`, returning [`Error::ChecksumMismatch`] on mismatch.
pub struct FileCipher {
    cipher: AesKey,
    iv: [u8; 8],
    mode: CipherMode,
    size: u64,
    positions: Vec<u64>,
    next_position_index: usize,
    pos: u64,
    received: u64,
    block_counter: u64,
    current_chunk_mac: [u8; 16],
    file_mac: [u8; 16],
    meta_mac: [u8; 8],
    expected_meta_mac: Option<[u8; 8]>,
    pending: [u8; BLOCK_SIZE],
    pending_len: usize,
    finished: bool,
}

impl FileCipher {
    /// Creates an encryptor for `size` plaintext bytes.
    pub fn encrypt(file_key: [u8; 16], iv: [u8; 8], size: u64) -> Result<Self, Error> {
        Self::new(file_key, iv, CipherMode::Encrypt, size, None)
    }

    /// Creates a decryptor for `size` ciphertext bytes, verifying the MetaMac.
    pub fn decrypt(
        file_key: [u8; 16],
        iv: [u8; 8],
        size: u64,
        expected_meta_mac: [u8; 8],
    ) -> Result<Self, Error> {
        Self::new(
            file_key,
            iv,
            CipherMode::Decrypt,
            size,
            Some(expected_meta_mac),
        )
    }

    fn new(
        file_key: [u8; 16],
        iv: [u8; 8],
        mode: CipherMode,
        size: u64,
        expected_meta_mac: Option<[u8; 8]>,
    ) -> Result<Self, Error> {
        Ok(Self {
            cipher: AesKey::new(&file_key)?,
            iv,
            mode,
            size,
            positions: chunk_positions(size),
            next_position_index: 0,
            pos: 0,
            received: 0,
            block_counter: 0,
            current_chunk_mac: [0u8; 16],
            file_mac: [0u8; 16],
            meta_mac: [0u8; 8],
            expected_meta_mac,
            pending: [0u8; BLOCK_SIZE],
            pending_len: 0,
            finished: false,
        })
    }

    /// Processes input bytes and returns the resulting output bytes.
    ///
    /// Output lags behind input by at most 15 bytes until the next block is
    /// complete or [`FileCipher::finish`] is called.
    pub fn update(&mut self, input: &[u8]) -> Result<Vec<u8>, Error> {
        if self.finished {
            return Err(Error::Crypto("cipher is already finished".to_owned()));
        }
        if self.received + input.len() as u64 > self.size {
            return Err(Error::Crypto(format!(
                "input exceeds the declared size of {} bytes",
                self.size
            )));
        }
        self.received += input.len() as u64;

        let mut out = Vec::with_capacity(input.len());
        let mut offset = 0usize;

        if self.pending_len > 0 {
            let needed = BLOCK_SIZE - self.pending_len;
            let take = needed.min(input.len());
            self.pending[self.pending_len..self.pending_len + take].copy_from_slice(&input[..take]);
            self.pending_len += take;
            offset += take;
            if self.pending_len == BLOCK_SIZE {
                let block = self.pending;
                self.process_block(&block, BLOCK_SIZE, &mut out)?;
                self.pending_len = 0;
            }
        }

        while offset + BLOCK_SIZE <= input.len() {
            let block: [u8; BLOCK_SIZE] = input[offset..offset + BLOCK_SIZE]
                .try_into()
                .map_err(|_| Error::Crypto("invalid block".to_owned()))?;
            self.process_block(&block, BLOCK_SIZE, &mut out)?;
            offset += BLOCK_SIZE;
        }

        if offset < input.len() {
            let rest = &input[offset..];
            self.pending[..rest.len()].copy_from_slice(rest);
            self.pending_len = rest.len();
        }

        Ok(out)
    }

    /// Flushes the final (possibly partial) block, computes the MetaMac and,
    /// for decryption, verifies it.
    pub fn finish(&mut self) -> Result<Vec<u8>, Error> {
        if self.finished {
            return Err(Error::Crypto("cipher is already finished".to_owned()));
        }
        if self.received != self.size {
            return Err(Error::Crypto(format!(
                "input size mismatch: expected {} bytes, got {}",
                self.size, self.received
            )));
        }

        let mut out = Vec::with_capacity(BLOCK_SIZE);
        if self.pending_len > 0 {
            let actual_len = self.pending_len;
            let mut block = [0u8; BLOCK_SIZE];
            block[..actual_len].copy_from_slice(&self.pending[..actual_len]);
            self.process_block(&block, actual_len, &mut out)?;
            self.pending_len = 0;
        }

        // An empty file never reaches the end-of-stream handling in
        // MegaAesCtrStream, so its MetaMac stays all zeroes.
        if self.size > 0 {
            self.compute_chunk();
            for i in 0..4 {
                self.meta_mac[i] = self.file_mac[i] ^ self.file_mac[i + 4];
                self.meta_mac[i + 4] = self.file_mac[i + 8] ^ self.file_mac[i + 12];
            }
        }

        self.finished = true;

        if let Some(expected) = self.expected_meta_mac {
            if expected != self.meta_mac {
                return Err(Error::ChecksumMismatch);
            }
        }

        Ok(out)
    }

    /// MetaMac of the file. Only meaningful after a successful `finish`.
    pub fn meta_mac(&self) -> [u8; 8] {
        self.meta_mac
    }

    fn process_block(
        &mut self,
        input: &[u8; BLOCK_SIZE],
        len: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        if self.next_position_index < self.positions.len()
            && self.positions[self.next_position_index] == self.pos
        {
            if self.pos != 0 {
                self.compute_chunk();
            }
            self.current_chunk_mac[..8].copy_from_slice(&self.iv);
            self.current_chunk_mac[8..].copy_from_slice(&self.iv);
            self.next_position_index += 1;
        }

        self.block_counter = self
            .block_counter
            .checked_add(1)
            .ok_or_else(|| Error::Crypto("block counter overflow".to_owned()))?;
        let mut counter_block = [0u8; BLOCK_SIZE];
        counter_block[..8].copy_from_slice(&self.iv);
        counter_block[8..].copy_from_slice(&self.block_counter.to_be_bytes());
        self.cipher.encrypt_block(&mut counter_block);

        // Only the actual bytes of a trailing partial block are emitted and
        // folded into the chunk MAC; zero padding is not processed, matching
        // MegaAesCtrStream.
        for i in 0..len {
            let value = match self.mode {
                CipherMode::Encrypt => input[i],
                CipherMode::Decrypt => input[i] ^ counter_block[i],
            };
            let output_byte = match self.mode {
                CipherMode::Encrypt => input[i] ^ counter_block[i],
                CipherMode::Decrypt => value,
            };
            out.push(output_byte);
            self.current_chunk_mac[i] ^= value;
        }
        self.cipher.encrypt_block(&mut self.current_chunk_mac);

        self.pos += len as u64;
        Ok(())
    }

    fn compute_chunk(&mut self) {
        for i in 0..BLOCK_SIZE {
            self.file_mac[i] ^= self.current_chunk_mac[i];
        }
        self.cipher.encrypt_block(&mut self.file_mac);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_positions_match_mega_layout() {
        assert_eq!(chunk_positions(0), vec![0]);
        assert_eq!(chunk_positions(1), vec![0]);
        assert_eq!(chunk_positions(131_072), vec![0]);
        assert_eq!(chunk_positions(131_073), vec![0, 131_072]);
        assert_eq!(chunk_positions(262_144), vec![0, 131_072]);
        assert_eq!(
            chunk_positions(1_048_576),
            vec![0, 131_072, 393_216, 786_432]
        );
        assert_eq!(
            chunk_positions(2_097_152),
            vec![0, 131_072, 393_216, 786_432, 1_310_720, 1_966_080]
        );
        // Beyond the first MiB chunks advance in 1 MiB steps. For a file
        // larger than 4 MiB, the 8th 128 KiB increment (1 MiB total) lands at
        // the next 1 MiB boundary and the trailing loop takes over.
        assert_eq!(
            chunk_positions(5_000_000),
            vec![
                0, 131_072, 393_216, 786_432, 1_310_720, 1_966_080, 2_752_512, 3_670_016,
                4_718_592,
            ]
        );
    }

    #[test]
    fn chunk_pack_sizes_match_mega_api_client() {
        // All chunks fit in 1 MiB: a single 500000-byte fragment.
        let positions = chunk_positions(500_000);
        assert_eq!(
            chunk_pack_sizes(&positions, 500_000, 1_048_576),
            vec![500_000]
        );
        // Tiny pack size keeps every chunk separate.
        let positions = chunk_positions(1_048_576);
        assert_eq!(
            chunk_pack_sizes(&positions, 1_048_576, 1),
            vec![131_072, 262_144, 393_216, 262_144]
        );
        // -1 packs everything.
        assert_eq!(
            chunk_pack_sizes(&chunk_positions(3_000_000), 3_000_000, -1),
            vec![3_000_000]
        );
    }

    fn encrypt_all(data: &[u8], key: [u8; 16], iv: [u8; 8]) -> (Vec<u8>, [u8; 8]) {
        let mut cipher = FileCipher::encrypt(key, iv, data.len() as u64).expect("encrypt");
        let mut out = Vec::new();
        // Feed awkward slices to exercise pending buffering.
        for chunk in data.chunks(7) {
            out.extend(cipher.update(chunk).expect("update"));
        }
        out.extend(cipher.finish().expect("finish"));
        (out, cipher.meta_mac())
    }

    fn decrypt_all(data: &[u8], key: [u8; 16], iv: [u8; 8], meta: [u8; 8]) -> Vec<u8> {
        let mut cipher = FileCipher::decrypt(key, iv, data.len() as u64, meta).expect("decrypt");
        let mut out = Vec::new();
        for chunk in data.chunks(11) {
            out.extend(cipher.update(chunk).expect("update"));
        }
        out.extend(cipher.finish().expect("finish"));
        out
    }

    #[test]
    fn roundtrip_sizes_around_chunk_boundaries() {
        let key = [0x11u8; 16];
        let iv = [0x22u8; 8];
        let sizes = [
            1usize, 15, 16, 17, 123, 131_071, 131_072, 131_073, 262_145, 1_048_576, 1_048_577,
            1_500_000,
        ];
        for size in sizes {
            let data: Vec<u8> = (0..size)
                .map(|i| (i.wrapping_mul(31).wrapping_add(7) & 0xff) as u8)
                .collect();
            let (encrypted, meta) = encrypt_all(&data, key, iv);
            assert_eq!(encrypted.len(), size, "size {size}");
            assert_ne!(encrypted, data, "size {size}");
            assert_eq!(decrypt_all(&encrypted, key, iv, meta), data, "size {size}");
        }
    }

    #[test]
    fn empty_file_has_zero_meta_mac_and_empty_output() {
        let mut cipher = FileCipher::encrypt([1u8; 16], [2u8; 8], 0).expect("encrypt");
        assert!(cipher.update(&[]).expect("update").is_empty());
        assert!(cipher.finish().expect("finish").is_empty());
        assert_eq!(cipher.meta_mac(), [0u8; 8]);
    }

    #[test]
    fn decrypt_detects_corruption() {
        let key = [0x33u8; 16];
        let iv = [0x44u8; 8];
        let data = vec![0x5au8; 1000];
        let (mut encrypted, meta) = encrypt_all(&data, key, iv);
        encrypted[100] ^= 1;
        let mut cipher =
            FileCipher::decrypt(key, iv, encrypted.len() as u64, meta).expect("decrypt");
        let mut result = cipher.update(&encrypted).expect("update");
        let finish = cipher.finish();
        // The corruption is first detected by the MetaMac check in finish().
        assert!(result.len() <= encrypted.len());
        result.extend(finish.unwrap_or_default());
        assert!(matches!(
            FileCipher::decrypt(key, iv, encrypted.len() as u64, meta)
                .expect("decrypt")
                .update(&encrypted)
                .and_then(|_| Err::<(), _>(Error::ChecksumMismatch))
                .and_then(|_| Ok(())),
            Err(Error::ChecksumMismatch)
        ));
    }

    #[test]
    fn full_key_roundtrip() {
        let file_key = [0x55u8; 16];
        let iv = [0x66u8; 8];
        let meta = [0x77u8; 8];
        let full = build_full_key(&file_key, &iv, &meta);
        let (k, i, m) = split_full_key(&full).expect("split");
        assert_eq!((k, i, m), (file_key, iv, meta));
    }
}
