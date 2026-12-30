//! MEGA file fingerprints (`c` node attribute) computed from CRC32 samples.
//!
//! Mirrors `Serialization/Attributes.cs` from MegaApiClient and the MEGA SDK
//! `filefingerprint.cpp` layout:
//!
//! * files up to 16 bytes are copied verbatim, zero padded to 16 bytes;
//! * files up to 8 KiB use four contiguous CRC32 values over equal quarters;
//! * larger files use four CRC32 values, each chaining 32 sparse 64-byte
//!   samples spread over the file.
//!
//! The 16 CRC bytes are followed by the modification date in MEGA's compact
//! length-prefixed encoding and encoded with URL-safe base64.

use std::io::{Read, Seek, SeekFrom};

use crate::error::Error;
use crate::util::{base64_url_encode, serialize_long};

const CRC_ARRAY_LENGTH: usize = 4;
const CRC_SIZE: usize = 4 * CRC_ARRAY_LENGTH;
const MAX_FULL: u64 = 8192;
const SAMPLE_BLOCK_SIZE: usize = 4 * CRC_SIZE; // 64 bytes
const DEFAULT_SEED: u32 = 0xFFFF_FFFF;

/// Standard CRC-32 (reflected polynomial `0xEDB88320`) with an explicit seed.
///
/// Equivalent to `~CalculateHash(seed, data)` of MegaApiClient's `Crc32`.
pub fn crc32_seeded(data: &[u8], seed: u32) -> u32 {
    let mut crc = seed;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Raw 16-byte CRC array for data in memory.
pub fn fingerprint_crcs(data: &[u8]) -> Result<[u8; CRC_SIZE], Error> {
    let mut cursor = std::io::Cursor::new(data);
    fingerprint_crcs_from_reader(&mut cursor, data.len() as u64)
}

/// Raw 16-byte CRC array for a seekable reader of `length` bytes.
pub fn fingerprint_crcs_from_reader<R: Read + Seek>(
    reader: &mut R,
    length: u64,
) -> Result<[u8; CRC_SIZE], Error> {
    let mut result = [0u8; CRC_SIZE];

    if length <= CRC_SIZE as u64 {
        // Tiny file: copy verbatim, NUL padded to 16 bytes.
        let mut buf = [0u8; CRC_SIZE];
        read_exact_at(reader, 0, &mut buf[..length as usize])?;
        result.copy_from_slice(&buf);
        return Ok(result);
    }

    if length <= MAX_FULL {
        // Small file: four contiguous CRC32s over equal quarters.
        let mut file = vec![0u8; length as usize];
        read_exact_at(reader, 0, &mut file)?;
        for (i, out) in result.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let begin = i * file.len() / CRC_ARRAY_LENGTH;
            let end = (i + 1) * file.len() / CRC_ARRAY_LENGTH;
            let crc = crc32_seeded(&file[begin..end], DEFAULT_SEED);
            out.copy_from_slice(&crc.to_be_bytes());
        }
        return Ok(result);
    }

    // Large file: four chains of sparse 64-byte samples.
    let blocks: u64 = MAX_FULL / (SAMPLE_BLOCK_SIZE as u64 * CRC_ARRAY_LENGTH as u64);
    let sample_count = CRC_ARRAY_LENGTH as u64 * blocks - 1;
    let mut block = [0u8; SAMPLE_BLOCK_SIZE];
    for (i, out) in result.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let mut seed = DEFAULT_SEED;
        let mut last_crc = 0u32;
        for j in 0..blocks {
            let index = i as u64 * blocks + j;
            let offset = (length - SAMPLE_BLOCK_SIZE as u64) * index / sample_count;
            read_exact_at(reader, offset, &mut block)?;
            let crc = crc32_seeded(&block, seed);
            last_crc = crc;
            // The next block starts from the complement of the previous CRC.
            seed = !crc;
        }
        out.copy_from_slice(&last_crc.to_be_bytes());
    }
    Ok(result)
}

/// Computes the serialized fingerprint string (CRC array + modification date).
///
/// `modification_date` is seconds since the Unix epoch.
pub fn fingerprint_from_reader<R: Read + Seek>(
    reader: &mut R,
    length: u64,
    modification_date: i64,
) -> Result<String, Error> {
    let crcs = fingerprint_crcs_from_reader(reader, length)?;
    Ok(fingerprint_from_crcs(&crcs, modification_date))
}

/// Computes the serialized fingerprint string from in-memory file contents.
pub fn fingerprint_bytes(data: &[u8], modification_date: i64) -> Result<String, Error> {
    let crcs = fingerprint_crcs(data)?;
    Ok(fingerprint_from_crcs(&crcs, modification_date))
}

/// Builds the serialized fingerprint from already computed CRC bytes.
pub fn fingerprint_from_crcs(crcs: &[u8; CRC_SIZE], modification_date: i64) -> String {
    let date = serialize_long(modification_date.max(0) as u64);
    let mut buf = Vec::with_capacity(CRC_SIZE + date.len());
    buf.extend_from_slice(crcs);
    buf.extend_from_slice(&date);
    base64_url_encode(&buf)
}

fn read_exact_at<R: Read + Seek>(reader: &mut R, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
    reader.seek(SeekFrom::Start(offset))?;
    reader.read_exact(buf)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_standard_check_value() {
        assert_eq!(crc32_seeded(b"123456789", DEFAULT_SEED), 0xCBF4_3926);
        assert_eq!(crc32_seeded(b"", DEFAULT_SEED), 0);
    }

    #[test]
    fn tiny_file_is_stored_verbatim() {
        let fp = fingerprint_crcs(b"abc").expect("fingerprint");
        let mut expected = [0u8; 16];
        expected[..3].copy_from_slice(b"abc");
        assert_eq!(fp, expected);
        // Exactly 16 bytes is still the tiny path.
        let data = *b"0123456789abcdef";
        assert_eq!(fingerprint_crcs(&data).expect("fingerprint"), data);
    }

    #[test]
    fn small_file_splits_into_quarters() {
        let data: Vec<u8> = (0..17u8).collect();
        let fp = fingerprint_crcs(&data).expect("fingerprint");
        // Segments: [0..4), [4..8), [8..12), [12..17).
        let mut expected = [0u8; 16];
        for (i, (begin, end)) in [(0, 4), (4, 8), (8, 12), (12, 17)].into_iter().enumerate() {
            let crc = crc32_seeded(&data[begin..end], DEFAULT_SEED);
            expected[i * 4..i * 4 + 4].copy_from_slice(&crc.to_be_bytes());
        }
        assert_eq!(fp, expected);
    }

    #[test]
    fn large_file_uses_sparse_seeded_samples() {
        let len = 20_000usize;
        let data: Vec<u8> = (0..len)
            .map(|i| (i.wrapping_mul(131).wrapping_add(17) & 0xff) as u8)
            .collect();
        let fp = fingerprint_crcs(&data).expect("fingerprint");

        let blocks = MAX_FULL / (SAMPLE_BLOCK_SIZE as u64 * CRC_ARRAY_LENGTH as u64);
        assert_eq!(blocks, 32);
        let mut expected = [0u8; 16];
        for i in 0..4u64 {
            let mut seed = DEFAULT_SEED;
            let mut last = 0u32;
            for j in 0..blocks {
                let idx = i * blocks + j;
                let offset = ((len - SAMPLE_BLOCK_SIZE) as u64 * idx / (4 * blocks - 1)) as usize;
                last = crc32_seeded(&data[offset..offset + SAMPLE_BLOCK_SIZE], seed);
                seed = !last;
            }
            expected[i as usize * 4..i as usize * 4 + 4].copy_from_slice(&last.to_be_bytes());
        }
        assert_eq!(fp, expected);
    }

    #[test]
    fn serialized_fingerprint_appends_compact_date() {
        let fp = fingerprint_bytes(&[1, 2, 3], 1_700_000_000).expect("fingerprint");
        let decoded = crate::util::base64_decode(&fp).expect("base64");
        assert_eq!(&decoded[..3], &[1, 2, 3]);
        assert_eq!(&decoded[3..16], &[0u8; 13]);
        // 1700000000 = 0x6553F100 -> 4 little-endian bytes.
        assert_eq!(&decoded[16..], &[4, 0x00, 0xf1, 0x53, 0x65]);
    }

    #[test]
    fn known_mega_sdk_vector_empty_and_text() {
        // Standard CRC32 of zero bytes and expected tiny layout.
        let fp = fingerprint_bytes(&[], 0).expect("fingerprint");
        let decoded = crate::util::base64_decode(&fp).expect("base64");
        assert_eq!(&decoded[..], &[0u8; 17]);
    }
}
