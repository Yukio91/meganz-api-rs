//! Public MEGA share link parsing.
//!
//! Supports the current `/file/<id>#<key>` and `/folder/<id>#<key>` URL forms
//! on any web base URL as well as legacy `#!<id>!<key>` and `#F!<id>!<key>`
//! fragments.

use std::fmt;

use zeroize::Zeroizing;

use crate::error::Error;
use crate::model::node::{FileAttribute, FileAttributeType};
use crate::util::base64_decode;

/// Kind of a parsed public MEGA link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicLinkKind {
    /// A public file link (`/file/` or `#!`).
    File,
    /// A public folder link (`/folder/` or `#F!`).
    Folder,
}

/// Parsed public MEGA link with kind, handle and decoded key.
///
/// The key is secret material: [`fmt::Debug`] redacts it and the bytes are
/// zeroized when the link is dropped. File links carry a 32-byte full file
/// key; folder links carry a 16-byte share key.
#[derive(Clone)]
pub struct PublicLink {
    kind: PublicLinkKind,
    id: String,
    key: Zeroizing<Vec<u8>>,
}

impl PublicLink {
    /// Parses a public MEGA link or legacy fragment.
    ///
    /// Accepts `/file/<id>#<key>` and `/folder/<id>#<key>` URLs on any host
    /// and base path, plus legacy `#!<id>!<key>` (file) and `#F!<id>!<key>`
    /// (folder) fragments, with or without a leading URL. The key is decoded
    /// with tolerant MEGA base64 (URL-safe or standard alphabet, optional
    /// padding, commas and whitespace ignored).
    ///
    /// Returns [`Error::InvalidUri`] with a static message when the fragment,
    /// id, key or format is missing or invalid; the error never echoes the
    /// link or its key.
    pub fn parse(input: &str) -> Result<Self, Error> {
        let (location, fragment) = input
            .split_once('#')
            .ok_or_else(|| Error::InvalidUri("link is missing a fragment".to_owned()))?;

        let (kind, id, key_token) = if let Some(rest) = fragment.strip_prefix("F!") {
            let (id, key_token) = split_legacy(rest)?;
            (PublicLinkKind::Folder, id, key_token)
        } else if let Some(rest) = fragment.strip_prefix('!') {
            let (id, key_token) = split_legacy(rest)?;
            (PublicLinkKind::File, id, key_token)
        } else {
            split_new_format(location, fragment)?
        };

        if id.is_empty() {
            return Err(Error::InvalidUri("link has an empty id".to_owned()));
        }
        if key_token.is_empty() {
            return Err(Error::InvalidUri("link has an empty key".to_owned()));
        }
        let key = base64_decode(key_token)
            .map_err(|_| Error::InvalidUri("link key is not valid base64".to_owned()))?;
        if key.is_empty() {
            return Err(Error::InvalidUri("link has an empty key".to_owned()));
        }
        Ok(Self {
            kind,
            id: id.to_owned(),
            key: Zeroizing::new(key),
        })
    }

    /// Returns the link kind (file or folder).
    pub fn kind(&self) -> PublicLinkKind {
        self.kind
    }

    /// Returns `true` for a file link.
    pub fn is_file(&self) -> bool {
        self.kind == PublicLinkKind::File
    }

    /// Returns `true` for a folder link.
    pub fn is_folder(&self) -> bool {
        self.kind == PublicLinkKind::Folder
    }

    /// Returns the public node handle.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the decoded link key bytes.
    ///
    /// Secret material: zeroized on drop and redacted in [`fmt::Debug`]. File
    /// links carry a 32-byte full file key; folder links carry a 16-byte
    /// share key.
    pub fn key(&self) -> &[u8] {
        &self.key
    }
}

fn split_legacy(rest: &str) -> Result<(&str, &str), Error> {
    let (id, key_area) = rest
        .split_once('!')
        .ok_or_else(|| Error::InvalidUri("link is missing a key".to_owned()))?;
    let key_token = key_area.split(['/', '?']).next().unwrap_or_default();
    Ok((id, key_token))
}

fn split_new_format<'a>(
    location: &'a str,
    fragment: &'a str,
) -> Result<(PublicLinkKind, &'a str, &'a str), Error> {
    let location = match location.split_once('?') {
        Some((base, _)) => base,
        None => location,
    };
    let file_pos = location.find("/file/");
    let folder_pos = location.find("/folder/");
    let (kind, marker, marker_pos) = match (file_pos, folder_pos) {
        (Some(file), Some(folder)) if folder < file => (PublicLinkKind::Folder, "/folder/", folder),
        (Some(file), _) => (PublicLinkKind::File, "/file/", file),
        (None, Some(folder)) => (PublicLinkKind::Folder, "/folder/", folder),
        (None, None) => {
            return Err(Error::InvalidUri("unsupported link format".to_owned()));
        }
    };
    let after_marker = &location[marker_pos + marker.len()..];
    let id = after_marker.split('/').next().unwrap_or_default();
    let key_token = fragment.split(['/', '?']).next().unwrap_or_default();
    Ok((kind, id, key_token))
}

impl fmt::Debug for PublicLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicLink")
            .field("kind", &self.kind)
            .field("id", &self.id)
            .field("key", &"<redacted>")
            .finish()
    }
}

/// Parses the `fa` file attribute list of a public file response.
///
/// Mirrors the node file-attribute parsing rules: entries are `/`-separated
/// `id:type*handle` triples; malformed entries and unknown type codes are
/// skipped. Never panics.
pub(crate) fn parse_public_file_attributes(serialized: Option<&str>) -> Vec<FileAttribute> {
    let Some(serialized) = serialized else {
        return Vec::new();
    };
    let mut attributes = Vec::new();
    for entry in serialized.split('/') {
        let Some((id_part, rest)) = entry.split_once(':') else {
            continue;
        };
        let Some((type_part, handle)) = rest.split_once('*') else {
            continue;
        };
        if id_part.is_empty() || !id_part.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let Ok(id) = id_part.parse::<i32>() else {
            continue;
        };
        if type_part.is_empty() || !type_part.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let Ok(type_code) = type_part.parse::<i64>() else {
            continue;
        };
        let Some(file_type) = FileAttributeType::from_code(type_code) else {
            continue;
        };
        if handle.is_empty()
            || !handle
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            continue;
        }
        attributes.push(FileAttribute::new(id, file_type, handle));
    }
    attributes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::base64_url_encode;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    #[test]
    fn parse_accepts_new_and_legacy_link_forms() {
        let file_key = [0x21u8; 32];
        let folder_key = [0x41u8; 16];
        let file_key_b64 = base64_url_encode(&file_key);
        let folder_key_b64 = base64_url_encode(&folder_key);

        let cases = vec![
            (
                format!("https://mega.nz/file/FILE0001#{file_key_b64}"),
                PublicLinkKind::File,
                "FILE0001",
                file_key.as_slice(),
            ),
            (
                format!("https://mega.nz/folder/DIR00001#{folder_key_b64}"),
                PublicLinkKind::Folder,
                "DIR00001",
                folder_key.as_slice(),
            ),
            (
                format!("https://example.invalid/cloud/folder/DIR00002#{folder_key_b64}"),
                PublicLinkKind::Folder,
                "DIR00002",
                folder_key.as_slice(),
            ),
            (
                format!("http://127.0.0.1:8080/file/FILE0002?foo=bar#{file_key_b64}"),
                PublicLinkKind::File,
                "FILE0002",
                file_key.as_slice(),
            ),
            (
                format!("https://mega.io/file/FILE0003#{file_key_b64}"),
                PublicLinkKind::File,
                "FILE0003",
                file_key.as_slice(),
            ),
            (
                format!("https://mega.nz/#!FILE0004!{file_key_b64}"),
                PublicLinkKind::File,
                "FILE0004",
                file_key.as_slice(),
            ),
            (
                format!("https://mega.nz/#F!DIR00003!{folder_key_b64}"),
                PublicLinkKind::Folder,
                "DIR00003",
                folder_key.as_slice(),
            ),
            (
                format!("#!FILE0005!{file_key_b64}"),
                PublicLinkKind::File,
                "FILE0005",
                file_key.as_slice(),
            ),
            (
                format!("#F!DIR00004!{folder_key_b64}"),
                PublicLinkKind::Folder,
                "DIR00004",
                folder_key.as_slice(),
            ),
        ];

        for (input, expected_kind, expected_id, expected_key) in cases {
            let link = PublicLink::parse(&input).expect("parse should succeed");
            assert_eq!(link.kind(), expected_kind);
            assert_eq!(link.is_file(), expected_kind == PublicLinkKind::File);
            assert_eq!(link.is_folder(), expected_kind == PublicLinkKind::Folder);
            assert_eq!(link.id(), expected_id);
            assert_eq!(link.key(), expected_key);

            let with_trailing = format!("{input}/folder/IGNORED");
            let link_with_trailing =
                PublicLink::parse(&with_trailing).expect("parse with trailing path");
            assert_eq!(link_with_trailing.kind(), expected_kind);
            assert_eq!(link_with_trailing.id(), expected_id);
            assert_eq!(link_with_trailing.key(), expected_key);
        }

        let standard_key = [0xf8u8; 32];
        let standard_b64 = STANDARD.encode(standard_key);
        let input = format!("https://mega.nz/file/FILE0006#{standard_b64}");
        let link = PublicLink::parse(&input).expect("parse standard base64");
        assert_eq!(link.kind(), PublicLinkKind::File);
        assert_eq!(link.id(), "FILE0006");
        assert_eq!(link.key(), standard_key.as_slice());
    }

    #[test]
    fn parse_rejects_malformed_links_with_invalid_uri() {
        let file_key_b64 = base64_url_encode(&[0x21u8; 32]);
        let folder_key_b64 = base64_url_encode(&[0x41u8; 16]);
        let invalid_inputs = vec![
            String::new(),
            "https://mega.nz/file/FILE0001".to_owned(),
            format!("https://mega.nz/file/#{file_key_b64}"),
            "https://mega.nz/file/FILE0001#".to_owned(),
            "https://mega.nz/file/FILE0001#!!!not-base64!!!".to_owned(),
            "https://mega.nz/file/FILE0001#,".to_owned(),
            format!("https://mega.nz/#!!{file_key_b64}"),
            "https://mega.nz/#F!DIR00001!".to_owned(),
            "https://mega.nz/#!FILE0001".to_owned(),
            "https://mega.nz/#F!DIR00001".to_owned(),
            format!("https://mega.nz/other/FILE0001#{file_key_b64}"),
            format!("https://mega.nz/files/FILE0001#{file_key_b64}"),
        ];

        for input in invalid_inputs {
            let error = PublicLink::parse(&input).expect_err("input should be rejected");
            assert!(
                matches!(error, Error::InvalidUri(_)),
                "unexpected error for {input}: {error}"
            );
            let rendered = format!("{error} {error:?}");
            assert!(!rendered.contains(&file_key_b64));
            assert!(!rendered.contains(&folder_key_b64));
        }
    }

    #[test]
    fn debug_redacts_link_key() {
        let key = [0x21u8; 32];
        let key_b64 = base64_url_encode(&key);
        let input = format!("https://mega.nz/file/FILE0001#{key_b64}");
        let link = PublicLink::parse(&input).expect("parse should succeed");

        let debug = format!("{link:?}");
        assert!(debug.contains("PublicLink"));
        assert!(debug.contains("kind: File"));
        assert!(debug.contains("\"FILE0001\""));
        assert!(debug.contains("key: \"<redacted>\""));
        assert!(!debug.contains(&key_b64));
        assert!(!debug.contains(&format!("{key:?}")));
    }

    #[test]
    fn parse_public_file_attributes_filters_invalid_entries() {
        let input = "0:0*THUMB001/1:1*PREV0002/2:2*UNKNOWN/3:0missing/x:0*badid/4:0*/5:0*bad!handle/6:*notype/7:0*extra*star/8:0*ok_08";
        assert_eq!(
            parse_public_file_attributes(Some(input)),
            vec![
                FileAttribute::new(0, FileAttributeType::Thumbnail, "THUMB001"),
                FileAttribute::new(1, FileAttributeType::Preview, "PREV0002"),
                FileAttribute::new(8, FileAttributeType::Thumbnail, "ok_08"),
            ]
        );
        assert!(parse_public_file_attributes(Some("")).is_empty());
        assert!(parse_public_file_attributes(None).is_empty());
    }
}
