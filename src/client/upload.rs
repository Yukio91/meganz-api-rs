//! Chunked encrypted file uploads and file node creation.
//!
//! [`MegaClient::upload_bytes`], [`MegaClient::upload_reader`] and
//! [`MegaClient::upload_file`] reserve a temporary upload URL with `u`,
//! encrypt the plaintext with a random 128-bit file key and 8-byte IV using
//! AES-CTR file encryption, POST encrypted packs to `<uploadUrl>/<offset>`
//! and finally create the file node with `p`. Each entry point also has a
//! `_with_progress` variant observing plaintext byte counts inline; the
//! original methods delegate with a no-op observer.

use std::path::Path;

use bytes::Bytes;
use rand::RngCore;
use reqwest::Url;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::crypto::attributes::Attributes;
use crate::crypto::encrypt_key;
use crate::crypto::file_cipher::{build_full_key, chunk_pack_sizes, chunk_positions, FileCipher};
use crate::crypto::fingerprint::{fingerprint_bytes, fingerprint_from_reader};
use crate::error::Error;
use crate::model::node::{decode_node, NodeInput, ShareKeyMap};
use crate::model::{Node, NodeType, TransferProgress};
use crate::protocol::{
    ApiRequest, CreateFileRequest, GetNodesResponse, RawNode, UploadUrlRequest, UploadUrlResponse,
};
use crate::transport::{classify_upload_api_code, RetryDecision};
use crate::util::{base64_decode, base64_url_encode};

use super::MegaClient;

/// Size of each plaintext slice fed into the file cipher.
const UPLOAD_BUFFER_SIZE: usize = 64 * 1024;
/// Decoded byte length of a MEGA upload completion handle.
const COMPLETION_HANDLE_LEN: usize = 27;

/// Result of a single whole-upload attempt.
enum AttemptError {
    /// Retry the whole upload from byte 0 after the transport backoff.
    Retry(Error),
    /// Fail immediately without another attempt.
    Fatal(Error),
}

impl From<Error> for AttemptError {
    fn from(error: Error) -> Self {
        AttemptError::Fatal(error)
    }
}

/// Classified response body of one encrypted pack POST.
enum PackResponse {
    /// Empty body: the pack was accepted, more packs (or the handle) follow.
    Empty,
    /// A 27-byte completion handle, expected on the final pack.
    CompletionHandle(String),
    /// A retryable numeric API code (`-3`, `-4` or `-5`).
    Retry(i32),
}

/// Shared validated parameters for one whole-upload attempt.
#[derive(Clone, Copy)]
struct UploadSpec<'a> {
    attributes: &'a Attributes,
    size: u64,
    parent: &'a Node,
    master_key: &'a [u8; 16],
}

impl MegaClient {
    /// Uploads `bytes` as a new file node named `name` under `parent`.
    ///
    /// Validates that `name` is non-empty, `parent` is not a file and a
    /// session with a master key is present before any request. Public nodes
    /// are a distinct [`super::PublicNode`] type, so passing one as `parent`
    /// is rejected at compile time.
    ///
    /// The upload reserves a temporary URL with `u` (`{"a":"u","s":size}`),
    /// generates a random 16-byte file key and 8-byte IV, encrypts `bytes`
    /// with AES-CTR file encryption, and POSTs encrypted packs derived from
    /// the chunk pack sizes (honoring
    /// [`crate::ClientOptions::chunks_pack_size`]) to
    /// `<url>/<chunk_start>` as `application/octet-stream`. An empty pack
    /// response means success; a 27-byte base64-decoded response is the
    /// completion handle; a numeric response is treated as an upload API code.
    /// Retryable pack failures (`-3`, `-4`, `-5` and sanitized transport
    /// errors) restart the whole upload from byte 0 with fresh key material and
    /// backoff, bounded by [`crate::ClientOptions::max_attempts`]; the last
    /// failure is returned when the budget is exhausted.
    ///
    /// When `modification_date` is `Some(seconds)`, the encrypted attributes
    /// carry the file name and a fingerprint computed from the plaintext with
    /// that modification date; otherwise only the name is stored. The full
    /// 32-byte file key (file key, IV and MetaMac) is encrypted with the
    /// account master key and sent with `p` as a type `0` node, and the first
    /// decodable created node is returned.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] for an empty name or file parent,
    /// [`Error::NotLoggedIn`] without an active session, [`Error::Cancelled`]
    /// when `cancel` fires, [`Error::Api`] for fatal upload codes,
    /// [`Error::Transport`] for sanitized transport failures once retries are
    /// exhausted, and [`Error::UnexpectedResponse`] for malformed upload URL,
    /// pack or create-node responses. Errors never include the plaintext,
    /// keys, upload URL or response body.
    ///
    /// ```no_run
    /// use meganz_api_rs::{ClientOptions, MegaClient};
    /// use tokio_util::sync::CancellationToken;
    ///
    /// # async fn example() -> Result<(), meganz_api_rs::Error> {
    /// let client = MegaClient::new(ClientOptions::default())?;
    /// let cancel = CancellationToken::new();
    /// client
    ///     .login("user@example.invalid", "synthetic-passphrase", &cancel)
    ///     .await?;
    /// let nodes = client.nodes(&cancel).await?;
    /// let root = nodes
    ///     .into_iter()
    ///     .find(|node| node.parent_id().is_none())
    ///     .ok_or_else(|| meganz_api_rs::Error::UnexpectedResponse("root not found".to_owned()))?;
    /// let created = client
    ///     .upload_bytes("report.bin", b"contents", &root, Some(1_700_000_000), &cancel)
    ///     .await?;
    /// let _ = created.id();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// To observe plaintext progress use
    /// [`MegaClient::upload_bytes_with_progress`].
    ///
    /// A [`super::PublicNode`] is rejected at compile time:
    ///
    /// ```compile_fail
    /// use meganz_api_rs::MegaClient;
    /// use meganz_api_rs::client::PublicNode;
    /// use tokio_util::sync::CancellationToken;
    ///
    /// async fn reject_public_parent(
    ///     client: &MegaClient,
    ///     public: &PublicNode,
    ///     cancel: &CancellationToken,
    /// ) {
    ///     let _ = client
    ///         .upload_bytes("report.bin", b"contents", public, None, cancel)
    ///         .await;
    /// }
    /// ```
    pub async fn upload_bytes(
        &self,
        name: &str,
        bytes: &[u8],
        parent: &Node,
        modification_date: Option<i64>,
        cancel: &CancellationToken,
    ) -> Result<Node, Error> {
        self.upload_bytes_with_progress(name, bytes, parent, modification_date, |_| {}, cancel)
            .await
    }

    /// Uploads `bytes` as a new file node named `name` under `parent` while
    /// reporting plaintext transfer progress.
    ///
    /// Behaves like [`MegaClient::upload_bytes`] with the same validation,
    /// wire format, retry policy and errors. `total` is the declared plaintext
    /// length and `transferred` counts plaintext bytes accepted by the upload
    /// server in encrypted packs; ciphertext bytes and failed packs never
    /// contribute.
    ///
    /// Once input validation, the `u` request, key generation and in-memory
    /// encryption have succeeded, one initial `0/total` snapshot is delivered
    /// inline immediately before the first pack POST. Each later snapshot is
    /// delivered after a pack succeeds and only when `transferred` changes, so
    /// values strictly increase within one attempt and every snapshot
    /// satisfies `0 <= transferred <= total`. A zero-byte upload delivers
    /// exactly one `0/0` snapshot. A pack that fails a request or returns an
    /// error code contributes no snapshot; a whole-upload retry starts the
    /// next attempt with a fresh `0/total` snapshot, so values may decrease
    /// between attempts, while `total/total` is delivered at most once per
    /// attempt.
    ///
    /// `transferred == total` means all plaintext bytes were accepted in
    /// packs, not that the node-creating `p` request succeeded: the final
    /// snapshot is delivered before `p` is sent, and a failure at `p` emits no
    /// further snapshot. Errors before data transfer (invalid input, missing
    /// session, pre-cancellation, `u` request or URL validation failure or
    /// encryption failure) return without invoking `progress`; cancellation
    /// and any other error deliver no further snapshot after they return. The
    /// observer runs inline on the calling task without
    /// spawning, sees only byte counts and runs without any client lock held;
    /// it must return promptly.
    ///
    /// # Errors
    ///
    /// Same as [`MegaClient::upload_bytes`].
    ///
    /// ```no_run
    /// use meganz_api_rs::{ClientOptions, MegaClient, TransferProgress};
    /// use tokio_util::sync::CancellationToken;
    ///
    /// # async fn example() -> Result<(), meganz_api_rs::Error> {
    /// let client = MegaClient::new(ClientOptions::default())?;
    /// let cancel = CancellationToken::new();
    /// client
    ///     .login("user@example.invalid", "synthetic-passphrase", &cancel)
    ///     .await?;
    /// let nodes = client.nodes(&cancel).await?;
    /// let root = nodes
    ///     .into_iter()
    ///     .find(|node| node.parent_id().is_none())
    ///     .ok_or_else(|| meganz_api_rs::Error::UnexpectedResponse("root not found".to_owned()))?;
    /// let created = client
    ///     .upload_bytes_with_progress(
    ///         "report.bin",
    ///         b"contents",
    ///         &root,
    ///         Some(1_700_000_000),
    ///         |progress: TransferProgress| {
    ///             let _ = (
    ///                 progress.transferred(),
    ///                 progress.total(),
    ///                 progress.is_complete(),
    ///             );
    ///         },
    ///         &cancel,
    ///     )
    ///     .await?;
    /// let _ = created.id();
    /// # Ok(())
    /// # }
    /// ```
    pub async fn upload_bytes_with_progress(
        &self,
        name: &str,
        bytes: &[u8],
        parent: &Node,
        modification_date: Option<i64>,
        mut progress: impl FnMut(TransferProgress),
        cancel: &CancellationToken,
    ) -> Result<Node, Error> {
        validate_upload_name(name)?;
        validate_upload_parent(parent)?;
        let master_key = Zeroizing::new(self.master_key()?);
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let size = u64::try_from(bytes.len())
            .map_err(|_| Error::InvalidInput("upload data is too large".to_owned()))?;
        let attributes = match modification_date {
            Some(date) => Attributes::with_fingerprint(name, fingerprint_bytes(bytes, date)?),
            None => Attributes::new(name),
        };

        let spec = UploadSpec {
            attributes: &attributes,
            size,
            parent,
            master_key: &master_key,
        };
        let mut attempt: u32 = 0;
        loop {
            attempt = attempt.saturating_add(1);
            match self
                .upload_attempt(&spec, bytes, &mut progress, cancel)
                .await
            {
                Ok(node) => return Ok(node),
                Err(AttemptError::Fatal(error)) => return Err(error),
                Err(AttemptError::Retry(error)) => {
                    let Some(delay) = self.transport.upload_retry_delay(attempt) else {
                        return Err(error);
                    };
                    self.transport.wait_upload_retry(delay, cancel).await?;
                }
            }
        }
    }

    /// Uploads exactly `size` plaintext bytes from `reader` as a new file node
    /// named `name` under `parent`.
    ///
    /// Validates that `name` is non-empty, `parent` is not a file, `size` fits
    /// MEGA's signed 64-bit file size range and a session with a master key is
    /// present, and checks cancellation, before reading `reader` or sending
    /// any request. Attributes carry the name only; no `c` fingerprint or
    /// modification date is derived from a non-seekable source.
    ///
    /// The input is encrypted with a fresh random file key and IV and posted
    /// incrementally as encrypted packs derived from the chunk pack sizes
    /// (honoring [`crate::ClientOptions::chunks_pack_size`]) to
    /// `<url>/<chunk_start>` as `application/octet-stream`. Peak buffering is
    /// bounded by the configured pack size rather than the total upload size;
    /// `chunks_pack_size = -1` requests a single pack for the whole input and
    /// opts out of the bounded-memory guarantee.
    ///
    /// `reader` is never rewound or read again after a failed attempt. The
    /// `u` and `p` requests use the normal API transport policy, but a
    /// retryable pack response (`-3`, `-4`, `-5`) or a pack transport failure
    /// is returned immediately without an upload-level retry. Any source,
    /// cipher, pack or cancellation failure before `p` is sent is returned
    /// without sending the node-creating `p` request. The file node is created
    /// only after the final pack supplies a completion handle.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] for an empty name, file parent or
    /// out-of-range size, [`Error::NotLoggedIn`] without an active session,
    /// [`Error::Cancelled`] when `cancel` fires, [`Error::Upload`] when the
    /// source ends before or continues past `size` bytes, [`Error::Io`] for
    /// reader failures, [`Error::Api`] for fatal or unretried retryable pack
    /// codes, [`Error::Transport`] for sanitized pack transport failures, and
    /// [`Error::UnexpectedResponse`] for malformed upload URL, pack or
    /// create-node responses. Errors never include plaintext, keys, upload URL
    /// or response bodies.
    ///
    /// To observe plaintext progress use
    /// [`MegaClient::upload_reader_with_progress`].
    ///
    /// ```no_run
    /// use meganz_api_rs::{ClientOptions, MegaClient};
    /// use tokio_util::sync::CancellationToken;
    ///
    /// # async fn example() -> Result<(), meganz_api_rs::Error> {
    /// let client = MegaClient::new(ClientOptions::default())?;
    /// let cancel = CancellationToken::new();
    /// client
    ///     .login("user@example.invalid", "synthetic-passphrase", &cancel)
    ///     .await?;
    /// let nodes = client.nodes(&cancel).await?;
    /// let root = nodes
    ///     .into_iter()
    ///     .find(|node| node.parent_id().is_none())
    ///     .ok_or_else(|| meganz_api_rs::Error::UnexpectedResponse("root not found".to_owned()))?;
    /// let mut reader: &[u8] = b"contents";
    /// let created = client
    ///     .upload_reader("report.bin", &mut reader, 8, &root, &cancel)
    ///     .await?;
    /// let _ = created.id();
    /// # Ok(())
    /// # }
    /// ```
    pub async fn upload_reader<R: AsyncRead + Unpin>(
        &self,
        name: &str,
        reader: &mut R,
        size: u64,
        parent: &Node,
        cancel: &CancellationToken,
    ) -> Result<Node, Error> {
        self.upload_reader_with_progress(name, reader, size, parent, |_| {}, cancel)
            .await
    }

    /// Uploads exactly `size` plaintext bytes from `reader` as a new file node
    /// named `name` under `parent` while reporting plaintext transfer
    /// progress.
    ///
    /// Behaves like [`MegaClient::upload_reader`] with the same validation,
    /// wire format, no-upload-level-retry policy and errors. `total` is the
    /// declared `size` and `transferred` counts plaintext bytes accepted by
    /// the upload server in encrypted packs; bytes merely read into a pack
    /// that is not accepted never contribute.
    ///
    /// Input validation and cancellation checks run before any read or
    /// request. Once they succeed together with the `u` request, URL
    /// validation and cipher setup, one initial `0/total` snapshot is
    /// delivered inline immediately before the first source read or pack POST.
    /// Each later snapshot is delivered after a pack succeeds and only when
    /// `transferred` changes, so values strictly increase within the attempt
    /// and every snapshot satisfies `0 <= transferred <= total`. An empty
    /// source with `size == 0` delivers exactly one `0/0` snapshot.
    ///
    /// A pack that fails transport, returns an API error code, or fails
    /// source validation or reading contributes no snapshot. Because
    /// `upload_reader` never retries at the upload level, a short or long
    /// source, reader I/O error, pack failure or cancellation ends after the
    /// snapshots of the initial state and packs already accepted, so
    /// `total/total` is never reported unless all declared plaintext bytes
    /// were accepted in packs before the failure. `transferred == total` does
    /// not mean node creation succeeded: the final snapshot precedes the `p`
    /// request, and a failure at `p` emits no further snapshot.
    ///
    /// Errors before data transfer (invalid input, missing session,
    /// pre-cancellation, `u` request or URL validation failure or cipher
    /// setup failure) return without invoking `progress`, and no snapshot is
    /// delivered after any error or cancellation. The observer runs inline on
    /// the calling task without spawning, sees only byte counts and runs
    /// without any client lock held; it must return promptly.
    ///
    /// # Errors
    ///
    /// Same as [`MegaClient::upload_reader`].
    ///
    /// ```no_run
    /// use meganz_api_rs::{ClientOptions, MegaClient, TransferProgress};
    /// use tokio_util::sync::CancellationToken;
    ///
    /// # async fn example() -> Result<(), meganz_api_rs::Error> {
    /// let client = MegaClient::new(ClientOptions::default())?;
    /// let cancel = CancellationToken::new();
    /// client
    ///     .login("user@example.invalid", "synthetic-passphrase", &cancel)
    ///     .await?;
    /// let nodes = client.nodes(&cancel).await?;
    /// let root = nodes
    ///     .into_iter()
    ///     .find(|node| node.parent_id().is_none())
    ///     .ok_or_else(|| meganz_api_rs::Error::UnexpectedResponse("root not found".to_owned()))?;
    /// let mut reader: &[u8] = b"contents";
    /// let created = client
    ///     .upload_reader_with_progress(
    ///         "report.bin",
    ///         &mut reader,
    ///         8,
    ///         &root,
    ///         |progress: TransferProgress| {
    ///             let _ = (progress.transferred(), progress.total());
    ///         },
    ///         &cancel,
    ///     )
    ///     .await?;
    /// let _ = created.id();
    /// # Ok(())
    /// # }
    /// ```
    pub async fn upload_reader_with_progress<R: AsyncRead + Unpin>(
        &self,
        name: &str,
        reader: &mut R,
        size: u64,
        parent: &Node,
        mut progress: impl FnMut(TransferProgress),
        cancel: &CancellationToken,
    ) -> Result<Node, Error> {
        validate_upload_name(name)?;
        validate_upload_parent(parent)?;
        validate_upload_size(size)?;
        let master_key = Zeroizing::new(self.master_key()?);
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let attributes = Attributes::new(name);
        let spec = UploadSpec {
            attributes: &attributes,
            size,
            parent,
            master_key: &master_key,
        };
        match self
            .upload_stream_attempt(&spec, reader, &mut progress, cancel)
            .await
        {
            Ok(node) => Ok(node),
            Err(AttemptError::Retry(error)) | Err(AttemptError::Fatal(error)) => Err(error),
        }
    }

    /// Uploads the file at `path` as a new node under `parent`.
    ///
    /// The node name is the final UTF-8 file name component of `path`; the
    /// modification time becomes the Unix-second modification date (when
    /// representable), matching [`MegaClient::upload_bytes`]. Validation of the
    /// name, parent and session happens before local I/O. The file metadata
    /// supplies the declared upload size and modification date; when a
    /// modification date is available, the `c` fingerprint is computed from
    /// seeked file reads without retaining the file contents in memory.
    ///
    /// File bytes are encrypted with a fresh random file key and IV and
    /// streamed through the same incremental pack engine as
    /// [`MegaClient::upload_reader`], posting encrypted packs to
    /// `<url>/<chunk_start>`. Peak buffering holds at most one encrypted pack,
    /// one plaintext read chunk and cipher scratch space; a positive configured
    /// [`crate::ClientOptions::chunks_pack_size`] bounds memory independently
    /// of the file size, while `chunks_pack_size = -1` requests one pack for
    /// the whole file and opts out of the bounded-memory guarantee.
    ///
    /// Retryable pack failures (`-3`, `-4`, `-5` and sanitized pack transport
    /// failures) restart the whole upload: the file is reopened at byte 0 with
    /// fresh file key and IV under the same attributes and modification date,
    /// with backoff bounded by [`crate::ClientOptions::max_attempts`]. The last
    /// failure is returned when the budget is exhausted. Any failure before
    /// `p` is sent (including cancellation, local I/O, a file shorter or
    /// longer than its metadata size, or a pack failure) is returned without
    /// sending the node-creating `p` request.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] when `path` has no UTF-8 file name, the
    /// file size is out of range or `parent` is a file, [`Error::NotLoggedIn`]
    /// without an active session, [`Error::Cancelled`] when `cancel` fires,
    /// [`Error::Upload`] when the file is shorter or longer than its metadata
    /// size, [`Error::Io`] when reading metadata, opening the file, computing
    /// the fingerprint or reading file contents fails, [`Error::Api`] for
    /// fatal upload codes, [`Error::Transport`] for sanitized transport
    /// failures once retries are exhausted, and [`Error::UnexpectedResponse`]
    /// for malformed upload URL, pack or create-node responses. Errors never
    /// include file contents, keys, upload URL or response bodies.
    ///
    /// To observe plaintext progress use
    /// [`MegaClient::upload_file_with_progress`].
    ///
    /// ```no_run
    /// use meganz_api_rs::{ClientOptions, MegaClient};
    /// use tokio_util::sync::CancellationToken;
    ///
    /// # async fn example() -> Result<(), meganz_api_rs::Error> {
    /// let client = MegaClient::new(ClientOptions::default())?;
    /// let cancel = CancellationToken::new();
    /// client
    ///     .login("user@example.invalid", "synthetic-passphrase", &cancel)
    ///     .await?;
    /// let nodes = client.nodes(&cancel).await?;
    /// let root = nodes
    ///     .into_iter()
    ///     .find(|node| node.parent_id().is_none())
    ///     .ok_or_else(|| meganz_api_rs::Error::UnexpectedResponse("root not found".to_owned()))?;
    /// let created = client.upload_file("report.bin", &root, &cancel).await?;
    /// let _ = created.id();
    /// # Ok(())
    /// # }
    /// ```
    pub async fn upload_file(
        &self,
        path: impl AsRef<Path>,
        parent: &Node,
        cancel: &CancellationToken,
    ) -> Result<Node, Error> {
        self.upload_file_with_progress(path, parent, |_| {}, cancel)
            .await
    }

    /// Uploads the file at `path` as a new node under `parent` while reporting
    /// plaintext transfer progress.
    ///
    /// Behaves like [`MegaClient::upload_file`] with the same metadata, name,
    /// modification-date and fingerprint semantics, whole-upload retry
    /// policy, wire format and errors. `total` is the file size declared by
    /// file metadata and `transferred` counts plaintext bytes accepted by the
    /// upload server in encrypted packs; ciphertext bytes and failed packs
    /// never contribute.
    ///
    /// Once validation, metadata reading, fingerprinting (when applicable),
    /// opening the file for the attempt, the `u` request, URL validation and
    /// cipher setup have succeeded, one initial `0/total` snapshot is delivered
    /// inline immediately before the first source read or pack POST. Each
    /// later snapshot is delivered after a pack succeeds and only when
    /// `transferred` changes, so values strictly increase within one attempt
    /// and every snapshot satisfies `0 <= transferred <= total`. An empty file
    /// delivers exactly one `0/0` snapshot. A pack that fails a request or
    /// returns an error code contributes no snapshot.
    ///
    /// Each whole-upload retry reopens the file and starts the next attempt
    /// with a fresh `0/total` snapshot, so values may decrease between
    /// attempts, while `total/total` is delivered at most once per attempt. A
    /// file shorter or longer than its metadata size or a local read error
    /// returns an error without a false completion: snapshots reflect only the
    /// initial state and packs already accepted. `transferred == total` means
    /// all plaintext bytes were accepted in packs, not that `p` succeeded: the
    /// final snapshot precedes `p`, and a failure at `p` emits no further
    /// snapshot. Errors before data transfer (invalid input, missing session,
    /// pre-cancellation, metadata, fingerprint, file-open, `u` request or URL
    /// validation failure or cipher setup failure) invoke no observer;
    /// cancellation and any other error deliver no further snapshot after
    /// they return. The observer runs inline on the calling task without
    /// spawning, sees
    /// only byte counts and runs without any client lock held; it must return
    /// promptly.
    ///
    /// # Errors
    ///
    /// Same as [`MegaClient::upload_file`].
    ///
    /// ```no_run
    /// use meganz_api_rs::{ClientOptions, MegaClient, TransferProgress};
    /// use tokio_util::sync::CancellationToken;
    ///
    /// # async fn example() -> Result<(), meganz_api_rs::Error> {
    /// let client = MegaClient::new(ClientOptions::default())?;
    /// let cancel = CancellationToken::new();
    /// client
    ///     .login("user@example.invalid", "synthetic-passphrase", &cancel)
    ///     .await?;
    /// let nodes = client.nodes(&cancel).await?;
    /// let root = nodes
    ///     .into_iter()
    ///     .find(|node| node.parent_id().is_none())
    ///     .ok_or_else(|| meganz_api_rs::Error::UnexpectedResponse("root not found".to_owned()))?;
    /// let created = client
    ///     .upload_file_with_progress(
    ///         "report.bin",
    ///         &root,
    ///         |progress: TransferProgress| {
    ///             let _ = progress.total();
    ///         },
    ///         &cancel,
    ///     )
    ///     .await?;
    /// let _ = created.id();
    /// # Ok(())
    /// # }
    /// ```
    pub async fn upload_file_with_progress(
        &self,
        path: impl AsRef<Path>,
        parent: &Node,
        mut progress: impl FnMut(TransferProgress),
        cancel: &CancellationToken,
    ) -> Result<Node, Error> {
        let path = path.as_ref();
        let name = upload_file_name(path)?;
        validate_upload_parent(parent)?;
        let master_key = Zeroizing::new(self.master_key()?);
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let metadata = tokio::fs::metadata(path).await?;
        let size = metadata.len();
        validate_upload_size(size)?;
        let modification_date = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|duration| i64::try_from(duration.as_secs()).ok());
        let attributes = match modification_date {
            Some(date) => {
                Attributes::with_fingerprint(name, file_fingerprint(path, size, date).await?)
            }
            None => Attributes::new(name),
        };
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let spec = UploadSpec {
            attributes: &attributes,
            size,
            parent,
            master_key: &master_key,
        };

        let mut attempt: u32 = 0;
        loop {
            if cancel.is_cancelled() {
                return Err(Error::Cancelled);
            }
            attempt = attempt.saturating_add(1);
            let outcome = {
                let mut file = tokio::fs::File::open(path).await?;
                self.upload_stream_attempt(&spec, &mut file, &mut progress, cancel)
                    .await
            };
            match outcome {
                Ok(node) => return Ok(node),
                Err(AttemptError::Fatal(error)) => return Err(error),
                Err(AttemptError::Retry(error)) => {
                    let Some(delay) = self.transport.upload_retry_delay(attempt) else {
                        return Err(error);
                    };
                    self.transport.wait_upload_retry(delay, cancel).await?;
                }
            }
        }
    }

    async fn upload_attempt<P: FnMut(TransferProgress)>(
        &self,
        spec: &UploadSpec<'_>,
        plaintext: &[u8],
        progress: &mut P,
        cancel: &CancellationToken,
    ) -> Result<Node, AttemptError> {
        let UploadSpec {
            attributes,
            size,
            parent,
            master_key,
        } = *spec;
        if cancel.is_cancelled() {
            return Err(Error::Cancelled.into());
        }

        let request: ApiRequest = UploadUrlRequest::new(size).into();
        let value = self.execute_with_session(&request, &[], cancel).await?;
        let upload: UploadUrlResponse = serde_json::from_value(value)
            .map_err(|_| Error::UnexpectedResponse("invalid upload url response".to_owned()))?;
        if !is_valid_upload_url(&upload.url) {
            return Err(Error::UnexpectedResponse("invalid upload url response".to_owned()).into());
        }
        let base_url = upload.url.trim_end_matches('/').to_owned();

        let mut file_key = Zeroizing::new([0u8; 16]);
        let mut iv = Zeroizing::new([0u8; 8]);
        let mut rng = rand::rngs::OsRng;
        rng.try_fill_bytes(&mut file_key[..])
            .map_err(|_| Error::Crypto("failed to generate random material".to_owned()))?;
        rng.try_fill_bytes(&mut iv[..])
            .map_err(|_| Error::Crypto("failed to generate random material".to_owned()))?;

        let mut cipher = FileCipher::encrypt(*file_key, *iv, size)?;
        let mut ciphertext = Zeroizing::new(Vec::with_capacity(plaintext.len()));
        for slice in plaintext.chunks(UPLOAD_BUFFER_SIZE) {
            if cancel.is_cancelled() {
                return Err(Error::Cancelled.into());
            }
            ciphertext.extend_from_slice(&cipher.update(slice)?);
        }
        ciphertext.extend_from_slice(&cipher.finish()?);
        if ciphertext.len() != plaintext.len() {
            return Err(Error::Crypto("encrypted size mismatch".to_owned()).into());
        }
        let meta_mac = Zeroizing::new(cipher.meta_mac());
        if cancel.is_cancelled() {
            return Err(Error::Cancelled.into());
        }
        progress(TransferProgress::new(0, size));

        let completion_handle = self
            .upload_packs(&base_url, &ciphertext, size, progress, cancel)
            .await?;

        let encrypted_attributes = Zeroizing::new(attributes.encrypt(&file_key[..])?);
        let full_key = Zeroizing::new(build_full_key(&file_key, &iv, &meta_mac));
        let encrypted_key = Zeroizing::new(encrypt_key(&full_key[..], master_key)?);
        let request: ApiRequest = CreateFileRequest::new(
            parent.id(),
            completion_handle,
            base64_url_encode(encrypted_attributes.as_slice()),
            base64_url_encode(encrypted_key.as_slice()),
        )
        .into();
        let value = self.execute_with_session(&request, &[], cancel).await?;
        let response: GetNodesResponse = serde_json::from_value(value)
            .map_err(|_| Error::UnexpectedResponse("invalid create file response".to_owned()))?;
        let share_keys = response.share_keys(master_key);
        response
            .nodes
            .iter()
            .find_map(|raw| decode_created_node(raw, master_key, &share_keys))
            .ok_or_else(|| {
                Error::UnexpectedResponse("invalid create file response".to_owned()).into()
            })
    }

    async fn upload_stream_attempt<R, P>(
        &self,
        spec: &UploadSpec<'_>,
        reader: &mut R,
        progress: &mut P,
        cancel: &CancellationToken,
    ) -> Result<Node, AttemptError>
    where
        R: AsyncRead + Unpin,
        P: FnMut(TransferProgress),
    {
        let UploadSpec {
            attributes,
            size,
            parent,
            master_key,
        } = *spec;
        if cancel.is_cancelled() {
            return Err(Error::Cancelled.into());
        }

        let request: ApiRequest = UploadUrlRequest::new(size).into();
        let value = self.execute_with_session(&request, &[], cancel).await?;
        let upload: UploadUrlResponse = serde_json::from_value(value)
            .map_err(|_| Error::UnexpectedResponse("invalid upload url response".to_owned()))?;
        if !is_valid_upload_url(&upload.url) {
            return Err(Error::UnexpectedResponse("invalid upload url response".to_owned()).into());
        }
        let base_url = upload.url.trim_end_matches('/').to_owned();

        let mut file_key = Zeroizing::new([0u8; 16]);
        let mut iv = Zeroizing::new([0u8; 8]);
        let mut rng = rand::rngs::OsRng;
        rng.try_fill_bytes(&mut file_key[..])
            .map_err(|_| Error::Crypto("failed to generate random material".to_owned()))?;
        rng.try_fill_bytes(&mut iv[..])
            .map_err(|_| Error::Crypto("failed to generate random material".to_owned()))?;

        let mut cipher = FileCipher::encrypt(*file_key, *iv, size)?;
        let positions = chunk_positions(size);
        let pack_sizes = chunk_pack_sizes(&positions, size, self.transport.chunks_pack_size());
        let mut read_buf = Zeroizing::new(vec![0u8; UPLOAD_BUFFER_SIZE]);
        if cancel.is_cancelled() {
            return Err(Error::Cancelled.into());
        }
        let mut last_reported = 0u64;
        progress(TransferProgress::new(0, size));
        let mut offset: u64 = 0;
        let mut completion_handle: Option<String> = None;
        let last_index = pack_sizes.len().saturating_sub(1);

        for (index, pack_size) in pack_sizes.iter().copied().enumerate() {
            if cancel.is_cancelled() {
                return Err(Error::Cancelled.into());
            }
            let capacity = usize::try_from(pack_size)
                .map_err(|_| Error::Crypto("upload pack size overflow".to_owned()))?;
            let mut pack = Vec::with_capacity(capacity);
            let mut remaining = pack_size;
            while remaining > 0 {
                if cancel.is_cancelled() {
                    return Err(Error::Cancelled.into());
                }
                let want = usize::try_from(remaining.min(UPLOAD_BUFFER_SIZE as u64))
                    .map_err(|_| Error::Crypto("upload pack size overflow".to_owned()))?;
                let read = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(Error::Cancelled.into()),
                    result = reader.read(&mut read_buf[..want]) => result.map_err(Error::from)?,
                };
                if read == 0 {
                    return Err(Error::Upload(
                        "upload source ended before declared size".to_owned(),
                    )
                    .into());
                }
                let encrypted = cipher.update(&read_buf[..read])?;
                pack.extend_from_slice(&encrypted);
                remaining -= read as u64;
            }

            if index == last_index {
                if cancel.is_cancelled() {
                    return Err(Error::Cancelled.into());
                }
                let extra = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(Error::Cancelled.into()),
                    result = reader.read(&mut read_buf[..1]) => result.map_err(Error::from)?,
                };
                if extra != 0 {
                    return Err(
                        Error::Upload("upload source exceeds declared size".to_owned()).into(),
                    );
                }
                let tail = cipher.finish()?;
                pack.extend_from_slice(&tail);
            }

            if u64::try_from(pack.len()).ok() != Some(pack_size) {
                return Err(Error::Crypto("upload pack size mismatch".to_owned()).into());
            }
            let url = format!("{base_url}/{offset}");
            let response = self
                .transport
                .post_raw(&url, Bytes::from(pack), cancel)
                .await
                .map_err(|error| match error {
                    Error::Transport { .. } => AttemptError::Retry(error),
                    other => AttemptError::Fatal(other),
                })?;
            completion_handle = match parse_pack_response(&response)? {
                PackResponse::Empty => None,
                PackResponse::CompletionHandle(handle) => Some(handle),
                PackResponse::Retry(code) => return Err(AttemptError::Retry(Error::api(code))),
            };
            offset = offset
                .checked_add(pack_size)
                .ok_or_else(|| Error::Crypto("upload offset overflow".to_owned()))?;
            report_upload_progress(progress, &mut last_reported, offset, size);
        }

        if offset != size {
            return Err(Error::Crypto("upload pack sizes do not cover content".to_owned()).into());
        }
        let completion_handle = completion_handle.ok_or_else(|| {
            Error::UnexpectedResponse("missing upload completion handle".to_owned())
        })?;
        if cancel.is_cancelled() {
            return Err(Error::Cancelled.into());
        }

        let meta_mac = Zeroizing::new(cipher.meta_mac());
        let encrypted_attributes = Zeroizing::new(attributes.encrypt(&file_key[..])?);
        let full_key = Zeroizing::new(build_full_key(&file_key, &iv, &meta_mac));
        let encrypted_key = Zeroizing::new(encrypt_key(&full_key[..], master_key)?);
        let request: ApiRequest = CreateFileRequest::new(
            parent.id(),
            completion_handle,
            base64_url_encode(encrypted_attributes.as_slice()),
            base64_url_encode(encrypted_key.as_slice()),
        )
        .into();
        let value = self.execute_with_session(&request, &[], cancel).await?;
        let response: GetNodesResponse = serde_json::from_value(value)
            .map_err(|_| Error::UnexpectedResponse("invalid create file response".to_owned()))?;
        let share_keys = response.share_keys(master_key);
        response
            .nodes
            .iter()
            .find_map(|raw| decode_created_node(raw, master_key, &share_keys))
            .ok_or_else(|| {
                Error::UnexpectedResponse("invalid create file response".to_owned()).into()
            })
    }

    async fn upload_packs<P: FnMut(TransferProgress)>(
        &self,
        base_url: &str,
        ciphertext: &[u8],
        size: u64,
        progress: &mut P,
        cancel: &CancellationToken,
    ) -> Result<String, AttemptError> {
        let positions = chunk_positions(size);
        let pack_sizes = chunk_pack_sizes(&positions, size, self.transport.chunks_pack_size());
        let mut last_reported = 0u64;
        let mut offset: u64 = 0;
        let mut completion_handle: Option<String> = None;
        for pack_size in pack_sizes {
            if cancel.is_cancelled() {
                return Err(Error::Cancelled.into());
            }
            let start = usize::try_from(offset)
                .map_err(|_| Error::Crypto("upload offset overflow".to_owned()))?;
            let end = start
                .checked_add(
                    usize::try_from(pack_size)
                        .map_err(|_| Error::Crypto("upload pack size overflow".to_owned()))?,
                )
                .ok_or_else(|| Error::Crypto("upload pack size overflow".to_owned()))?;
            let pack = ciphertext
                .get(start..end)
                .ok_or_else(|| Error::Crypto("upload pack exceeds encrypted content".to_owned()))?;
            let url = format!("{base_url}/{offset}");
            let body = Bytes::copy_from_slice(pack);
            let response = self
                .transport
                .post_raw(&url, body, cancel)
                .await
                .map_err(|error| match error {
                    Error::Transport { .. } => AttemptError::Retry(error),
                    other => AttemptError::Fatal(other),
                })?;
            completion_handle = match parse_pack_response(&response)? {
                PackResponse::Empty => None,
                PackResponse::CompletionHandle(handle) => Some(handle),
                PackResponse::Retry(code) => return Err(AttemptError::Retry(Error::api(code))),
            };
            offset = offset
                .checked_add(pack_size)
                .ok_or_else(|| Error::Crypto("upload offset overflow".to_owned()))?;
            report_upload_progress(progress, &mut last_reported, offset, size);
        }
        if offset != size {
            return Err(Error::Crypto("upload pack sizes do not cover content".to_owned()).into());
        }
        completion_handle.ok_or_else(|| {
            Error::UnexpectedResponse("missing upload completion handle".to_owned()).into()
        })
    }
}

fn report_upload_progress(
    progress: &mut impl FnMut(TransferProgress),
    last_reported: &mut u64,
    transferred: u64,
    total: u64,
) {
    if transferred != *last_reported {
        *last_reported = transferred;
        progress(TransferProgress::new(transferred, total));
    }
}

fn validate_upload_name(name: &str) -> Result<(), Error> {
    if name.is_empty() {
        return Err(Error::InvalidInput(
            "file name must not be empty".to_owned(),
        ));
    }
    Ok(())
}

fn validate_upload_parent(parent: &Node) -> Result<(), Error> {
    if parent.node_type() == NodeType::File {
        return Err(Error::InvalidInput(
            "parent node must not be a file".to_owned(),
        ));
    }
    Ok(())
}

fn validate_upload_size(size: u64) -> Result<(), Error> {
    if size > i64::MAX as u64 {
        return Err(Error::InvalidInput("upload size is too large".to_owned()));
    }
    Ok(())
}

async fn file_fingerprint(path: &Path, size: u64, modification_date: i64) -> Result<String, Error> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let mut file = std::fs::File::open(&path)?;
        fingerprint_from_reader(&mut file, size, modification_date)
    })
    .await
    .map_err(|_| Error::Io(std::io::Error::other("file fingerprint task failed")))?
}

fn upload_file_name(path: &Path) -> Result<String, Error> {
    let name = path
        .file_name()
        .ok_or_else(|| Error::InvalidInput("upload path has no file name".to_owned()))?;
    let name = name
        .to_str()
        .ok_or_else(|| Error::InvalidInput("file name is not valid UTF-8".to_owned()))?;
    if name.is_empty() {
        return Err(Error::InvalidInput(
            "file name must not be empty".to_owned(),
        ));
    }
    Ok(name.to_owned())
}

fn is_valid_upload_url(url: &str) -> bool {
    match Url::parse(url) {
        Ok(parsed) => {
            matches!(parsed.scheme(), "http" | "https")
                && parsed.host_str().is_some_and(|host| !host.is_empty())
        }
        Err(_) => false,
    }
}

fn parse_pack_response(body: &[u8]) -> Result<PackResponse, AttemptError> {
    let text = std::str::from_utf8(body)
        .map_err(|_| Error::UnexpectedResponse("invalid upload response".to_owned()))?
        .trim();
    if text.is_empty() {
        return Ok(PackResponse::Empty);
    }
    if let Ok(code) = text.parse::<i64>() {
        let code = i32::try_from(code)
            .map_err(|_| Error::UnexpectedResponse("invalid upload response".to_owned()))?;
        return match classify_upload_api_code(code) {
            RetryDecision::Retry => Ok(PackResponse::Retry(code)),
            RetryDecision::Fatal(fatal) => Err(AttemptError::Fatal(Error::api(fatal))),
            RetryDecision::Hashcash => Err(AttemptError::Fatal(Error::api(code))),
            RetryDecision::Success => Err(AttemptError::Fatal(Error::UnexpectedResponse(
                "invalid upload response".to_owned(),
            ))),
        };
    }
    match base64_decode(text) {
        Ok(decoded) if decoded.len() == COMPLETION_HANDLE_LEN => {
            Ok(PackResponse::CompletionHandle(text.to_owned()))
        }
        _ => Err(AttemptError::Fatal(Error::UnexpectedResponse(
            "invalid upload response".to_owned(),
        ))),
    }
}

fn decode_created_node(
    raw: &RawNode,
    master_key: &[u8; 16],
    share_keys: &ShareKeyMap,
) -> Option<Node> {
    let input = NodeInput {
        id: &raw.id,
        node_type: raw.node_type,
        parent_id: raw.parent_id.as_deref(),
        owner: raw.owner.as_deref(),
        attributes: raw.attributes.as_deref(),
        key: raw.key.as_deref(),
        timestamp: raw.timestamp,
        size: raw.size,
        file_attributes: raw.file_attributes.as_deref(),
    };
    decode_node(&input, master_key, share_keys, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::future::Future;
    use std::io;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::pin::Pin;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant, UNIX_EPOCH};

    use serde_json::{json, Value};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::oneshot;
    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    use crate::crypto::file_cipher::split_full_key;
    use crate::crypto::{decrypt_key, fingerprint::fingerprint_bytes};
    use crate::model::node::NodeParts;
    use crate::model::LogonSessionToken;
    use crate::options::ClientOptions;
    use crate::transport::HttpTransport;
    use crate::util::{base64_decode, base64_url_encode};

    const RESTORED_SID: &str = "synthetic-upload-sid";
    const MASTER_KEY: [u8; 16] = [0x33; 16];
    const PARENT_ID: &str = "DIR00001";

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    async fn temp_directory() -> PathBuf {
        let unique = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "meganz-api-rs-upload-{}-{}",
            std::process::id(),
            unique
        ));
        tokio::fs::create_dir_all(&dir)
            .await
            .expect("create temp directory");
        dir
    }

    async fn directory_entries(dir: &Path) -> Vec<String> {
        let mut entries = tokio::fs::read_dir(dir).await.expect("read temp dir");
        let mut names = Vec::new();
        while let Some(entry) = entries.next_entry().await.expect("directory entry") {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        names
    }

    async fn write_source_file_with_mtime(path: &Path, contents: &[u8], modified_secs: u64) -> i64 {
        tokio::fs::write(path, contents)
            .await
            .expect("write source file");
        let file = std::fs::File::options()
            .write(true)
            .open(path)
            .expect("open source file");
        file.set_modified(UNIX_EPOCH + Duration::from_secs(modified_secs))
            .expect("set synthetic modification time");
        drop(file);
        std::fs::metadata(path)
            .expect("source metadata")
            .modified()
            .expect("modified time")
            .duration_since(UNIX_EPOCH)
            .expect("unix epoch")
            .as_secs() as i64
    }

    fn synthetic_plaintext(len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| (index.wrapping_mul(37).wrapping_add(11) & 0xff) as u8)
            .collect()
    }

    fn completion_handle() -> String {
        base64_url_encode(&[0x5au8; 27])
    }

    fn progress_pairs(snapshots: &[TransferProgress]) -> Vec<(u64, u64)> {
        snapshots
            .iter()
            .map(|progress| (progress.transferred(), progress.total()))
            .collect()
    }

    fn directory_node(id: &str) -> Node {
        node_without_keys(id, NodeType::Directory)
    }

    fn file_node(id: &str) -> Node {
        node_without_keys(id, NodeType::File)
    }

    fn node_without_keys(id: &str, node_type: NodeType) -> Node {
        Node::from_parts(NodeParts {
            id: id.to_owned(),
            node_type,
            parent_id: None,
            owner: None,
            name: None,
            fingerprint: None,
            size: 0,
            creation_time: 0,
            modification_date: None,
            file_attributes: Vec::new(),
            keys: None,
        })
    }

    struct ScriptedReader {
        data: Vec<u8>,
        pos: usize,
        fail_at: Option<usize>,
        reads: usize,
    }

    impl ScriptedReader {
        fn new(data: &[u8]) -> Self {
            Self {
                data: data.to_vec(),
                pos: 0,
                fail_at: None,
                reads: 0,
            }
        }

        fn failing_after(data: &[u8], fail_at: usize) -> Self {
            Self {
                fail_at: Some(fail_at),
                ..Self::new(data)
            }
        }
    }

    impl AsyncRead for ScriptedReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            this.reads += 1;
            if this.fail_at.is_some_and(|limit| this.pos >= limit) {
                return Poll::Ready(Err(io::Error::other("synthetic read failure")));
            }
            let end = this
                .fail_at
                .map_or(this.data.len(), |limit| limit.min(this.data.len()));
            if this.pos >= end {
                return Poll::Ready(Ok(()));
            }
            let count = buf.remaining().min(end - this.pos);
            buf.put_slice(&this.data[this.pos..this.pos + count]);
            this.pos += count;
            Poll::Ready(Ok(()))
        }
    }

    #[derive(Clone, Copy)]
    struct UploadTestOptions {
        max_attempts: u32,
        retry_delay_ms: u64,
        chunks_pack_size: i64,
        request_timeout_ms: u64,
    }

    impl Default for UploadTestOptions {
        fn default() -> Self {
            Self {
                max_attempts: 1,
                retry_delay_ms: 0,
                chunks_pack_size: 1024 * 1024,
                request_timeout_ms: 5_000,
            }
        }
    }

    #[derive(Clone, Debug)]
    struct CapturedRequest {
        method: String,
        path: String,
        query: Vec<(String, String)>,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl CapturedRequest {
        fn json_body(&self) -> Value {
            serde_json::from_slice(&self.body).expect("JSON request body")
        }

        fn query_param(&self, name: &str) -> Option<&str> {
            self.query
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        }

        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        }
    }

    type ResponderFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
    type TestResponder = Box<dyn FnOnce(CapturedRequest, TcpStream) -> ResponderFuture + Send>;

    struct MockServer {
        addr: SocketAddr,
        handle: JoinHandle<Vec<CapturedRequest>>,
    }

    impl MockServer {
        async fn start(responders: Vec<TestResponder>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind loopback");
            let addr = listener.local_addr().expect("loopback address");
            let handle = tokio::spawn(async move {
                let mut captured = Vec::with_capacity(responders.len());
                for responder in responders {
                    let (mut stream, _) = listener.accept().await.expect("accept request");
                    let request = read_request(&mut stream).await;
                    captured.push(request.clone());
                    responder(request, stream).await;
                }
                captured
            });
            Self { addr, handle }
        }

        fn client_with(&self, test_options: UploadTestOptions) -> MegaClient {
            let http = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("test HTTP client");
            let options = ClientOptions {
                application_key: "test-app-key".to_owned(),
                api_base_url: format!("http://{}/cs", self.addr),
                max_attempts: test_options.max_attempts,
                retry_delay_ms: test_options.retry_delay_ms,
                chunks_pack_size: test_options.chunks_pack_size,
                request_timeout_ms: test_options.request_timeout_ms,
                connect_timeout_ms: 5_000,
                ..ClientOptions::default()
            };
            let transport = HttpTransport::with_client(options, http).expect("test transport");
            MegaClient::with_transport(transport)
        }

        async fn requests(self) -> Vec<CapturedRequest> {
            timeout(Duration::from_secs(10), self.handle)
                .await
                .expect("mock server timeout")
                .expect("mock server task")
        }
    }

    fn restored_client(server: &MockServer, test_options: UploadTestOptions) -> MegaClient {
        let client = server.client_with(test_options);
        client
            .login_with_token(&LogonSessionToken::new(RESTORED_SID, MASTER_KEY))
            .expect("restore synthetic session");
        client
    }

    fn http_json(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes()
    }

    fn http_text_response(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes()
    }

    fn raw_responder(response: Vec<u8>) -> TestResponder {
        Box::new(move |_request, mut stream| {
            Box::pin(async move {
                stream.write_all(&response).await.expect("write response");
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            })
        })
    }

    fn json_responder(body: impl Into<String>) -> TestResponder {
        let body = body.into();
        raw_responder(http_json(&body))
    }

    fn text_responder(body: impl Into<String>) -> TestResponder {
        let body = body.into();
        raw_responder(http_text_response(&body))
    }

    fn abort_responder() -> TestResponder {
        Box::new(|_request, stream| {
            Box::pin(async move {
                drop(stream);
            })
        })
    }

    fn upload_url_responder(path: &'static str) -> TestResponder {
        Box::new(move |_request, mut stream| {
            Box::pin(async move {
                let local = stream.local_addr().expect("local address");
                let body = json!([{ "p": format!("http://{local}{path}") }]).to_string();
                stream
                    .write_all(&http_json(&body))
                    .await
                    .expect("write upload url response");
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            })
        })
    }

    fn create_node_responder(node_id: &'static str, size: i64, timestamp: i64) -> TestResponder {
        Box::new(move |request, mut stream| {
            Box::pin(async move {
                let body = request.json_body();
                let parent = body[0]["t"].as_str().expect("parent id").to_owned();
                let entry = &body[0]["n"][0];
                let attributes = entry["a"].as_str().expect("attributes").to_owned();
                let encrypted_key = entry["k"].as_str().expect("key").to_owned();
                let node = json!({
                    "h": node_id,
                    "t": 0,
                    "p": parent,
                    "u": "OWNER001",
                    "a": attributes,
                    "k": format!("{node_id}:{encrypted_key}"),
                    "ts": timestamp,
                    "s": size,
                });
                let response = json!([{ "f": [node] }]).to_string();
                let _ = stream.write_all(&http_json(&response)).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            })
        })
    }

    async fn read_request(stream: &mut TcpStream) -> CapturedRequest {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            let read = stream.read(&mut chunk).await.expect("read request headers");
            assert!(read > 0, "connection closed before headers");
            buffer.extend_from_slice(&chunk[..read]);
            if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                break position;
            }
        };
        let head = String::from_utf8(buffer[..header_end].to_vec()).expect("UTF-8 request head");
        let mut lines = head.split("\r\n");
        let request_line = lines.next().expect("request line");
        let mut parts = request_line.split_whitespace();
        let method = parts.next().expect("method").to_owned();
        let target = parts.next().expect("target");
        let mut headers = Vec::new();
        let mut content_length = 0usize;
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                let name = name.trim().to_ascii_lowercase();
                let value = value.trim().to_owned();
                if name == "content-length" {
                    content_length = value.parse().expect("content length");
                }
                headers.push((name, value));
            }
        }
        let body_start = header_end + 4;
        while buffer.len() < body_start + content_length {
            let read = stream.read(&mut chunk).await.expect("read request body");
            assert!(read > 0, "connection closed before body");
            buffer.extend_from_slice(&chunk[..read]);
        }
        let body = buffer[body_start..body_start + content_length].to_vec();
        let (path, query) = match target.split_once('?') {
            Some((path, query)) => (path.to_owned(), parse_query(query)),
            None => (target.to_owned(), Vec::new()),
        };
        CapturedRequest {
            method,
            path,
            query,
            headers,
            body,
        }
    }

    fn parse_query(query: &str) -> Vec<(String, String)> {
        query
            .split('&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| {
                let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                (key.to_owned(), value.to_owned())
            })
            .collect()
    }

    fn decrypt_create_node(request: &Value) -> ([u8; 16], [u8; 8], [u8; 8], Attributes) {
        let entry = &request[0]["n"][0];
        let key_bytes =
            base64_decode(entry["k"].as_str().expect("encrypted key")).expect("key base64");
        let decrypted = decrypt_key(&key_bytes, &MASTER_KEY).expect("decrypt full key");
        let full_key: [u8; 32] = decrypted.as_slice().try_into().expect("32-byte full key");
        let (file_key, iv, meta_mac) = split_full_key(&full_key).expect("split full key");
        let attrs_bytes =
            base64_decode(entry["a"].as_str().expect("attributes")).expect("attrs base64");
        let attributes = Attributes::decrypt(&attrs_bytes, &file_key).expect("decrypt attributes");
        (file_key, iv, meta_mac, attributes)
    }

    fn decrypt_ciphertext(
        ciphertext: &[u8],
        file_key: [u8; 16],
        iv: [u8; 8],
        meta_mac: [u8; 8],
    ) -> Vec<u8> {
        let mut cipher = FileCipher::decrypt(file_key, iv, ciphertext.len() as u64, meta_mac)
            .expect("create decryptor");
        let mut plain = Vec::with_capacity(ciphertext.len());
        for part in ciphertext.chunks(40_000) {
            plain.extend_from_slice(&cipher.update(part).expect("decrypt update"));
        }
        plain.extend_from_slice(&cipher.finish().expect("decrypt finish"));
        plain
    }

    #[test]
    fn pack_response_classification_handles_handles_codes_and_garbage() {
        let handle = completion_handle();
        assert!(matches!(parse_pack_response(b""), Ok(PackResponse::Empty)));
        assert!(matches!(
            parse_pack_response(b" \r\n\t"),
            Ok(PackResponse::Empty)
        ));
        match parse_pack_response(format!("  {handle}\n").as_bytes()) {
            Ok(PackResponse::CompletionHandle(value)) => assert_eq!(value, handle),
            _ => panic!("expected completion handle"),
        }
        for (body, expected) in [("-3", -3), ("-4", -4), ("-5", -5), (" -3\n", -3)] {
            match parse_pack_response(body.as_bytes()) {
                Ok(PackResponse::Retry(code)) => assert_eq!(code, expected),
                _ => panic!("expected retry for {body}"),
            }
        }
        for (body, expected) in [("-8", -8), ("-9", -9), ("-27", -27)] {
            match parse_pack_response(body.as_bytes()) {
                Err(AttemptError::Fatal(error)) => assert_eq!(error.api_code(), Some(expected)),
                _ => panic!("expected fatal API error for {body}"),
            }
        }
        let wrong_handle = base64_url_encode(&[0x11u8; 26]);
        for body in [
            b"0".to_vec(),
            b"5000000000".to_vec(),
            b"1234567890123456789012345678901234567890".to_vec(),
            b"short".to_vec(),
            b"\xff\xfe".to_vec(),
            b"AAAA".to_vec(),
            wrong_handle.into_bytes(),
            b"sensitive-server-payload".to_vec(),
        ] {
            match parse_pack_response(&body) {
                Err(AttemptError::Fatal(Error::UnexpectedResponse(message))) => {
                    assert_eq!(message, "invalid upload response");
                    assert!(!message.contains("sensitive"));
                }
                _ => panic!("expected malformed response error"),
            }
        }
    }

    #[tokio::test]
    async fn upload_bytes_encrypts_packs_and_creates_node() {
        let plain = synthetic_plaintext(300_000);
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/session1"),
            text_responder(""),
            text_responder(handle.clone()),
            create_node_responder("FILE0001", plain.len() as i64, 1_700_000_000),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);

        let node = client
            .upload_bytes("report.bin", &plain, &parent, Some(1_700_000_123), &cancel)
            .await
            .expect("upload succeeds");

        let requests = server.requests().await;
        assert_eq!(requests.len(), 4);
        assert_eq!(requests[0].method, "POST");
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(requests[0].query_param("sid"), Some(RESTORED_SID));
        assert_eq!(requests[0].json_body(), json!([{"a": "u", "s": 300_000}]));

        assert_eq!(requests[1].method, "POST");
        assert_eq!(requests[1].path, "/upload/session1/0");
        assert!(requests[1].query.is_empty());
        assert_eq!(
            requests[1].header("content-type"),
            Some("application/octet-stream")
        );
        assert_eq!(requests[1].body.len(), 131_072);

        assert_eq!(requests[2].method, "POST");
        assert_eq!(requests[2].path, "/upload/session1/131072");
        assert!(requests[2].query.is_empty());
        assert_eq!(
            requests[2].header("content-type"),
            Some("application/octet-stream")
        );
        assert_eq!(requests[2].body.len(), 168_928);

        assert_eq!(requests[3].path, "/cs");
        assert_eq!(requests[3].query_param("sid"), Some(RESTORED_SID));
        let create_body = requests[3].json_body();
        assert_eq!(create_body[0]["a"], "p");
        assert_eq!(create_body[0]["t"], PARENT_ID);
        let entry = &create_body[0]["n"][0];
        assert_eq!(entry["h"], handle.as_str());
        assert_eq!(entry["t"], 0);

        let (file_key, iv, meta_mac, attributes) = decrypt_create_node(&create_body);
        let expected_fp = fingerprint_bytes(&plain, 1_700_000_123).expect("fingerprint");
        assert_eq!(attributes.name.as_deref(), Some("report.bin"));
        assert_eq!(
            attributes.fingerprint.as_deref(),
            Some(expected_fp.as_str())
        );

        let mut ciphertext = Vec::new();
        ciphertext.extend_from_slice(&requests[1].body);
        ciphertext.extend_from_slice(&requests[2].body);
        assert_eq!(ciphertext.len(), plain.len());
        assert_ne!(ciphertext, plain);
        assert_eq!(
            decrypt_ciphertext(&ciphertext, file_key, iv, meta_mac),
            plain
        );

        let full_key = build_full_key(&file_key, &iv, &meta_mac);
        assert_eq!(node.id(), "FILE0001");
        assert_eq!(node.node_type(), NodeType::File);
        assert_eq!(node.parent_id(), Some(PARENT_ID));
        assert_eq!(node.name(), Some("report.bin"));
        assert_eq!(node.size(), plain.len() as i64);
        assert_eq!(node.modification_date(), Some(1_700_000_123));
        assert_eq!(node.fingerprint(), Some(expected_fp.as_str()));
        assert_eq!(node.key(), Some(&file_key));
        assert_eq!(node.iv(), Some(&iv));
        assert_eq!(node.meta_mac(), Some(&meta_mac));
        assert_eq!(node.full_key(), Some(full_key.as_slice()));
    }

    #[tokio::test]
    async fn upload_bytes_without_modification_date_omits_fingerprint() {
        let plain = b"synthetic plaintext without timestamp".to_vec();
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/nodate"),
            text_responder(handle.clone()),
            create_node_responder("FILE0002", plain.len() as i64, 1_700_000_500),
        ])
        .await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);

        let node = client
            .upload_bytes("plain.txt", &plain, &parent, None, &cancel)
            .await
            .expect("upload succeeds");

        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        assert_eq!(
            requests[0].json_body(),
            json!([{"a": "u", "s": plain.len() as i64}])
        );
        assert_eq!(requests[1].path, "/upload/nodate/0");
        assert_eq!(
            requests[1].header("content-type"),
            Some("application/octet-stream")
        );
        assert_eq!(requests[1].body.len(), plain.len());

        let create_body = requests[2].json_body();
        assert_eq!(create_body[0]["a"], "p");
        assert_eq!(create_body[0]["t"], PARENT_ID);
        let entry = &create_body[0]["n"][0];
        assert_eq!(entry["h"], handle.as_str());
        assert_eq!(entry["t"], 0);
        let (file_key, iv, meta_mac, attributes) = decrypt_create_node(&create_body);
        assert_eq!(attributes, Attributes::new("plain.txt"));
        assert!(attributes.fingerprint.is_none());
        assert_eq!(
            decrypt_ciphertext(&requests[1].body, file_key, iv, meta_mac),
            plain
        );

        assert_eq!(node.id(), "FILE0002");
        assert_eq!(node.name(), Some("plain.txt"));
        assert_eq!(node.size(), plain.len() as i64);
        assert_eq!(node.modification_date(), None);
        assert_eq!(node.fingerprint(), None);
    }

    #[tokio::test]
    async fn upload_file_reads_name_size_mtime_and_bytes_from_path() {
        let dir = temp_directory().await;
        let path = dir.join("sample.txt");
        let plain = synthetic_plaintext(70_000);
        tokio::fs::write(&path, &plain)
            .await
            .expect("write source file");
        let file = std::fs::File::options()
            .write(true)
            .open(&path)
            .expect("open source file");
        file.set_modified(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
            .expect("set synthetic modification time");
        drop(file);
        let expected_mtime = std::fs::metadata(&path)
            .expect("source metadata")
            .modified()
            .expect("modified time")
            .duration_since(UNIX_EPOCH)
            .expect("unix epoch")
            .as_secs() as i64;
        let expected_fp = fingerprint_bytes(&plain, expected_mtime).expect("fingerprint");

        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/file"),
            text_responder(handle.clone()),
            create_node_responder("FILE0003", plain.len() as i64, 1_700_000_000),
        ])
        .await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);

        let node = client
            .upload_file(&path, &parent, &cancel)
            .await
            .expect("upload file");

        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        assert_eq!(
            requests[0].json_body(),
            json!([{"a": "u", "s": plain.len() as i64}])
        );
        assert_eq!(requests[1].path, "/upload/file/0");
        let create_body = requests[2].json_body();
        assert_eq!(create_body[0]["a"], "p");
        assert_eq!(create_body[0]["t"], PARENT_ID);
        assert_eq!(create_body[0]["n"][0]["h"], handle.as_str());
        let (file_key, iv, meta_mac, attributes) = decrypt_create_node(&create_body);
        assert_eq!(attributes.name.as_deref(), Some("sample.txt"));
        assert_eq!(
            attributes.fingerprint.as_deref(),
            Some(expected_fp.as_str())
        );
        assert_eq!(
            decrypt_ciphertext(&requests[1].body, file_key, iv, meta_mac),
            plain
        );

        assert_eq!(node.id(), "FILE0003");
        assert_eq!(node.name(), Some("sample.txt"));
        assert_eq!(node.size(), plain.len() as i64);
        assert_eq!(node.parent_id(), Some(PARENT_ID));
        assert_eq!(node.modification_date(), Some(expected_mtime));
        assert_eq!(node.fingerprint(), Some(expected_fp.as_str()));
        assert_eq!(directory_entries(&dir).await, vec!["sample.txt".to_owned()]);
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn upload_file_streams_multi_pack_with_fingerprint_and_modification_date() {
        let dir = temp_directory().await;
        let path = dir.join("multi-pack.bin");
        let plain = synthetic_plaintext(300_000);
        let expected_mtime = write_source_file_with_mtime(&path, &plain, 1_700_000_000).await;
        let expected_fp = fingerprint_bytes(&plain, expected_mtime).expect("fingerprint");
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/file-multi"),
            text_responder(""),
            text_responder(handle.clone()),
            create_node_responder("FILE2001", plain.len() as i64, expected_mtime),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);

        let node = client
            .upload_file(&path, &parent, &cancel)
            .await
            .expect("multi-pack file upload succeeds");

        let requests = server.requests().await;
        assert_eq!(requests.len(), 4);
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(
            requests[0].json_body(),
            json!([{"a": "u", "s": plain.len() as i64}])
        );
        assert_eq!(requests[1].path, "/upload/file-multi/0");
        assert_eq!(requests[1].body.len(), 131_072);
        assert_eq!(requests[2].path, "/upload/file-multi/131072");
        assert_eq!(requests[2].body.len(), plain.len() - 131_072);
        assert_eq!(requests[3].path, "/cs");
        let create_body = requests[3].json_body();
        assert_eq!(create_body[0]["a"], "p");
        assert_eq!(create_body[0]["t"], PARENT_ID);
        assert_eq!(create_body[0]["n"][0]["h"], handle.as_str());
        let (file_key, iv, meta_mac, attributes) = decrypt_create_node(&create_body);
        assert_eq!(attributes.name.as_deref(), Some("multi-pack.bin"));
        assert_eq!(
            attributes.fingerprint.as_deref(),
            Some(expected_fp.as_str())
        );
        let mut ciphertext = Vec::new();
        ciphertext.extend_from_slice(&requests[1].body);
        ciphertext.extend_from_slice(&requests[2].body);
        assert_eq!(ciphertext.len(), plain.len());
        assert_eq!(
            decrypt_ciphertext(&ciphertext, file_key, iv, meta_mac),
            plain
        );
        assert_eq!(node.id(), "FILE2001");
        assert_eq!(node.name(), Some("multi-pack.bin"));
        assert_eq!(node.size(), plain.len() as i64);
        assert_eq!(node.modification_date(), Some(expected_mtime));
        assert_eq!(node.fingerprint(), Some(expected_fp.as_str()));
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn upload_file_streams_incrementally_and_surfaces_late_shrink_as_upload_error() {
        let dir = temp_directory().await;
        let path = dir.join("incremental.bin");
        let plain = synthetic_plaintext(300_000);
        write_source_file_with_mtime(&path, &plain, 1_700_000_000).await;
        let source_path = path.clone();
        let shrink_after_first_pack: TestResponder = Box::new(move |_request, mut stream| {
            let source_path = source_path.clone();
            Box::pin(async move {
                tokio::fs::write(&source_path, b"partial")
                    .await
                    .expect("shrink source after first pack");
                let _ = stream.write_all(&http_text_response("")).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            })
        });
        let server = MockServer::start(vec![
            upload_url_responder("/upload/file-incremental"),
            shrink_after_first_pack,
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);

        let error = client
            .upload_file(&path, &parent, &cancel)
            .await
            .expect_err("shrunk source fails");
        match error {
            Error::Upload(message) => {
                assert_eq!(message, "upload source ended before declared size");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(requests[1].path, "/upload/file-incremental/0");
        assert_eq!(requests[1].body.len(), 131_072);
        assert!(requests
            .iter()
            .filter(|request| request.path == "/cs")
            .all(|request| request.json_body()[0]["a"] == "u"));
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn upload_file_retries_from_byte_zero_on_retryable_pack_code() {
        let dir = temp_directory().await;
        let path = dir.join("retry-code.bin");
        let plain = synthetic_plaintext(300_000);
        let expected_mtime = write_source_file_with_mtime(&path, &plain, 1_700_000_222).await;
        let expected_fp = fingerprint_bytes(&plain, expected_mtime).expect("fingerprint");
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/file-retry-code"),
            text_responder(""),
            text_responder("-4"),
            upload_url_responder("/upload/file-retry-code"),
            text_responder(""),
            text_responder(handle.clone()),
            create_node_responder("FILE2002", plain.len() as i64, expected_mtime),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                max_attempts: 2,
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);

        let node = client
            .upload_file(&path, &parent, &cancel)
            .await
            .expect("file upload retries");

        let requests = server.requests().await;
        let expected_paths = [
            "/cs",
            "/upload/file-retry-code/0",
            "/upload/file-retry-code/131072",
            "/cs",
            "/upload/file-retry-code/0",
            "/upload/file-retry-code/131072",
            "/cs",
        ];
        assert_eq!(requests.len(), expected_paths.len());
        for (request, expected) in requests.iter().zip(expected_paths) {
            assert_eq!(request.path, expected);
        }
        for request in &requests[..6] {
            if request.path == "/cs" {
                assert_eq!(
                    request.json_body(),
                    json!([{"a": "u", "s": plain.len() as i64}])
                );
            }
        }
        let create_body = requests[6].json_body();
        assert_eq!(create_body[0]["a"], "p");
        assert_eq!(create_body[0]["t"], PARENT_ID);
        assert_eq!(create_body[0]["n"][0]["h"], handle.as_str());
        let (file_key, iv, meta_mac, attributes) = decrypt_create_node(&create_body);
        assert_eq!(attributes.name.as_deref(), Some("retry-code.bin"));
        assert_eq!(
            attributes.fingerprint.as_deref(),
            Some(expected_fp.as_str())
        );
        let mut ciphertext = Vec::new();
        ciphertext.extend_from_slice(&requests[4].body);
        ciphertext.extend_from_slice(&requests[5].body);
        assert_eq!(requests[4].body.len(), 131_072);
        assert_eq!(requests[5].body.len(), plain.len() - 131_072);
        assert_eq!(
            decrypt_ciphertext(&ciphertext, file_key, iv, meta_mac),
            plain
        );
        assert_eq!(node.id(), "FILE2002");
        assert_eq!(node.name(), Some("retry-code.bin"));
        assert_eq!(node.size(), plain.len() as i64);
        assert_eq!(node.modification_date(), Some(expected_mtime));
        assert_eq!(node.fingerprint(), Some(expected_fp.as_str()));
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn upload_file_retries_from_byte_zero_after_pack_transport_failure() {
        let dir = temp_directory().await;
        let path = dir.join("retry-transport.bin");
        let plain = synthetic_plaintext(300_000);
        let expected_mtime = write_source_file_with_mtime(&path, &plain, 1_700_000_333).await;
        let expected_fp = fingerprint_bytes(&plain, expected_mtime).expect("fingerprint");
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/file-retry-transport"),
            abort_responder(),
            upload_url_responder("/upload/file-retry-transport"),
            text_responder(""),
            text_responder(handle.clone()),
            create_node_responder("FILE2003", plain.len() as i64, expected_mtime),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                max_attempts: 2,
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);

        let node = client
            .upload_file(&path, &parent, &cancel)
            .await
            .expect("file upload retries after transport failure");

        let requests = server.requests().await;
        let expected_paths = [
            "/cs",
            "/upload/file-retry-transport/0",
            "/cs",
            "/upload/file-retry-transport/0",
            "/upload/file-retry-transport/131072",
            "/cs",
        ];
        assert_eq!(requests.len(), expected_paths.len());
        for (request, expected) in requests.iter().zip(expected_paths) {
            assert_eq!(request.path, expected);
        }
        let create_body = requests[5].json_body();
        assert_eq!(create_body[0]["a"], "p");
        assert_eq!(create_body[0]["n"][0]["h"], handle.as_str());
        let (file_key, iv, meta_mac, attributes) = decrypt_create_node(&create_body);
        assert_eq!(attributes.name.as_deref(), Some("retry-transport.bin"));
        assert_eq!(
            attributes.fingerprint.as_deref(),
            Some(expected_fp.as_str())
        );
        let mut ciphertext = Vec::new();
        ciphertext.extend_from_slice(&requests[3].body);
        ciphertext.extend_from_slice(&requests[4].body);
        assert_eq!(requests[3].body.len(), 131_072);
        assert_eq!(requests[4].body.len(), plain.len() - 131_072);
        assert_eq!(
            decrypt_ciphertext(&ciphertext, file_key, iv, meta_mac),
            plain
        );
        assert_eq!(node.id(), "FILE2003");
        assert_eq!(node.name(), Some("retry-transport.bin"));
        assert_eq!(node.size(), plain.len() as i64);
        assert_eq!(node.modification_date(), Some(expected_mtime));
        assert_eq!(node.fingerprint(), Some(expected_fp.as_str()));
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn upload_file_rejects_file_shrunk_after_metadata_without_create() {
        let dir = temp_directory().await;
        let path = dir.join("shrunk.bin");
        let plain = synthetic_plaintext(300_000);
        write_source_file_with_mtime(&path, &plain, 1_700_000_000).await;
        let source_path = path.clone();
        let shrink_on_upload_url: TestResponder = Box::new(move |_request, mut stream| {
            let source_path = source_path.clone();
            Box::pin(async move {
                tokio::fs::write(&source_path, b"tiny")
                    .await
                    .expect("shrink source file");
                let local = stream.local_addr().expect("local address");
                let body =
                    json!([{ "p": format!("http://{local}/upload/file-shrunk") }]).to_string();
                let _ = stream.write_all(&http_json(&body)).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            })
        });
        let server = MockServer::start(vec![shrink_on_upload_url]).await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);

        let error = client
            .upload_file(&path, &parent, &cancel)
            .await
            .expect_err("short file rejected");
        match error {
            Error::Upload(message) => {
                assert_eq!(message, "upload source ended before declared size");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        let requests = server.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(
            requests[0].json_body(),
            json!([{"a": "u", "s": plain.len() as i64}])
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn upload_file_rejects_file_grown_after_metadata_without_create() {
        let dir = temp_directory().await;
        let path = dir.join("grown.bin");
        let plain = synthetic_plaintext(100_000);
        write_source_file_with_mtime(&path, &plain, 1_700_000_000).await;
        let source_path = path.clone();
        let grow_on_upload_url: TestResponder = Box::new(move |_request, mut stream| {
            let source_path = source_path.clone();
            Box::pin(async move {
                let mut contents = tokio::fs::read(&source_path)
                    .await
                    .expect("read source file");
                contents.extend_from_slice(b"grown-past-metadata");
                tokio::fs::write(&source_path, &contents)
                    .await
                    .expect("grow source file");
                let local = stream.local_addr().expect("local address");
                let body =
                    json!([{ "p": format!("http://{local}/upload/file-grown") }]).to_string();
                let _ = stream.write_all(&http_json(&body)).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            })
        });
        let server = MockServer::start(vec![grow_on_upload_url]).await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);

        let error = client
            .upload_file(&path, &parent, &cancel)
            .await
            .expect_err("long file rejected");
        match error {
            Error::Upload(message) => {
                assert_eq!(message, "upload source exceeds declared size");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        let requests = server.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(
            requests[0].json_body(),
            json!([{"a": "u", "s": plain.len() as i64}])
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn streaming_engine_read_failure_after_partial_transfer_posts_earlier_pack_without_create(
    ) {
        let plain = synthetic_plaintext(200_000);
        let server = MockServer::start(vec![
            upload_url_responder("/upload/file-read-error"),
            text_responder(""),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let master_key = Zeroizing::new(client.master_key().expect("master key"));
        let attributes = Attributes::new("file-read-error.bin");
        let mut reader = ScriptedReader::failing_after(&plain, 150_000);
        let spec = UploadSpec {
            attributes: &attributes,
            size: plain.len() as u64,
            parent: &parent,
            master_key: &master_key,
        };
        let mut progress = |_progress: TransferProgress| {};

        let result = client
            .upload_stream_attempt(&spec, &mut reader, &mut progress, &cancel)
            .await;
        match result {
            Err(AttemptError::Fatal(Error::Io(error))) => {
                assert_eq!(error.kind(), io::ErrorKind::Other);
            }
            _ => panic!("expected fatal I/O error"),
        }
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(requests[1].path, "/upload/file-read-error/0");
        assert_eq!(requests[1].body.len(), 131_072);
    }

    #[tokio::test]
    async fn upload_file_pre_cancelled_returns_cancelled_before_io_or_requests() {
        let server = MockServer::start(Vec::new()).await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        cancel.cancel();
        let parent = directory_node(PARENT_ID);
        let dir = temp_directory().await;
        let missing = dir.join("missing.bin");

        let error = client
            .upload_file(&missing, &parent, &cancel)
            .await
            .expect_err("pre-cancelled file upload");
        assert!(matches!(error, Error::Cancelled));
        assert!(server.requests().await.is_empty());
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn upload_retries_whole_upload_from_byte_zero_on_retryable_codes() {
        let plain = synthetic_plaintext(300_000);
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/retry-code"),
            text_responder(""),
            text_responder("-3"),
            upload_url_responder("/upload/retry-code"),
            text_responder("-4"),
            upload_url_responder("/upload/retry-code"),
            text_responder("-5"),
            upload_url_responder("/upload/retry-code"),
            text_responder(""),
            text_responder(handle.clone()),
            create_node_responder("FILE0004", plain.len() as i64, 1_700_000_000),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                max_attempts: 4,
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);

        let node = client
            .upload_bytes("retry.bin", &plain, &parent, None, &cancel)
            .await
            .expect("upload succeeds after retries");

        let requests = server.requests().await;
        let expected_paths = [
            "/cs",
            "/upload/retry-code/0",
            "/upload/retry-code/131072",
            "/cs",
            "/upload/retry-code/0",
            "/cs",
            "/upload/retry-code/0",
            "/cs",
            "/upload/retry-code/0",
            "/upload/retry-code/131072",
            "/cs",
        ];
        assert_eq!(requests.len(), expected_paths.len());
        for (request, expected) in requests.iter().zip(expected_paths) {
            assert_eq!(request.path, expected);
        }
        for request in &requests[..10] {
            if request.path == "/cs" {
                assert_eq!(request.json_body(), json!([{"a": "u", "s": 300_000}]));
            }
        }
        let create_body = requests[10].json_body();
        assert_eq!(create_body[0]["a"], "p");
        assert_eq!(create_body[0]["t"], PARENT_ID);
        assert_eq!(create_body[0]["n"][0]["h"], handle.as_str());
        let (file_key, iv, meta_mac, attributes) = decrypt_create_node(&create_body);
        assert_eq!(attributes, Attributes::new("retry.bin"));
        let mut ciphertext = Vec::new();
        ciphertext.extend_from_slice(&requests[8].body);
        ciphertext.extend_from_slice(&requests[9].body);
        assert_eq!(
            decrypt_ciphertext(&ciphertext, file_key, iv, meta_mac),
            plain
        );
        assert_eq!(node.id(), "FILE0004");
        assert_eq!(node.name(), Some("retry.bin"));
    }

    #[tokio::test]
    async fn upload_retries_on_pack_transport_failure_with_backoff() {
        let plain = synthetic_plaintext(50_000);
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/retry-transport"),
            abort_responder(),
            upload_url_responder("/upload/retry-transport"),
            text_responder(handle.clone()),
            create_node_responder("FILE0005", plain.len() as i64, 1_700_000_000),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                max_attempts: 2,
                retry_delay_ms: 40,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);

        let started = Instant::now();
        let node = client
            .upload_bytes("retry.bin", &plain, &parent, None, &cancel)
            .await
            .expect("upload succeeds after transport retry");
        assert!(started.elapsed() >= Duration::from_millis(40));

        let requests = server.requests().await;
        assert_eq!(requests.len(), 5);
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(requests[1].path, "/upload/retry-transport/0");
        assert_eq!(requests[2].path, "/cs");
        assert_eq!(requests[3].path, "/upload/retry-transport/0");
        assert_eq!(requests[4].path, "/cs");
        assert_eq!(requests[4].json_body()[0]["a"], "p");
        assert_eq!(node.id(), "FILE0005");
    }

    #[tokio::test]
    async fn upload_retry_exhaustion_returns_last_api_error() {
        let plain = synthetic_plaintext(100);
        let server = MockServer::start(vec![
            upload_url_responder("/upload/exhaust"),
            text_responder("-4"),
            upload_url_responder("/upload/exhaust"),
            text_responder("-4"),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                max_attempts: 2,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);

        let error = client
            .upload_bytes("exhaust.bin", &plain, &parent, None, &cancel)
            .await
            .expect_err("retry budget is exhausted");
        assert_eq!(error.api_code(), Some(-4));

        let requests = server.requests().await;
        assert_eq!(requests.len(), 4);
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(requests[1].path, "/upload/exhaust/0");
        assert_eq!(requests[2].path, "/cs");
        assert_eq!(requests[3].path, "/upload/exhaust/0");
    }

    #[tokio::test]
    async fn upload_fatal_numeric_code_is_not_retried() {
        let plain = synthetic_plaintext(100);
        let server = MockServer::start(vec![
            upload_url_responder("/upload/fatal"),
            text_responder("-8"),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                max_attempts: 3,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);

        let error = client
            .upload_bytes("fatal.bin", &plain, &parent, None, &cancel)
            .await
            .expect_err("fatal upload code");
        assert_eq!(error.api_code(), Some(-8));
        assert_eq!(server.requests().await.len(), 2);
    }

    #[tokio::test]
    async fn upload_empty_file_sends_zero_size_and_empty_pack() {
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/empty"),
            text_responder(handle.clone()),
            create_node_responder("FILE0006", 0, 1_700_000_000),
        ])
        .await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);

        let node = client
            .upload_bytes("empty.bin", &[], &parent, None, &cancel)
            .await
            .expect("empty upload succeeds");

        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0].json_body(), json!([{"a": "u", "s": 0}]));
        assert_eq!(requests[1].path, "/upload/empty/0");
        assert_eq!(
            requests[1].header("content-type"),
            Some("application/octet-stream")
        );
        assert!(requests[1].body.is_empty());
        let create_body = requests[2].json_body();
        assert_eq!(create_body[0]["n"][0]["h"], handle.as_str());
        let (file_key, iv, meta_mac, attributes) = decrypt_create_node(&create_body);
        assert_eq!(attributes, Attributes::new("empty.bin"));
        assert_eq!(meta_mac, [0u8; 8]);
        assert!(decrypt_ciphertext(&[], file_key, iv, meta_mac).is_empty());
        assert_eq!(node.size(), 0);
        assert_eq!(node.name(), Some("empty.bin"));
    }

    #[tokio::test]
    async fn upload_minus_one_pack_size_sends_all_chunks_in_one_pack() {
        let plain = synthetic_plaintext(300_000);
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/all-in-one"),
            text_responder(handle.clone()),
            create_node_responder("FILE0007", plain.len() as i64, 1_700_000_000),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                chunks_pack_size: -1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);

        let node = client
            .upload_bytes("all.bin", &plain, &parent, None, &cancel)
            .await
            .expect("upload succeeds");

        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[1].path, "/upload/all-in-one/0");
        assert_eq!(requests[1].body.len(), plain.len());
        let create_body = requests[2].json_body();
        let (file_key, iv, meta_mac, _) = decrypt_create_node(&create_body);
        assert_eq!(
            decrypt_ciphertext(&requests[1].body, file_key, iv, meta_mac),
            plain
        );
        assert_eq!(node.id(), "FILE0007");
        assert_eq!(node.size(), plain.len() as i64);
    }

    #[tokio::test]
    async fn upload_rejects_invalid_upload_url_response() {
        let server = MockServer::start(vec![json_responder(
            "[{\"p\":\"ftp://upload.example.invalid/session\"}]",
        )])
        .await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);

        let error = client
            .upload_bytes("a.bin", b"data", &parent, None, &cancel)
            .await
            .expect_err("invalid upload URL");
        match error {
            Error::UnexpectedResponse(message) => {
                assert_eq!(message, "invalid upload url response");
                assert!(!message.contains("upload.example.invalid"));
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert_eq!(server.requests().await.len(), 1);
    }

    #[tokio::test]
    async fn upload_rejects_malformed_create_node_response() {
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/bad-create"),
            text_responder(handle),
            json_responder("[{\"f\":[]}]"),
        ])
        .await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);

        let error = client
            .upload_bytes("a.bin", b"data", &parent, None, &cancel)
            .await
            .expect_err("empty node list");
        match error {
            Error::UnexpectedResponse(message) => {
                assert_eq!(message, "invalid create file response");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert_eq!(server.requests().await.len(), 3);
    }

    #[tokio::test]
    async fn upload_requires_completion_handle_from_final_pack() {
        let server = MockServer::start(vec![
            upload_url_responder("/upload/no-handle"),
            text_responder(""),
        ])
        .await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);

        let error = client
            .upload_bytes("a.bin", b"data", &parent, None, &cancel)
            .await
            .expect_err("missing completion handle");
        match error {
            Error::UnexpectedResponse(message) => {
                assert_eq!(message, "missing upload completion handle");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert_eq!(server.requests().await.len(), 2);
    }

    #[tokio::test]
    async fn upload_rejects_malformed_pack_response_without_echoing_body() {
        let server = MockServer::start(vec![
            upload_url_responder("/upload/bad-pack"),
            text_responder("sensitive-server-payload-value"),
        ])
        .await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);

        let error = client
            .upload_bytes("a.bin", b"data", &parent, None, &cancel)
            .await
            .expect_err("malformed pack response");
        match &error {
            Error::UnexpectedResponse(message) => {
                assert_eq!(message, "invalid upload response");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert!(!error.to_string().contains("sensitive"));
        assert_eq!(server.requests().await.len(), 2);
    }

    #[tokio::test]
    async fn upload_validates_inputs_before_any_request() {
        let server = MockServer::start(Vec::new()).await;
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let file_parent = file_node("FILE0009");

        let logged_out = server.client_with(UploadTestOptions::default());
        let error = logged_out
            .upload_bytes("a.bin", b"data", &parent, None, &cancel)
            .await
            .expect_err("logged out upload");
        assert!(matches!(error, Error::NotLoggedIn));
        let dir = temp_directory().await;
        let missing = dir.join("missing.bin");
        let error = logged_out
            .upload_file(&missing, &parent, &cancel)
            .await
            .expect_err("logged out file upload");
        assert!(matches!(error, Error::NotLoggedIn));
        let _ = tokio::fs::remove_dir_all(&dir).await;

        let client = restored_client(&server, UploadTestOptions::default());
        let error = client
            .upload_bytes("", b"data", &parent, None, &cancel)
            .await
            .expect_err("empty name");
        assert!(matches!(error, Error::InvalidInput(_)));
        let error = client
            .upload_bytes("a.bin", b"data", &file_parent, None, &cancel)
            .await
            .expect_err("file parent");
        assert!(matches!(error, Error::InvalidInput(_)));

        let dir = temp_directory().await;
        let source = dir.join("valid.bin");
        tokio::fs::write(&source, b"data")
            .await
            .expect("write source");
        let error = client
            .upload_file(&source, &file_parent, &cancel)
            .await
            .expect_err("file parent file upload");
        assert!(matches!(error, Error::InvalidInput(_)));
        let error = client
            .upload_file(Path::new(""), &parent, &cancel)
            .await
            .expect_err("empty path");
        assert!(matches!(error, Error::InvalidInput(_)));
        let missing = dir.join("missing.bin");
        let error = client
            .upload_file(&missing, &parent, &cancel)
            .await
            .expect_err("missing file");
        assert!(matches!(error, Error::Io(_)));
        let _ = tokio::fs::remove_dir_all(&dir).await;

        let requests = server.requests().await;
        assert!(requests.is_empty());
    }

    #[tokio::test]
    async fn upload_honors_pre_cancelled_token_without_requests() {
        let server = MockServer::start(Vec::new()).await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        cancel.cancel();
        let parent = directory_node(PARENT_ID);

        let error = client
            .upload_bytes("a.bin", b"data", &parent, None, &cancel)
            .await
            .expect_err("cancelled upload");
        assert!(matches!(error, Error::Cancelled));
        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn upload_cancellation_mid_transfer_cleans_up() {
        let dir = temp_directory().await;
        let path = dir.join("cancel.bin");
        let plain = synthetic_plaintext(300_000);
        tokio::fs::write(&path, &plain).await.expect("write source");
        let cancel = CancellationToken::new();
        let cancel_in_responder = cancel.clone();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/cancel"),
            Box::new(move |_request, mut stream| {
                Box::pin(async move {
                    cancel_in_responder.cancel();
                    let _ = stream.write_all(&http_text_response("")).await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                })
            }),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let parent = directory_node(PARENT_ID);

        let error = client
            .upload_file(&path, &parent, &cancel)
            .await
            .expect_err("cancelled upload");
        assert!(matches!(error, Error::Cancelled));

        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(requests[1].path, "/upload/cancel/0");
        assert_eq!(directory_entries(&dir).await, vec!["cancel.bin".to_owned()]);
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn upload_cancellation_during_retry_backoff_is_prompt() {
        let plain = synthetic_plaintext(100);
        let cancel = CancellationToken::new();
        let cancel_in_responder = cancel.clone();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/backoff-cancel"),
            Box::new(move |_request, mut stream| {
                Box::pin(async move {
                    cancel_in_responder.cancel();
                    let _ = stream.write_all(&http_text_response("-4")).await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                })
            }),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                max_attempts: 3,
                retry_delay_ms: 10_000,
                ..Default::default()
            },
        );
        let parent = directory_node(PARENT_ID);

        let started = Instant::now();
        let error = client
            .upload_bytes("cancel.bin", &plain, &parent, None, &cancel)
            .await
            .expect_err("cancelled during backoff");
        assert!(matches!(error, Error::Cancelled));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(server.requests().await.len(), 2);
    }

    #[tokio::test]
    async fn upload_returns_cancelled_while_pack_request_is_in_flight() {
        let plain = synthetic_plaintext(100);
        let cancel = CancellationToken::new();
        let (seen_tx, seen_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/inflight"),
            Box::new(move |_request, stream| {
                Box::pin(async move {
                    let _ = seen_tx.send(());
                    let _ = release_rx.await;
                    drop(stream);
                })
            }),
        ])
        .await;
        let client = restored_client(&server, UploadTestOptions::default());
        let parent = directory_node(PARENT_ID);

        let upload = client.upload_bytes("inflight.bin", &plain, &parent, None, &cancel);
        let canceller = async {
            seen_rx.await.expect("pack request observed");
            cancel.cancel();
            let _ = release_tx.send(());
        };
        let (result, ()) = tokio::join!(upload, canceller);
        let error = result.expect_err("cancelled while in flight");
        assert!(matches!(error, Error::Cancelled));
        assert_eq!(server.requests().await.len(), 2);
    }

    #[tokio::test]
    async fn upload_retry_option_accessors_follow_configured_budget() {
        let server = MockServer::start(Vec::new()).await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                max_attempts: 3,
                retry_delay_ms: 25,
                chunks_pack_size: 4096,
                ..Default::default()
            },
        );
        assert_eq!(client.transport.chunks_pack_size(), 4096);
        assert_eq!(
            client.transport.upload_retry_delay(1),
            Some(Duration::from_millis(25))
        );
        assert_eq!(
            client.transport.upload_retry_delay(2),
            Some(Duration::from_millis(37))
        );
        assert_eq!(client.transport.upload_retry_delay(3), None);
        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn upload_reader_streams_multiple_packs_without_fingerprint() {
        let plain = synthetic_plaintext(300_000);
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/reader"),
            text_responder(""),
            text_responder(handle.clone()),
            create_node_responder("FILE1001", plain.len() as i64, 1_700_000_000),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut reader = ScriptedReader::new(&plain);

        let node = client
            .upload_reader(
                "stream.bin",
                &mut reader,
                plain.len() as u64,
                &parent,
                &cancel,
            )
            .await
            .expect("reader upload succeeds");

        let requests = server.requests().await;
        assert_eq!(requests.len(), 4);
        assert_eq!(requests[0].method, "POST");
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(requests[0].query_param("sid"), Some(RESTORED_SID));
        assert_eq!(
            requests[0].json_body(),
            json!([{"a": "u", "s": plain.len() as i64}])
        );
        assert_eq!(requests[1].method, "POST");
        assert_eq!(requests[1].path, "/upload/reader/0");
        assert!(requests[1].query.is_empty());
        assert_eq!(
            requests[1].header("content-type"),
            Some("application/octet-stream")
        );
        assert_eq!(requests[1].body.len(), 131_072);
        assert_eq!(requests[2].path, "/upload/reader/131072");
        assert_eq!(requests[2].body.len(), 168_928);
        assert_eq!(requests[3].path, "/cs");
        assert_eq!(requests[3].query_param("sid"), Some(RESTORED_SID));

        let create_body = requests[3].json_body();
        assert_eq!(create_body[0]["a"], "p");
        assert_eq!(create_body[0]["t"], PARENT_ID);
        assert_eq!(create_body[0]["n"][0]["h"], handle.as_str());
        let (file_key, iv, meta_mac, attributes) = decrypt_create_node(&create_body);
        assert_eq!(attributes, Attributes::new("stream.bin"));
        assert!(attributes.fingerprint.is_none());

        let mut ciphertext = Vec::new();
        ciphertext.extend_from_slice(&requests[1].body);
        ciphertext.extend_from_slice(&requests[2].body);
        assert_eq!(ciphertext.len(), plain.len());
        assert_ne!(ciphertext, plain);
        assert_eq!(
            decrypt_ciphertext(&ciphertext, file_key, iv, meta_mac),
            plain
        );
        assert_eq!(node.id(), "FILE1001");
        assert_eq!(node.node_type(), NodeType::File);
        assert_eq!(node.parent_id(), Some(PARENT_ID));
        assert_eq!(node.name(), Some("stream.bin"));
        assert_eq!(node.size(), plain.len() as i64);
        assert_eq!(node.modification_date(), None);
        assert_eq!(node.fingerprint(), None);
        assert_eq!(node.key(), Some(&file_key));
        assert_eq!(node.iv(), Some(&iv));
        assert_eq!(node.meta_mac(), Some(&meta_mac));
        assert!(reader.pos >= plain.len());
    }

    #[tokio::test]
    async fn upload_reader_uses_default_pack_size_for_multiple_packs() {
        let plain = synthetic_plaintext(2_500_000);
        let handle = completion_handle();
        let default_pack_size = ClientOptions::default().chunks_pack_size;
        let pack_sizes = chunk_pack_sizes(
            &chunk_positions(plain.len() as u64),
            plain.len() as u64,
            default_pack_size,
        );
        assert!(pack_sizes.len() > 1);
        let mut responders: Vec<TestResponder> =
            vec![upload_url_responder("/upload/default-packs")];
        for index in 0..pack_sizes.len() {
            if index + 1 == pack_sizes.len() {
                responders.push(text_responder(handle.clone()));
            } else {
                responders.push(text_responder(""));
            }
        }
        responders.push(create_node_responder(
            "FILE1002",
            plain.len() as i64,
            1_700_000_000,
        ));
        let server = MockServer::start(responders).await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut reader = ScriptedReader::new(&plain);

        let node = client
            .upload_reader(
                "default.bin",
                &mut reader,
                plain.len() as u64,
                &parent,
                &cancel,
            )
            .await
            .expect("default pack upload succeeds");

        let requests = server.requests().await;
        assert_eq!(requests.len(), pack_sizes.len() + 2);
        let mut offset = 0u64;
        let mut ciphertext = Vec::new();
        for (index, pack_size) in pack_sizes.iter().copied().enumerate() {
            let request = &requests[index + 1];
            assert_eq!(request.path, format!("/upload/default-packs/{offset}"));
            assert_eq!(request.body.len() as u64, pack_size);
            ciphertext.extend_from_slice(&request.body);
            offset += pack_size;
        }
        assert_eq!(offset, plain.len() as u64);
        let create_body = requests[pack_sizes.len() + 1].json_body();
        let (file_key, iv, meta_mac, attributes) = decrypt_create_node(&create_body);
        assert_eq!(attributes, Attributes::new("default.bin"));
        assert_eq!(
            decrypt_ciphertext(&ciphertext, file_key, iv, meta_mac),
            plain
        );
        assert_eq!(node.id(), "FILE1002");
        assert_eq!(node.name(), Some("default.bin"));
    }

    #[tokio::test]
    async fn upload_reader_empty_input_sends_one_empty_pack() {
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/empty-reader"),
            text_responder(handle.clone()),
            create_node_responder("FILE1003", 0, 1_700_000_000),
        ])
        .await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut reader = ScriptedReader::new(&[]);

        let node = client
            .upload_reader("empty-reader.bin", &mut reader, 0, &parent, &cancel)
            .await
            .expect("empty reader upload succeeds");

        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0].json_body(), json!([{"a": "u", "s": 0}]));
        assert_eq!(requests[1].path, "/upload/empty-reader/0");
        assert_eq!(
            requests[1].header("content-type"),
            Some("application/octet-stream")
        );
        assert!(requests[1].body.is_empty());
        let create_body = requests[2].json_body();
        assert_eq!(create_body[0]["n"][0]["h"], handle.as_str());
        let (file_key, iv, meta_mac, attributes) = decrypt_create_node(&create_body);
        assert_eq!(attributes, Attributes::new("empty-reader.bin"));
        assert_eq!(meta_mac, [0u8; 8]);
        assert!(decrypt_ciphertext(&[], file_key, iv, meta_mac).is_empty());
        assert_eq!(node.id(), "FILE1003");
        assert_eq!(node.name(), Some("empty-reader.bin"));
        assert_eq!(node.size(), 0);
        assert_eq!(node.modification_date(), None);
        assert_eq!(node.fingerprint(), None);
    }

    #[tokio::test]
    async fn upload_reader_rejects_short_source_without_create() {
        let plain = synthetic_plaintext(90);
        let server = MockServer::start(vec![upload_url_responder("/upload/short")]).await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut reader = ScriptedReader::new(&plain);

        let error = client
            .upload_reader("short.bin", &mut reader, 100, &parent, &cancel)
            .await
            .expect_err("short source");
        match error {
            Error::Upload(message) => {
                assert_eq!(message, "upload source ended before declared size");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        let requests = server.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(requests[0].json_body(), json!([{"a": "u", "s": 100}]));
    }

    #[tokio::test]
    async fn upload_reader_rejects_long_source_without_create() {
        let plain = synthetic_plaintext(101);
        let server = MockServer::start(vec![upload_url_responder("/upload/long")]).await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut reader = ScriptedReader::new(&plain);

        let error = client
            .upload_reader("long.bin", &mut reader, 100, &parent, &cancel)
            .await
            .expect_err("long source");
        match error {
            Error::Upload(message) => {
                assert_eq!(message, "upload source exceeds declared size");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        let requests = server.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(requests[0].json_body(), json!([{"a": "u", "s": 100}]));
    }

    #[tokio::test]
    async fn upload_reader_posts_first_pack_before_later_read_error() {
        let plain = synthetic_plaintext(200_000);
        let server = MockServer::start(vec![
            upload_url_responder("/upload/read-error"),
            text_responder(""),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut reader = ScriptedReader::failing_after(&plain, 150_000);

        let error = client
            .upload_reader(
                "read-error.bin",
                &mut reader,
                plain.len() as u64,
                &parent,
                &cancel,
            )
            .await
            .expect_err("reader I/O failure");
        match error {
            Error::Io(error) => assert_eq!(error.kind(), io::ErrorKind::Other),
            other => panic!("unexpected error: {other:?}"),
        }
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(requests[1].path, "/upload/read-error/0");
        assert_eq!(requests[1].body.len(), 131_072);
    }

    #[tokio::test]
    async fn upload_reader_mid_stream_cancellation_sends_no_create() {
        let plain = synthetic_plaintext(300_000);
        let cancel = CancellationToken::new();
        let cancel_in_responder = cancel.clone();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/cancel-reader"),
            Box::new(move |_request, mut stream| {
                Box::pin(async move {
                    cancel_in_responder.cancel();
                    let _ = stream.write_all(&http_text_response("")).await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                })
            }),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let parent = directory_node(PARENT_ID);
        let mut reader = ScriptedReader::new(&plain);

        let error = client
            .upload_reader(
                "cancel-reader.bin",
                &mut reader,
                plain.len() as u64,
                &parent,
                &cancel,
            )
            .await
            .expect_err("cancelled reader upload");
        assert!(matches!(error, Error::Cancelled));
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(requests[1].path, "/upload/cancel-reader/0");
    }

    #[tokio::test]
    async fn upload_reader_retryable_pack_codes_are_not_retried() {
        let plain = synthetic_plaintext(1_000);
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        for code in [-3i32, -4, -5] {
            let server = MockServer::start(vec![
                upload_url_responder("/upload/retry-reader"),
                text_responder(code.to_string()),
            ])
            .await;
            let client = restored_client(
                &server,
                UploadTestOptions {
                    max_attempts: 3,
                    retry_delay_ms: 0,
                    ..Default::default()
                },
            );
            let mut reader = ScriptedReader::new(&plain);

            let error = client
                .upload_reader(
                    "retry-reader.bin",
                    &mut reader,
                    plain.len() as u64,
                    &parent,
                    &cancel,
                )
                .await
                .expect_err("retryable pack code");
            assert_eq!(error.api_code(), Some(code));
            let requests = server.requests().await;
            assert_eq!(requests.len(), 2, "pack code {code}");
            assert_eq!(requests[0].path, "/cs");
            assert_eq!(
                requests[0].json_body(),
                json!([{"a": "u", "s": plain.len() as i64}])
            );
            assert_eq!(requests[1].path, "/upload/retry-reader/0");
        }
    }

    #[tokio::test]
    async fn upload_reader_pack_transport_failure_is_not_retried() {
        let (addr, captured, stop_tx, handle) = start_abort_upload_server().await;
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("test HTTP client");
        let options = ClientOptions {
            application_key: "test-app-key".to_owned(),
            api_base_url: format!("http://{addr}/cs"),
            max_attempts: 3,
            retry_delay_ms: 0,
            ..ClientOptions::default()
        };
        let transport = HttpTransport::with_client(options, http).expect("test transport");
        let client = MegaClient::with_transport(transport);
        client
            .login_with_token(&LogonSessionToken::new(RESTORED_SID, MASTER_KEY))
            .expect("restore synthetic session");
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let plain = synthetic_plaintext(1_000);
        let mut reader = ScriptedReader::new(&plain);

        let error = client
            .upload_reader(
                "abort.bin",
                &mut reader,
                plain.len() as u64,
                &parent,
                &cancel,
            )
            .await
            .expect_err("pack transport failure");
        assert!(matches!(error, Error::Transport { .. }));

        let _ = stop_tx.send(());
        handle.await.expect("abort server task");
        let requests = captured.lock().expect("captured lock");
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(
            requests[0].json_body(),
            json!([{"a": "u", "s": plain.len() as i64}])
        );
        assert_eq!(requests[1].path, "/upload/abort/0");
    }

    #[tokio::test]
    async fn upload_reader_fatal_pack_code_is_not_retried() {
        let plain = synthetic_plaintext(1_000);
        let server = MockServer::start(vec![
            upload_url_responder("/upload/fatal-reader"),
            text_responder("-8"),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                max_attempts: 3,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut reader = ScriptedReader::new(&plain);

        let error = client
            .upload_reader(
                "fatal-reader.bin",
                &mut reader,
                plain.len() as u64,
                &parent,
                &cancel,
            )
            .await
            .expect_err("fatal pack code");
        assert_eq!(error.api_code(), Some(-8));
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(requests[1].path, "/upload/fatal-reader/0");
    }

    #[tokio::test]
    async fn upload_reader_malformed_pack_response_does_not_create_node() {
        let plain = synthetic_plaintext(1_000);
        let server = MockServer::start(vec![
            upload_url_responder("/upload/bad-reader"),
            text_responder("sensitive-server-payload-value"),
        ])
        .await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut reader = ScriptedReader::new(&plain);

        let error = client
            .upload_reader(
                "bad-reader.bin",
                &mut reader,
                plain.len() as u64,
                &parent,
                &cancel,
            )
            .await
            .expect_err("malformed pack response");
        match &error {
            Error::UnexpectedResponse(message) => {
                assert_eq!(message, "invalid upload response");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert!(!error.to_string().contains("sensitive"));
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(requests[1].path, "/upload/bad-reader/0");
    }

    #[tokio::test]
    async fn upload_reader_validates_before_read_or_request() {
        let server = MockServer::start(Vec::new()).await;
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let file_parent = file_node("FILE1099");

        let logged_out = server.client_with(UploadTestOptions::default());
        let mut reader = ScriptedReader::new(b"data");
        let error = logged_out
            .upload_reader("a.bin", &mut reader, 4, &parent, &cancel)
            .await
            .expect_err("logged out reader upload");
        assert!(matches!(error, Error::NotLoggedIn));
        assert_eq!(reader.reads, 0);

        let client = restored_client(&server, UploadTestOptions::default());
        let mut reader = ScriptedReader::new(b"data");
        let error = client
            .upload_reader("", &mut reader, 4, &parent, &cancel)
            .await
            .expect_err("empty name");
        assert!(matches!(error, Error::InvalidInput(_)));
        assert_eq!(reader.reads, 0);

        let mut reader = ScriptedReader::new(b"data");
        let error = client
            .upload_reader("a.bin", &mut reader, 4, &file_parent, &cancel)
            .await
            .expect_err("file parent");
        assert!(matches!(error, Error::InvalidInput(_)));
        assert_eq!(reader.reads, 0);

        let mut reader = ScriptedReader::new(b"data");
        let error = client
            .upload_reader("a.bin", &mut reader, u64::MAX, &parent, &cancel)
            .await
            .expect_err("oversized declared size");
        assert!(matches!(error, Error::InvalidInput(_)));
        assert_eq!(reader.reads, 0);

        cancel.cancel();
        let mut reader = ScriptedReader::new(b"data");
        let error = client
            .upload_reader("a.bin", &mut reader, 4, &parent, &cancel)
            .await
            .expect_err("pre-cancelled reader upload");
        assert!(matches!(error, Error::Cancelled));
        assert_eq!(reader.reads, 0);

        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn upload_bytes_with_progress_reports_each_accepted_pack() {
        let plain = synthetic_plaintext(300_000);
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/progress-bytes"),
            text_responder(""),
            text_responder(handle),
            create_node_responder("FILE3001", plain.len() as i64, 1_700_000_000),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let snapshots = Rc::new(RefCell::new(Vec::new()));
        let observer = Rc::clone(&snapshots);

        let node = client
            .upload_bytes_with_progress(
                "progress-bytes.bin",
                &plain,
                &parent,
                None,
                move |progress| observer.borrow_mut().push(progress),
                &cancel,
            )
            .await
            .expect("upload bytes with progress succeeds");

        assert_eq!(node.id(), "FILE3001");
        {
            let recorded = snapshots.borrow();
            assert_eq!(
                progress_pairs(recorded.as_slice()),
                vec![(0, 300_000), (131_072, 300_000), (300_000, 300_000)]
            );
            assert_eq!(
                recorded
                    .iter()
                    .filter(|progress| progress.is_complete())
                    .count(),
                1
            );
            assert!(recorded.windows(2).all(|pair| {
                pair[0].transferred() < pair[1].transferred() && pair[0].total() == pair[1].total()
            }));
        }
        let requests = server.requests().await;
        assert_eq!(requests.len(), 4);
        assert_eq!(requests[1].path, "/upload/progress-bytes/0");
        assert_eq!(requests[2].path, "/upload/progress-bytes/131072");
        assert_eq!(requests[3].json_body()[0]["a"], "p");
    }

    #[tokio::test]
    async fn upload_bytes_with_progress_retry_resets_to_zero_and_ignores_failed_pack() {
        let plain = synthetic_plaintext(300_000);
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/progress-bytes-retry"),
            text_responder(""),
            text_responder("-4"),
            upload_url_responder("/upload/progress-bytes-retry"),
            text_responder(""),
            text_responder(handle),
            create_node_responder("FILE3002", plain.len() as i64, 1_700_000_000),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                max_attempts: 2,
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut snapshots = Vec::new();

        let node = client
            .upload_bytes_with_progress(
                "retry-progress.bin",
                &plain,
                &parent,
                None,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect("bytes upload succeeds after retry");

        assert_eq!(node.id(), "FILE3002");
        assert_eq!(
            progress_pairs(&snapshots),
            vec![
                (0, 300_000),
                (131_072, 300_000),
                (0, 300_000),
                (131_072, 300_000),
                (300_000, 300_000),
            ]
        );
        let requests = server.requests().await;
        assert_eq!(requests.len(), 7);
        assert_eq!(requests[2].path, "/upload/progress-bytes-retry/131072");
        assert_eq!(requests[6].json_body()[0]["a"], "p");
    }

    #[tokio::test]
    async fn upload_bytes_with_progress_retry_after_first_pack_failure_repeats_initial_snapshot() {
        let plain = synthetic_plaintext(100);
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/progress-bytes-first-fail"),
            text_responder("-4"),
            upload_url_responder("/upload/progress-bytes-first-fail"),
            text_responder(handle),
            create_node_responder("FILE3003", plain.len() as i64, 1_700_000_000),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                max_attempts: 2,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut snapshots = Vec::new();

        let node = client
            .upload_bytes_with_progress(
                "first-fail.bin",
                &plain,
                &parent,
                None,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect("bytes upload succeeds on second attempt");

        assert_eq!(node.id(), "FILE3003");
        assert_eq!(
            progress_pairs(&snapshots),
            vec![(0, 100), (0, 100), (100, 100)]
        );
        let requests = server.requests().await;
        assert_eq!(requests.len(), 5);
        assert_eq!(requests[4].json_body()[0]["a"], "p");
    }

    #[tokio::test]
    async fn upload_bytes_with_progress_zero_byte_emits_single_zero_snapshot() {
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/progress-empty-bytes"),
            text_responder(handle),
            create_node_responder("FILE3004", 0, 1_700_000_000),
        ])
        .await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut snapshots = Vec::new();

        let node = client
            .upload_bytes_with_progress(
                "empty.bin",
                &[],
                &parent,
                None,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect("empty bytes upload succeeds");

        assert_eq!(node.id(), "FILE3004");
        assert_eq!(progress_pairs(&snapshots), vec![(0, 0)]);
        assert_eq!(snapshots.len(), 1);
        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        assert!(requests[1].body.is_empty());
    }

    #[tokio::test]
    async fn upload_bytes_with_progress_node_creation_failure_emits_no_further_snapshot() {
        let plain = synthetic_plaintext(300_000);
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/progress-bytes-create-fail"),
            text_responder(""),
            text_responder(handle),
            json_responder("[-8]"),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut snapshots = Vec::new();

        let error = client
            .upload_bytes_with_progress(
                "create-fail.bin",
                &plain,
                &parent,
                None,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect_err("node creation fails");

        assert_eq!(error.api_code(), Some(-8));
        assert_eq!(
            progress_pairs(&snapshots),
            vec![(0, 300_000), (131_072, 300_000), (300_000, 300_000)]
        );
        assert_eq!(snapshots.len(), 3);
        assert_eq!(
            snapshots
                .iter()
                .filter(|progress| progress.is_complete())
                .count(),
            1
        );
        let requests = server.requests().await;
        assert_eq!(requests.len(), 4);
        assert_eq!(requests[3].json_body()[0]["a"], "p");
    }

    #[tokio::test]
    async fn upload_file_with_progress_reports_total_from_metadata_and_each_pack() {
        let dir = temp_directory().await;
        let path = dir.join("progress-file.bin");
        let plain = synthetic_plaintext(300_000);
        write_source_file_with_mtime(&path, &plain, 1_700_000_000).await;
        let declared_size = tokio::fs::metadata(&path)
            .await
            .expect("source metadata")
            .len();
        assert_eq!(declared_size, plain.len() as u64);
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/progress-file"),
            text_responder(""),
            text_responder(handle),
            create_node_responder("FILE3010", declared_size as i64, 1_700_000_000),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut snapshots = Vec::new();

        let node = client
            .upload_file_with_progress(&path, &parent, |progress| snapshots.push(progress), &cancel)
            .await
            .expect("file upload with progress succeeds");

        assert_eq!(node.id(), "FILE3010");
        assert_eq!(node.size(), declared_size as i64);
        assert_eq!(
            progress_pairs(&snapshots),
            vec![
                (0, declared_size),
                (131_072, declared_size),
                (declared_size, declared_size),
            ]
        );
        let requests = server.requests().await;
        assert_eq!(requests.len(), 4);
        assert_eq!(requests[1].path, "/upload/progress-file/0");
        assert_eq!(requests[2].path, "/upload/progress-file/131072");
        assert_eq!(requests[3].json_body()[0]["a"], "p");
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn upload_file_with_progress_retry_rewinds_and_resets_snapshot() {
        let dir = temp_directory().await;
        let path = dir.join("progress-retry.bin");
        let plain = synthetic_plaintext(300_000);
        write_source_file_with_mtime(&path, &plain, 1_700_000_222).await;
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/progress-file-retry"),
            text_responder(""),
            text_responder("-4"),
            upload_url_responder("/upload/progress-file-retry"),
            text_responder(""),
            text_responder(handle),
            create_node_responder("FILE3011", plain.len() as i64, 1_700_000_222),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                max_attempts: 2,
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut snapshots = Vec::new();

        let node = client
            .upload_file_with_progress(&path, &parent, |progress| snapshots.push(progress), &cancel)
            .await
            .expect("file upload retries and succeeds");

        assert_eq!(node.id(), "FILE3011");
        assert_eq!(
            progress_pairs(&snapshots),
            vec![
                (0, 300_000),
                (131_072, 300_000),
                (0, 300_000),
                (131_072, 300_000),
                (300_000, 300_000),
            ]
        );
        assert_eq!(
            snapshots
                .iter()
                .filter(|progress| progress.is_complete())
                .count(),
            1
        );
        let requests = server.requests().await;
        assert_eq!(requests.len(), 7);
        assert_eq!(requests[2].path, "/upload/progress-file-retry/131072");
        assert_eq!(requests[6].json_body()[0]["a"], "p");
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn upload_file_with_progress_zero_byte_emits_single_zero_snapshot() {
        let dir = temp_directory().await;
        let path = dir.join("progress-empty.bin");
        write_source_file_with_mtime(&path, &[], 1_700_000_000).await;
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/progress-empty-file"),
            text_responder(handle),
            create_node_responder("FILE3012", 0, 1_700_000_000),
        ])
        .await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut snapshots = Vec::new();

        let node = client
            .upload_file_with_progress(&path, &parent, |progress| snapshots.push(progress), &cancel)
            .await
            .expect("empty file upload succeeds");

        assert_eq!(node.id(), "FILE3012");
        assert_eq!(progress_pairs(&snapshots), vec![(0, 0)]);
        assert_eq!(snapshots.len(), 1);
        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        assert!(requests[1].body.is_empty());
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn upload_file_with_progress_node_creation_failure_emits_no_further_snapshot() {
        let dir = temp_directory().await;
        let path = dir.join("progress-create-fail.bin");
        let plain = synthetic_plaintext(100);
        write_source_file_with_mtime(&path, &plain, 1_700_000_000).await;
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/progress-file-create-fail"),
            text_responder(handle),
            json_responder("[-8]"),
        ])
        .await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut snapshots = Vec::new();

        let error = client
            .upload_file_with_progress(&path, &parent, |progress| snapshots.push(progress), &cancel)
            .await
            .expect_err("file node creation fails");

        assert_eq!(error.api_code(), Some(-8));
        assert_eq!(progress_pairs(&snapshots), vec![(0, 100), (100, 100)]);
        assert_eq!(snapshots.len(), 2);
        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[2].json_body()[0]["a"], "p");
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn upload_reader_with_progress_reports_each_pack_with_declared_total() {
        let plain = synthetic_plaintext(300_000);
        let declared_size = plain.len() as u64;
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/progress-reader"),
            text_responder(""),
            text_responder(handle),
            create_node_responder("FILE3020", declared_size as i64, 1_700_000_000),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut reader = ScriptedReader::new(&plain);
        let mut snapshots = Vec::new();

        let node = client
            .upload_reader_with_progress(
                "progress-reader.bin",
                &mut reader,
                declared_size,
                &parent,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect("reader upload with progress succeeds");

        assert_eq!(node.id(), "FILE3020");
        assert_eq!(node.size(), declared_size as i64);
        assert_eq!(
            progress_pairs(&snapshots),
            vec![
                (0, declared_size),
                (131_072, declared_size),
                (declared_size, declared_size),
            ]
        );
        let requests = server.requests().await;
        assert_eq!(requests.len(), 4);
        assert_eq!(requests[1].path, "/upload/progress-reader/0");
        assert_eq!(requests[2].path, "/upload/progress-reader/131072");
        assert_eq!(requests[3].json_body()[0]["a"], "p");
    }

    #[tokio::test]
    async fn upload_reader_with_progress_zero_byte_emits_single_zero_snapshot() {
        let handle = completion_handle();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/progress-empty-reader"),
            text_responder(handle),
            create_node_responder("FILE3021", 0, 1_700_000_000),
        ])
        .await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut reader = ScriptedReader::new(&[]);
        let mut snapshots = Vec::new();

        let node = client
            .upload_reader_with_progress(
                "progress-empty-reader.bin",
                &mut reader,
                0,
                &parent,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect("empty reader upload succeeds");

        assert_eq!(node.id(), "FILE3021");
        assert_eq!(progress_pairs(&snapshots), vec![(0, 0)]);
        assert_eq!(snapshots.len(), 1);
        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        assert!(requests[1].body.is_empty());
    }

    #[tokio::test]
    async fn upload_reader_with_progress_short_source_never_reports_total() {
        let plain = synthetic_plaintext(150_000);
        let server = MockServer::start(vec![
            upload_url_responder("/upload/progress-reader-short"),
            text_responder(""),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut reader = ScriptedReader::new(&plain);
        let mut snapshots = Vec::new();

        let error = client
            .upload_reader_with_progress(
                "short.bin",
                &mut reader,
                200_000,
                &parent,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect_err("short source rejected");

        match error {
            Error::Upload(message) => {
                assert_eq!(message, "upload source ended before declared size");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert_eq!(
            progress_pairs(&snapshots),
            vec![(0, 200_000), (131_072, 200_000)]
        );
        assert!(snapshots.iter().all(|progress| !progress.is_complete()));
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].body.len(), 131_072);
    }

    #[tokio::test]
    async fn upload_reader_with_progress_long_source_never_reports_total() {
        let plain = synthetic_plaintext(200_001);
        let server = MockServer::start(vec![
            upload_url_responder("/upload/progress-reader-long"),
            text_responder(""),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut reader = ScriptedReader::new(&plain);
        let mut snapshots = Vec::new();

        let error = client
            .upload_reader_with_progress(
                "long.bin",
                &mut reader,
                200_000,
                &parent,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect_err("long source rejected");

        match error {
            Error::Upload(message) => {
                assert_eq!(message, "upload source exceeds declared size");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert_eq!(
            progress_pairs(&snapshots),
            vec![(0, 200_000), (131_072, 200_000)]
        );
        assert!(snapshots.iter().all(|progress| !progress.is_complete()));
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].path, "/upload/progress-reader-long/0");
    }

    #[tokio::test]
    async fn upload_reader_with_progress_io_error_reports_only_accepted_packs() {
        let plain = synthetic_plaintext(200_000);
        let server = MockServer::start(vec![
            upload_url_responder("/upload/progress-reader-io"),
            text_responder(""),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut reader = ScriptedReader::failing_after(&plain, 150_000);
        let mut snapshots = Vec::new();

        let error = client
            .upload_reader_with_progress(
                "io-error.bin",
                &mut reader,
                200_000,
                &parent,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect_err("reader I/O failure");

        match error {
            Error::Io(error) => assert_eq!(error.kind(), io::ErrorKind::Other),
            other => panic!("unexpected error: {other:?}"),
        }
        assert_eq!(
            progress_pairs(&snapshots),
            vec![(0, 200_000), (131_072, 200_000)]
        );
        assert!(snapshots.iter().all(|progress| !progress.is_complete()));
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].body.len(), 131_072);
    }

    #[tokio::test]
    async fn upload_reader_with_progress_pack_failure_emits_no_snapshot_for_failed_pack() {
        let plain = synthetic_plaintext(300_000);
        let server = MockServer::start(vec![
            upload_url_responder("/upload/progress-reader-pack-fail"),
            text_responder(""),
            text_responder("-4"),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                max_attempts: 3,
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut reader = ScriptedReader::new(&plain);
        let mut snapshots = Vec::new();

        let error = client
            .upload_reader_with_progress(
                "pack-fail.bin",
                &mut reader,
                plain.len() as u64,
                &parent,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect_err("retryable pack code is returned directly");

        assert_eq!(error.api_code(), Some(-4));
        assert_eq!(
            progress_pairs(&snapshots),
            vec![(0, 300_000), (131_072, 300_000)]
        );
        assert!(snapshots.iter().all(|progress| !progress.is_complete()));
        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[2].path, "/upload/progress-reader-pack-fail/131072");
    }

    #[tokio::test]
    async fn upload_reader_with_progress_cancellation_in_flight_emits_no_snapshot_for_pack() {
        let plain = synthetic_plaintext(300_000);
        let cancel = CancellationToken::new();
        let (seen_tx, seen_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let server = MockServer::start(vec![
            upload_url_responder("/upload/progress-reader-cancel"),
            text_responder(""),
            Box::new(move |_request, stream| {
                Box::pin(async move {
                    let _ = seen_tx.send(());
                    let _ = release_rx.await;
                    drop(stream);
                })
            }),
        ])
        .await;
        let client = restored_client(
            &server,
            UploadTestOptions {
                chunks_pack_size: 1,
                ..Default::default()
            },
        );
        let parent = directory_node(PARENT_ID);
        let mut reader = ScriptedReader::new(&plain);
        let snapshots = Rc::new(RefCell::new(Vec::new()));
        let observer = Rc::clone(&snapshots);

        let upload = client.upload_reader_with_progress(
            "cancel-progress.bin",
            &mut reader,
            plain.len() as u64,
            &parent,
            move |progress| observer.borrow_mut().push(progress),
            &cancel,
        );
        let canceller = async {
            seen_rx.await.expect("second pack request observed");
            cancel.cancel();
            let _ = release_tx.send(());
        };
        let (result, ()) = tokio::join!(upload, canceller);
        let error = result.expect_err("cancelled during second pack");
        assert!(matches!(error, Error::Cancelled));
        {
            let recorded = snapshots.borrow();
            assert_eq!(
                progress_pairs(recorded.as_slice()),
                vec![(0, 300_000), (131_072, 300_000)]
            );
            assert!(recorded.iter().all(|progress| !progress.is_complete()));
        }
        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[2].path, "/upload/progress-reader-cancel/131072");
    }

    #[tokio::test]
    async fn upload_with_progress_pre_transfer_failures_emit_no_snapshot() {
        let server = MockServer::start(Vec::new()).await;
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let file_parent = file_node("FILE3099");

        let logged_out = server.client_with(UploadTestOptions::default());
        let mut snapshots = Vec::new();
        let error = logged_out
            .upload_bytes_with_progress(
                "a.bin",
                b"data",
                &parent,
                None,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect_err("logged out bytes upload");
        assert!(matches!(error, Error::NotLoggedIn));
        assert!(snapshots.is_empty());

        let client = restored_client(&server, UploadTestOptions::default());
        let mut snapshots = Vec::new();
        let error = client
            .upload_bytes_with_progress(
                "",
                b"data",
                &parent,
                None,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect_err("empty bytes name");
        assert!(matches!(error, Error::InvalidInput(_)));
        assert!(snapshots.is_empty());

        let mut snapshots = Vec::new();
        let error = client
            .upload_bytes_with_progress(
                "a.bin",
                b"data",
                &file_parent,
                None,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect_err("file parent for bytes");
        assert!(matches!(error, Error::InvalidInput(_)));
        assert!(snapshots.is_empty());

        let dir = temp_directory().await;
        let missing = dir.join("missing.bin");
        let mut snapshots = Vec::new();
        let error = client
            .upload_file_with_progress(
                &missing,
                &parent,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect_err("missing file");
        assert!(matches!(error, Error::Io(_)));
        assert!(snapshots.is_empty());

        let mut snapshots = Vec::new();
        let error = client
            .upload_file_with_progress("", &parent, |progress| snapshots.push(progress), &cancel)
            .await
            .expect_err("empty file path");
        assert!(matches!(error, Error::InvalidInput(_)));
        assert!(snapshots.is_empty());

        let source = dir.join("valid.bin");
        tokio::fs::write(&source, b"data")
            .await
            .expect("write source");
        let mut snapshots = Vec::new();
        let error = client
            .upload_file_with_progress(
                &source,
                &file_parent,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect_err("file parent for file");
        assert!(matches!(error, Error::InvalidInput(_)));
        assert!(snapshots.is_empty());

        let mut reader = ScriptedReader::new(b"data");
        let mut snapshots = Vec::new();
        let error = client
            .upload_reader_with_progress(
                "a.bin",
                &mut reader,
                4,
                &file_parent,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect_err("file parent for reader");
        assert!(matches!(error, Error::InvalidInput(_)));
        assert_eq!(reader.reads, 0);
        assert!(snapshots.is_empty());

        let mut reader = ScriptedReader::new(b"data");
        let mut snapshots = Vec::new();
        let error = client
            .upload_reader_with_progress(
                "a.bin",
                &mut reader,
                u64::MAX,
                &parent,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect_err("oversized reader");
        assert!(matches!(error, Error::InvalidInput(_)));
        assert_eq!(reader.reads, 0);
        assert!(snapshots.is_empty());

        cancel.cancel();
        let mut snapshots = Vec::new();
        let error = client
            .upload_bytes_with_progress(
                "a.bin",
                b"data",
                &parent,
                None,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect_err("pre-cancelled bytes");
        assert!(matches!(error, Error::Cancelled));
        assert!(snapshots.is_empty());

        let mut snapshots = Vec::new();
        let error = client
            .upload_file_with_progress(
                &missing,
                &parent,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect_err("pre-cancelled file");
        assert!(matches!(error, Error::Cancelled));
        assert!(snapshots.is_empty());

        let mut reader = ScriptedReader::new(b"data");
        let mut snapshots = Vec::new();
        let error = client
            .upload_reader_with_progress(
                "a.bin",
                &mut reader,
                4,
                &parent,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect_err("pre-cancelled reader");
        assert!(matches!(error, Error::Cancelled));
        assert_eq!(reader.reads, 0);
        assert!(snapshots.is_empty());

        let _ = tokio::fs::remove_dir_all(&dir).await;
        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn upload_with_progress_invalid_upload_url_emits_no_snapshot() {
        let server = MockServer::start(vec![json_responder(
            "[{\"p\":\"ftp://upload.example.invalid/session\"}]",
        )])
        .await;
        let client = restored_client(&server, UploadTestOptions::default());
        let cancel = CancellationToken::new();
        let parent = directory_node(PARENT_ID);
        let mut snapshots = Vec::new();

        let error = client
            .upload_bytes_with_progress(
                "a.bin",
                b"data",
                &parent,
                None,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect_err("invalid upload URL");

        match error {
            Error::UnexpectedResponse(message) => {
                assert_eq!(message, "invalid upload url response");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert!(snapshots.is_empty());
        assert_eq!(server.requests().await.len(), 1);
    }

    async fn start_abort_upload_server() -> (
        SocketAddr,
        Arc<Mutex<Vec<CapturedRequest>>>,
        oneshot::Sender<()>,
        JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback address");
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_in = Arc::clone(&captured);
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            loop {
                let (mut stream, _) = tokio::select! {
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => match accepted {
                        Ok(pair) => pair,
                        Err(_) => break,
                    },
                };
                let request = read_request(&mut stream).await;
                let index = {
                    let mut guard = captured_in.lock().expect("captured lock");
                    let index = guard.len();
                    guard.push(request);
                    index
                };
                if index == 0 {
                    let local = stream.local_addr().expect("local address");
                    let body = json!([{ "p": format!("http://{local}/upload/abort") }]).to_string();
                    let _ = stream.write_all(&http_json(&body)).await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                } else {
                    drop(stream);
                }
            }
        });
        (addr, captured, stop_tx, handle)
    }
}
