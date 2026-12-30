//! Streaming file downloads with checksum verification.
//!
//! [`MegaClient`] resolves a temporary download URL (`g`) for an owned file
//! node, a public folder-share file node or a public file link, streams the
//! encrypted content with bounded buffers, decrypts it with the AES-CTR file
//! cipher and verifies the MetaMac at end of stream.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use rand::RngCore;
use reqwest::Url;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::crypto::file_cipher::{split_full_key, FileCipher, FileKeyParts};
use crate::error::Error;
use crate::model::{Node, NodeType, PublicLink, TransferProgress};
use crate::protocol::{ApiRequest, DownloadUrlResponse, GetDownloadUrlRequest};
use crate::transport::DownloadStream;

use super::links::PublicNode;
use super::MegaClient;

/// Size of each encrypted slice fed into the file cipher.
const DOWNLOAD_BUFFER_SIZE: usize = 64 * 1024;
/// Maximum attempts to create a unique sibling temporary file.
const TEMP_FILE_ATTEMPTS: usize = 16;

/// Target of a file download.
///
/// Each variant selects how the temporary download URL is resolved and which
/// key material decrypts the content:
///
/// - [`DownloadTarget::Node`] resolves an owned file node with `g` and body
///   `{"a":"g","g":1,"n":"<nodeId>"}`.
/// - [`DownloadTarget::PublicNode`] resolves a file node obtained from a
///   public folder link with `g`, body `n` set to the node id and query
///   `n=<shareId>`.
/// - [`DownloadTarget::FileLink`] resolves a parsed public file link with
///   `g` and body `{"a":"g","g":1,"p":"<linkId>"}`.
///
/// [`std::fmt::Debug`] forwards to the redacted representations of the
/// wrapped types, so key material and names never appear. All variants
/// require an active session, authenticated or anonymous.
#[derive(Clone, Copy, Debug)]
pub enum DownloadTarget<'a> {
    /// An owned account file node.
    Node(&'a Node),
    /// A file node resolved from a public folder link.
    PublicNode(&'a PublicNode),
    /// A parsed public file link.
    FileLink(&'a PublicLink),
}

struct DownloadPlan<'a> {
    request: ApiRequest,
    share_id: Option<&'a str>,
    file_key: Zeroizing<[u8; 16]>,
    iv: Zeroizing<[u8; 8]>,
    meta_mac: Zeroizing<[u8; 8]>,
}

impl<'a> DownloadPlan<'a> {
    fn new(request: ApiRequest, share_id: Option<&'a str>, parts: FileKeyParts) -> Self {
        let (file_key, iv, meta_mac) = parts;
        Self {
            request,
            share_id,
            file_key: Zeroizing::new(file_key),
            iv: Zeroizing::new(iv),
            meta_mac: Zeroizing::new(meta_mac),
        }
    }
}

impl<'a> DownloadTarget<'a> {
    fn plan(self) -> Result<DownloadPlan<'a>, Error> {
        match self {
            DownloadTarget::Node(node) => {
                let parts =
                    node_file_parts(node.node_type(), node.key(), node.iv(), node.meta_mac())?;
                let request = ApiRequest::new("g").field("g", 1i32).field("n", node.id());
                Ok(DownloadPlan::new(request, None, parts))
            }
            DownloadTarget::PublicNode(node) => {
                let parts =
                    node_file_parts(node.node_type(), node.key(), node.iv(), node.meta_mac())?;
                let request = ApiRequest::new("g").field("g", 1i32).field("n", node.id());
                Ok(DownloadPlan::new(request, Some(node.share_id()), parts))
            }
            DownloadTarget::FileLink(link) => {
                if !link.is_file() {
                    return Err(Error::InvalidInput(
                        "only file links can be downloaded".to_owned(),
                    ));
                }
                let parts = split_full_key(link.key()).map_err(|_| {
                    Error::InvalidInput("file link key must be 32 bytes".to_owned())
                })?;
                let request = GetDownloadUrlRequest::new(link.id()).into();
                Ok(DownloadPlan::new(request, None, parts))
            }
        }
    }
}

fn node_file_parts(
    node_type: NodeType,
    key: Option<&[u8; 16]>,
    iv: Option<&[u8; 8]>,
    meta_mac: Option<&[u8; 8]>,
) -> Result<FileKeyParts, Error> {
    if node_type != NodeType::File {
        return Err(Error::InvalidInput(
            "only file nodes can be downloaded".to_owned(),
        ));
    }
    match (key, iv, meta_mac) {
        (Some(key), Some(iv), Some(meta_mac)) => Ok((*key, *iv, *meta_mac)),
        _ => Err(Error::InvalidInput("node has no key material".to_owned())),
    }
}

impl MegaClient {
    /// Downloads the file identified by `target` into memory.
    ///
    /// Resolves `g` with the active session, streams the encrypted response
    /// body through the AES-CTR file cipher with bounded buffers and verifies
    /// the MetaMac at end of stream. For large files prefer
    /// [`MegaClient::download_to_file`] or [`MegaClient::download_to_writer`],
    /// which do not retain the whole plaintext in memory.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] before any request when the target is
    /// not a file node or file link or its key material is missing or invalid,
    /// [`Error::NotLoggedIn`] before any request without an active session,
    /// [`Error::UnexpectedResponse`] for malformed `g` responses or a body
    /// whose length differs from the declared size, [`Error::ChecksumMismatch`]
    /// when the MetaMac does not match, [`Error::Cancelled`] when `cancel`
    /// fires, and sanitized [`Error::Transport`] or [`Error::Api`] errors for
    /// request failures. Errors never include file contents or keys.
    ///
    /// ```no_run
    /// use meganz_api_rs::client::{DownloadTarget, MegaClient};
    /// use meganz_api_rs::model::PublicLink;
    /// use meganz_api_rs::{ClientOptions, Error};
    /// use tokio_util::sync::CancellationToken;
    ///
    /// # async fn example() -> Result<(), Error> {
    /// let client = MegaClient::new(ClientOptions::default())?;
    /// let cancel = CancellationToken::new();
    /// client.login_anonymous(&cancel).await?;
    /// let link = PublicLink::parse(
    ///     "https://mega.nz/file/EXAMPLE1#AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    /// )?;
    /// let data = client
    ///     .download_to_bytes(DownloadTarget::FileLink(&link), &cancel)
    ///     .await?;
    /// let _ = data.len();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// To observe plaintext progress use
    /// [`MegaClient::download_to_bytes_with_progress`].
    pub async fn download_to_bytes(
        &self,
        target: DownloadTarget<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, Error> {
        self.download_to_bytes_with_progress(target, |_| {}, cancel)
            .await
    }

    /// Downloads the file identified by `target` into memory while reporting
    /// plaintext transfer progress.
    ///
    /// Behaves like [`MegaClient::download_to_bytes`] and returns the same
    /// data and errors. `total` is the size declared by the `g` response
    /// (`s`) and `transferred` counts plaintext bytes written into the
    /// in-memory buffer.
    ///
    /// Once target validation, `g` resolution and opening the response stream
    /// have succeeded, one initial `0/total` snapshot is delivered
    /// immediately before body transfer begins. Each later snapshot is
    /// delivered inline after a successful plaintext write and only when
    /// `transferred` changes, so later snapshots strictly increase and every
    /// snapshot satisfies `0 <= transferred <= total`. A zero-byte file
    /// delivers exactly one `0/0` snapshot.
    ///
    /// `transferred == total` means all plaintext bytes were written, not
    /// that the MetaMac matched: the final snapshot can precede the MetaMac
    /// check, and a failure afterwards returns an error without further
    /// snapshots. Errors before body transfer (invalid target, missing
    /// session, `g` resolution failure, invalid response, response open
    /// failure) and cancellation return without invoking `progress`. No
    /// snapshot is delivered after any error or cancellation. The observer
    /// runs inline on the calling task without spawning and without any
    /// client lock held; it sees only byte counts and must return promptly.
    ///
    /// # Errors
    ///
    /// Same as [`MegaClient::download_to_bytes`].
    ///
    /// ```no_run
    /// use meganz_api_rs::client::{DownloadTarget, MegaClient};
    /// use meganz_api_rs::model::PublicLink;
    /// use meganz_api_rs::{ClientOptions, Error, TransferProgress};
    /// use tokio_util::sync::CancellationToken;
    ///
    /// # async fn example() -> Result<(), Error> {
    /// let client = MegaClient::new(ClientOptions::default())?;
    /// let cancel = CancellationToken::new();
    /// client.login_anonymous(&cancel).await?;
    /// let link = PublicLink::parse(
    ///     "https://mega.nz/file/EXAMPLE1#AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    /// )?;
    /// let data = client
    ///     .download_to_bytes_with_progress(
    ///         DownloadTarget::FileLink(&link),
    ///         |progress: TransferProgress| {
    ///             let _ = (progress.transferred(), progress.total());
    ///             if progress.is_complete() {
    ///                 // All plaintext was written; verification may still fail.
    ///             }
    ///         },
    ///         &cancel,
    ///     )
    ///     .await?;
    /// let _ = data.len();
    /// # Ok(())
    /// # }
    /// ```
    pub async fn download_to_bytes_with_progress(
        &self,
        target: DownloadTarget<'_>,
        progress: impl FnMut(TransferProgress),
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, Error> {
        let mut output = Vec::new();
        self.download_to_writer_with_progress(target, &mut output, progress, cancel)
            .await?;
        Ok(output)
    }

    /// Downloads the file identified by `target` into `writer`.
    ///
    /// Streams the encrypted response body with bounded buffers, feeds each
    /// slice through the AES-CTR file cipher, writes decrypted plaintext to
    /// `writer` and flushes it before returning the number of plaintext bytes
    /// written. The MetaMac is verified at end of stream; a mismatch returns
    /// [`Error::ChecksumMismatch`] after the plaintext was written, so callers
    /// that need all-or-nothing output must discard their buffer or use
    /// [`MegaClient::download_to_file`].
    ///
    /// # Errors
    ///
    /// Same validation, session, response, transport, cancellation and checksum
    /// errors as [`MegaClient::download_to_bytes`], plus [`Error::Io`] when
    /// `writer` fails.
    ///
    /// To observe plaintext progress use
    /// [`MegaClient::download_to_writer_with_progress`].
    pub async fn download_to_writer<W: AsyncWrite + Unpin>(
        &self,
        target: DownloadTarget<'_>,
        writer: &mut W,
        cancel: &CancellationToken,
    ) -> Result<u64, Error> {
        self.download_to_writer_with_progress(target, writer, |_| {}, cancel)
            .await
    }

    /// Downloads the file identified by `target` into `writer` while
    /// reporting plaintext transfer progress.
    ///
    /// Behaves like [`MegaClient::download_to_writer`] and returns the same
    /// byte count and errors. `total` is the size declared by the `g`
    /// response (`s`) and `transferred` counts plaintext bytes successfully
    /// written to `writer`; encrypted bytes read from the response never
    /// contribute. A write that fails reports no snapshot for that write,
    /// even if the writer accepted some bytes before returning its error.
    ///
    /// Once target validation, `g` resolution and opening the response stream
    /// have succeeded, one initial `0/total` snapshot is delivered
    /// immediately before body transfer begins. Each later snapshot is
    /// delivered inline after a successful plaintext `write_all` and only
    /// when `transferred` changes, so later snapshots strictly increase and
    /// every snapshot satisfies `0 <= transferred <= total`. A zero-byte file
    /// delivers exactly one `0/0` snapshot.
    ///
    /// `transferred == total` means all plaintext bytes were written, not
    /// that flushing or the MetaMac check succeeded: the final snapshot can
    /// precede those steps, and a failure afterwards returns an error without
    /// further snapshots. No snapshot is delivered after any error or
    /// cancellation, and errors before body transfer (such as invalid target,
    /// missing session, `g` or response open failure) invoke no observer. The
    /// observer runs inline on the calling task without spawning and without
    /// any client lock held; it sees only byte counts and must return
    /// promptly.
    ///
    /// # Errors
    ///
    /// Same as [`MegaClient::download_to_writer`].
    ///
    /// ```no_run
    /// use meganz_api_rs::client::{DownloadTarget, MegaClient};
    /// use meganz_api_rs::model::PublicLink;
    /// use meganz_api_rs::{ClientOptions, Error, TransferProgress};
    /// use tokio_util::sync::CancellationToken;
    ///
    /// # async fn example() -> Result<(), Error> {
    /// let client = MegaClient::new(ClientOptions::default())?;
    /// let cancel = CancellationToken::new();
    /// client.login_anonymous(&cancel).await?;
    /// let link = PublicLink::parse(
    ///     "https://mega.nz/file/EXAMPLE1#AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    /// )?;
    /// let mut output = Vec::new();
    /// let written = client
    ///     .download_to_writer_with_progress(
    ///         DownloadTarget::FileLink(&link),
    ///         &mut output,
    ///         |progress: TransferProgress| {
    ///             let _ = progress.transferred();
    ///         },
    ///         &cancel,
    ///     )
    ///     .await?;
    /// let _ = written;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn download_to_writer_with_progress<W: AsyncWrite + Unpin>(
        &self,
        target: DownloadTarget<'_>,
        writer: &mut W,
        progress: impl FnMut(TransferProgress),
        cancel: &CancellationToken,
    ) -> Result<u64, Error> {
        let (mut stream, mut cipher, size) = self.open_download(target, cancel).await?;
        pump_download(&mut stream, &mut cipher, size, writer, progress, cancel).await
    }

    /// Downloads the file identified by `target` to `destination`.
    ///
    /// The response is streamed and decrypted into a sibling temporary file
    /// next to `destination`. Only after end of stream, MetaMac verification
    /// and flushing is the temporary file atomically renamed over
    /// `destination`. On checksum, transport, timeout, cancellation or I/O
    /// failure the destination is left untouched and the temporary file is
    /// removed. Returns the number of plaintext bytes written.
    ///
    /// # Errors
    ///
    /// Same errors as [`MegaClient::download_to_bytes`], plus
    /// [`Error::InvalidInput`] when `destination` has no file name and
    /// [`Error::Io`] when creating, writing or renaming the temporary or
    /// destination file fails.
    ///
    /// To observe plaintext progress use
    /// [`MegaClient::download_to_file_with_progress`].
    pub async fn download_to_file(
        &self,
        target: DownloadTarget<'_>,
        destination: impl AsRef<Path>,
        cancel: &CancellationToken,
    ) -> Result<u64, Error> {
        self.download_to_file_with_progress(target, destination, |_| {}, cancel)
            .await
    }

    /// Downloads the file identified by `target` to `destination` while
    /// reporting plaintext transfer progress.
    ///
    /// Behaves like [`MegaClient::download_to_file`] with the same atomic
    /// temporary-file replacement, cleanup and errors. `total` is the size
    /// declared by the `g` response (`s`) and `transferred` counts plaintext
    /// bytes successfully written to the temporary file; encrypted bytes read
    /// from the response never contribute. A write that fails reports no
    /// snapshot for that write, even if the file accepted some bytes before
    /// returning its error.
    ///
    /// Once target and destination validation, `g` resolution, opening the
    /// response stream and creating the temporary file have succeeded, one
    /// initial `0/total` snapshot is delivered immediately before body
    /// transfer begins. Each later snapshot is delivered inline after a
    /// successful plaintext write and only when `transferred` changes, so
    /// later snapshots strictly increase and every snapshot satisfies
    /// `0 <= transferred <= total`. A zero-byte file delivers exactly one
    /// `0/0` snapshot.
    ///
    /// `transferred == total` means all plaintext bytes were written to the
    /// temporary file, not that flushing, the MetaMac check or the final
    /// rename succeeded: the final snapshot can precede those steps, and a
    /// failure afterwards removes the temporary file and returns an error
    /// without further snapshots. No snapshot is delivered after any error or
    /// cancellation, and errors before body transfer (such as invalid target
    /// or destination, missing session, `g` resolution failure, response open
    /// failure or temporary-file creation failure) invoke no observer. The
    /// observer runs inline on the calling task without spawning and without
    /// any client lock held; it sees only byte counts and must return
    /// promptly.
    ///
    /// # Errors
    ///
    /// Same as [`MegaClient::download_to_file`].
    ///
    /// ```no_run
    /// use meganz_api_rs::client::{DownloadTarget, MegaClient};
    /// use meganz_api_rs::model::PublicLink;
    /// use meganz_api_rs::{ClientOptions, Error, TransferProgress};
    /// use tokio_util::sync::CancellationToken;
    ///
    /// # async fn example() -> Result<(), Error> {
    /// let client = MegaClient::new(ClientOptions::default())?;
    /// let cancel = CancellationToken::new();
    /// client.login_anonymous(&cancel).await?;
    /// let link = PublicLink::parse(
    ///     "https://mega.nz/file/EXAMPLE1#AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    /// )?;
    /// let destination = std::path::Path::new("download.bin");
    /// let written = client
    ///     .download_to_file_with_progress(
    ///         DownloadTarget::FileLink(&link),
    ///         destination,
    ///         |progress: TransferProgress| {
    ///             let _ = progress.total();
    ///         },
    ///         &cancel,
    ///     )
    ///     .await?;
    /// let _ = written;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn download_to_file_with_progress(
        &self,
        target: DownloadTarget<'_>,
        destination: impl AsRef<Path>,
        progress: impl FnMut(TransferProgress),
        cancel: &CancellationToken,
    ) -> Result<u64, Error> {
        let destination = destination.as_ref();
        let file_name = destination
            .file_name()
            .ok_or_else(|| Error::InvalidInput("destination path has no file name".to_owned()))?
            .to_os_string();
        let directory = match destination.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        };

        let (mut stream, mut cipher, size) = self.open_download(target, cancel).await?;
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let (temp_path, mut file) = create_temp_file(&directory, &file_name).await?;

        let pumped =
            pump_download(&mut stream, &mut cipher, size, &mut file, progress, cancel).await;
        drop(file);

        match pumped {
            Ok(written) => {
                if cancel.is_cancelled() {
                    let _ = tokio::fs::remove_file(&temp_path).await;
                    return Err(Error::Cancelled);
                }
                if let Err(error) = tokio::fs::rename(&temp_path, destination).await {
                    let _ = tokio::fs::remove_file(&temp_path).await;
                    return Err(Error::Io(error));
                }
                Ok(written)
            }
            Err(error) => {
                let _ = tokio::fs::remove_file(&temp_path).await;
                Err(error)
            }
        }
    }

    async fn open_download(
        &self,
        target: DownloadTarget<'_>,
        cancel: &CancellationToken,
    ) -> Result<(DownloadStream, FileCipher, u64), Error> {
        let plan = target.plan()?;
        let query: Vec<(&str, &str)> = match plan.share_id {
            Some(share_id) => vec![("n", share_id)],
            None => Vec::new(),
        };
        let value = self
            .execute_with_session(&plan.request, &query, cancel)
            .await?;
        let response: DownloadUrlResponse = serde_json::from_value(value)
            .map_err(|_| Error::UnexpectedResponse("invalid download url response".to_owned()))?;
        if !is_valid_download_url(&response.url) || response.size < 0 {
            return Err(Error::UnexpectedResponse(
                "invalid download url response".to_owned(),
            ));
        }
        let size = u64::try_from(response.size)
            .map_err(|_| Error::UnexpectedResponse("invalid download url response".to_owned()))?;
        let cipher = FileCipher::decrypt(*plan.file_key, *plan.iv, size, *plan.meta_mac)?;
        let stream = self.transport.get_stream(&response.url, cancel).await?;
        Ok((stream, cipher, size))
    }
}

fn is_valid_download_url(url: &str) -> bool {
    match Url::parse(url) {
        Ok(parsed) => {
            matches!(parsed.scheme(), "http" | "https")
                && parsed.host_str().is_some_and(|host| !host.is_empty())
        }
        Err(_) => false,
    }
}

async fn pump_download<W, P>(
    stream: &mut DownloadStream,
    cipher: &mut FileCipher,
    size: u64,
    writer: &mut W,
    mut progress: P,
    cancel: &CancellationToken,
) -> Result<u64, Error>
where
    W: AsyncWrite + Unpin,
    P: FnMut(TransferProgress),
{
    if cancel.is_cancelled() {
        return Err(Error::Cancelled);
    }
    let mut last_reported = 0u64;
    progress(TransferProgress::new(0, size));
    let mut received = 0u64;
    let mut written = 0u64;
    loop {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let Some(chunk) = stream.next_chunk(cancel).await? else {
            break;
        };
        if chunk.is_empty() {
            continue;
        }
        let chunk_len = chunk.len() as u64;
        if chunk_len > size - received {
            return Err(Error::UnexpectedResponse(
                "download size mismatch".to_owned(),
            ));
        }
        received += chunk_len;
        for slice in chunk.chunks(DOWNLOAD_BUFFER_SIZE) {
            if cancel.is_cancelled() {
                return Err(Error::Cancelled);
            }
            let plain = cipher.update(slice)?;
            if !plain.is_empty() {
                writer.write_all(&plain).await?;
                written += plain.len() as u64;
                report_progress(&mut progress, &mut last_reported, written, size);
            }
        }
    }
    if received != size {
        return Err(Error::UnexpectedResponse(
            "download size mismatch".to_owned(),
        ));
    }
    if cancel.is_cancelled() {
        return Err(Error::Cancelled);
    }
    let tail = cipher.finish()?;
    if !tail.is_empty() {
        writer.write_all(&tail).await?;
        written += tail.len() as u64;
        report_progress(&mut progress, &mut last_reported, written, size);
    }
    writer.flush().await?;
    Ok(written)
}

fn report_progress(
    progress: &mut impl FnMut(TransferProgress),
    last_reported: &mut u64,
    written: u64,
    total: u64,
) {
    if written != *last_reported {
        *last_reported = written;
        progress(TransferProgress::new(written, total));
    }
}

async fn create_temp_file(
    directory: &Path,
    file_name: &OsStr,
) -> Result<(PathBuf, tokio::fs::File), Error> {
    for _ in 0..TEMP_FILE_ATTEMPTS {
        let mut random = [0u8; 8];
        rand::rngs::OsRng.try_fill_bytes(&mut random).map_err(|_| {
            Error::Io(std::io::Error::other(
                "failed to generate temporary file name",
            ))
        })?;
        let mut name = OsString::from(".");
        name.push(file_name);
        name.push(".part-");
        name.push(hex_suffix(&random));
        let candidate = directory.join(name);
        match tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
            .await
        {
            Ok(file) => return Ok((candidate, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(Error::Io(error)),
        }
    }
    Err(Error::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not create temporary download file",
    )))
}

fn hex_suffix(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::future::Future;
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::{Context, Poll};
    use std::time::Duration;

    use rand::RngCore;
    use serde_json::{json, Value};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::oneshot;
    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    use crate::crypto::attributes::Attributes;
    use crate::crypto::encrypt_key;
    use crate::crypto::file_cipher::build_full_key;
    use crate::error::TransportErrorKind;
    use crate::model::node::{NodeKeys, NodeParts};
    use crate::model::LogonSessionToken;
    use crate::options::ClientOptions;
    use crate::transport::HttpTransport;
    use crate::util::base64_url_encode;

    const RESTORED_SID: &str = "synthetic-download-sid";
    const MASTER_KEY: [u8; 16] = [0x33; 16];

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    async fn temp_directory() -> PathBuf {
        let unique = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut random = [0u8; 4];
        rand::rngs::OsRng
            .try_fill_bytes(&mut random)
            .expect("random temp suffix");
        let dir = std::env::temp_dir().join(format!(
            "meganz-api-rs-download-{}-{}-{}",
            std::process::id(),
            unique,
            hex_suffix(&random)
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

    async fn wait_for_temp_entry(dir: &Path, destination: &Path) {
        let expected = destination
            .file_name()
            .expect("destination file name")
            .to_string_lossy()
            .into_owned();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let mut entries = tokio::fs::read_dir(dir).await.expect("read temp dir");
            while let Some(entry) = entries.next_entry().await.expect("directory entry") {
                if entry.file_name().to_string_lossy() != expected {
                    return;
                }
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "temporary file was not observed"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn synthetic_plaintext(size: usize) -> Vec<u8> {
        (0..size)
            .map(|index| ((index % 251) as u8).wrapping_mul(37).wrapping_add(11))
            .collect()
    }

    fn encrypt_payload(plain: &[u8], key: [u8; 16], iv: [u8; 8]) -> (Vec<u8>, [u8; 8]) {
        let mut cipher =
            FileCipher::encrypt(key, iv, plain.len() as u64).expect("encrypt synthetic payload");
        let mut encrypted = Vec::with_capacity(plain.len());
        for chunk in plain.chunks(8_191) {
            encrypted.extend(cipher.update(chunk).expect("update encryption"));
        }
        encrypted.extend(cipher.finish().expect("finish encryption"));
        (encrypted, cipher.meta_mac())
    }

    fn owned_file_node(
        id: &str,
        size: i64,
        file_key: [u8; 16],
        iv: [u8; 8],
        meta_mac: [u8; 8],
    ) -> Node {
        let full_key = build_full_key(&file_key, &iv, &meta_mac);
        Node::from_parts(NodeParts {
            id: id.to_owned(),
            node_type: NodeType::File,
            parent_id: Some("PARENT01".to_owned()),
            owner: Some("OWNER001".to_owned()),
            name: None,
            fingerprint: None,
            size,
            creation_time: 1_700_000_000,
            modification_date: None,
            file_attributes: Vec::new(),
            keys: Some(NodeKeys::new(
                file_key,
                full_key.to_vec(),
                Some(iv),
                Some(meta_mac),
                None,
            )),
        })
    }

    fn node_with(node_type: NodeType, keys: Option<NodeKeys>) -> Node {
        Node::from_parts(NodeParts {
            id: "NODE0001".to_owned(),
            node_type,
            parent_id: None,
            owner: None,
            name: None,
            fingerprint: None,
            size: 0,
            creation_time: 0,
            modification_date: None,
            file_attributes: Vec::new(),
            keys,
        })
    }

    fn folder_file_response(
        share_id: &str,
        node_id: &str,
        link_key: &[u8; 16],
        file_key: &[u8; 16],
        full_key: &[u8; 32],
        size: i64,
    ) -> String {
        let attributes = Attributes::new("inside.bin")
            .encrypt(file_key)
            .expect("encrypt synthetic node attributes");
        let encrypted_key =
            encrypt_key(full_key, link_key).expect("encrypt synthetic full node key");
        let node = json!({
            "h": node_id,
            "t": 0,
            "p": share_id,
            "u": "OWNER001",
            "a": base64_url_encode(&attributes),
            "k": format!("{node_id}:{}", base64_url_encode(&encrypted_key)),
            "ts": 1_700_000_000i64,
            "s": size,
        });
        json!([{ "f": [node] }]).to_string()
    }

    fn folder_directory_response(
        share_id: &str,
        link_key: &[u8; 16],
        dir_key: &[u8; 16],
    ) -> String {
        let attributes = Attributes::new("Shared")
            .encrypt(dir_key)
            .expect("encrypt synthetic directory attributes");
        let encrypted_key =
            encrypt_key(dir_key, link_key).expect("encrypt synthetic directory key");
        let node = json!({
            "h": share_id,
            "t": 1,
            "p": "ROOT0001",
            "u": "OWNER001",
            "a": base64_url_encode(&attributes),
            "k": format!("{share_id}:{}", base64_url_encode(&encrypted_key)),
            "ts": 1_700_000_000i64,
        });
        json!([{ "f": [node] }]).to_string()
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

        fn client(&self) -> MegaClient {
            self.client_with_timeout(5_000)
        }

        fn client_with_timeout(&self, request_timeout_ms: u64) -> MegaClient {
            let http = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("test HTTP client");
            let options = ClientOptions {
                application_key: "test-app-key".to_owned(),
                api_base_url: format!("http://{}/cs", self.addr),
                max_attempts: 1,
                retry_delay_ms: 0,
                request_timeout_ms,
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

    fn restored_client(server: &MockServer) -> MegaClient {
        let client = server.client();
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

    fn http_binary_response(body: &[u8]) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        response
    }

    fn raw_responder(response: Vec<u8>) -> TestResponder {
        Box::new(move |_request, mut stream| {
            Box::pin(async move {
                stream.write_all(&response).await.expect("write response");
                stream.flush().await.expect("flush response");
                let _ = stream.shutdown().await;
            })
        })
    }

    fn json_responder(body: impl Into<String>) -> TestResponder {
        let body = body.into();
        raw_responder(http_json(&body))
    }

    fn bytes_responder(body: Vec<u8>) -> TestResponder {
        raw_responder(http_binary_response(&body))
    }

    fn status_responder(status_line: &'static str, body: &'static [u8]) -> TestResponder {
        let mut response = format!(
            "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        raw_responder(response)
    }

    fn g_responder(path: &'static str, size: i64) -> TestResponder {
        Box::new(move |_request, mut stream| {
            Box::pin(async move {
                let local = stream.local_addr().expect("local address");
                let body = json!([{ "g": format!("http://{local}{path}"), "s": size }]).to_string();
                stream
                    .write_all(&http_json(&body))
                    .await
                    .expect("write download url response");
                let _ = stream.shutdown().await;
            })
        })
    }

    fn partial_body_responder(
        total_len: usize,
        first_part: Vec<u8>,
        sent: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    ) -> TestResponder {
        Box::new(move |_request, mut stream| {
            Box::pin(async move {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {total_len}\r\nConnection: close\r\n\r\n"
                );
                stream
                    .write_all(head.as_bytes())
                    .await
                    .expect("write headers");
                stream
                    .write_all(&first_part)
                    .await
                    .expect("write partial body");
                stream.flush().await.expect("flush partial body");
                let _ = sent.send(());
                let _ = release.await;
                drop(stream);
            })
        })
    }

    fn truncated_body_responder(content_length: usize, partial: Vec<u8>) -> TestResponder {
        Box::new(move |_request, mut stream| {
            Box::pin(async move {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {content_length}\r\nConnection: close\r\n\r\n"
                );
                stream
                    .write_all(head.as_bytes())
                    .await
                    .expect("write headers");
                stream
                    .write_all(&partial)
                    .await
                    .expect("write truncated body");
                stream.flush().await.expect("flush truncated body");
                let _ = stream.shutdown().await;
            })
        })
    }

    fn paced_body_responder(parts: Vec<Vec<u8>>, delay: Duration) -> TestResponder {
        Box::new(move |_request, mut stream| {
            Box::pin(async move {
                let total: usize = parts.iter().map(Vec::len).sum();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
                );
                stream
                    .write_all(head.as_bytes())
                    .await
                    .expect("write headers");
                for part in parts {
                    tokio::time::sleep(delay).await;
                    stream.write_all(&part).await.expect("write paced body");
                    stream.flush().await.expect("flush paced body");
                }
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
                (percent_decode(key), percent_decode(value))
            })
            .collect()
    }

    fn percent_decode(input: &str) -> String {
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            match bytes[index] {
                b'%' if index + 2 < bytes.len() => {
                    let decoded = std::str::from_utf8(&bytes[index + 1..index + 3])
                        .ok()
                        .and_then(|hex| u8::from_str_radix(hex, 16).ok());
                    if let Some(byte) = decoded {
                        out.push(byte);
                        index += 3;
                    } else {
                        out.push(bytes[index]);
                        index += 1;
                    }
                }
                b'+' => {
                    out.push(b' ');
                    index += 1;
                }
                byte => {
                    out.push(byte);
                    index += 1;
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    #[test]
    fn hex_suffix_encodes_lowercase_hex() {
        assert_eq!(hex_suffix(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        assert_eq!(hex_suffix(&[]), "");
    }

    #[tokio::test]
    async fn download_to_file_owned_node_crosses_chunk_boundaries_and_replaces_destination() {
        let file_key = [0x61u8; 16];
        let iv = [0x72u8; 8];
        let plain = synthetic_plaintext(1_500_000);
        let (encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);
        let node = owned_file_node("OWNED001", plain.len() as i64, file_key, iv, meta_mac);
        let dir = temp_directory().await;
        let destination = dir.join("owned.bin");
        tokio::fs::write(&destination, b"old destination content")
            .await
            .expect("seed destination");

        let server = MockServer::start(vec![
            g_responder("/dl/owned-file?part=1", encrypted.len() as i64),
            bytes_responder(encrypted),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        let written = client
            .download_to_file(DownloadTarget::Node(&node), &destination, &cancel)
            .await
            .expect("download owned file");
        assert_eq!(written, plain.len() as u64);
        assert_eq!(
            tokio::fs::read(&destination)
                .await
                .expect("read destination"),
            plain
        );
        assert_eq!(directory_entries(&dir).await, vec!["owned.bin".to_owned()]);

        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].method, "POST");
        assert_eq!(requests[0].path, "/cs");
        assert_eq!(
            requests[0].json_body(),
            json!([{"a": "g", "g": 1, "n": "OWNED001"}])
        );
        assert_eq!(requests[0].query_param("sid"), Some(RESTORED_SID));
        assert_eq!(requests[0].query_param("n"), None);
        assert_eq!(requests[1].method, "GET");
        assert_eq!(requests[1].path, "/dl/owned-file");
        assert_eq!(requests[1].query_param("part"), Some("1"));
        assert_eq!(requests[1].query_param("sid"), None);
        assert!(requests[1].header("authorization").is_none());
        assert!(requests[1].body.is_empty());

        tokio::fs::remove_dir_all(&dir)
            .await
            .expect("remove temp dir");
    }

    #[tokio::test]
    async fn download_to_writer_public_node_uses_share_query_and_decrypts() {
        let link_key = [0x51u8; 16];
        let file_key = [0x62u8; 16];
        let iv = [0x73u8; 8];
        let plain = synthetic_plaintext(131_073);
        let (encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);
        let full_key = build_full_key(&file_key, &iv, &meta_mac);
        let share_id = "SHARE001";
        let node_id = "PUBFILE1";
        let link = PublicLink::parse(&format!(
            "https://mega.nz/folder/{share_id}#{}",
            base64_url_encode(&link_key)
        ))
        .expect("parse folder link");
        let folder_body = folder_file_response(
            share_id,
            node_id,
            &link_key,
            &file_key,
            &full_key,
            plain.len() as i64,
        );
        let server = MockServer::start(vec![
            json_responder(folder_body),
            g_responder("/dl/public-file", encrypted.len() as i64),
            bytes_responder(encrypted),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let nodes = client
            .nodes_from_link(&link, &cancel)
            .await
            .expect("resolve folder link");
        assert_eq!(nodes.len(), 1);
        let public = &nodes[0];
        assert_eq!(public.id(), node_id);
        assert_eq!(public.node_type(), NodeType::File);

        let mut output = Vec::new();
        let written = client
            .download_to_writer(DownloadTarget::PublicNode(public), &mut output, &cancel)
            .await
            .expect("download public node");
        assert_eq!(written, plain.len() as u64);
        assert_eq!(output, plain);

        let requests = server.requests().await;
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0].json_body(), json!([{"a": "f", "c": 1, "r": 1}]));
        assert_eq!(requests[0].query_param("n"), Some(share_id));
        assert_eq!(requests[1].method, "POST");
        assert_eq!(requests[1].path, "/cs");
        assert_eq!(
            requests[1].json_body(),
            json!([{"a": "g", "g": 1, "n": node_id}])
        );
        assert_eq!(requests[1].query_param("sid"), Some(RESTORED_SID));
        assert_eq!(requests[1].query_param("n"), Some(share_id));
        assert_eq!(requests[2].method, "GET");
        assert_eq!(requests[2].path, "/dl/public-file");
        assert_eq!(requests[2].query_param("sid"), None);
    }

    #[tokio::test]
    async fn download_to_bytes_file_link_uses_public_id_and_verifies_checksum() {
        let file_key = [0x63u8; 16];
        let iv = [0x74u8; 8];
        let plain = synthetic_plaintext(131_072);
        let (encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);
        let full_key = build_full_key(&file_key, &iv, &meta_mac);
        let link = PublicLink::parse(&format!(
            "https://mega.nz/file/LINKID01#{}",
            base64_url_encode(&full_key)
        ))
        .expect("parse file link");
        let server = MockServer::start(vec![
            g_responder("/dl/link-file", encrypted.len() as i64),
            bytes_responder(encrypted),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        let data = client
            .download_to_bytes(DownloadTarget::FileLink(&link), &cancel)
            .await
            .expect("download file link");
        assert_eq!(data, plain);

        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].json_body(),
            json!([{"a": "g", "g": 1, "p": "LINKID01"}])
        );
        assert_eq!(requests[0].query_param("sid"), Some(RESTORED_SID));
        assert_eq!(requests[0].query_param("n"), None);
        assert_eq!(requests[1].method, "GET");
        assert_eq!(requests[1].path, "/dl/link-file");
    }

    #[tokio::test]
    async fn download_to_bytes_empty_file_checks_zero_meta_mac() {
        let file_key = [0x64u8; 16];
        let iv = [0x75u8; 8];
        let node = owned_file_node("EMPTY001", 0, file_key, iv, [0u8; 8]);
        let server = MockServer::start(vec![
            g_responder("/dl/empty", 0),
            bytes_responder(Vec::new()),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        let data = client
            .download_to_bytes(DownloadTarget::Node(&node), &cancel)
            .await
            .expect("download empty file");
        assert!(data.is_empty());
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].method, "GET");
        assert_eq!(requests[1].path, "/dl/empty");
    }

    #[tokio::test]
    async fn download_checksum_mismatch_removes_temp_and_preserves_destination() {
        let file_key = [0x65u8; 16];
        let iv = [0x76u8; 8];
        let plain = synthetic_plaintext(200_000);
        let (mut encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);
        encrypted[1_000] ^= 0x01;
        let node = owned_file_node("CORRUPT1", plain.len() as i64, file_key, iv, meta_mac);
        let dir = temp_directory().await;
        let destination = dir.join("corrupt.bin");
        tokio::fs::write(&destination, b"keep existing destination")
            .await
            .expect("seed destination");
        let server = MockServer::start(vec![
            g_responder("/dl/corrupt", encrypted.len() as i64),
            bytes_responder(encrypted),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        let error = client
            .download_to_file(DownloadTarget::Node(&node), &destination, &cancel)
            .await
            .expect_err("checksum mismatch");
        assert!(
            matches!(error, Error::ChecksumMismatch),
            "unexpected error: {error:?}"
        );
        assert_eq!(
            tokio::fs::read(&destination)
                .await
                .expect("read destination"),
            b"keep existing destination"
        );
        assert_eq!(
            directory_entries(&dir).await,
            vec!["corrupt.bin".to_owned()]
        );
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        tokio::fs::remove_dir_all(&dir)
            .await
            .expect("remove temp dir");

        let (encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);
        let mut wrong_meta = meta_mac;
        wrong_meta[0] ^= 0xff;
        let wrong_node = owned_file_node("CORRUPT2", plain.len() as i64, file_key, iv, wrong_meta);
        let server = MockServer::start(vec![
            g_responder("/dl/corrupt-bytes", encrypted.len() as i64),
            bytes_responder(encrypted),
        ])
        .await;
        let client = restored_client(&server);
        let error = client
            .download_to_bytes(DownloadTarget::Node(&wrong_node), &cancel)
            .await
            .expect_err("checksum mismatch");
        assert!(
            matches!(error, Error::ChecksumMismatch),
            "unexpected error: {error:?}"
        );
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
    }

    #[tokio::test]
    async fn download_cancellation_mid_stream_removes_temp_and_preserves_destination() {
        let file_key = [0x66u8; 16];
        let iv = [0x77u8; 8];
        let plain = synthetic_plaintext(200_000);
        let (encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);
        let node = owned_file_node("CANCEL01", plain.len() as i64, file_key, iv, meta_mac);
        let dir = temp_directory().await;
        let destination = dir.join("cancel.bin");
        tokio::fs::write(&destination, b"keep destination on cancel")
            .await
            .expect("seed destination");

        let (sent_tx, sent_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let total_len = encrypted.len();
        let first_part = encrypted[..50_000].to_vec();
        let server = MockServer::start(vec![
            g_responder("/dl/cancel", total_len as i64),
            partial_body_responder(total_len, first_part, sent_tx, release_rx),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let task_node = node.clone();
        let task_destination = destination.clone();
        let task = tokio::spawn(async move {
            client
                .download_to_file(
                    DownloadTarget::Node(&task_node),
                    &task_destination,
                    &task_cancel,
                )
                .await
        });

        timeout(Duration::from_secs(5), sent_rx)
            .await
            .expect("partial body sent in time")
            .expect("partial body signal");
        wait_for_temp_entry(&dir, &destination).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancel.cancel();
        let result = timeout(Duration::from_secs(5), task)
            .await
            .expect("download task bounded")
            .expect("download task join");
        let error = result.expect_err("cancelled download");
        assert!(
            matches!(error, Error::Cancelled),
            "unexpected error: {error:?}"
        );

        let _ = release_tx.send(());
        let requests = timeout(Duration::from_secs(5), server.requests())
            .await
            .expect("server bounded");
        assert_eq!(requests.len(), 2);
        assert_eq!(
            tokio::fs::read(&destination)
                .await
                .expect("read destination"),
            b"keep destination on cancel"
        );
        assert_eq!(directory_entries(&dir).await, vec!["cancel.bin".to_owned()]);
        tokio::fs::remove_dir_all(&dir)
            .await
            .expect("remove temp dir");
    }

    #[tokio::test]
    async fn download_timeout_mid_stream_removes_temp_and_preserves_destination() {
        let file_key = [0x67u8; 16];
        let iv = [0x78u8; 8];
        let plain = synthetic_plaintext(120_000);
        let (encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);
        let node = owned_file_node("TIMEOUT1", plain.len() as i64, file_key, iv, meta_mac);
        let dir = temp_directory().await;
        let destination = dir.join("timeout.bin");
        tokio::fs::write(&destination, b"keep destination on timeout")
            .await
            .expect("seed destination");

        let (sent_tx, _sent_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let total_len = encrypted.len();
        let first_part = encrypted[..30_000].to_vec();
        let server = MockServer::start(vec![
            g_responder("/dl/timeout", total_len as i64),
            partial_body_responder(total_len, first_part, sent_tx, release_rx),
        ])
        .await;
        let client = server.client_with_timeout(300);
        client
            .login_with_token(&LogonSessionToken::new(RESTORED_SID, MASTER_KEY))
            .expect("restore synthetic session");
        let cancel = CancellationToken::new();

        let error = timeout(
            Duration::from_secs(5),
            client.download_to_file(DownloadTarget::Node(&node), &destination, &cancel),
        )
        .await
        .expect("download bounded by timeout")
        .expect_err("stalled stream times out");
        match error {
            Error::Transport {
                kind: TransportErrorKind::Timeout,
                detail,
            } => assert_eq!(detail, "response read timed out"),
            other => panic!("unexpected error: {other:?}"),
        }

        let _ = release_tx.send(());
        let requests = timeout(Duration::from_secs(5), server.requests())
            .await
            .expect("server bounded");
        assert_eq!(requests.len(), 2);
        assert_eq!(
            tokio::fs::read(&destination)
                .await
                .expect("read destination"),
            b"keep destination on timeout"
        );
        assert_eq!(
            directory_entries(&dir).await,
            vec!["timeout.bin".to_owned()]
        );
        tokio::fs::remove_dir_all(&dir)
            .await
            .expect("remove temp dir");
    }

    #[tokio::test]
    async fn download_transport_failures_remove_temp_and_preserve_destination() {
        let file_key = [0x68u8; 16];
        let iv = [0x79u8; 8];
        let plain = synthetic_plaintext(150_000);
        let (encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);
        let node = owned_file_node("FAILURE1", plain.len() as i64, file_key, iv, meta_mac);
        let dir = temp_directory().await;
        let destination = dir.join("failure.bin");
        tokio::fs::write(&destination, b"keep destination on failure")
            .await
            .expect("seed destination");
        let cancel = CancellationToken::new();

        let server = MockServer::start(vec![
            g_responder("/dl/missing?part=URL_MARKER_DL", encrypted.len() as i64),
            status_responder("404 Not Found", b"BODY_MARKER_DL"),
        ])
        .await;
        let client = restored_client(&server);
        let error = client
            .download_to_file(DownloadTarget::Node(&node), &destination, &cancel)
            .await
            .expect_err("404 response");
        match &error {
            Error::Transport {
                kind: TransportErrorKind::HttpStatus(404),
                detail,
            } => assert_eq!(*detail, "unexpected HTTP status"),
            other => panic!("unexpected error: {other:?}"),
        }
        for text in [error.to_string(), format!("{error:?}")] {
            for marker in [
                "127.0.0.1",
                "URL_MARKER_DL",
                "BODY_MARKER_DL",
                "/dl/missing",
            ] {
                assert!(!text.contains(marker), "error leaked {marker}: {text}");
            }
        }
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].path, "/dl/missing");
        assert_eq!(requests[1].query_param("part"), Some("URL_MARKER_DL"));
        assert_eq!(
            tokio::fs::read(&destination)
                .await
                .expect("read destination"),
            b"keep destination on failure"
        );
        assert_eq!(
            directory_entries(&dir).await,
            vec!["failure.bin".to_owned()]
        );

        let total_len = encrypted.len();
        let partial = encrypted[..25_000].to_vec();
        let server = MockServer::start(vec![
            g_responder("/dl/truncated", total_len as i64),
            truncated_body_responder(total_len, partial),
        ])
        .await;
        let client = restored_client(&server);
        let error = client
            .download_to_file(DownloadTarget::Node(&node), &destination, &cancel)
            .await
            .expect_err("truncated body");
        assert!(
            matches!(
                error,
                Error::Transport {
                    kind: TransportErrorKind::Request,
                    detail
                } if detail == "request failed"
            ),
            "unexpected error: {error:?}"
        );
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(
            tokio::fs::read(&destination)
                .await
                .expect("read destination"),
            b"keep destination on failure"
        );
        assert_eq!(
            directory_entries(&dir).await,
            vec!["failure.bin".to_owned()]
        );
        tokio::fs::remove_dir_all(&dir)
            .await
            .expect("remove temp dir");
    }

    #[tokio::test]
    async fn download_failure_with_absent_destination_leaves_no_files() {
        let file_key = [0x6eu8; 16];
        let iv = [0x81u8; 8];
        let plain = synthetic_plaintext(90_000);
        let (encrypted, mut meta_mac) = encrypt_payload(&plain, file_key, iv);
        meta_mac[0] ^= 0xff;
        let node = owned_file_node("ABSENT01", plain.len() as i64, file_key, iv, meta_mac);
        let dir = temp_directory().await;
        let destination = dir.join("absent.bin");
        let server = MockServer::start(vec![
            g_responder("/dl/absent", encrypted.len() as i64),
            bytes_responder(encrypted),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();

        let error = client
            .download_to_file(DownloadTarget::Node(&node), &destination, &cancel)
            .await
            .expect_err("checksum mismatch");
        assert!(
            matches!(error, Error::ChecksumMismatch),
            "unexpected error: {error:?}"
        );
        assert!(!destination.exists());
        assert!(directory_entries(&dir).await.is_empty());
        assert_eq!(server.requests().await.len(), 2);
        tokio::fs::remove_dir_all(&dir)
            .await
            .expect("remove temp dir");
    }

    #[tokio::test]
    async fn download_succeeds_when_transfer_outlives_request_timeout() {
        let file_key = [0x6fu8; 16];
        let iv = [0x82u8; 8];
        let plain = synthetic_plaintext(200_000);
        let (encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);
        let node = owned_file_node("PACED001", plain.len() as i64, file_key, iv, meta_mac);
        let total = encrypted.len();
        let parts: Vec<Vec<u8>> = encrypted.chunks(50_000).map(<[u8]>::to_vec).collect();
        assert_eq!(parts.len(), 4);
        let server = MockServer::start(vec![
            g_responder("/dl/paced", total as i64),
            paced_body_responder(parts, Duration::from_millis(150)),
        ])
        .await;
        let client = server.client_with_timeout(400);
        client
            .login_with_token(&LogonSessionToken::new(RESTORED_SID, MASTER_KEY))
            .expect("restore synthetic session");
        let cancel = CancellationToken::new();

        let data = timeout(
            Duration::from_secs(5),
            client.download_to_bytes(DownloadTarget::Node(&node), &cancel),
        )
        .await
        .expect("paced download bounded")
        .expect("paced download succeeds");
        assert_eq!(data, plain);
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].path, "/dl/paced");
    }

    #[tokio::test]
    async fn download_size_mismatch_returns_unexpected_response() {
        let file_key = [0x69u8; 16];
        let iv = [0x7au8; 8];
        let plain = synthetic_plaintext(100);
        let (encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);
        let cancel = CancellationToken::new();

        let short_node = owned_file_node("SHORT001", 101, file_key, iv, meta_mac);
        let server = MockServer::start(vec![
            g_responder("/dl/short", 101),
            bytes_responder(encrypted.clone()),
        ])
        .await;
        let client = restored_client(&server);
        let error = client
            .download_to_bytes(DownloadTarget::Node(&short_node), &cancel)
            .await
            .expect_err("short body");
        assert!(
            matches!(error, Error::UnexpectedResponse(_)),
            "unexpected error: {error:?}"
        );
        assert!(error.to_string().contains("download size mismatch"));
        assert_eq!(server.requests().await.len(), 2);

        let long_node = owned_file_node("LONG0001", 99, file_key, iv, meta_mac);
        let server = MockServer::start(vec![
            g_responder("/dl/long", 99),
            bytes_responder(encrypted),
        ])
        .await;
        let client = restored_client(&server);
        let error = client
            .download_to_bytes(DownloadTarget::Node(&long_node), &cancel)
            .await
            .expect_err("long body");
        assert!(
            matches!(error, Error::UnexpectedResponse(_)),
            "unexpected error: {error:?}"
        );
        assert!(error.to_string().contains("download size mismatch"));
        assert_eq!(server.requests().await.len(), 2);
    }

    #[tokio::test]
    async fn download_validates_targets_session_and_destination_before_network() {
        let file_key = [0x6au8; 16];
        let iv = [0x7bu8; 8];
        let meta_mac = [0x7cu8; 8];
        let valid_node = owned_file_node("VALID001", 10, file_key, iv, meta_mac);
        let full_key = build_full_key(&file_key, &iv, &meta_mac);
        let file_link = PublicLink::parse(&format!(
            "https://mega.nz/file/LINKID01#{}",
            base64_url_encode(&full_key)
        ))
        .expect("parse file link");
        let short_key_link = PublicLink::parse(&format!(
            "https://mega.nz/file/LINKID02#{}",
            base64_url_encode(&[0x41u8; 16])
        ))
        .expect("parse short file link");
        let folder_link = PublicLink::parse(&format!(
            "https://mega.nz/folder/SHARE001#{}",
            base64_url_encode(&[0x42u8; 16])
        ))
        .expect("parse folder link");
        let cancel = CancellationToken::new();

        let server = MockServer::start(Vec::new()).await;
        let client = server.client();
        let mut sink = Vec::new();
        for target in [
            DownloadTarget::Node(&valid_node),
            DownloadTarget::FileLink(&file_link),
        ] {
            let bytes_result = client.download_to_bytes(target, &cancel).await;
            assert!(
                matches!(bytes_result, Err(Error::NotLoggedIn)),
                "unexpected result: {bytes_result:?}"
            );
            let writer_result = client.download_to_writer(target, &mut sink, &cancel).await;
            assert!(
                matches!(writer_result, Err(Error::NotLoggedIn)),
                "unexpected result: {writer_result:?}"
            );
            let file_result = client
                .download_to_file(target, "unused-download.bin", &cancel)
                .await;
            assert!(
                matches!(file_result, Err(Error::NotLoggedIn)),
                "unexpected result: {file_result:?}"
            );
        }
        assert!(server.requests().await.is_empty());

        let server = MockServer::start(Vec::new()).await;
        let client = restored_client(&server);
        let invalid_nodes = vec![
            node_with(
                NodeType::Directory,
                Some(NodeKeys::new(
                    [0x43u8; 16],
                    vec![0x43u8; 16],
                    None,
                    None,
                    None,
                )),
            ),
            node_with(NodeType::Root, None),
            node_with(NodeType::Inbox, None),
            node_with(NodeType::Trash, None),
            node_with(NodeType::File, None),
            node_with(
                NodeType::File,
                Some(NodeKeys::new(file_key, full_key.to_vec(), None, None, None)),
            ),
        ];
        for node in &invalid_nodes {
            let error = client
                .download_to_bytes(DownloadTarget::Node(node), &cancel)
                .await
                .expect_err("invalid node");
            assert!(
                matches!(error, Error::InvalidInput(_)),
                "unexpected error: {error:?}"
            );
        }
        let error = client
            .download_to_file(
                DownloadTarget::Node(&invalid_nodes[0]),
                "unused-invalid.bin",
                &cancel,
            )
            .await
            .expect_err("invalid node file");
        assert!(
            matches!(error, Error::InvalidInput(_)),
            "unexpected error: {error:?}"
        );
        assert!(!Path::new("unused-invalid.bin").exists());
        let error = client
            .download_to_bytes(DownloadTarget::FileLink(&folder_link), &cancel)
            .await
            .expect_err("folder link");
        assert!(
            matches!(error, Error::InvalidInput(_)),
            "unexpected error: {error:?}"
        );
        let error = client
            .download_to_bytes(DownloadTarget::FileLink(&short_key_link), &cancel)
            .await
            .expect_err("short key link");
        assert!(
            matches!(error, Error::InvalidInput(_)),
            "unexpected error: {error:?}"
        );
        let error = client
            .download_to_file(DownloadTarget::Node(&valid_node), Path::new(""), &cancel)
            .await
            .expect_err("empty destination");
        assert!(
            matches!(error, Error::InvalidInput(_)),
            "unexpected error: {error:?}"
        );
        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn download_public_node_rejects_directories_before_url_request() {
        let link_key = [0x52u8; 16];
        let dir_key = [0x43u8; 16];
        let share_id = "SHAREDIR";
        let link = PublicLink::parse(&format!(
            "https://mega.nz/folder/{share_id}#{}",
            base64_url_encode(&link_key)
        ))
        .expect("parse folder link");
        let body = folder_directory_response(share_id, &link_key, &dir_key);
        let server = MockServer::start(vec![json_responder(body)]).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let nodes = client
            .nodes_from_link(&link, &cancel)
            .await
            .expect("resolve folder link");
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].node_type(), NodeType::Root);

        let error = client
            .download_to_bytes(DownloadTarget::PublicNode(&nodes[0]), &cancel)
            .await
            .expect_err("directory public node");
        assert!(
            matches!(error, Error::InvalidInput(_)),
            "unexpected error: {error:?}"
        );
        let requests = server.requests().await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].json_body(), json!([{"a": "f", "c": 1, "r": 1}]));
    }

    #[tokio::test]
    async fn download_pre_cancelled_returns_cancelled_without_requests() {
        let file_key = [0x6bu8; 16];
        let iv = [0x7du8; 8];
        let node = owned_file_node("CANCEL00", 10, file_key, iv, [0x7eu8; 8]);
        let server = MockServer::start(Vec::new()).await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        cancel.cancel();
        let error = client
            .download_to_bytes(DownloadTarget::Node(&node), &cancel)
            .await
            .expect_err("pre-cancelled");
        assert!(matches!(error, Error::Cancelled));
        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn download_rejects_malformed_url_responses_before_get() {
        let file_key = [0x6cu8; 16];
        let iv = [0x7fu8; 8];
        let node = owned_file_node("MALFORM1", 10, file_key, iv, [0x80u8; 8]);
        let cancel = CancellationToken::new();
        let payloads = [
            json!([{"g": "not a url", "s": 1}]).to_string(),
            json!([{"g": "ftp://download.example.invalid/file", "s": 1}]).to_string(),
            json!([{"g": "http://download.example.invalid/file", "s": -1}]).to_string(),
            json!([{"g": "", "s": 1}]).to_string(),
            json!([{"s": 1}]).to_string(),
            json!([{"g": "http://download.example.invalid/file", "s": "1"}]).to_string(),
        ];
        for payload in payloads {
            let server = MockServer::start(vec![json_responder(payload.clone())]).await;
            let client = restored_client(&server);
            let error = client
                .download_to_bytes(DownloadTarget::Node(&node), &cancel)
                .await
                .expect_err("malformed url response");
            assert!(
                matches!(error, Error::UnexpectedResponse(_)),
                "payload {payload}: unexpected error {error:?}"
            );
            let requests = server.requests().await;
            assert_eq!(requests.len(), 1, "payload {payload}");
            assert_eq!(requests[0].method, "POST");
        }

        let server = MockServer::start(vec![json_responder("[-9]")]).await;
        let client = restored_client(&server);
        let error = client
            .download_to_bytes(DownloadTarget::Node(&node), &cancel)
            .await
            .expect_err("api error");
        assert_eq!(error.api_code(), Some(-9));
        assert_eq!(server.requests().await.len(), 1);
    }

    struct FailingWriter {
        written: Vec<u8>,
        calls: usize,
        fail_on_call: usize,
    }

    impl FailingWriter {
        fn new(fail_on_call: usize) -> Self {
            Self {
                written: Vec::new(),
                calls: 0,
                fail_on_call,
            }
        }
    }

    impl tokio::io::AsyncWrite for FailingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let this = self.get_mut();
            this.calls += 1;
            if this.calls == this.fail_on_call {
                return Poll::Ready(Err(std::io::Error::other("synthetic writer failure")));
            }
            this.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn progress_pairs(snapshots: &[TransferProgress]) -> Vec<(u64, u64)> {
        snapshots
            .iter()
            .map(|progress| (progress.transferred(), progress.total()))
            .collect()
    }

    fn handshake_channels(
        part_count: usize,
    ) -> (Vec<oneshot::Sender<()>>, Vec<oneshot::Receiver<()>>) {
        let mut senders = Vec::new();
        let mut receivers = Vec::new();
        for _ in 1..part_count {
            let (sender, receiver) = oneshot::channel();
            senders.push(sender);
            receivers.push(receiver);
        }
        (senders, receivers)
    }

    fn handshake_body_responder(
        total_len: usize,
        parts: Vec<Vec<u8>>,
        releases: Vec<oneshot::Receiver<()>>,
    ) -> TestResponder {
        Box::new(move |_request, mut stream| {
            Box::pin(async move {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {total_len}\r\nConnection: close\r\n\r\n"
                );
                stream
                    .write_all(head.as_bytes())
                    .await
                    .expect("write progress headers");
                let mut releases = releases.into_iter();
                for (index, part) in parts.into_iter().enumerate() {
                    if index > 0 {
                        if let Some(release) = releases.next() {
                            let _ = release.await;
                        }
                    }
                    stream
                        .write_all(&part)
                        .await
                        .expect("write progress body part");
                    stream.flush().await.expect("flush progress body part");
                }
                let _ = stream.shutdown().await;
            })
        })
    }

    #[tokio::test]
    async fn download_to_writer_with_progress_reports_exact_sequence() {
        let file_key = [0x21u8; 16];
        let iv = [0x31u8; 8];
        let plain = synthetic_plaintext(160);
        let (encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);
        assert_eq!(encrypted.len(), 160);
        let node = owned_file_node("PROG0001", 160, file_key, iv, meta_mac);
        let parts: Vec<Vec<u8>> = encrypted.chunks(16).map(<[u8]>::to_vec).collect();
        assert_eq!(parts.len(), 10);
        let (release_senders, release_receivers) = handshake_channels(parts.len());
        let server = MockServer::start(vec![
            g_responder("/dl/progress-writer", 160),
            handshake_body_responder(160, parts, release_receivers),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let mut output = Vec::new();
        let mut snapshots = Vec::new();
        let mut release_senders = release_senders.into_iter();
        let written = client
            .download_to_writer_with_progress(
                DownloadTarget::Node(&node),
                &mut output,
                |progress| {
                    snapshots.push(progress);
                    if progress.transferred() > 0 {
                        if let Some(sender) = release_senders.next() {
                            let _ = sender.send(());
                        }
                    }
                },
                &cancel,
            )
            .await
            .expect("download writer with progress");
        assert_eq!(written, 160);
        assert_eq!(output, plain);
        assert_eq!(
            progress_pairs(&snapshots),
            vec![
                (0, 160),
                (16, 160),
                (32, 160),
                (48, 160),
                (64, 160),
                (80, 160),
                (96, 160),
                (112, 160),
                (128, 160),
                (144, 160),
                (160, 160),
            ]
        );
        assert!(snapshots
            .last()
            .is_some_and(|progress| progress.is_complete()));
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].path, "/dl/progress-writer");
    }

    #[tokio::test]
    async fn download_to_bytes_with_progress_total_comes_from_g_for_large_file() {
        let file_key = [0x22u8; 16];
        let iv = [0x32u8; 8];
        let plain = synthetic_plaintext(200_000);
        let (encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);
        let node = owned_file_node("LARGE001", 12_345, file_key, iv, meta_mac);
        let server = MockServer::start(vec![
            g_responder("/dl/progress-large", 200_000),
            bytes_responder(encrypted),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let mut snapshots = Vec::new();
        let data = client
            .download_to_bytes_with_progress(
                DownloadTarget::Node(&node),
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect("download large file with progress");
        assert_eq!(data, plain);
        assert!(snapshots.len() >= 5);
        assert_eq!(progress_pairs(&snapshots[..1]), vec![(0, 200_000)]);
        assert_eq!(
            progress_pairs(&snapshots[snapshots.len() - 1..]),
            vec![(200_000, 200_000)]
        );
        assert!(snapshots
            .last()
            .is_some_and(|progress| progress.is_complete()));
        for snapshot in &snapshots {
            assert_eq!(snapshot.total(), 200_000);
            assert!(snapshot.transferred() <= snapshot.total());
        }
        for window in snapshots.windows(2) {
            assert!(
                window[0].transferred() < window[1].transferred(),
                "progress must strictly increase without duplicates: {:?}",
                progress_pairs(&snapshots)
            );
        }
        let requests = server.requests().await;
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].path, "/dl/progress-large");
    }

    #[tokio::test]
    async fn download_to_file_with_progress_reports_exact_sequence_and_replaces_destination() {
        let file_key = [0x23u8; 16];
        let iv = [0x33u8; 8];
        let plain = synthetic_plaintext(64);
        let (encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);
        assert_eq!(encrypted.len(), 64);
        let node = owned_file_node("PROGFILE", 64, file_key, iv, meta_mac);
        let parts: Vec<Vec<u8>> = encrypted.chunks(16).map(<[u8]>::to_vec).collect();
        let (release_senders, release_receivers) = handshake_channels(parts.len());
        let dir = temp_directory().await;
        let destination = dir.join("progress.bin");
        tokio::fs::write(&destination, b"old progress destination")
            .await
            .expect("seed destination");
        let server = MockServer::start(vec![
            g_responder("/dl/progress-file", 64),
            handshake_body_responder(64, parts, release_receivers),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let mut snapshots = Vec::new();
        let mut release_senders = release_senders.into_iter();
        let written = client
            .download_to_file_with_progress(
                DownloadTarget::Node(&node),
                &destination,
                |progress| {
                    snapshots.push(progress);
                    if progress.transferred() > 0 {
                        if let Some(sender) = release_senders.next() {
                            let _ = sender.send(());
                        }
                    }
                },
                &cancel,
            )
            .await
            .expect("download file with progress");
        assert_eq!(written, 64);
        assert_eq!(
            tokio::fs::read(&destination)
                .await
                .expect("read destination"),
            plain
        );
        assert_eq!(
            directory_entries(&dir).await,
            vec!["progress.bin".to_owned()]
        );
        assert_eq!(
            progress_pairs(&snapshots),
            vec![(0, 64), (16, 64), (32, 64), (48, 64), (64, 64)]
        );
        assert_eq!(server.requests().await.len(), 2);
        tokio::fs::remove_dir_all(&dir)
            .await
            .expect("remove temp dir");
    }

    #[tokio::test]
    async fn download_with_progress_zero_byte_file_emits_single_zero_snapshot() {
        let file_key = [0x24u8; 16];
        let iv = [0x34u8; 8];
        let node = owned_file_node("ZEROPROG", 0, file_key, iv, [0u8; 8]);
        let server = MockServer::start(vec![
            g_responder("/dl/progress-zero", 0),
            bytes_responder(Vec::new()),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let mut snapshots = Vec::new();
        let data = client
            .download_to_bytes_with_progress(
                DownloadTarget::Node(&node),
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect("download empty file with progress");
        assert!(data.is_empty());
        assert_eq!(progress_pairs(&snapshots), vec![(0, 0)]);
        assert!(snapshots[0].is_complete());
        assert_eq!(server.requests().await.len(), 2);
    }

    #[tokio::test]
    async fn download_progress_checksum_mismatch_emits_written_total_then_errors() {
        let file_key = [0x25u8; 16];
        let iv = [0x35u8; 8];
        let plain = synthetic_plaintext(160);
        let (mut encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);
        encrypted[21] ^= 0x01;
        let node = owned_file_node("BADMAC01", 160, file_key, iv, meta_mac);
        let parts: Vec<Vec<u8>> = encrypted.chunks(16).map(<[u8]>::to_vec).collect();
        let (release_senders, release_receivers) = handshake_channels(parts.len());
        let server = MockServer::start(vec![
            g_responder("/dl/progress-badmac", 160),
            handshake_body_responder(160, parts, release_receivers),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let mut snapshots = Vec::new();
        let mut release_senders = release_senders.into_iter();
        let error = client
            .download_to_bytes_with_progress(
                DownloadTarget::Node(&node),
                |progress| {
                    snapshots.push(progress);
                    if progress.transferred() > 0 {
                        if let Some(sender) = release_senders.next() {
                            let _ = sender.send(());
                        }
                    }
                },
                &cancel,
            )
            .await
            .expect_err("checksum mismatch");
        assert!(
            matches!(error, Error::ChecksumMismatch),
            "unexpected error: {error:?}"
        );
        assert_eq!(
            progress_pairs(&snapshots),
            vec![
                (0, 160),
                (16, 160),
                (32, 160),
                (48, 160),
                (64, 160),
                (80, 160),
                (96, 160),
                (112, 160),
                (128, 160),
                (144, 160),
                (160, 160),
            ]
        );
        assert_eq!(server.requests().await.len(), 2);
    }

    #[tokio::test]
    async fn download_progress_checksum_mismatch_does_not_report_unwritten_tail() {
        let file_key = [0x26u8; 16];
        let iv = [0x36u8; 8];
        let plain = synthetic_plaintext(10);
        let (encrypted, mut meta_mac) = encrypt_payload(&plain, file_key, iv);
        meta_mac[0] ^= 0xff;
        let node = owned_file_node("BADTAIL1", 10, file_key, iv, meta_mac);
        let server = MockServer::start(vec![
            g_responder("/dl/progress-badmac-tail", 10),
            bytes_responder(encrypted),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let mut output = Vec::new();
        let mut snapshots = Vec::new();
        let error = client
            .download_to_writer_with_progress(
                DownloadTarget::Node(&node),
                &mut output,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await
            .expect_err("checksum mismatch before tail");
        assert!(
            matches!(error, Error::ChecksumMismatch),
            "unexpected error: {error:?}"
        );
        assert!(output.is_empty());
        assert_eq!(progress_pairs(&snapshots), vec![(0, 10)]);
        assert_eq!(server.requests().await.len(), 2);
    }

    #[tokio::test]
    async fn download_progress_size_mismatch_errors_without_further_snapshots() {
        let file_key = [0x27u8; 16];
        let iv = [0x37u8; 8];
        let plain = synthetic_plaintext(160);
        let (encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);

        let node = owned_file_node("SHORT001", 160, file_key, iv, meta_mac);
        let short_parts = vec![encrypted[..16].to_vec(), encrypted[16..32].to_vec()];
        let (release_senders, release_receivers) = handshake_channels(short_parts.len());
        let server = MockServer::start(vec![
            g_responder("/dl/progress-short", 160),
            handshake_body_responder(32, short_parts, release_receivers),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let mut snapshots = Vec::new();
        let mut release_senders = release_senders.into_iter();
        let error = client
            .download_to_bytes_with_progress(
                DownloadTarget::Node(&node),
                |progress| {
                    snapshots.push(progress);
                    if progress.transferred() > 0 {
                        if let Some(sender) = release_senders.next() {
                            let _ = sender.send(());
                        }
                    }
                },
                &cancel,
            )
            .await
            .expect_err("short body");
        assert!(
            matches!(&error, Error::UnexpectedResponse(detail) if detail == "download size mismatch"),
            "unexpected error: {error:?}"
        );
        assert_eq!(
            progress_pairs(&snapshots),
            vec![(0, 160), (16, 160), (32, 160)]
        );
        assert_eq!(server.requests().await.len(), 2);

        let long_node = owned_file_node("LONGPROG", 32, file_key, iv, meta_mac);
        let long_parts = vec![
            encrypted[..16].to_vec(),
            encrypted[16..32].to_vec(),
            encrypted[32..48].to_vec(),
        ];
        let (release_senders, release_receivers) = handshake_channels(long_parts.len());
        let server = MockServer::start(vec![
            g_responder("/dl/progress-long", 32),
            handshake_body_responder(48, long_parts, release_receivers),
        ])
        .await;
        let client = restored_client(&server);
        let mut output = Vec::new();
        let mut snapshots = Vec::new();
        let mut release_senders = release_senders.into_iter();
        let error = client
            .download_to_writer_with_progress(
                DownloadTarget::Node(&long_node),
                &mut output,
                |progress| {
                    snapshots.push(progress);
                    if progress.transferred() > 0 {
                        if let Some(sender) = release_senders.next() {
                            let _ = sender.send(());
                        }
                    }
                },
                &cancel,
            )
            .await
            .expect_err("long body");
        assert!(
            matches!(&error, Error::UnexpectedResponse(detail) if detail == "download size mismatch"),
            "unexpected error: {error:?}"
        );
        assert_eq!(
            progress_pairs(&snapshots),
            vec![(0, 32), (16, 32), (32, 32)]
        );
        assert!(snapshots
            .last()
            .is_some_and(|progress| progress.is_complete()));
        assert_eq!(server.requests().await.len(), 2);
    }

    #[tokio::test]
    async fn download_progress_writer_error_reports_only_successful_writes() {
        let file_key = [0x28u8; 16];
        let iv = [0x38u8; 8];
        let plain = synthetic_plaintext(64);
        let (encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);
        let node = owned_file_node("WRITERR1", 64, file_key, iv, meta_mac);
        let parts = vec![encrypted[..16].to_vec(), encrypted[16..32].to_vec()];
        let (release_senders, release_receivers) = handshake_channels(parts.len());
        let server = MockServer::start(vec![
            g_responder("/dl/progress-write-error", 64),
            handshake_body_responder(64, parts, release_receivers),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let mut writer = FailingWriter::new(2);
        let mut snapshots = Vec::new();
        let mut release_senders = release_senders.into_iter();
        let error = client
            .download_to_writer_with_progress(
                DownloadTarget::Node(&node),
                &mut writer,
                |progress| {
                    snapshots.push(progress);
                    if progress.transferred() > 0 {
                        if let Some(sender) = release_senders.next() {
                            let _ = sender.send(());
                        }
                    }
                },
                &cancel,
            )
            .await
            .expect_err("writer failure");
        assert!(matches!(error, Error::Io(_)), "unexpected error: {error:?}");
        assert_eq!(writer.calls, 2);
        assert_eq!(writer.written, plain[..16]);
        assert_eq!(progress_pairs(&snapshots), vec![(0, 64), (16, 64)]);
        assert_eq!(server.requests().await.len(), 2);
    }

    #[tokio::test]
    async fn download_to_file_with_progress_failure_cleans_temp_and_stops_callbacks() {
        let file_key = [0x29u8; 16];
        let iv = [0x39u8; 8];
        let plain = synthetic_plaintext(64);
        let (mut encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);
        encrypted[3] ^= 0x01;
        let node = owned_file_node("FILEBAD1", 64, file_key, iv, meta_mac);
        let parts: Vec<Vec<u8>> = encrypted.chunks(16).map(<[u8]>::to_vec).collect();
        let (release_senders, release_receivers) = handshake_channels(parts.len());
        let dir = temp_directory().await;
        let destination = dir.join("progress-fail.bin");
        tokio::fs::write(&destination, b"keep progress destination")
            .await
            .expect("seed destination");
        let server = MockServer::start(vec![
            g_responder("/dl/progress-file-fail", 64),
            handshake_body_responder(64, parts, release_receivers),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let mut snapshots = Vec::new();
        let mut release_senders = release_senders.into_iter();
        let error = client
            .download_to_file_with_progress(
                DownloadTarget::Node(&node),
                &destination,
                |progress| {
                    snapshots.push(progress);
                    if progress.transferred() > 0 {
                        if let Some(sender) = release_senders.next() {
                            let _ = sender.send(());
                        }
                    }
                },
                &cancel,
            )
            .await
            .expect_err("checksum mismatch");
        assert!(
            matches!(error, Error::ChecksumMismatch),
            "unexpected error: {error:?}"
        );
        assert_eq!(
            progress_pairs(&snapshots),
            vec![(0, 64), (16, 64), (32, 64), (48, 64), (64, 64)]
        );
        assert_eq!(
            tokio::fs::read(&destination)
                .await
                .expect("read destination"),
            b"keep progress destination"
        );
        assert_eq!(
            directory_entries(&dir).await,
            vec!["progress-fail.bin".to_owned()]
        );
        assert_eq!(server.requests().await.len(), 2);
        tokio::fs::remove_dir_all(&dir)
            .await
            .expect("remove temp dir");
    }

    #[tokio::test]
    async fn download_progress_cancellation_mid_download_stops_callbacks_and_cleans_up() {
        let file_key = [0x2au8; 16];
        let iv = [0x3au8; 8];
        let plain = synthetic_plaintext(160);
        let (encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);
        let node = owned_file_node("CANCELPR", 160, file_key, iv, meta_mac);
        let dir = temp_directory().await;
        let destination = dir.join("cancel-progress.bin");
        tokio::fs::write(&destination, b"keep progress cancel destination")
            .await
            .expect("seed destination");

        let (sent_tx, _sent_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let total_len = encrypted.len();
        let first_part = encrypted[..16].to_vec();
        let server = MockServer::start(vec![
            g_responder("/dl/progress-cancel", 160),
            partial_body_responder(total_len, first_part, sent_tx, release_rx),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let callback_cancel = cancel.clone();
        let mut snapshots = Vec::new();
        let result = timeout(
            Duration::from_secs(5),
            client.download_to_file_with_progress(
                DownloadTarget::Node(&node),
                &destination,
                |progress| {
                    snapshots.push(progress);
                    if progress.transferred() == 16 {
                        callback_cancel.cancel();
                    }
                },
                &cancel,
            ),
        )
        .await
        .expect("progress download bounded");
        let error = result.expect_err("cancelled download with progress");
        assert!(
            matches!(error, Error::Cancelled),
            "unexpected error: {error:?}"
        );
        assert_eq!(progress_pairs(&snapshots), vec![(0, 160), (16, 160)]);

        let _ = release_tx.send(());
        let requests = timeout(Duration::from_secs(5), server.requests())
            .await
            .expect("server bounded");
        assert_eq!(requests.len(), 2);
        assert_eq!(
            tokio::fs::read(&destination)
                .await
                .expect("read destination"),
            b"keep progress cancel destination"
        );
        assert_eq!(
            directory_entries(&dir).await,
            vec!["cancel-progress.bin".to_owned()]
        );
        tokio::fs::remove_dir_all(&dir)
            .await
            .expect("remove temp dir");
    }

    #[tokio::test]
    async fn download_progress_not_invoked_before_transfer_errors() {
        let file_key = [0x2bu8; 16];
        let iv = [0x3bu8; 8];
        let meta_mac = [0x3cu8; 8];
        let valid_node = owned_file_node("VALIDP01", 10, file_key, iv, meta_mac);
        let cancel = CancellationToken::new();

        let server = MockServer::start(Vec::new()).await;
        let client = server.client();
        let mut snapshots = Vec::new();
        let result = client
            .download_to_bytes_with_progress(
                DownloadTarget::Node(&valid_node),
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await;
        assert!(matches!(result, Err(Error::NotLoggedIn)));
        assert!(snapshots.is_empty());
        assert!(server.requests().await.is_empty());

        let server = MockServer::start(Vec::new()).await;
        let client = restored_client(&server);
        let directory = node_with(
            NodeType::Directory,
            Some(NodeKeys::new(
                [0x2du8; 16],
                vec![0x2du8; 16],
                None,
                None,
                None,
            )),
        );
        let mut output = Vec::new();
        let mut snapshots = Vec::new();
        let result = client
            .download_to_writer_with_progress(
                DownloadTarget::Node(&directory),
                &mut output,
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await;
        assert!(matches!(result, Err(Error::InvalidInput(_))));
        assert!(snapshots.is_empty());
        assert!(server.requests().await.is_empty());

        let server = MockServer::start(Vec::new()).await;
        let client = restored_client(&server);
        let mut snapshots = Vec::new();
        let result = client
            .download_to_file_with_progress(
                DownloadTarget::Node(&valid_node),
                Path::new(""),
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await;
        assert!(matches!(result, Err(Error::InvalidInput(_))));
        assert!(snapshots.is_empty());
        assert!(server.requests().await.is_empty());

        let server = MockServer::start(vec![json_responder("[-9]")]).await;
        let client = restored_client(&server);
        let mut snapshots = Vec::new();
        let result = client
            .download_to_bytes_with_progress(
                DownloadTarget::Node(&valid_node),
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await;
        assert!(
            matches!(&result, Err(Error::Api { code: -9, .. })),
            "unexpected result: {result:?}"
        );
        assert!(snapshots.is_empty());
        assert_eq!(server.requests().await.len(), 1);

        let server = MockServer::start(vec![
            g_responder("/dl/progress-missing", 10),
            status_responder("404 Not Found", b"BODY_MARKER"),
        ])
        .await;
        let client = restored_client(&server);
        let mut snapshots = Vec::new();
        let result = client
            .download_to_bytes_with_progress(
                DownloadTarget::Node(&valid_node),
                |progress| snapshots.push(progress),
                &cancel,
            )
            .await;
        assert!(matches!(
            &result,
            Err(Error::Transport {
                kind: TransportErrorKind::HttpStatus(404),
                ..
            })
        ));
        assert!(snapshots.is_empty());
        assert_eq!(server.requests().await.len(), 2);

        let server = MockServer::start(Vec::new()).await;
        let client = restored_client(&server);
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let mut snapshots = Vec::new();
        let result = client
            .download_to_bytes_with_progress(
                DownloadTarget::Node(&valid_node),
                |progress| snapshots.push(progress),
                &cancelled,
            )
            .await;
        assert!(matches!(result, Err(Error::Cancelled)));
        assert!(snapshots.is_empty());
        assert!(server.requests().await.is_empty());
    }

    #[tokio::test]
    async fn download_progress_counts_cipher_tail_once_without_duplicate_updates() {
        let file_key = [0x2eu8; 16];
        let iv = [0x3eu8; 8];
        let plain = synthetic_plaintext(20);
        let (encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);
        assert_eq!(encrypted.len(), 20);
        let node = owned_file_node("TAILPROG", 20, file_key, iv, meta_mac);
        let parts = vec![encrypted[..16].to_vec(), encrypted[16..20].to_vec()];
        let (release_senders, release_receivers) = handshake_channels(parts.len());
        let server = MockServer::start(vec![
            g_responder("/dl/progress-tail", 20),
            handshake_body_responder(20, parts, release_receivers),
        ])
        .await;
        let client = restored_client(&server);
        let cancel = CancellationToken::new();
        let mut output = Vec::new();
        let mut snapshots = Vec::new();
        let mut release_senders = release_senders.into_iter();
        let written = client
            .download_to_writer_with_progress(
                DownloadTarget::Node(&node),
                &mut output,
                |progress| {
                    snapshots.push(progress);
                    if progress.transferred() > 0 {
                        if let Some(sender) = release_senders.next() {
                            let _ = sender.send(());
                        }
                    }
                },
                &cancel,
            )
            .await
            .expect("download odd-sized file with progress");
        assert_eq!(written, 20);
        assert_eq!(output, plain);
        assert_eq!(
            progress_pairs(&snapshots),
            vec![(0, 20), (16, 20), (20, 20)]
        );
        assert_eq!(server.requests().await.len(), 2);
    }

    #[tokio::test]
    async fn legacy_download_methods_keep_their_signatures_and_behavior() {
        let file_key = [0x2fu8; 16];
        let iv = [0x3fu8; 8];
        let plain = synthetic_plaintext(96);
        let (encrypted, meta_mac) = encrypt_payload(&plain, file_key, iv);
        let node = owned_file_node("LEGACY01", plain.len() as i64, file_key, iv, meta_mac);
        let cancel = CancellationToken::new();

        let server = MockServer::start(vec![
            g_responder("/dl/legacy-bytes", encrypted.len() as i64),
            bytes_responder(encrypted.clone()),
        ])
        .await;
        let client = restored_client(&server);
        let data = client
            .download_to_bytes(DownloadTarget::Node(&node), &cancel)
            .await
            .expect("legacy bytes download");
        assert_eq!(data, plain);
        assert_eq!(server.requests().await.len(), 2);

        let server = MockServer::start(vec![
            g_responder("/dl/legacy-writer", encrypted.len() as i64),
            bytes_responder(encrypted.clone()),
        ])
        .await;
        let client = restored_client(&server);
        let mut output = Vec::new();
        let written = client
            .download_to_writer(DownloadTarget::Node(&node), &mut output, &cancel)
            .await
            .expect("legacy writer download");
        assert_eq!(written, plain.len() as u64);
        assert_eq!(output, plain);
        assert_eq!(server.requests().await.len(), 2);

        let dir = temp_directory().await;
        let destination = dir.join("legacy.bin");
        let server = MockServer::start(vec![
            g_responder("/dl/legacy-file", encrypted.len() as i64),
            bytes_responder(encrypted),
        ])
        .await;
        let client = restored_client(&server);
        let written = client
            .download_to_file(DownloadTarget::Node(&node), &destination, &cancel)
            .await
            .expect("legacy file download");
        assert_eq!(written, plain.len() as u64);
        assert_eq!(
            tokio::fs::read(&destination)
                .await
                .expect("read legacy destination"),
            plain
        );
        assert_eq!(directory_entries(&dir).await, vec!["legacy.bin".to_owned()]);
        assert_eq!(server.requests().await.len(), 2);
        tokio::fs::remove_dir_all(&dir)
            .await
            .expect("remove temp dir");
    }
}
