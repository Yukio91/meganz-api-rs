//! Plaintext transfer progress snapshots.

use std::fmt;

/// Snapshot of plaintext transfer progress for one transfer attempt.
///
/// `transferred` counts plaintext bytes already transferred and `total` is
/// the declared plaintext size of the transfer: the `s` value resolved from
/// `g` for downloads or the declared size for uploads. Every snapshot
/// produced by this crate satisfies `0 <= transferred <= total`.
///
/// Reaching the total (`transferred == total`, see
/// [`TransferProgress::is_complete`]) only means all plaintext bytes were
/// written or accepted. Verification, flushing, renaming or node creation
/// may still be pending or may fail afterwards.
///
/// A progress value carries only byte counts and is secret-free: neither
/// [`fmt::Debug`] nor [`fmt::Display`] includes file names, keys, URLs or
/// plaintext. [`fmt::Display`] formats the value as `transferred/total`.
///
/// # Example
///
/// ```
/// use meganz_api_rs::TransferProgress;
///
/// fn label(progress: TransferProgress) -> String {
///     if progress.is_complete() {
///         format!("{progress} (plaintext written; verification may still fail)")
///     } else {
///         format!("{progress}")
///     }
/// }
///
/// // Use a closure calling `label` as the observer of a download progress
/// // method.
/// # let _ = label;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferProgress {
    transferred: u64,
    total: u64,
}

impl TransferProgress {
    /// Creates a snapshot with the given byte counts.
    pub(crate) const fn new(transferred: u64, total: u64) -> Self {
        Self { transferred, total }
    }

    /// Returns the number of plaintext bytes transferred so far.
    pub const fn transferred(&self) -> u64 {
        self.transferred
    }

    /// Returns the declared total number of plaintext bytes.
    pub const fn total(&self) -> u64 {
        self.total
    }

    /// Returns `true` when all declared plaintext bytes have been transferred.
    ///
    /// This reports byte-count completion only; checksum verification,
    /// flushing, renaming or node creation may still be pending or may fail
    /// afterwards.
    pub const fn is_complete(&self) -> bool {
        self.transferred == self.total
    }
}

impl fmt::Display for TransferProgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.transferred, self.total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accessors_report_counts_and_completion() {
        let initial = TransferProgress::new(0, 1024);
        assert_eq!(initial.transferred(), 0);
        assert_eq!(initial.total(), 1024);
        assert!(!initial.is_complete());

        let partial = TransferProgress::new(512, 1024);
        assert_eq!(partial.transferred(), 512);
        assert_eq!(partial.total(), 1024);
        assert!(!partial.is_complete());

        let complete = TransferProgress::new(1024, 1024);
        assert_eq!(complete.transferred(), 1024);
        assert_eq!(complete.total(), 1024);
        assert!(complete.is_complete());
        let copied = complete;
        assert_eq!(copied, complete);

        let zero = TransferProgress::new(0, 0);
        assert_eq!(zero.transferred(), 0);
        assert_eq!(zero.total(), 0);
        assert!(zero.is_complete());
    }

    #[test]
    fn display_and_debug_contain_only_byte_counts() {
        let progress = TransferProgress::new(3, 10);
        assert_eq!(progress.to_string(), "3/10");
        assert_eq!(
            format!("{progress:?}"),
            "TransferProgress { transferred: 3, total: 10 }"
        );
        assert_eq!(
            format!("{progress}"),
            format!("{}/{}", progress.transferred(), progress.total())
        );
    }
}
