//! Transport-independent MEGA API JSON request and response codecs.
//!
//! The module owns the single-element request array and the shared
//! response/error envelope. It performs no network I/O and keeps response
//! bodies out of error messages.

pub mod account;
pub mod auth;
pub mod envelope;
pub mod keys;
pub mod links;
pub mod mutations;
pub mod nodes;
pub mod transfer;

pub use account::{
    AccountInformationRequest, AccountInformationResponse, SessionHistoryRequest,
    SessionHistoryResponse, SessionHistoryRow,
};
pub use auth::{
    AnonymousLoginRequest, LoginRequest, LoginResponse, LogoutRequest, PreloginRequest,
    PreloginResponse, TemporarySessionResponse,
};
pub use envelope::{decode_response, encode_request, ApiRequest};
pub use keys::{
    UpdateUserKeysRequest, UpdateUserKeysResponse, UserKeysAttribute, UserKeysRequest,
    UserKeysResponse,
};
pub use links::{DownloadUrlResponse, GetDownloadLinkRequest, GetDownloadUrlRequest};
pub use mutations::{CreateFolderNode, CreateFolderRequest, RenameRequest};
pub use nodes::{decrypt_share_key, GetNodesRequest, GetNodesResponse, RawNode, SharedKeyEntry};
pub use transfer::{CreateFileNode, CreateFileRequest, UploadUrlRequest, UploadUrlResponse};
