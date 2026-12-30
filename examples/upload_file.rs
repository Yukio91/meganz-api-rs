//! Uploads one file into the account's root folder with bounded memory and
//! inline progress.
//!
//! Pass the local file path as the first argument (or set `MEGA_UPLOAD_PATH`)
//! and set `MEGA_EMAIL` / `MEGA_PASSWORD` in the environment.

use std::io::Write;

use meganz_api_rs::{ClientOptions, Error, MegaClient, NodeType, TransferProgress};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let path = std::env::args()
        .nth(1)
        .or_else(|| std::env::var("MEGA_UPLOAD_PATH").ok());
    let path = path.ok_or_else(|| {
        Error::InvalidInput(
            "pass a file path as the first argument or set MEGA_UPLOAD_PATH".to_owned(),
        )
    })?;
    let email = std::env::var("MEGA_EMAIL")
        .map_err(|_| Error::InvalidInput("MEGA_EMAIL is not set".to_owned()))?;
    let password = std::env::var("MEGA_PASSWORD")
        .map_err(|_| Error::InvalidInput("MEGA_PASSWORD is not set".to_owned()))?;

    let client = MegaClient::new(ClientOptions::default())?;
    let cancel = CancellationToken::new();
    let _session = client.login(&email, &password, &cancel).await?;

    let nodes = client.nodes(&cancel).await?;
    let root = nodes
        .iter()
        .find(|node| node.node_type() == NodeType::Root)
        .ok_or_else(|| Error::UnexpectedResponse("root node not found".to_owned()))?;

    let uploaded = client
        .upload_file_with_progress(
            &path,
            root,
            |progress: TransferProgress| {
                let _ = writeln!(std::io::stderr(), "upload {progress}");
            },
            &cancel,
        )
        .await?;
    let _ = writeln!(std::io::stderr(), "uploaded {} bytes", uploaded.size());

    client.logout(&cancel).await?;
    Ok(())
}
