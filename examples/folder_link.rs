//! Exports a folder public link from an authenticated session or resolves a
//! folder link to its nodes with an anonymous session.
//!
//! Modes:
//! - `folder_link export <folder-name>` (or set `MEGA_FOLDER_NAME`): requires
//!   `MEGA_EMAIL` and `MEGA_PASSWORD`, finds a directory in the root folder
//!   and writes the exported link to stdout. The link embeds secret key
//!   material; treat it like a password and never log it.
//! - `folder_link resolve <folder-link>` (or set `MEGA_FOLDER_LINK`): logs in
//!   anonymously, resolves the folder link and lists node ids, types, parents
//!   and sizes without printing decrypted names.

use std::io::Write;

use meganz_api_rs::{ClientOptions, Error, MegaClient, NodeType, PublicLink};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let mode = std::env::args().nth(1).ok_or_else(|| {
        Error::InvalidInput(
            "usage: folder_link <export <folder-name>|resolve <folder-link>>".to_owned(),
        )
    })?;
    match mode.as_str() {
        "export" => {
            let folder_name = std::env::args()
                .nth(2)
                .or_else(|| std::env::var("MEGA_FOLDER_NAME").ok())
                .ok_or_else(|| {
                    Error::InvalidInput(
                        "pass a folder name as the second argument or set MEGA_FOLDER_NAME"
                            .to_owned(),
                    )
                })?;
            export_folder(&folder_name).await
        }
        "resolve" => {
            let link = std::env::args()
                .nth(2)
                .or_else(|| std::env::var("MEGA_FOLDER_LINK").ok())
                .ok_or_else(|| {
                    Error::InvalidInput(
                        "pass a folder link as the second argument or set MEGA_FOLDER_LINK"
                            .to_owned(),
                    )
                })?;
            resolve_folder(&link).await
        }
        _ => Err(Error::InvalidInput(
            "unknown mode; use export or resolve".to_owned(),
        )),
    }
}

async fn export_folder(folder_name: &str) -> Result<(), Error> {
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
    let folder = nodes
        .iter()
        .find(|node| {
            node.node_type() == NodeType::Directory
                && node.parent_id() == Some(root.id())
                && node.name() == Some(folder_name)
        })
        .ok_or_else(|| Error::InvalidInput("folder not found in the root folder".to_owned()))?;

    let link = client.download_link(folder, &cancel).await?;
    let _ = writeln!(
        std::io::stderr(),
        "warning: the exported link embeds secret key material; share it only with intended recipients"
    );
    let _ = writeln!(std::io::stdout(), "{link}");

    client.logout(&cancel).await?;
    Ok(())
}

async fn resolve_folder(link: &str) -> Result<(), Error> {
    let link = PublicLink::parse(link)?;
    if !link.is_folder() {
        return Err(Error::InvalidInput("expected a folder link".to_owned()));
    }

    let client = MegaClient::new(ClientOptions::default())?;
    let cancel = CancellationToken::new();
    client.login_anonymous(&cancel).await?;

    let nodes = client.nodes_from_link(&link, &cancel).await?;
    let _ = writeln!(std::io::stdout(), "{} nodes", nodes.len());
    for node in &nodes {
        let _ = writeln!(
            std::io::stdout(),
            "id={} type={:?} parent={} size={}",
            node.id(),
            node.node_type(),
            node.parent_id().unwrap_or("-"),
            node.size()
        );
    }

    client.logout(&cancel).await?;
    Ok(())
}
