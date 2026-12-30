//! Logs in, lists the root folder's children and logs out.
//!
//! Set `MEGA_EMAIL` and `MEGA_PASSWORD` in the environment. The synthetic
//! placeholders below are only documentation; never commit real credentials.

use meganz_api_rs::{ClientOptions, Error, MegaClient, NodeType};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), Error> {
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
    for child in client.children(root, &cancel).await? {
        let _ = child.name();
    }

    client.logout(&cancel).await?;
    Ok(())
}
