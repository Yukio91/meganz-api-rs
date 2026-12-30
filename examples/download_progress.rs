//! Downloads a public file link to disk with inline progress.
//!
//! Set `MEGA_PUBLIC_LINK` and pass the destination path as the first argument
//! (or set `MEGA_DOWNLOAD_PATH`). The link is secret key material; never log
//! or commit it.

use std::io::Write;

use meganz_api_rs::{ClientOptions, DownloadTarget, Error, MegaClient, PublicLink};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let link = std::env::var("MEGA_PUBLIC_LINK")
        .map_err(|_| Error::InvalidInput("MEGA_PUBLIC_LINK is not set".to_owned()))?;
    let destination = std::env::args()
        .nth(1)
        .or_else(|| std::env::var("MEGA_DOWNLOAD_PATH").ok())
        .ok_or_else(|| {
            Error::InvalidInput(
                "pass a destination path as the first argument or set MEGA_DOWNLOAD_PATH"
                    .to_owned(),
            )
        })?;

    let link = PublicLink::parse(&link)?;
    let client = MegaClient::new(ClientOptions::default())?;
    let cancel = CancellationToken::new();
    client.login_anonymous(&cancel).await?;

    let written = client
        .download_to_file_with_progress(
            DownloadTarget::FileLink(&link),
            &destination,
            |progress| {
                let _ = writeln!(std::io::stderr(), "download {progress}");
            },
            &cancel,
        )
        .await?;
    let _ = writeln!(std::io::stderr(), "downloaded {written} bytes");

    client.logout(&cancel).await?;
    Ok(())
}
