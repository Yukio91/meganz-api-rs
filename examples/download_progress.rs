//! Downloads a public file link to disk with inline progress and a
//! consumer-side throughput/ETA estimate.
//!
//! Set `MEGA_PUBLIC_LINK` and pass the destination path as the first argument
//! (or set `MEGA_DOWNLOAD_PATH`). The link is secret key material; never log
//! or commit it.
//!
//! `TransferProgress` is a byte-count snapshot only (D-016); the throughput
//! and ETA below are computed by this example from timestamps between calls.

use std::io::Write;
use std::time::{Duration, Instant};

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

    let mut last_sample = Instant::now();
    let mut last_bytes = 0u64;
    let written = client
        .download_to_file_with_progress(
            DownloadTarget::FileLink(&link),
            &destination,
            |progress| {
                let now = Instant::now();
                let elapsed = now.duration_since(last_sample).as_secs_f64();
                let delta = progress.transferred().saturating_sub(last_bytes);
                if elapsed > 0.0 && delta > 0 {
                    let rate = delta as f64 / elapsed;
                    last_sample = now;
                    last_bytes = progress.transferred();
                    let remaining = progress.total().saturating_sub(progress.transferred()) as f64;
                    let eta = Duration::from_secs_f64(remaining / rate);
                    let _ = writeln!(
                        std::io::stderr(),
                        "download {progress} {rate:.0} B/s eta {:.1}s",
                        eta.as_secs_f64()
                    );
                } else {
                    let _ = writeln!(std::io::stderr(), "download {progress}");
                }
            },
            &cancel,
        )
        .await?;
    let _ = writeln!(std::io::stderr(), "downloaded {written} bytes");

    client.logout(&cancel).await?;
    Ok(())
}
