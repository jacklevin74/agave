#![cfg(feature = "agave-unstable-api")]
pub use solana_file_download::DownloadProgressRecord;
use {
    agave_snapshots::{
        ArchiveFormat, SnapshotArchiveKind, ZstdConfig, paths as snapshot_paths,
        snapshot_hash::SnapshotHash,
    },
    log::*,
    solana_clock::Slot,
    solana_file_download::{DownloadProgressCallbackOption, download_file},
    solana_genesis_config::DEFAULT_GENESIS_ARCHIVE,
    solana_runtime::snapshot_utils,
    std::{
        fs,
        net::SocketAddr,
        num::NonZeroUsize,
        path::{Path, PathBuf},
    },
};

pub fn download_genesis_if_missing(
    rpc_addr: &SocketAddr,
    genesis_package: &Path,
    use_progress_bar: bool,
) -> Result<PathBuf, String> {
    if !genesis_package.exists() {
        let tmp_genesis_path = genesis_package.parent().unwrap().join("tmp-genesis");
        let tmp_genesis_package = tmp_genesis_path.join(DEFAULT_GENESIS_ARCHIVE);

        let _ignored = fs::remove_dir_all(&tmp_genesis_path);
        download_file(
            &format!("http://{rpc_addr}/{DEFAULT_GENESIS_ARCHIVE}"),
            &tmp_genesis_package,
            use_progress_bar,
            &mut None,
        )?;

        Ok(tmp_genesis_package)
    } else {
        Err("genesis already exists".to_string())
    }
}

/// Review 15 S10: the largest checkpoint certificate downloaded (a
/// certificate holds one ML-DSA-87 signature per committee member: 8 MiB is
/// well above any committee).
pub const MAX_X1_PQ_CERTIFICATE_SIZE: u64 = 8 * 1024 * 1024;

/// SIGAUDIT NC3: download the latest PQ-final checkpoint certificate
/// `rpc_addr` serves next to its snapshot archives
/// (`solana_runtime::x1_pq_finality::CERTIFICATE_DOWNLOAD_PATH`) to
/// `destination`, at most [`MAX_X1_PQ_CERTIFICATE_SIZE`] bytes.
pub fn download_x1_pq_certificate(rpc_addr: &SocketAddr, destination: &Path) -> Result<(), String> {
    use std::io::Read;
    let _ignored = fs::remove_file(destination);
    let url = format!(
        "http://{rpc_addr}{}",
        solana_runtime::x1_pq_finality::CERTIFICATE_DOWNLOAD_PATH
    );
    let response = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .and_then(|client| client.get(&url).send())
        .and_then(|response| response.error_for_status())
        .map_err(|err| err.to_string())?;
    if response
        .content_length()
        .is_some_and(|length| length > MAX_X1_PQ_CERTIFICATE_SIZE)
    {
        return Err(format!(
            "{url}: larger than {MAX_X1_PQ_CERTIFICATE_SIZE} bytes"
        ));
    }
    let mut body = Vec::new();
    response
        .take(MAX_X1_PQ_CERTIFICATE_SIZE.saturating_add(1))
        .read_to_end(&mut body)
        .map_err(|err| format!("{url}: {err}"))?;
    if body.len() as u64 > MAX_X1_PQ_CERTIFICATE_SIZE {
        return Err(format!(
            "{url}: larger than {MAX_X1_PQ_CERTIFICATE_SIZE} bytes"
        ));
    }
    fs::write(destination, body).map_err(|err| err.to_string())
}

/// Download a snapshot archive from `rpc_addr`.  Use `snapshot_kind` to specify downloading either
/// a full snapshot or an incremental snapshot.
pub fn download_snapshot_archive(
    rpc_addr: &SocketAddr,
    full_snapshot_archives_dir: &Path,
    incremental_snapshot_archives_dir: &Path,
    desired_snapshot_hash: (Slot, SnapshotHash),
    snapshot_kind: SnapshotArchiveKind,
    maximum_full_snapshot_archives_to_retain: NonZeroUsize,
    maximum_incremental_snapshot_archives_to_retain: NonZeroUsize,
    use_progress_bar: bool,
    progress_notify_callback: &mut DownloadProgressCallbackOption<'_>,
) -> Result<(), String> {
    snapshot_utils::purge_old_snapshot_archives(
        full_snapshot_archives_dir,
        incremental_snapshot_archives_dir,
        maximum_full_snapshot_archives_to_retain,
        maximum_incremental_snapshot_archives_to_retain,
    );

    let snapshot_archives_remote_dir =
        snapshot_paths::build_snapshot_archives_remote_dir(match snapshot_kind {
            SnapshotArchiveKind::Full => full_snapshot_archives_dir,
            SnapshotArchiveKind::Incremental(_) => incremental_snapshot_archives_dir,
        });
    fs::create_dir_all(&snapshot_archives_remote_dir).unwrap();

    for archive_format in [
        ArchiveFormat::TarZstd {
            config: ZstdConfig::default(),
        },
        ArchiveFormat::TarLz4,
    ] {
        let destination_path = match snapshot_kind {
            SnapshotArchiveKind::Full => snapshot_paths::build_full_snapshot_archive_path(
                &snapshot_archives_remote_dir,
                desired_snapshot_hash.0,
                &desired_snapshot_hash.1,
                archive_format,
            ),
            SnapshotArchiveKind::Incremental(base_slot) => {
                snapshot_paths::build_incremental_snapshot_archive_path(
                    &snapshot_archives_remote_dir,
                    base_slot,
                    desired_snapshot_hash.0,
                    &desired_snapshot_hash.1,
                    archive_format,
                )
            }
        };

        if destination_path.is_file() {
            return Ok(());
        }

        match download_file(
            &format!(
                "http://{}/{}",
                rpc_addr,
                destination_path.file_name().unwrap().to_str().unwrap()
            ),
            &destination_path,
            use_progress_bar,
            progress_notify_callback,
        ) {
            Ok(()) => return Ok(()),
            Err(err) => info!("{err}"),
        }
    }
    Err(format!(
        "Failed to download a snapshot archive for slot {} from {}",
        desired_snapshot_hash.0, rpc_addr
    ))
}
