use {
    crate::{
        config::{Config, ExplicitRelease},
        stop_process::stop_process,
    },
    console::{Emoji, style},
    crossbeam_channel::unbounded,
    indicatif::{ProgressBar, ProgressStyle},
    serde::{Deserialize, Serialize},
    solana_hash::Hash,
    solana_sha256_hasher::Hasher,
    std::{
        fs::{self, File},
        io::{self, BufReader, Read},
        path::{Path, PathBuf},
        time::{Duration, Instant},
    },
    tempfile::TempDir,
    url::Url,
};

#[derive(Deserialize, Debug)]
pub struct ReleaseVersion {
    pub target: String,
    pub commit: String,
    channel: String,
}

static TRUCK: Emoji = Emoji("🚚 ", "");
static LOOKING_GLASS: Emoji = Emoji("🔍 ", "");
static BULLET: Emoji = Emoji("• ", "* ");
static SPARKLE: Emoji = Emoji("✨ ", "");
static WRAPPED_PRESENT: Emoji = Emoji("🎁 ", "");
static PACKAGE: Emoji = Emoji("📦 ", "");
static RECYCLING: Emoji = Emoji("♻️  ", "");

/// Creates a new process bar for processing that will take an unknown amount of time
fn new_spinner_progress_bar() -> ProgressBar {
    let progress_bar = ProgressBar::new(42);
    progress_bar.set_style(
        ProgressStyle::default_spinner()
            .template("{spinner:.green} {wide_msg}")
            .expect("ProgresStyle::template direct input to be correct"),
    );
    progress_bar.enable_steady_tick(Duration::from_millis(100));
    progress_bar
}

/// Pretty print a "name value"
fn println_name_value(name: &str, value: &str) {
    println!("{} {}", style(name).bold(), value);
}

/// Downloads a file at `url` to a temporary location.  If `expected_sha256` is
/// Some(_), produce an error if the SHA256 of the file contents doesn't match.
///
/// Returns a tuple consisting of:
/// * TempDir - drop this value to clean up the temporary location
/// * PathBuf - path to the downloaded file (within `TempDir`)
/// * String  - SHA256 of the release
///
fn download_to_temp(
    url: &str,
    expected_sha256: Option<&Hash>,
) -> Result<(TempDir, PathBuf, Hash), Box<dyn std::error::Error>> {
    fn sha256_file_digest<P: AsRef<Path>>(path: P) -> Result<Hash, Box<dyn std::error::Error>> {
        let input = File::open(path)?;
        let mut reader = BufReader::new(input);
        let mut hasher = Hasher::default();

        let mut buffer = [0; 1024];
        loop {
            let count = reader.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            hasher.hash(&buffer[..count]);
        }
        Ok(hasher.result())
    }

    let url = Url::parse(url).map_err(|err| format!("Unable to parse {url}: {err}"))?;

    let temp_dir = TempDir::new()?;
    let temp_file = temp_dir.path().join("download");

    let client = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .timeout(None)
        .build()?;

    let progress_bar = new_spinner_progress_bar();
    progress_bar.set_message(format!("{TRUCK}Downloading..."));

    let response = client.get(url.as_str()).send()?;
    let download_size = {
        response
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|content_length| content_length.to_str().ok())
            .and_then(|content_length| content_length.parse().ok())
            .unwrap_or(0)
    };

    progress_bar.set_length(download_size);
    progress_bar.set_style(
        ProgressStyle::default_bar()
            .template(
                "{spinner:.green}{wide_msg} [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({eta})",
            )
            .expect("ProgresStyle::template direct input to be correct")
            .progress_chars("=> "),
    );
    progress_bar.set_message(format!("{TRUCK}Downloading"));

    struct DownloadProgress<R> {
        progress_bar: ProgressBar,
        response: R,
    }

    impl<R: Read> Read for DownloadProgress<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.response.read(buf).inspect(|&n| {
                self.progress_bar.inc(n as u64);
            })
        }
    }

    let mut source = DownloadProgress {
        progress_bar,
        response,
    };

    let mut file = File::create(&temp_file)?;
    std::io::copy(&mut source, &mut file)?;

    let temp_file_sha256 = sha256_file_digest(&temp_file)
        .map_err(|err| format!("Unable to hash {temp_file:?}: {err}"))?;

    if expected_sha256.is_some() && expected_sha256 != Some(&temp_file_sha256) {
        return Err(io::Error::other("Incorrect hash").into());
    }

    source.progress_bar.finish_and_clear();
    Ok((temp_dir, temp_file, temp_file_sha256))
}

/// Extracts the release archive into the specified directory
fn extract_release_archive(
    archive: &Path,
    extract_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    use {bzip2::bufread::BzDecoder, tar::Archive};

    let progress_bar = new_spinner_progress_bar();
    progress_bar.set_message(format!("{PACKAGE}Extracting..."));

    if extract_dir.exists() {
        let _ = fs::remove_dir_all(extract_dir);
    }

    let tmp_extract_dir = extract_dir.with_file_name("tmp-extract");
    if tmp_extract_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_extract_dir);
    }
    fs::create_dir_all(&tmp_extract_dir)?;

    let tar_bz2 = File::open(archive)?;
    let tar = BzDecoder::new(BufReader::new(tar_bz2));
    let mut release = Archive::new(tar);
    release.unpack(&tmp_extract_dir)?;

    fs::rename(&tmp_extract_dir, extract_dir)?;

    progress_bar.finish_and_clear();
    Ok(())
}

fn load_release_version(version_yml: &Path) -> Result<ReleaseVersion, String> {
    let file = File::open(version_yml)
        .map_err(|err| format!("Unable to open {version_yml:?}: {err:?}"))?;
    let version: ReleaseVersion = serde_yaml::from_reader(file)
        .map_err(|err| format!("Unable to parse {version_yml:?}: {err:?}"))?;
    Ok(version)
}

/// S14: a release commit read from a downloaded (unsigned) version.yml must
/// be a full git commit id (40 hex digits) before it is used in a path.
fn check_release_commit(commit: &str) -> Result<(), String> {
    if commit.len() == 40 && commit.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(format!(
            "Invalid release commit {commit:?} in the channel's version.yml: expected 40 hex \
             digits"
        ))
    }
}

/// PR4 review N-2: the first 7 characters of a release commit, for display;
/// the whole of a shorter one. A commit read from a local or cached
/// version.yml is not checked by [`check_release_commit`], and a short one
/// must not panic the installer.
fn short_commit(commit: &str) -> &str {
    commit.get(..7).unwrap_or(commit)
}

/// Reads the supported TARGET triple for the given release
fn load_release_target(release_dir: &Path) -> Result<String, String> {
    let mut version_yml = PathBuf::from(release_dir);
    version_yml.push("solana-release");
    version_yml.push("version.yml");

    let version = load_release_version(&version_yml)?;
    Ok(version.target)
}

/// Bug the user if active_release_bin_dir is not in their PATH
fn check_env_path_for_bin_dir(config: &Config) {
    use std::env;

    let bin_dir = config
        .active_release_bin_dir()
        .canonicalize()
        .unwrap_or_default();
    let found = match env::var_os("PATH") {
        Some(paths) => env::split_paths(&paths).any(|path| {
            if let Ok(path) = path.canonicalize()
                && path == bin_dir
            {
                return true;
            }
            false
        }),
        None => false,
    };

    if !found {
        println!(
            "\nPlease update your PATH environment variable to include the solana programs:\n    \
             PATH=\"{}:$PATH\"\n",
            config.active_release_bin_dir().to_str().unwrap()
        );
    }
}

/// Encodes a UTF-8 string as a null-terminated UCS-2 string in bytes
#[cfg(windows)]
pub fn string_to_winreg_bytes(s: &str) -> Vec<u8> {
    use std::{ffi::OsString, os::windows::ffi::OsStrExt};
    let v: Vec<_> = OsString::from(format!("{s}\x00")).encode_wide().collect();
    unsafe { std::slice::from_raw_parts(v.as_ptr() as *const u8, v.len() * 2).to_vec() }
}

// This is used to decode the value of HKCU\Environment\PATH. If that
// key is not Unicode (or not REG_SZ | REG_EXPAND_SZ) then this
// returns null.  The winreg library itself does a lossy unicode
// conversion.
#[cfg(windows)]
pub fn string_from_winreg_value(val: &winreg::RegValue) -> Option<String> {
    use {std::slice, winreg::enums::RegType};

    match val.vtype {
        RegType::REG_SZ | RegType::REG_EXPAND_SZ => {
            // Copied from winreg
            let words = unsafe {
                slice::from_raw_parts(val.bytes.as_ptr() as *const u16, val.bytes.len() / 2)
            };
            let Ok(mut s) = String::from_utf16(words) else {
                return None;
            };
            while s.ends_with('\u{0}') {
                s.pop();
            }
            Some(s)
        }
        _ => None,
    }
}
// Get the windows PATH variable out of the registry as a String. If
// this returns None then the PATH variable is not Unicode and we
// should not mess with it.
#[cfg(windows)]
fn get_windows_path_var() -> Result<Option<String>, String> {
    use winreg::{
        RegKey,
        enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE},
    };

    let root = RegKey::predef(HKEY_CURRENT_USER);
    let environment = root
        .open_subkey_with_flags("Environment", KEY_READ | KEY_WRITE)
        .map_err(|err| format!("Unable to open HKEY_CURRENT_USER\\Environment: {err}"))?;

    let reg_value = environment.get_raw_value("PATH");
    match reg_value {
        Ok(val) => {
            if let Some(s) = string_from_winreg_value(&val) {
                Ok(Some(s))
            } else {
                println!(
                    "the registry key HKEY_CURRENT_USER\\Environment\\PATH does not contain valid \
                     Unicode. Not modifying the PATH variable"
                );
                Ok(None)
            }
        }
        Err(ref e) if e.kind() == io::ErrorKind::NotFound => Ok(Some(String::new())),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(windows)]
fn add_to_path(new_path: &str) -> bool {
    use {
        std::ptr,
        winapi::{
            shared::minwindef::*,
            um::winuser::{
                HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutA, WM_SETTINGCHANGE,
            },
        },
        winreg::{
            RegKey, RegValue,
            enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, RegType},
        },
    };

    let Some(old_path) =
        get_windows_path_var().unwrap_or_else(|err| panic!("Unable to get PATH: {err}"))
    else {
        return false;
    };

    if !old_path.contains(new_path) {
        let mut new_path = new_path.to_string();
        if !old_path.is_empty() {
            new_path.push(';');
            new_path.push_str(&old_path);
        }

        let root = RegKey::predef(HKEY_CURRENT_USER);
        let environment = root
            .open_subkey_with_flags("Environment", KEY_READ | KEY_WRITE)
            .unwrap_or_else(|err| panic!("Unable to open HKEY_CURRENT_USER\\Environment: {err}"));

        let reg_value = RegValue {
            bytes: string_to_winreg_bytes(&new_path),
            vtype: RegType::REG_EXPAND_SZ,
        };

        environment
            .set_raw_value("PATH", &reg_value)
            .unwrap_or_else(|err| panic!("Unable set HKEY_CURRENT_USER\\Environment\\PATH: {err}"));

        // Tell other processes to update their environment
        unsafe {
            SendMessageTimeoutA(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0_usize,
                c"Environment".as_ptr() as LPARAM,
                SMTO_ABORTIFHUNG,
                5000,
                ptr::null_mut(),
            );
        }
    }

    println!(
        "\n{}\n  {}\n\n{}",
        style("The HKEY_CURRENT_USER/Environment/PATH registry key has been modified to include:")
            .bold(),
        new_path,
        style(
            "Future applications will automatically have the correct environment, but you may \
             need to restart your current shell."
        )
        .bold()
    );
    true
}

#[cfg(unix)]
fn add_to_path(new_path: &str) -> bool {
    let shell_export_string = format!("\nexport PATH=\"{new_path}:$PATH\"");
    let mut modified_rcfiles = false;

    // Look for sh, bash, and zsh rc files
    let mut rcfiles = vec![dirs_next::home_dir().map(|p| p.join(".profile"))];
    if let Ok(shell) = std::env::var("SHELL")
        && shell.contains("zsh")
    {
        let zdotdir = std::env::var("ZDOTDIR")
            .ok()
            .map(PathBuf::from)
            .or_else(dirs_next::home_dir);
        let zprofile = zdotdir.map(|p| p.join(".zprofile"));
        rcfiles.push(zprofile);
    }

    if let Some(bash_profile) = dirs_next::home_dir().map(|p| p.join(".bash_profile")) {
        // Only update .bash_profile if it exists because creating .bash_profile
        // will cause .profile to not be read
        if bash_profile.exists() {
            rcfiles.push(Some(bash_profile));
        }
    }
    let rcfiles = rcfiles.into_iter().filter_map(|f| f.filter(|f| f.exists()));

    // For each rc file, append a PATH entry if not already present
    for rcfile in rcfiles {
        if !rcfile.exists() {
            continue;
        }

        fn read_file(path: &Path) -> io::Result<String> {
            let mut file = fs::OpenOptions::new().read(true).open(path)?;
            let mut contents = String::new();
            io::Read::read_to_string(&mut file, &mut contents)?;
            Ok(contents)
        }

        match read_file(&rcfile) {
            Err(err) => {
                println!("Unable to read {rcfile:?}: {err}");
            }
            Ok(contents) => {
                if !contents.contains(&shell_export_string) {
                    println!(
                        "Adding {} to {}",
                        style(&shell_export_string).italic(),
                        style(rcfile.to_str().unwrap()).bold()
                    );

                    fn append_file(dest: &Path, line: &str) -> io::Result<()> {
                        use std::io::Write;
                        let mut dest_file = fs::OpenOptions::new()
                            .append(true)
                            .create(true)
                            .open(dest)?;

                        writeln!(&mut dest_file, "{line}")?;

                        dest_file.sync_data()?;

                        Ok(())
                    }
                    append_file(&rcfile, &shell_export_string).unwrap_or_else(|err| {
                        println!("Unable to append to {rcfile:?}: {err}");
                    });
                    modified_rcfiles = true;
                }
            }
        }
    }

    if modified_rcfiles {
        println!(
            "\n{}\n  {}\n",
            style(
                "Close and reopen your terminal to apply the PATH changes or run the following in \
                 your existing shell:"
            )
            .bold()
            .blue(),
            shell_export_string
        );
    }

    modified_rcfiles
}

pub fn init(
    config_file: &str,
    data_dir: &str,
    no_modify_path: bool,
    explicit_release: ExplicitRelease,
    x1_release_key: Option<String>,
    x1_release_url: Option<String>,
) -> Result<(), String> {
    let mut config = Config::new(data_dir, explicit_release);
    config.x1_release_key = x1_release_key;
    config.x1_release_url = x1_release_url;
    let current_config = Config::load(config_file);
    // Review 16 nit 4: `init` without `--mldsa-release-key` keeps a pinned
    // key (and its URL) instead of dropping it silently.
    if config.x1_release_key.is_none()
        && let Ok(current_config) = &current_config
        && let Some(key_id) = &current_config.x1_release_key
    {
        println!(
            "  {WRAPPED_PRESENT}Keeping the pinned ML-DSA release key {key_id} (to remove it, \
             delete x1_release_key and x1_release_url from {config_file})"
        );
        config.x1_release_key = current_config.x1_release_key.clone();
        config.x1_release_url = current_config.x1_release_url.clone();
    }
    // Review 17 nit 1: a new key without `--mldsa-release-url` keeps the
    // stored URL.
    if config.x1_release_key.is_some()
        && config.x1_release_url.is_none()
        && let Ok(current_config) = &current_config
        && let Some(url) = &current_config.x1_release_url
    {
        println!("  {WRAPPED_PRESENT}Keeping the X1 release URL {url}");
        config.x1_release_url = Some(url.clone());
    }
    if let Ok(current_config) = current_config {
        // Write new config file only if different, so that running |agave-install init|
        // repeatedly doesn't unnecessarily re-download
        if current_config != config {
            config.save(config_file)?;
        }
    } else {
        config.save(config_file)?;
    }

    init_or_update(config_file, true, false)?;

    let path_modified = if !no_modify_path {
        add_to_path(config.active_release_bin_dir().to_str().unwrap())
    } else {
        false
    };

    if !path_modified && !no_modify_path {
        check_env_path_for_bin_dir(&config);
    }
    Ok(())
}

/// X1 (Review 16 S17): with `--mldsa-release-url <base>`, releases come
/// from `<base>/v<version>/` and `<base>/<channel>/` (each archive next to
/// its signed manifest); otherwise from the upstream hosts.
fn github_release_download_url(x1_base: Option<&str>, release_semver: &str) -> String {
    match x1_base {
        Some(base) => format!(
            "{}/v{}/solana-release-{}.tar.bz2",
            base.trim_end_matches('/'),
            release_semver,
            crate::build_env::TARGET
        ),
        None => format!(
            "https://github.com/anza-xyz/agave/releases/download/v{}/solana-release-{}.tar.bz2",
            release_semver,
            crate::build_env::TARGET
        ),
    }
}

fn release_channel_base(x1_base: Option<&str>) -> &str {
    x1_base
        .map(|base| base.trim_end_matches('/'))
        .unwrap_or("https://release.anza.xyz")
}

fn release_channel_download_url(x1_base: Option<&str>, release_channel: &str) -> String {
    format!(
        "{}/{}/solana-release-{}.tar.bz2",
        release_channel_base(x1_base),
        release_channel,
        crate::build_env::TARGET
    )
}

fn release_channel_version_url(x1_base: Option<&str>, release_channel: &str) -> String {
    format!(
        "{}/{}/solana-release-{}.yml",
        release_channel_base(x1_base),
        release_channel,
        crate::build_env::TARGET
    )
}

/// X1 SIGAUDIT NC9 (Review 16 S19): the marker written into a release
/// directory once its archive was verified against the pinned key.
/// Review 17 S3: kept outside the extracted tree (an archive installed
/// without a pin could carry a file of that name), and outside
/// `releases_dir` (whose directories `gc` takes for releases):
/// `<data dir>/x1-verified/<release dir name>.<key id>`.
fn x1_verified_dir(release_dir: &Path) -> PathBuf {
    release_dir
        .parent()
        .unwrap_or(release_dir)
        .with_file_name("x1-verified")
}

fn x1_verified_marker(release_dir: &Path, key_id: &str) -> PathBuf {
    let name = release_dir
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    x1_verified_dir(release_dir).join(format!("{name}.{}", key_id.to_ascii_lowercase()))
}

/// Review 17 S3: drop every marker of `release_dir` (before it is
/// extracted again, pinned or not).
fn x1_forget_verified(release_dir: &Path) {
    let Some(name) = release_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
    else {
        return;
    };
    let prefix = format!("{name}.");
    if let Ok(entries) = fs::read_dir(x1_verified_dir(release_dir)) {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with(&prefix) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

/// Whether `release_dir` can be used as is: it exists and, with a pinned
/// release key, was verified against that key (Review 16 S19: a cached
/// release without the marker is treated as absent and downloaded again).
fn x1_release_cached(config: &Config, release_dir: &Path) -> bool {
    release_dir.exists()
        && config
            .x1_release_key
            .as_ref()
            .is_none_or(|key_id| x1_verified_marker(release_dir, key_id).exists())
}

/// Whether the installed active release can be kept as is: without a
/// pinned release key always; with one only if the active link points into
/// `release_dir` and that directory was verified against the pinned key
/// (a key pinned after an install, e.g. after a key compromise, must not
/// leave the old release in place as "up to date").
fn x1_active_release_verified(config: &Config, release_dir: &Path) -> bool {
    if config.x1_release_key.is_none() {
        return true;
    }
    x1_release_cached(config, release_dir)
        && match (
            fs::canonicalize(config.active_release_dir()),
            fs::canonicalize(release_dir.join("solana-release")),
        ) {
            (Ok(active), Ok(release)) => active == release,
            _ => false,
        }
}

pub fn info(config_file: &str, local_info_only: bool, eval: bool) -> Result<(), String> {
    let config = Config::load(config_file)?;

    if eval {
        println!(
            "SOLANA_INSTALL_ACTIVE_RELEASE={}",
            config.active_release_dir().to_str().unwrap_or("")
        );
        let channel = match &config.explicit_release {
            ExplicitRelease::Semver(semver) => semver,
            ExplicitRelease::Channel(channel) => channel,
        };
        println!("SOLANA_INSTALL_ACTIVE_CHANNEL={channel}",);
        return Ok(());
    }

    println_name_value("Configuration:", config_file);
    println_name_value(
        "Active release directory:",
        config.active_release_dir().to_str().unwrap_or("?"),
    );

    fn print_release_version(config: &Config) {
        if let Ok(release_version) =
            load_release_version(&config.active_release_dir().join("version.yml"))
        {
            println_name_value(
                &format!("{BULLET}Release commit:"),
                short_commit(&release_version.commit),
            );
        }
    }

    match &config.explicit_release {
        ExplicitRelease::Semver(release_semver) => {
            println_name_value(&format!("{BULLET}Release version:"), release_semver);
            println_name_value(
                &format!("{BULLET}Release URL:"),
                &github_release_download_url(config.x1_release_url.as_deref(), release_semver),
            );
        }
        ExplicitRelease::Channel(release_channel) => {
            println_name_value(&format!("{BULLET}Release channel:"), release_channel);
            println_name_value(
                &format!("{BULLET}Release URL:"),
                &release_channel_download_url(config.x1_release_url.as_deref(), release_channel),
            );
        }
    }
    print_release_version(&config);

    if local_info_only {
        Ok(())
    } else {
        update(config_file, true).map(|_| ())
    }
}

#[cfg(windows)]
fn symlink_dir<P: AsRef<Path>, Q: AsRef<Path>>(src: P, dst: Q) -> std::io::Result<()> {
    std::os::windows::fs::symlink_dir(src, dst)
}
#[cfg(not(windows))]
fn symlink_dir<P: AsRef<Path>, Q: AsRef<Path>>(src: P, dst: Q) -> std::io::Result<()> {
    std::os::unix::fs::symlink(src, dst)
}

pub fn gc(config_file: &str) -> Result<(), String> {
    let config = Config::load(config_file)?;

    let entries = fs::read_dir(&config.releases_dir)
        .map_err(|err| format!("Unable to read {}: {}", config.releases_dir.display(), err))?;

    let mut releases = entries
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            entry
                .metadata()
                .ok()
                .map(|metadata| (entry.path(), metadata))
        })
        .filter_map(|(release_path, metadata)| {
            if metadata.is_dir() {
                Some((release_path, metadata))
            } else {
                None
            }
        })
        .filter_map(|(release_path, metadata)| {
            metadata
                .modified()
                .ok()
                .map(|modified_time| (release_path, modified_time))
        })
        .collect::<Vec<_>>();
    releases.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap()); // order by newest releases

    const MAX_CACHE_LEN: usize = 5;
    if releases.len() > MAX_CACHE_LEN {
        let old_releases = releases.split_off(MAX_CACHE_LEN);

        if !old_releases.is_empty() {
            let progress_bar = new_spinner_progress_bar();
            progress_bar.set_length(old_releases.len() as u64);
            progress_bar.set_style(
                ProgressStyle::default_bar()
                    .template("{spinner:.green}{wide_msg} [{bar:40.cyan/blue}] {pos}/{len} ({eta})")
                    .expect("ProgresStyle::template direct input to be correct")
                    .progress_chars("=> "),
            );
            progress_bar.set_message(format!("{RECYCLING}Removing old releases"));
            for (release, _modified_type) in old_releases {
                progress_bar.inc(1);
                let _ = fs::remove_dir_all(release);
            }
            progress_bar.finish_and_clear();
        }
    }

    Ok(())
}

#[derive(Debug, Deserialize, Serialize)]
pub struct GithubRelease {
    pub tag_name: String,
    pub prerelease: bool,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct GithubError {
    pub message: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct GithubReleases(Vec<GithubRelease>);

fn semver_of(string: &str) -> Result<semver::Version, String> {
    if string.starts_with('v') {
        semver::Version::parse(string.split_at(1).1)
    } else {
        semver::Version::parse(string)
    }
    .map_err(|err| err.to_string())
}

fn check_for_newer_github_release(
    x1_base: Option<&str>,
    current_release_semver: &str,
    semver_update_type: SemverUpdateType,
    prerelease_allowed: bool,
) -> Result<Option<String>, String> {
    let client = reqwest::blocking::Client::builder()
        .user_agent("agave-install")
        .build()
        .map_err(|err| err.to_string())?;

    // X1 (Review 16 S17): an X1 release host has no release listing; only
    // the pinned version is looked for there (`update` installs nothing
    // newer: pin a new version with `init`).
    if x1_base.is_some() {
        let download_url = github_release_download_url(x1_base, current_release_semver);
        let response = client
            .head(download_url.as_str())
            .send()
            .map_err(|err| err.to_string())?;
        return Ok((response.status() == reqwest::StatusCode::OK)
            .then(|| current_release_semver.to_string()));
    }

    // If we want a fixed version, we don't need to stress the API to check whether it exists
    if semver_update_type == SemverUpdateType::Fixed {
        let download_url = github_release_download_url(x1_base, current_release_semver);
        let response = client
            .head(download_url.as_str())
            .send()
            .map_err(|err| err.to_string())?;

        if response.status() == reqwest::StatusCode::OK {
            return Ok(Some(current_release_semver.to_string()));
        }
    }

    let version_filter = semver::VersionReq::parse(&format!(
        "{}{}",
        match semver_update_type {
            SemverUpdateType::Fixed => "=",
            SemverUpdateType::Patch => "~",
            SemverUpdateType::_Minor => "^",
        },
        current_release_semver
    ))
    .ok();

    let mut page = 1;
    const PER_PAGE: usize = 100;
    let mut all_releases = vec![];
    let mut releases = vec![];

    while page == 1 || releases.len() == PER_PAGE {
        let url = reqwest::Url::parse_with_params(
            "https://api.github.com/repos/anza-xyz/agave/releases",
            [
                ("per_page", &format!("{PER_PAGE}")),
                ("page", &format!("{page}")),
            ],
        )
        .unwrap();
        let request = client.get(url).build().map_err(|err| err.to_string())?;
        let response = client.execute(request).map_err(|err| err.to_string())?;

        if response.status() == reqwest::StatusCode::OK {
            releases = response
                .json::<GithubReleases>()
                .map_err(|err| err.to_string())?
                .0
                .into_iter()
                .filter_map(
                    |GithubRelease {
                         tag_name,
                         prerelease,
                     }| {
                        if let Ok(version) = semver_of(&tag_name)
                            && (prerelease_allowed || !prerelease)
                            && version_filter
                                .as_ref()
                                .is_none_or(|version_filter| version_filter.matches(&version))
                        {
                            return Some(version);
                        }
                        None
                    },
                )
                .collect::<Vec<_>>();
            all_releases.extend_from_slice(&releases);
            page += 1;
        } else {
            return Err(response
                .json::<GithubError>()
                .map_err(|err| err.to_string())?
                .message);
        }
    }

    all_releases.sort();
    Ok(all_releases.pop().map(|r| r.to_string()))
}

#[derive(Debug, PartialEq, Eq)]
pub enum SemverUpdateType {
    Fixed,
    Patch,
    _Minor,
}

/// Review 16 nit 5: the most bytes read of a manifest or its signature.
const X1_MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// X1 SIGAUDIT NC9: download `<url>.x1-manifest` and its signature and check
/// the downloaded archive against them (`crate::x1_release`), and (Review 16
/// S18) that the manifest is of `expected_release` when given.
fn x1_verify_release_archive(
    key_id: &str,
    download_url: &str,
    archive: &Path,
    archive_sha256: &Hash,
    expected_release: Option<&str>,
) -> Result<(), String> {
    let (manifest_url, signature_url) = crate::x1_release::manifest_urls(download_url);
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|err| err.to_string())?;
    let fetch = |url: &str| -> Result<Vec<u8>, String> {
        let response = client
            .get(url)
            .send()
            .and_then(|response| response.error_for_status())
            .map_err(|err| format!("Unable to download {url}: {err}"))?;
        let mut bytes = Vec::new();
        response
            .take(X1_MAX_MANIFEST_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|err| format!("Unable to download {url}: {err}"))?;
        if bytes.len() as u64 > X1_MAX_MANIFEST_BYTES {
            return Err(format!("{url}: more than {X1_MAX_MANIFEST_BYTES} bytes"));
        }
        Ok(bytes)
    };
    let manifest = fetch(&manifest_url)?;
    let signature = fetch(&signature_url)?;
    let archive_name = Url::parse(download_url)
        .ok()
        .and_then(|url| url.path_segments()?.next_back().map(str::to_string))
        .ok_or_else(|| format!("{download_url}: no archive file name"))?;
    let archive_size = fs::metadata(archive)
        .map_err(|err| format!("Unable to read {archive:?}: {err}"))?
        .len();
    crate::x1_release::verify(
        key_id,
        &manifest,
        &signature,
        &archive_name,
        &archive_sha256.to_bytes(),
        archive_size,
        expected_release,
    )
}

pub fn update(config_file: &str, check_only: bool) -> Result<bool, String> {
    init_or_update(config_file, false, check_only)
}

pub fn init_or_update(config_file: &str, is_init: bool, check_only: bool) -> Result<bool, String> {
    let mut config = Config::load(config_file)?;

    let (updated_version, download_url_and_sha256, release_dir) = match &config.explicit_release {
        ExplicitRelease::Semver(current_release_semver) => {
            let release_dir = config.release_dir(current_release_semver);
            if is_init && x1_release_cached(&config, &release_dir) {
                (current_release_semver.to_owned(), None, release_dir)
            } else {
                let progress_bar = new_spinner_progress_bar();
                progress_bar.set_message(format!("{LOOKING_GLASS}Checking for updates..."));

                let semver_update_type = if is_init {
                    SemverUpdateType::Fixed
                } else {
                    SemverUpdateType::Patch
                };
                let github_release = check_for_newer_github_release(
                    config.x1_release_url.as_deref(),
                    current_release_semver,
                    semver_update_type,
                    is_init,
                )?;

                progress_bar.finish_and_clear();

                match github_release {
                    None => {
                        return Err(format!("Unknown release: {current_release_semver}"));
                    }
                    Some(release_semver) => {
                        if release_semver == *current_release_semver
                            && let Ok(active_release_version) = load_release_version(
                                &config.active_release_dir().join("version.yml"),
                            )
                            && format!("v{current_release_semver}")
                                == active_release_version.channel
                            && x1_active_release_verified(
                                &config,
                                &config.release_dir(&release_semver),
                            )
                        {
                            println!(
                                "Install is up to date. {release_semver} is the latest compatible \
                                 release"
                            );
                            return Ok(false);
                        }
                        config.explicit_release = ExplicitRelease::Semver(release_semver.clone());

                        let release_dir = config.release_dir(&release_semver);
                        let download_url_and_sha256 = if x1_release_cached(&config, &release_dir) {
                            // Release already present in the cache
                            None
                        } else {
                            Some((
                                github_release_download_url(
                                    config.x1_release_url.as_deref(),
                                    &release_semver,
                                ),
                                None,
                            ))
                        };
                        (release_semver, download_url_and_sha256, release_dir)
                    }
                }
            }
        }
        ExplicitRelease::Channel(release_channel) => {
            let version_url =
                release_channel_version_url(config.x1_release_url.as_deref(), release_channel);

            let (_temp_dir, temp_file, _temp_archive_sha256) = download_to_temp(&version_url, None)
                .map_err(|err| format!("Unable to download {version_url}: {err}"))?;

            let update_release_version = load_release_version(&temp_file)?;
            // S14: the channel's version.yml is not signed, and its commit
            // names a directory under `releases/` (later removed and
            // replaced): only a full git commit id.
            check_release_commit(&update_release_version.commit)?;

            let release_id = format!("{}-{}", release_channel, update_release_version.commit);
            let release_dir = config.release_dir(&release_id);
            let current_release_version_yml =
                release_dir.join("solana-release").join("version.yml");

            let download_url =
                release_channel_download_url(config.x1_release_url.as_deref(), release_channel);

            if !current_release_version_yml.exists() || !x1_release_cached(&config, &release_dir) {
                (
                    format!(
                        "{} commit {}",
                        release_channel,
                        &update_release_version.commit[0..7]
                    ),
                    Some((download_url, None)),
                    release_dir,
                )
            } else {
                let current_release_version = load_release_version(&current_release_version_yml)?;
                if update_release_version.commit == current_release_version.commit {
                    if let Ok(active_release_version) =
                        load_release_version(&config.active_release_dir().join("version.yml"))
                        && current_release_version.commit == active_release_version.commit
                        && x1_active_release_verified(&config, &release_dir)
                    {
                        // Same version, no update required
                        println!(
                            "Install is up to date. {} is the latest commit for {}",
                            short_commit(&active_release_version.commit),
                            release_channel
                        );
                        return Ok(false);
                    }

                    // Release already present in the cache
                    (
                        format!(
                            "{} commit {}",
                            release_channel,
                            &update_release_version.commit[0..7]
                        ),
                        None,
                        release_dir,
                    )
                } else {
                    (
                        format!(
                            "{} (from {})",
                            &update_release_version.commit[0..7],
                            short_commit(&current_release_version.commit),
                        ),
                        Some((download_url, None)),
                        release_dir,
                    )
                }
            }
        }
    };

    if check_only {
        println!(
            "  {}{}",
            WRAPPED_PRESENT,
            style(format!("Update available: {updated_version}")).bold()
        );
        return Ok(true);
    }

    if let Some((download_url, archive_sha256)) = download_url_and_sha256 {
        let (_temp_dir, temp_archive, temp_archive_sha256) =
            download_to_temp(&download_url, archive_sha256.as_ref())
                .map_err(|err| format!("Unable to download {download_url}: {err}"))?;
        // X1 SIGAUDIT NC9: with a pinned release key, the archive must be in
        // a manifest that key signed.
        if let Some(key_id) = &config.x1_release_key {
            // Review 16 S18: on the semver path the manifest must be of the
            // requested version (an older archive with its genuine manifest
            // has the same file name). The channel path has no such binding.
            let expected_release = match &config.explicit_release {
                ExplicitRelease::Semver(semver) => Some(format!("v{semver}")),
                ExplicitRelease::Channel(_) => None,
            };
            x1_verify_release_archive(
                key_id,
                &download_url,
                &temp_archive,
                &temp_archive_sha256,
                expected_release.as_deref(),
            )?;
            println!("  {WRAPPED_PRESENT}ML-DSA release signature verified ({key_id})");
        }
        x1_forget_verified(&release_dir);
        extract_release_archive(&temp_archive, &release_dir).map_err(|err| {
            format!("Unable to extract {temp_archive:?} to {release_dir:?}: {err}")
        })?;
        if let Some(key_id) = &config.x1_release_key {
            let marker = x1_verified_marker(&release_dir, key_id);
            fs::create_dir_all(x1_verified_dir(&release_dir))
                .and_then(|()| fs::write(&marker, b""))
                .map_err(|err| format!("Unable to write {marker:?}: {err}"))?;
        }
    }

    // Review 16 S19: nothing unverified is activated under a pinned key.
    if config.x1_release_key.is_some() && !x1_release_cached(&config, &release_dir) {
        return Err(format!(
            "{release_dir:?} was not verified against the pinned ML-DSA release key"
        ));
    }

    let release_target = load_release_target(&release_dir)
        .map_err(|err| format!("Unable to load release target from {release_dir:?}: {err}"))?;

    if release_target != crate::build_env::TARGET {
        return Err(format!("Incompatible update target: {release_target}"));
    }

    // Trigger an update to the modification time for `release_dir`
    {
        let path = &release_dir.join(".touch");
        let _ = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path);
        let _ = fs::remove_file(path);
    }

    let _ = fs::remove_dir_all(config.active_release_dir());
    symlink_dir(
        release_dir.join("solana-release"),
        config.active_release_dir(),
    )
    .map_err(|err| match err.raw_os_error() {
        #[cfg(windows)]
        Some(os_err) if os_err == winapi::shared::winerror::ERROR_PRIVILEGE_NOT_HELD as i32 => {
            "You need to run this command with administrator privileges.".to_string()
        }
        _ => format!(
            "Unable to symlink {:?} to {:?}: {}",
            release_dir,
            config.active_release_dir(),
            err
        ),
    })?;

    config.save(config_file)?;
    gc(config_file)?;

    if is_init {
        println!(
            "  {}{}",
            SPARKLE,
            style(format!("{updated_version} initialized")).bold()
        );
    } else {
        println!(
            "  {}{}",
            SPARKLE,
            style(format!("Update successful to {updated_version}")).bold()
        );
    }
    Ok(true)
}

pub fn run(
    config_file: &str,
    program_name: &str,
    program_arguments: Vec<&str>,
) -> Result<(), String> {
    let config = Config::load(config_file)?;

    let mut full_program_path = config.active_release_bin_dir().join(program_name);
    if cfg!(windows) && full_program_path.extension().is_none() {
        full_program_path.set_extension("exe");
    }

    if !full_program_path.exists() {
        return Err(format!(
            "{} does not exist",
            full_program_path.to_str().unwrap()
        ));
    }

    let mut child_option: Option<std::process::Child> = None;
    let mut now = Instant::now();

    let (signal_sender, signal_receiver) = unbounded();
    ctrlc::set_handler(move || {
        let _ = signal_sender.send(());
    })
    .expect("Error setting Ctrl-C handler");

    loop {
        child_option = match child_option {
            Some(mut child) => match child.try_wait() {
                Ok(Some(status)) => {
                    println_name_value(
                        &format!("{program_name} exited with:"),
                        &status.to_string(),
                    );
                    None
                }
                Ok(None) => Some(child),
                Err(err) => {
                    eprintln!("Error attempting to wait for program to exit: {err}");
                    None
                }
            },
            None => {
                match std::process::Command::new(&full_program_path)
                    .args(&program_arguments)
                    .spawn()
                {
                    Ok(child) => Some(child),
                    Err(err) => {
                        eprintln!("Failed to spawn {program_name}: {err:?}");
                        None
                    }
                }
            }
        };

        if now.elapsed().as_secs() > config.update_poll_secs {
            match update(config_file, false) {
                Ok(true) => {
                    // Update successful, kill current process so it will be restart
                    if let Some(ref mut child) = child_option {
                        stop_process(child).unwrap_or_else(|err| {
                            eprintln!("Failed to stop child: {err:?}");
                        });
                    }
                }
                Ok(false) => {} // No update available
                Err(err) => {
                    eprintln!("Failed to apply update: {err:?}");
                }
            };
            now = Instant::now();
        }

        if let Ok(()) = signal_receiver.recv_timeout(Duration::from_secs(1)) {
            // Handle SIGTERM...
            if let Some(ref mut child) = child_option {
                stop_process(child).unwrap_or_else(|err| {
                    eprintln!("Failed to stop child: {err:?}");
                });
            }
            std::process::exit(0);
        }
    }
}

pub fn list(config_file: &str) -> Result<(), String> {
    let config = Config::load(config_file)?;

    let entries = fs::read_dir(&config.releases_dir).map_err(|err| {
        format!(
            "Failed to read install directory, double check that your configuration file is \
             correct: {err}"
        )
    })?;

    let current_version =
        load_release_version(&config.active_release_dir().join("version.yml"))?.channel;

    for entry in entries {
        match entry {
            Ok(entry) => {
                let dir_name = entry.file_name();
                let current = if current_version.contains(dir_name.to_string_lossy().as_ref()) {
                    " (current)"
                } else {
                    ""
                };
                println!("{}{}", dir_name.to_string_lossy(), current);
            }
            Err(err) => {
                eprintln!("error listing installed versions: {err:?}");
            }
        };
    }
    Ok(())
}

#[cfg(test)]
mod x1_tests {
    use super::*;

    /// S14: a channel's version.yml commit is used in a path only as a full
    /// git commit id.
    #[test]
    fn x1_release_commit_must_be_a_commit_id() {
        assert!(check_release_commit(&"0123456789abcdefABCDEF".repeat(2)[..40]).is_ok());
        for commit in [
            "",
            "0123456",
            "../../../../home/user/.ssh/xxxxxxxxxxxxx",
            &"a".repeat(41),
            &format!("{}/", "a".repeat(39)),
            &format!("{}g", "a".repeat(39)),
        ] {
            assert!(check_release_commit(commit).is_err(), "{commit:?}");
        }
    }

    /// PR4 review N-2: a short (or non-ASCII) commit is displayed whole
    /// instead of panicking.
    #[test]
    fn x1_short_commit_does_not_panic() {
        assert_eq!(short_commit(&"a".repeat(40)), "aaaaaaa");
        assert_eq!(short_commit("0123456"), "0123456");
        assert_eq!(short_commit("012345"), "012345");
        assert_eq!(short_commit("abc"), "abc");
        assert_eq!(short_commit(""), "");
        assert_eq!(short_commit("abcdeféxyz"), "abcdeféxyz");
    }

    /// Review 16 S17 and S19: release URLs follow the X1 base URL, and a
    /// cached release is used under a pinned key only with its marker.
    #[test]
    fn x1_release_urls_and_verified_cache() {
        let base = Some("https://releases.example/x1/");
        assert!(
            github_release_download_url(base, "4.1.0-x1")
                .starts_with("https://releases.example/x1/v4.1.0-x1/solana-release-")
        );
        assert!(
            release_channel_version_url(base, "stable")
                .starts_with("https://releases.example/x1/stable/solana-release-")
        );
        assert!(github_release_download_url(None, "4.1.0").starts_with("https://github.com/"));

        let data_dir = TempDir::new().unwrap();
        let mut config = Config::new(
            data_dir.path().to_str().unwrap(),
            ExplicitRelease::Semver("4.1.0-x1".to_string()),
        );
        let release_dir = config.release_dir("4.1.0-x1");
        assert!(!x1_release_cached(&config, &release_dir));
        fs::create_dir_all(&release_dir).unwrap();
        assert!(x1_release_cached(&config, &release_dir));
        let key_id = "ab".repeat(32);
        config.x1_release_key = Some(key_id.to_uppercase());
        assert!(!x1_release_cached(&config, &release_dir));
        // Review 17 S3: a marker inside the extracted tree (an unpinned
        // archive can carry one) does not count.
        fs::write(release_dir.join(format!(".x1-verified-{key_id}")), b"").unwrap();
        assert!(!x1_release_cached(&config, &release_dir));
        let marker = x1_verified_marker(&release_dir, &key_id);
        assert!(!marker.starts_with(&release_dir) && !marker.starts_with(&config.releases_dir));
        fs::create_dir_all(marker.parent().unwrap()).unwrap();
        fs::write(&marker, b"").unwrap();
        assert!(x1_release_cached(&config, &release_dir));
        // Another pinned key: verified again.
        config.x1_release_key = Some("cd".repeat(32));
        assert!(!x1_release_cached(&config, &release_dir));
        // Extracted again: its markers are gone, another release's stay.
        let other_dir = config.release_dir("4.1.0-x1-other");
        fs::create_dir_all(&other_dir).unwrap();
        let other_marker = x1_verified_marker(&other_dir, &key_id);
        fs::write(&other_marker, b"").unwrap();
        x1_forget_verified(&release_dir);
        assert!(!marker.exists() && other_marker.exists());
    }

    /// Answers every HTTP request with an empty 200, for the X1 release
    /// host's HEAD check.
    fn x1_ok_server() -> String {
        use std::{io::Write, net::TcpListener};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        format!("http://{addr}/")
    }

    /// PR4 e2e S2: under a pinned release key, an active release of the
    /// requested version is "up to date" only if the active link points into
    /// a release directory verified against that key.
    #[test]
    fn x1_update_does_not_keep_an_unverified_active_release() {
        let data_dir = TempDir::new().unwrap();
        let config_file = data_dir.path().join("config.yml");
        let config_file = config_file.to_str().unwrap();
        let mut config = Config::new(
            data_dir.path().to_str().unwrap(),
            ExplicitRelease::Semver("4.1.0-x1".to_string()),
        );
        config.x1_release_url = Some(x1_ok_server());
        let key_id = "ab".repeat(32);
        config.x1_release_key = Some(key_id.clone());
        let write_release = |release_dir: &Path| {
            let solana_release = release_dir.join("solana-release");
            fs::create_dir_all(&solana_release).unwrap();
            fs::write(
                solana_release.join("version.yml"),
                format!(
                    "target: {}\ncommit: {}\nchannel: v4.1.0-x1\n",
                    crate::build_env::TARGET,
                    "1".repeat(40)
                ),
            )
            .unwrap();
        };
        let release_dir = config.release_dir("4.1.0-x1");
        write_release(&release_dir);
        symlink_dir(
            release_dir.join("solana-release"),
            config.active_release_dir(),
        )
        .unwrap();
        config.save(config_file).unwrap();

        // Installed before the key was pinned: no marker, so not up to date
        // (`check_only` reports the update instead of downloading it).
        assert_eq!(init_or_update(config_file, false, true), Ok(true));

        // Verified against the pinned key: up to date.
        let marker = x1_verified_marker(&release_dir, &key_id);
        fs::create_dir_all(marker.parent().unwrap()).unwrap();
        fs::write(&marker, b"").unwrap();
        assert_eq!(init_or_update(config_file, false, true), Ok(false));

        // The active link points elsewhere (an unverified copy of the same
        // version): not up to date.
        let other_dir = data_dir.path().join("elsewhere");
        write_release(&other_dir);
        fs::remove_file(config.active_release_dir())
            .or_else(|_| fs::remove_dir(config.active_release_dir()))
            .unwrap();
        symlink_dir(
            other_dir.join("solana-release"),
            config.active_release_dir(),
        )
        .unwrap();
        assert_eq!(init_or_update(config_file, false, true), Ok(true));

        // Without a pinned key the active release is kept as before.
        let mut config = Config::load(config_file).unwrap();
        config.x1_release_key = None;
        config.save(config_file).unwrap();
        assert_eq!(init_or_update(config_file, false, true), Ok(false));
    }
}
