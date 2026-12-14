use super::tunnel::find_cloudflared_path;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, TryLockError};

const MANUAL_URL: &str = "https://developers.cloudflare.com/tunnel/downloads/";
static INSTALL_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, serde::Serialize)]
pub(super) struct CloudflaredInstallStatus {
    pub available: bool,
    pub in_progress: bool,
    pub manual_url: &'static str,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum InstallError {
    InProgress,
    ManualRequired,
    Failed(&'static str),
}

impl fmt::Display for InstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InProgress => "Cloudflare Tunnel is already being installed.",
            Self::ManualRequired => {
                "One-click installation is unavailable. Use the official download instructions."
            }
            Self::Failed(message) => message,
        })
    }
}

pub(super) fn cloudflared_install_status() -> CloudflaredInstallStatus {
    CloudflaredInstallStatus {
        available: package_manager().is_some(),
        in_progress: matches!(INSTALL_LOCK.try_lock(), Err(TryLockError::WouldBlock)),
        manual_url: MANUAL_URL,
    }
}

#[cfg(windows)]
fn package_manager() -> Option<PathBuf> {
    use std::os::windows::fs::MetadataExt;

    const REPARSE_POINT: u32 = 0x0400;
    let local_app_data = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
    if !local_app_data.is_absolute() {
        return None;
    }

    // Use Microsoft's App Installer alias instead of searching PATH or the working directory.
    let winget = local_app_data
        .join("Microsoft")
        .join("WindowsApps")
        .join("Microsoft.DesktopAppInstaller_8wekyb3d8bbwe")
        .join("winget.exe");
    let metadata = std::fs::symlink_metadata(&winget).ok()?;
    (!metadata.is_dir() && metadata.file_attributes() & REPARSE_POINT != 0).then_some(winget)
}

#[cfg(target_os = "linux")]
pub(super) fn linuxbrew_bin() -> PathBuf {
    Path::new("/home")
        .join("linuxbrew")
        .join(".linuxbrew")
        .join("bin")
}

#[cfg(not(windows))]
fn package_manager() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    let candidates = ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"];
    #[cfg(target_os = "linux")]
    let brew = linuxbrew_bin().join("brew");
    #[cfg(target_os = "linux")]
    let candidates = [brew.as_path()];
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let candidates: [&str; 0] = [];

    candidates
        .into_iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
}

fn install_command(program: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use super::tunnel::managed_cloudflared_install_dir;
        use std::os::windows::process::CommandExt;

        cmd.creation_flags(0x0800_0000).args([
            "install",
            "--id",
            "Cloudflare.cloudflared",
            "--exact",
            "--source",
            "winget",
            "--scope",
            "user",
            "--installer-type",
            "portable",
            "--accept-package-agreements",
            "--accept-source-agreements",
            "--disable-interactivity",
            "--no-upgrade",
        ]);
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
            let install_dir = managed_cloudflared_install_dir(Path::new(&local_app_data));
            cmd.arg("--location").arg(install_dir);
        }
    }
    #[cfg(not(windows))]
    cmd.args(["install", "--formula", "homebrew/core/cloudflared"])
        .env("NONINTERACTIVE", "1")
        .env("HOMEBREW_NO_ASK", "1")
        .env("HOMEBREW_NO_AUTO_UPDATE", "1")
        .env("HOMEBREW_NO_INSTALL_CLEANUP", "1")
        .env("HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK", "1");

    cmd
}

fn run_installer(mut cmd: Command) -> Result<(), InstallError> {
    let status = cmd.status().map_err(|error| {
        tracing::warn!(%error, "Could not start the Cloudflare Tunnel package manager");
        InstallError::Failed(
            "The package manager could not start. Use the official download instructions.",
        )
    })?;
    if !status.success() {
        tracing::warn!(%status, "Cloudflare Tunnel package manager exited unsuccessfully");
        return Err(InstallError::Failed(
            "The package manager could not install Cloudflare Tunnel. Use the official download instructions.",
        ));
    }
    Ok(())
}

pub(super) fn install_cloudflared() -> Result<(), InstallError> {
    let _install_guard = match INSTALL_LOCK.try_lock() {
        Ok(guard) => guard,
        Err(TryLockError::WouldBlock) => return Err(InstallError::InProgress),
        Err(TryLockError::Poisoned(error)) => error.into_inner(),
    };

    if find_cloudflared_path().is_some() {
        return Ok(());
    }

    let program = package_manager().ok_or(InstallError::ManualRequired)?;
    run_installer(install_command(&program))?;
    if find_cloudflared_path().is_none() {
        return Err(InstallError::Failed(
            "The package manager finished, but the app could not find Cloudflare Tunnel. Use the official download instructions.",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installer_targets_only_the_cloudflare_package() {
        let program = Path::new("package-manager");
        let command = install_command(program);
        assert_eq!(command.get_program(), program.as_os_str());

        let args: Vec<_> = command.get_args().collect();
        #[cfg(windows)]
        {
            let required_args = [
                "install",
                "--id",
                "Cloudflare.cloudflared",
                "--exact",
                "--source",
                "winget",
                "--scope",
                "user",
                "--installer-type",
                "portable",
                "--accept-package-agreements",
                "--accept-source-agreements",
                "--disable-interactivity",
                "--no-upgrade",
            ];
            assert_eq!(&args[..required_args.len()], required_args);
            if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
                let install_dir = Path::new(&local_app_data)
                    .join("computer-use-mini")
                    .join("cloudflared");
                assert_eq!(args[required_args.len()], "--location");
                assert_eq!(args[required_args.len() + 1], install_dir.as_os_str());
            }
        }
        #[cfg(not(windows))]
        assert_eq!(args, ["install", "--formula", "homebrew/core/cloudflared"]);
    }

    #[test]
    fn simultaneous_install_is_rejected_and_reported_as_running() {
        let guard = INSTALL_LOCK.lock().unwrap();
        let status = cloudflared_install_status();
        assert!(status.in_progress);
        assert_eq!(
            status.manual_url,
            "https://developers.cloudflare.com/tunnel/downloads/"
        );
        assert_eq!(install_cloudflared(), Err(InstallError::InProgress));
        drop(guard);
        assert!(!cloudflared_install_status().in_progress);
    }
}
