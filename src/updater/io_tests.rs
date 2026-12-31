#[cfg(unix)]
use crate::updater::apply::chmod_regular_file_0755;
use crate::updater::apply::{write_ps1_with_utf8_bom, write_watchdog_disabled_flag};
use crate::updater::github::{sha256_file_hex, sha256_hex};

struct TempDirGuard(std::path::PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn write_ps1_with_utf8_bom_rejects_symlinks_and_dirs() {
    let dir = TempDirGuard(std::env::temp_dir().join(format!(
        "mini_mcp_bom_guard_176_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    std::fs::create_dir_all(&dir.0).unwrap();

    let sub = dir.0.join("subdir");
    std::fs::create_dir_all(&sub).unwrap();
    assert!(
        write_ps1_with_utf8_bom(&sub, "Write-Host 'x'\n").is_err(),
        "writing ps1 onto a directory must fail"
    );

    #[cfg(unix)]
    {
        let victim = dir.0.join("victim.ps1");
        std::fs::write(&victim, b"untouched").unwrap();
        let link = dir.0.join("link.ps1");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(
            write_ps1_with_utf8_bom(&link, "Write-Host 'clobber'\n").is_err(),
            "writing ps1 through a symlink must be rejected"
        );
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
    }
}

#[test]
fn sha256_file_hex_hashes_regular_and_rejects_missing_dir_and_unix_fifo() {
    let dir = TempDirGuard(std::env::temp_dir().join(format!(
        "mini_mcp_sha256_176_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    std::fs::create_dir_all(&dir.0).unwrap();

    let regular = dir.0.join("payload.bin");
    std::fs::write(&regular, b"computer-use-mini-176").unwrap();
    assert_eq!(
        sha256_file_hex(&regular).expect("regular file hash"),
        sha256_hex(b"computer-use-mini-176")
    );

    let missing_err = sha256_file_hex(&dir.0.join("does_not_exist.bin")).unwrap_err();
    assert_eq!(missing_err.kind(), std::io::ErrorKind::NotFound);

    let sub = dir.0.join("subdir");
    std::fs::create_dir_all(&sub).unwrap();
    assert!(
        sha256_file_hex(&sub).is_err(),
        "directory must fail closed in sha256_file_hex"
    );

    #[cfg(unix)]
    {
        let fifo = dir.0.join("payload.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo should run on unix");
        assert!(status.success(), "mkfifo must succeed");
        let fifo_clone = fifo.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let res = sha256_file_hex(&fifo_clone);
            let _ = tx.send(res);
        });
        let res = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("sha256_file_hex must not block on a Unix FIFO");
        assert!(
            res.is_err(),
            "Unix FIFO must fail closed in sha256_file_hex"
        );
    }
}

#[test]
fn write_watchdog_disabled_flag_atomic_and_rejects_symlink_and_dir() {
    let dir = TempDirGuard(std::env::temp_dir().join(format!(
        "mini_mcp_watchdog_flag_178_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    std::fs::create_dir_all(&dir.0).unwrap();

    let flag = dir.0.join("watchdog.disabled");
    assert!(!write_watchdog_disabled_flag(&flag, false).expect("write pause flag"));
    assert_eq!(std::fs::read_to_string(&flag).unwrap(), "paused\n");
    assert!(write_watchdog_disabled_flag(&flag, true).expect("remove pause flag"));
    assert!(!flag.exists());

    let sub = dir.0.join("subdir");
    std::fs::create_dir_all(&sub).unwrap();
    assert!(
        write_watchdog_disabled_flag(&sub, false).is_err(),
        "writing watchdog flag onto a directory must fail"
    );

    #[cfg(unix)]
    {
        let victim = dir.0.join("victim.txt");
        std::fs::write(&victim, b"untouched").unwrap();
        let link = dir.0.join("watchdog_link");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(
            write_watchdog_disabled_flag(&link, false).is_err(),
            "writing watchdog flag through a symlink must be rejected"
        );
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
    }
}

#[cfg(unix)]
#[test]
fn chmod_regular_file_0755_sets_mode_and_rejects_symlink_dir_and_fifo() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDirGuard(std::env::temp_dir().join(format!(
        "mini_mcp_chmod_0755_178_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    std::fs::create_dir_all(&dir.0).unwrap();

    let bin = dir.0.join("mini-mcpd");
    std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o644)).unwrap();
    chmod_regular_file_0755(&bin).expect("chmod regular staged binary");
    let mode = std::fs::metadata(&bin).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o755);

    let sub = dir.0.join("subdir");
    std::fs::create_dir_all(&sub).unwrap();
    assert!(
        chmod_regular_file_0755(&sub).is_err(),
        "directory must be rejected by chmod_regular_file_0755"
    );

    let victim = dir.0.join("victim.bin");
    std::fs::write(&victim, b"secret").unwrap();
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
    let link = dir.0.join("staged_link");
    std::os::unix::fs::symlink(&victim, &link).unwrap();
    assert!(
        chmod_regular_file_0755(&link).is_err(),
        "symlink must be rejected by chmod_regular_file_0755"
    );
    let victim_mode = std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        victim_mode, 0o600,
        "symlink target permissions must remain untouched"
    );

    let fifo = dir.0.join("staged.fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo should run on unix");
    assert!(status.success(), "mkfifo must succeed");
    let fifo_clone = fifo.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let res = chmod_regular_file_0755(&fifo_clone);
        let _ = tx.send(res);
    });
    let res = rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("chmod_regular_file_0755 must not block on a Unix FIFO");
    assert!(
        res.is_err(),
        "Unix FIFO must be rejected by chmod_regular_file_0755"
    );
}
