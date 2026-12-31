use crate::updater::apply::write_ps1_with_utf8_bom;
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
