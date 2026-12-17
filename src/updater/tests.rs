use super::apply::{
    binary_asset_name_for, build_unix_rollback_watchdog_script, find_extracted_entry,
    resolve_extension_dir, sh_single_quote, swap_extension_dir_atomic, validate_archive_entry_path,
    validate_tar_listing, validate_zip_listing, version_output_matches,
};
use super::github::{
    format_github_api_error, is_allowed_github_url, is_newer, is_valid_release_tag,
    is_valid_repo_slug, parse_semver, parse_sha256sums, sha256_hex, verify_sha256,
};
use std::fs;

#[test]
fn sha256_nist_test_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn verify_sha256_constant_time_match_and_mismatch() {
    let payload = b"computer-use-mini release archive";
    let digest = sha256_hex(payload);

    assert!(verify_sha256(payload, &digest));
    assert!(verify_sha256(payload, &digest.to_uppercase()));
    assert!(verify_sha256(payload, &format!("  {digest}\n")));

    let mut wrong = digest.clone();
    let replacement = if wrong.ends_with('0') { '1' } else { '0' };
    wrong.pop();
    wrong.push(replacement);
    assert!(!verify_sha256(payload, &wrong));
    assert!(!verify_sha256(payload, "not-a-valid-hex-digest"));
    assert!(!verify_sha256(payload, ""));
}

#[test]
fn parse_semver_and_is_newer_ordering() {
    assert_eq!(
        parse_semver("0.9.10"),
        Some((0, 9, 10, true, String::new()))
    );
    assert_eq!(
        parse_semver("v1.12.34"),
        Some((1, 12, 34, true, String::new()))
    );
    assert_eq!(
        parse_semver("v0.10.0-rc.1"),
        Some((0, 10, 0, false, "rc.1".to_string()))
    );
    assert_eq!(
        parse_semver("v0.10.0+build.5"),
        Some((0, 10, 0, true, String::new()))
    );
    assert_eq!(parse_semver("not-semver"), None);
    assert_eq!(parse_semver("1.2"), None);
    assert_eq!(parse_semver("1.2.3.4"), None);

    assert!(is_newer("v0.10.0", "0.9.10"));
    assert!(is_newer("0.9.11", "v0.9.10"));
    assert!(is_newer("v1.0.0", "0.99.99"));
    assert!(!is_newer("0.9.10", "v0.9.10"));
    assert!(!is_newer("0.9.9", "0.9.10"));

    assert!(is_newer("v0.10.0", "v0.10.0-rc.1"));
    assert!(!is_newer("v0.10.0-rc.1", "v0.10.0"));

    assert!(is_newer("0.10.0-rc.2", "0.10.0-rc.1"));
    assert!(is_newer("0.10.0-rc.10", "0.10.0-rc.2"));
    assert!(!is_newer("0.10.0-rc.1", "0.10.0-rc.2"));
    assert!(is_newer("0.10.0-beta.1", "0.10.0-alpha.9"));

    assert!(!is_newer("invalid", "0.9.10"));
    assert!(!is_newer("0.9.11", "invalid"));
}

#[test]
fn parse_sha256sums_handles_standard_binary_crlf_and_malformed_lines() {
    let h1 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let h2 = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
    let h3 = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";

    let input = format!(
        "# Release checksums\r\n\
         {h1}  computer-use-mini-linux-x86_64.tar.gz\r\n\
         {h2} *computer-use-mini-windows-x86_64.zip\r\n\
         {h3}  ./computer-use-mini-chrome-extension.zip\n\
         \n\
         not_a_hash  ignored.bin\n\
         {h1}\n\
         gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg  badhex.bin\n"
    );

    let map = parse_sha256sums(&input);
    assert_eq!(map.len(), 3);
    assert_eq!(
        map.get("computer-use-mini-linux-x86_64.tar.gz")
            .map(String::as_str),
        Some(h1)
    );
    assert_eq!(
        map.get("computer-use-mini-windows-x86_64.zip")
            .map(String::as_str),
        Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        map.get("computer-use-mini-chrome-extension.zip")
            .map(String::as_str),
        Some(h3)
    );
    assert!(!map.contains_key("ignored.bin"));
    assert!(!map.contains_key("badhex.bin"));
}

#[test]
fn is_valid_release_tag_accepts_semver_and_rejects_traversal_or_injection() {
    assert!(is_valid_release_tag("v0.10.0"));
    assert!(is_valid_release_tag("0.10.0-rc.1+build.42"));
    assert!(is_valid_release_tag("v1.2.3_beta-1"));

    assert!(!is_valid_release_tag(""));
    assert!(!is_valid_release_tag("   "));
    assert!(!is_valid_release_tag("."));
    assert!(!is_valid_release_tag(".hidden"));
    assert!(!is_valid_release_tag("../latest"));
    assert!(!is_valid_release_tag("v0.10.0/../other"));
    assert!(!is_valid_release_tag("v0.10.0/extra"));
    assert!(!is_valid_release_tag("v0.10.0?foo=bar"));
    assert!(!is_valid_release_tag("v0.10.0#frag"));
    assert!(!is_valid_release_tag("v0.10.0 bad"));
    assert!(!is_valid_release_tag(&"a".repeat(65)));
}

#[test]
fn repo_slug_and_github_url_allowlist_enforce_strict_boundaries() {
    assert!(is_valid_repo_slug("joenayer/computer-use-mini"));
    assert!(is_valid_repo_slug("org_1/repo.name-2"));
    assert!(!is_valid_repo_slug(""));
    assert!(!is_valid_repo_slug("noslash"));
    assert!(!is_valid_repo_slug("a/b/c"));
    assert!(!is_valid_repo_slug("owner/repo?foo=bar"));
    assert!(!is_valid_repo_slug("owner/repo#frag"));
    assert!(!is_valid_repo_slug("../evil/repo"));
    assert!(!is_valid_repo_slug("owner/.hidden"));

    assert!(is_allowed_github_url(
        "https://api.github.com/repos/joenayer/computer-use-mini/releases/assets/123"
    ));
    assert!(is_allowed_github_url(
        "https://github.com/joenayer/computer-use-mini/releases/download/v0.10.4/SHA256SUMS.txt"
    ));
    assert!(is_allowed_github_url(
        "https://objects.githubusercontent.com/github-production-release-asset-123/file"
    ));
    assert!(!is_allowed_github_url("http://github.com/a/b"));
    assert!(!is_allowed_github_url("https://evil.com/github.com/a/b"));
    assert!(!is_allowed_github_url("https://github.com.evil.com/a/b"));
    assert!(!is_allowed_github_url("https://user@api.github.com/a/b"));
    assert!(!is_allowed_github_url("https://127.0.0.1:8790/a/b"));
}

#[test]
fn archive_pre_extraction_rejects_traversal_absolute_and_symlinks() {
    assert!(validate_archive_entry_path("mini-mcpd").is_ok());
    assert!(validate_archive_entry_path("./release/mini-mcpd").is_ok());
    assert!(validate_archive_entry_path("extension/manifest.json").is_ok());

    assert!(validate_archive_entry_path("/etc/passwd").is_err());
    assert!(validate_archive_entry_path("\\Windows\\System32\\cmd.exe").is_err());
    assert!(validate_archive_entry_path("C:\\evil\\mini-mcpd.exe").is_err());
    assert!(validate_archive_entry_path("../escape").is_err());
    assert!(validate_archive_entry_path("sub/../../escape").is_err());
    assert!(validate_archive_entry_path("sub\\..\\escape").is_err());

    let safe_tv = "drwxr-xr-x 0/0 0 2026-01-01 00:00 rel/\n-rwxr-xr-x 0/0 100 2026-01-01 00:00 rel/mini-mcpd\n";
    let safe_tz = "rel/\nrel/mini-mcpd\n";
    assert!(validate_tar_listing(safe_tv, safe_tz).is_ok());

    let symlink_tv = "lrwxrwxrwx 0/0 0 2026-01-01 00:00 evil -> /etc/passwd\n";
    assert!(validate_tar_listing(symlink_tv, "evil\n").is_err());
    let hardlink_tv = "hrwxr-xr-x 0/0 0 2026-01-01 00:00 link link to /etc/passwd\n";
    assert!(validate_tar_listing(hardlink_tv, "link\n").is_err());
    assert!(validate_tar_listing(safe_tv, "rel/\n../evil\n").is_err());

    let zip_ok_info = "-rw-r--r-- 3.0 unx 42 tx defN 26-Jan-01 00:00 manifest.json\n";
    assert!(validate_zip_listing("manifest.json\n", Some(zip_ok_info)).is_ok());
    let zip_symlink_info = "lrwxrwxrwx 3.0 unx 11 tx stor 26-Jan-01 00:00 badlink\n";
    assert!(validate_zip_listing("badlink\n", Some(zip_symlink_info)).is_err());
    assert!(validate_zip_listing("../bad.js\n", None).is_err());
}

#[test]
fn resolve_extension_dir_rejects_non_extension_dirs_and_atomic_swap_cleans_stale_files() {
    let base = std::env::temp_dir().join(format!(
        "mini-mcpd-ext-dir-test-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let non_ext = base.join("not_an_ext");
    let empty_dir = base.join("empty_ext");
    let valid_ext = base.join("valid_ext");
    let new_stage = base.join("new_stage");
    fs::create_dir_all(&non_ext).unwrap();
    fs::create_dir_all(&empty_dir).unwrap();
    fs::create_dir_all(&valid_ext).unwrap();
    fs::create_dir_all(&new_stage).unwrap();

    fs::write(non_ext.join("random.txt"), "not an extension").unwrap();
    fs::write(valid_ext.join("manifest.json"), r#"{"version":"0.1.0"}"#).unwrap();
    fs::write(valid_ext.join("stale_old.js"), "old").unwrap();

    fs::write(new_stage.join("manifest.json"), r#"{"version":"0.2.0"}"#).unwrap();
    fs::write(new_stage.join("background.js"), "new").unwrap();

    assert_eq!(resolve_extension_dir(non_ext.to_str()), None);
    assert_eq!(
        resolve_extension_dir(empty_dir.to_str()),
        Some(empty_dir.clone())
    );
    assert_eq!(
        resolve_extension_dir(valid_ext.to_str()),
        Some(valid_ext.clone())
    );

    assert!(find_extracted_entry(&new_stage, "manifest.json").is_some());

    swap_extension_dir_atomic(&new_stage, &valid_ext).unwrap();
    assert!(valid_ext.join("background.js").is_file());
    assert!(!valid_ext.join("stale_old.js").exists());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn version_output_matches_exact_token_and_strips_v_prefix() {
    assert!(version_output_matches("mini-mcpd 0.10.6\n", "v0.10.6"));
    assert!(version_output_matches("mini-mcpd 0.10.6\n", "V0.10.6"));
    assert!(version_output_matches("mini-mcpd v0.10.6\n", "0.10.6"));
    assert!(version_output_matches(
        "mini-mcpd 0.10.6-rc.1",
        "v0.10.6-rc.1"
    ));

    // Must not match prefix/substring of another version
    assert!(!version_output_matches("mini-mcpd 0.10.60\n", "v0.10.6"));
    assert!(!version_output_matches(
        "mini-mcpd 0.10.6-rc.1\n",
        "v0.10.6"
    ));
    assert!(!version_output_matches("mini-mcpd 1.0.10\n", "v0.10"));
    assert!(!version_output_matches("mini-mcpd 0.10.6\n", ""));
}

#[test]
fn format_github_api_error_sanitizes_404_rate_limit_and_json() {
    let not_found = format_github_api_error(
        reqwest::StatusCode::NOT_FOUND,
        r#"{"message":"Not Found","documentation_url":"https://docs.github.com"}"#,
        "owner/repo",
        Some("v9.9.9"),
    );
    assert!(not_found.contains("v9.9.9") && !not_found.contains("documentation_url"));

    let rate_429 = format_github_api_error(
        reqwest::StatusCode::TOO_MANY_REQUESTS,
        r#"{"message":"API rate limit exceeded"}"#,
        "owner/repo",
        None,
    );
    assert!(rate_429.contains("rate limit") && rate_429.contains("GITHUB_TOKEN"));

    let rate_403 = format_github_api_error(
        reqwest::StatusCode::FORBIDDEN,
        r#"{"message":"API rate limit exceeded for 1.2.3.4"}"#,
        "owner/repo",
        None,
    );
    assert!(rate_403.contains("rate limit"));
}

#[test]
fn binary_asset_name_for_maps_supported_targets_and_rejects_unsupported() {
    assert_eq!(
        binary_asset_name_for("linux", "x86_64").unwrap(),
        "computer-use-mini-linux-x86_64.tar.gz"
    );
    assert_eq!(
        binary_asset_name_for("windows", "x86_64").unwrap(),
        "computer-use-mini-windows-x86_64.zip"
    );
    assert_eq!(
        binary_asset_name_for("macos", "aarch64").unwrap(),
        "computer-use-mini-macos-aarch64.tar.gz"
    );
    assert_eq!(
        binary_asset_name_for("macos", "x86_64").unwrap(),
        "computer-use-mini-macos-x86_64.tar.gz"
    );

    let err_linux_arm = binary_asset_name_for("linux", "aarch64").unwrap_err();
    assert!(err_linux_arm.to_string().contains("linux-aarch64"));

    let err_win_arm = binary_asset_name_for("windows", "aarch64").unwrap_err();
    assert!(err_win_arm.to_string().contains("windows-aarch64"));

    let err_macos_arm32 = binary_asset_name_for("macos", "arm").unwrap_err();
    assert!(err_macos_arm32.to_string().contains("macos-arm"));

    let err_freebsd = binary_asset_name_for("freebsd", "x86_64").unwrap_err();
    assert!(err_freebsd.to_string().contains("freebsd-x86_64"));
}

#[test]
fn sh_single_quote_escapes_injection_and_spaces() {
    assert_eq!(
        sh_single_quote("/usr/local/bin/mini-mcpd"),
        "'/usr/local/bin/mini-mcpd'"
    );
    assert_eq!(
        sh_single_quote("/tmp/it's $(id)/mini-mcpd"),
        "'/tmp/it'\\''s $(id)/mini-mcpd'"
    );
}

#[test]
fn unix_rollback_watchdog_script_handles_systemd_and_standalone_safely() {
    let exe = std::path::Path::new("/home/user's bin/mini-mcpd");
    let bak = std::path::Path::new("/home/user's bin/mini-mcpd.bak");

    let systemd_script = build_unix_rollback_watchdog_script(4242, exe, bak, 8790, true, &[]);
    assert!(systemd_script.contains("kill -0 4242"));
    assert!(systemd_script.contains("http://127.0.0.1:8790/health"));
    assert!(systemd_script.contains("[ -z \"$PROBE\" ] && exit 0"));
    assert!(systemd_script.contains("'/home/user'\\''s bin/mini-mcpd.bak'"));
    assert!(systemd_script.contains("'/home/user'\\''s bin/mini-mcpd'"));
    assert!(systemd_script.contains("systemctl --user restart mini-mcpd.service"));
    assert!(!systemd_script.contains("exec '/home/user"));

    let args = vec!["--port".to_string(), "8790".to_string(), "a'b".to_string()];
    let standalone_script = build_unix_rollback_watchdog_script(9999, exe, bak, 8790, false, &args);
    assert!(standalone_script.contains("kill -0 9999"));
    assert!(standalone_script.contains("http://127.0.0.1:8790/health"));
    assert!(standalone_script
        .contains("mv -f '/home/user'\\''s bin/mini-mcpd.bak' '/home/user'\\''s bin/mini-mcpd'"));
    assert!(standalone_script
        .contains("exec '/home/user'\\''s bin/mini-mcpd' '--port' '8790' 'a'\\''b'"));
    assert!(!standalone_script.contains("systemctl --user restart"));

    #[cfg(unix)]
    {
        for script in [&systemd_script, &standalone_script] {
            let status = std::process::Command::new("/bin/sh")
                .args(["-n", "-c", script])
                .status()
                .expect("spawn /bin/sh -n");
            assert!(
                status.success(),
                "watchdog script failed POSIX sh -n syntax check"
            );
        }
    }
}

#[test]
fn loopback_update_base_url_fails_closed_for_non_loopback_and_credentials() {
    use crate::updater::github;
    assert_eq!(
        github::parse_loopback_base_url("http://127.0.0.1:18799/"),
        Some("http://127.0.0.1:18799".to_string())
    );
    assert_eq!(
        github::parse_loopback_base_url("http://localhost:9000"),
        Some("http://localhost:9000".to_string())
    );
    assert_eq!(
        github::parse_loopback_base_url("http://[::1]:8080"),
        Some("http://[::1]:8080".to_string())
    );
    // Reject non-loopback hosts, non-HTTP(S) schemes, and embedded credentials.
    assert_eq!(
        github::parse_loopback_base_url("https://evil.example"),
        None
    );
    assert_eq!(
        github::parse_loopback_base_url("http://192.168.1.10:8080"),
        None
    );
    assert_eq!(
        github::parse_loopback_base_url("http://user:pass@127.0.0.1:8080"),
        None
    );
    assert_eq!(github::parse_loopback_base_url("file:///tmp/release"), None);
    assert_eq!(github::parse_loopback_base_url(""), None);

    let base = Some("http://127.0.0.1:18799");
    assert!(github::is_allowed_download_url(
        "http://127.0.0.1:18799/assets/mini-mcpd.tar.gz",
        base
    ));
    // Must reject mismatched port or host even when loopback override is set.
    assert!(!github::is_allowed_download_url(
        "http://127.0.0.1:19999/assets/mini-mcpd.tar.gz",
        base
    ));
    assert!(!github::is_allowed_download_url(
        "https://evil.example/assets/mini-mcpd.tar.gz",
        base
    ));
    assert!(!github::is_allowed_download_url(
        "http://127.0.0.1:18799/assets/mini-mcpd.tar.gz",
        None
    ));
    // Standard GitHub HTTPS URLs stay allowed.
    assert!(github::is_allowed_download_url(
        "https://github.com/joenayer/computer-use-mini/releases/download/v0.10.27/SHA256SUMS.txt",
        None
    ));
}

#[test]
fn windows_swap_script_handles_disabled_flag_cli_and_rollback_safely() {
    use crate::updater::apply::{build_windows_swap_script, WindowsSwapSpec};
    use std::path::Path;

    let exe = Path::new(r"D:\user's dir\computer-use-mini\bin\mini-mcpd.exe");
    let staged = Path::new(r"D:\user's dir\staging\mini-mcpd.exe");
    let backup = Path::new(r"D:\user's dir\computer-use-mini\bin\mini-mcpd.exe.bak");
    let staging = Path::new(r"D:\user's dir\staging");
    let root = Path::new(r"D:\user's dir\computer-use-mini");

    let daemon_script = build_windows_swap_script(&WindowsSwapSpec {
        old_pid: 4242,
        current_exe: exe,
        verified_staged_bin: staged,
        backup_path: backup,
        staging_dir: staging,
        install_root: root,
        port: 8787,
        restart_after_swap: true,
    });
    assert!(daemon_script.contains("$restartAfterSwap = $true"));
    assert!(daemon_script.contains("D:\\user''s dir\\computer-use-mini"));
    assert!(daemon_script.contains("disabled.flag"));
    assert!(daemon_script.contains("WaitForExit(5000)"));
    assert!(daemon_script.contains("Invoke-WithRetry"));
    assert!(daemon_script.contains("wscript.exe"));
    assert!(daemon_script.contains("last_update.log"));
    assert!(daemon_script.contains("} finally {"));

    let cli_stopped_script = build_windows_swap_script(&WindowsSwapSpec {
        old_pid: 9999,
        current_exe: exe,
        verified_staged_bin: staged,
        backup_path: backup,
        staging_dir: staging,
        install_root: root,
        port: 8787,
        restart_after_swap: false,
    });
    assert!(cli_stopped_script.contains("$restartAfterSwap = $false"));
    assert!(cli_stopped_script.contains("Swap completed without restart"));
}

#[test]
fn write_ps1_with_utf8_bom_prepends_bom_bytes() {
    use crate::updater::apply::write_ps1_with_utf8_bom;

    let tmp = std::env::temp_dir().join(format!("mini_mcp_bom_test_{}.ps1", std::process::id()));
    let body = "Write-Host 'café'\n";
    write_ps1_with_utf8_bom(&tmp, body).expect("write_ps1_with_utf8_bom");
    let raw = std::fs::read(&tmp).expect("read back ps1");
    let _ = std::fs::remove_file(&tmp);
    assert!(raw.starts_with(&[0xEF, 0xBB, 0xBF]));
    assert_eq!(&raw[3..], body.as_bytes());
}
