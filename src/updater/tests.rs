use super::github::{
    is_allowed_github_url, is_newer, is_valid_release_tag, is_valid_repo_slug, parse_semver,
    parse_sha256sums, sha256_hex, verify_sha256,
};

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

    // Multi-digit minor & patch comparisons
    assert!(is_newer("v0.10.0", "0.9.10"));
    assert!(is_newer("0.9.11", "v0.9.10"));
    assert!(is_newer("v1.0.0", "0.99.99"));
    assert!(!is_newer("0.9.10", "v0.9.10"));
    assert!(!is_newer("0.9.9", "0.9.10"));

    // Stable > prerelease for identical major.minor.patch
    assert!(is_newer("v0.10.0", "v0.10.0-rc.1"));
    assert!(!is_newer("v0.10.0-rc.1", "v0.10.0"));

    // Prerelease numeric & lexicographic ordering
    assert!(is_newer("0.10.0-rc.2", "0.10.0-rc.1"));
    assert!(is_newer("0.10.0-rc.10", "0.10.0-rc.2"));
    assert!(!is_newer("0.10.0-rc.1", "0.10.0-rc.2"));
    assert!(is_newer("0.10.0-beta.1", "0.10.0-alpha.9"));

    // Invalid versions return false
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
