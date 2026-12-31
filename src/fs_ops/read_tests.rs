use super::rich::{
    extract_office_text_bounded, paginate_extracted_text, read_image_file_bounded, safe_cli_path,
};
use super::*;
use crate::net_guard::is_blocked_ip;

#[test]
fn ssrf_ip_blocking() {
    assert!(is_blocked_ip("127.0.0.1".parse().unwrap()));
    assert!(is_blocked_ip("169.254.169.254".parse().unwrap()));
    assert!(is_blocked_ip("10.0.0.1".parse().unwrap()));
    assert!(is_blocked_ip("172.16.0.1".parse().unwrap()));
    assert!(is_blocked_ip("192.168.1.1".parse().unwrap()));
    assert!(is_blocked_ip("100.64.0.1".parse().unwrap()));
    assert!(is_blocked_ip("0.0.0.0".parse().unwrap()));
    assert!(is_blocked_ip("224.0.0.1".parse().unwrap()));
    assert!(is_blocked_ip("::1".parse().unwrap()));
    assert!(is_blocked_ip("::".parse().unwrap()));
    assert!(is_blocked_ip("fe80::1".parse().unwrap()));
    assert!(is_blocked_ip("fc00::1".parse().unwrap()));
    assert!(is_blocked_ip("ff02::1".parse().unwrap()));
    assert!(is_blocked_ip("::ffff:127.0.0.1".parse().unwrap()));
    assert!(is_blocked_ip("::ffff:169.254.169.254".parse().unwrap()));

    assert!(!is_blocked_ip("8.8.8.8".parse().unwrap()));
    assert!(!is_blocked_ip("1.1.1.1".parse().unwrap()));
    assert!(!is_blocked_ip("2606:4700:4700::1111".parse().unwrap()));
}

#[tokio::test]
async fn fs_read_outline_and_max_chars_utf8() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_read_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let rs_file = dir.join("sample.rs");
    fs::write(
        &rs_file,
        "use std::io;\n\npub struct Config {\n    x: i32,\n}\n\npub async fn run() {\n    let msg = \"hello 🚀 world\";\n}\n",
    )
    .unwrap();

    let client = reqwest::Client::new();
    let outline = fs_read(
        &json!({
            "path": rs_file.to_string_lossy(),
            "mode": "outline"
        }),
        &client,
    )
    .await
    .unwrap();
    assert_eq!(outline["mode"], json!("outline"));
    assert_eq!(outline["matched_lines"], json!(2));
    let outline_content = outline["content"].as_str().unwrap();
    assert!(outline_content.contains("3: pub struct Config"));
    assert!(outline_content.contains("7: pub async fn run()"));
    assert!(!outline_content.contains("use std::io;"));

    let utf8_file = dir.join("utf8.txt");
    fs::write(&utf8_file, "alpha 🚀🚀🚀 beta\nline2\nline3\n").unwrap();
    let capped = fs_read(
        &json!({
            "path": utf8_file.to_string_lossy(),
            "max_chars": 10
        }),
        &client,
    )
    .await
    .unwrap();
    assert_eq!(capped["truncated"], json!(true));
    let content = capped["content"].as_str().unwrap();
    assert!(content.len() <= 10);
    assert!(content.starts_with("alpha "));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_read_rejects_invalid_parameter_types_and_paths() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_rd_val_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("sample.txt");
    fs::write(&file, "hello\nworld\n").unwrap();
    let p = file.to_string_lossy().into_owned();
    let client = reqwest::Client::new();

    for (args, expect) in [
        (
            json!({"path": p, "offset": "5"}),
            "'offset' must be an integer",
        ),
        (
            json!({"path": p, "limit": -1}),
            "'limit' must be a non-negative integer",
        ),
        (
            json!({"path": p, "max_chars": "100"}),
            "'max_chars' must be a non-negative integer",
        ),
        (json!({"path": p, "mode": 123}), "'mode' must be a string"),
        (json!({"url": 123}), "'url' must be a string"),
        (json!({"url": "   "}), "'url' must be a non-empty string"),
        (json!({"paths": p}), "'paths' must be an array"),
        (json!({"paths": []}), "'paths' array must not be empty"),
        (
            json!({"paths": [p, 42]}),
            "'paths[1]' must be a non-empty string",
        ),
        (
            json!({"paths": ["   "]}),
            "'paths[0]' must be a non-empty string",
        ),
        (json!({"path": "   "}), "'path' must be a non-empty string"),
    ] {
        let err = fs_read(&args, &client).await.unwrap_err().to_string();
        assert!(err.contains(expect), "{args}: got {err}");
    }

    // Trimmed mode and explicit null optional fields must succeed
    let trimmed = fs_read(
        &json!({
            "path": file.to_string_lossy(),
            "mode": " outline ",
            "offset": null,
            "limit": null,
            "max_chars": null
        }),
        &client,
    )
    .await
    .unwrap();
    assert_eq!(trimmed["mode"], json!("outline"));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fs_read_large_offset_and_directory_rejection() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_rd_edge_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("small.txt");
    fs::write(&file, "line1\nline2\nline3\n").unwrap();
    let client = reqwest::Client::new();

    let res = fs_read(
        &json!({
            "path": file.to_string_lossy(),
            "offset": i64::MAX,
            "limit": 10
        }),
        &client,
    )
    .await
    .unwrap();
    assert_eq!(res["total_lines"], json!(3));
    assert_eq!(res["start_line"], json!(3));
    assert_eq!(res["end_line"], json!(3));
    assert_eq!(res["truncated"], json!(false));
    assert_eq!(res["content"], json!(""));

    let tail_min = fs_read(
        &json!({
            "path": file.to_string_lossy(),
            "offset": i64::MIN,
            "limit": 10
        }),
        &client,
    )
    .await
    .unwrap();
    assert_eq!(tail_min["total_lines"], json!(3));
    assert_eq!(tail_min["content"], json!("line1\nline2\nline3"));

    let missing_err = fs_read(
        &json!({"path": dir.join("missing.txt").to_string_lossy()}),
        &client,
    )
    .await
    .expect_err("expected not-found error")
    .to_string();
    assert!(
        missing_err.contains("file not found"),
        "unexpected not-found error: {missing_err}"
    );

    let dir_err = fs_read(&json!({"path": dir.to_string_lossy()}), &client)
        .await
        .expect_err("expected directory error")
        .to_string();
    assert!(
        dir_err.contains("is a directory"),
        "unexpected directory error: {dir_err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn read_image_file_bounded_enforces_cap_without_toctou() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_rd_img_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let img = dir.join("tiny.png");
    fs::write(&img, vec![0x89u8; 64]).unwrap();

    let ok = read_image_file_bounded(&img, "png", 64).unwrap();
    assert_eq!(ok["isError"], json!(false));
    assert_eq!(ok["content"][1]["mimeType"], json!("image/png"));

    let err = read_image_file_bounded(&img, "png", 63)
        .expect_err("expected image cap error")
        .to_string();
    assert!(err.contains("image file too large"), "got: {err}");

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn extract_office_text_bounded_docx_xlsx_and_zip_bomb() {
    let dir = std::env::temp_dir().join(format!("mini_mcpd_rd_off_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let docx_ok = dir.join("ok.docx");
    let docx_bomb = dir.join("bomb.docx");
    let docx_dtd = dir.join("dtd.docx");
    let xlsx_ok = dir.join("ok.xlsx");
    let xlsx_bomb = dir.join("bomb.xlsx");
    let xlsx_dtd = dir.join("dtd.xlsx");

    let status = std::process::Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(
            r#"import sys, zipfile
docx_ok, docx_bomb, docx_dtd, xlsx_ok, xlsx_bomb, xlsx_dtd = sys.argv[1:7]
ns = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'
with zipfile.ZipFile(docx_ok, 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr('word/document.xml', f'<w:document xmlns:w="{ns}"><w:body><w:p><w:r><w:t>Hello café</w:t></w:r></w:p><w:p><w:r><w:t>World 🚀</w:t></w:r></w:p></w:body></w:document>')
with zipfile.ZipFile(docx_bomb, 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr('word/document.xml', f'<w:document xmlns:w="{ns}"><w:body><w:p><w:r><w:t>' + ('A' * 8192) + '</w:t></w:r></w:p></w:body></w:document>')
with zipfile.ZipFile(docx_dtd, 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr('word/document.xml', f'<!DOCTYPE foo [<!ENTITY x "boom">]><w:document xmlns:w="{ns}"><w:body><w:p><w:r><w:t>&x;</w:t></w:r></w:p></w:body></w:document>')
with zipfile.ZipFile(xlsx_ok, 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr('xl/sharedStrings.xml', '<sst><si><t>Alpha café</t></si></sst>')
    z.writestr('xl/worksheets/sheet1.xml', '<worksheet><sheetData><row><c t="s"><v>0</v></c><c><v>42</v></c></row></sheetData></worksheet>')
with zipfile.ZipFile(xlsx_bomb, 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr('xl/sharedStrings.xml', '<sst><si><t>' + ('B' * 800) + '</t></si></sst>')
    z.writestr('xl/worksheets/sheet1.xml', '<worksheet><sheetData><row><c><v>' + ('9' * 800) + '</v></c></row></sheetData></worksheet>')
with zipfile.ZipFile(xlsx_dtd, 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr('xl/sharedStrings.xml', '<!doctype sst><sst><si><t>x</t></si></sst>')
    z.writestr('xl/worksheets/sheet1.xml', '<worksheet><sheetData/></worksheet>')"#,
        )
        .arg(&docx_ok)
        .arg(&docx_bomb)
        .arg(&docx_dtd)
        .arg(&xlsx_ok)
        .arg(&xlsx_bomb)
        .arg(&xlsx_dtd)
        .status()
        .unwrap();
    assert!(status.success(), "python3 fixture generator failed");

    let client = reqwest::Client::new();
    let docx_res = fs_read(
        &json!({"path": docx_ok.to_string_lossy(), "offset": 1, "limit": 1}),
        &client,
    )
    .await
    .unwrap();
    assert_eq!(docx_res["type"], json!("docx"));
    assert_eq!(docx_res["total_lines"], json!(2));
    assert_eq!(docx_res["content"], json!("World 🚀"));

    let xlsx_res = fs_read(&json!({"path": xlsx_ok.to_string_lossy()}), &client)
        .await
        .unwrap();
    assert_eq!(xlsx_res["type"], json!("xlsx"));
    assert!(xlsx_res["content"].as_str().unwrap().contains("Alpha café"));
    assert!(xlsx_res["content"].as_str().unwrap().contains("42"));

    let bomb_err = extract_office_text_bounded(&docx_bomb, "docx", 1024)
        .expect_err("expected docx zip-bomb rejection")
        .to_string();
    assert!(bomb_err.contains("exceeds maximum"), "got: {bomb_err}");

    let dtd_err = extract_office_text_bounded(&docx_dtd, "docx", 16 * 1024)
        .expect_err("expected docx DTD rejection")
        .to_string();
    assert!(dtd_err.contains("DTD/entity"), "got: {dtd_err}");

    let xlsx_bomb_err = extract_office_text_bounded(&xlsx_bomb, "xlsx", 1024)
        .expect_err("expected cumulative xlsx zip-bomb rejection")
        .to_string();
    assert!(
        xlsx_bomb_err.contains("exceeds maximum"),
        "got: {xlsx_bomb_err}"
    );

    let xlsx_dtd_err = extract_office_text_bounded(&xlsx_dtd, "xlsx", 16 * 1024)
        .expect_err("expected xlsx DTD rejection")
        .to_string();
    assert!(xlsx_dtd_err.contains("DTD/entity"), "got: {xlsx_dtd_err}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn safe_cli_path_neutralizes_leading_dash() {
    use std::path::Path;
    assert_eq!(
        safe_cli_path(Path::new("-evil.pdf")),
        std::path::PathBuf::from("./-evil.pdf")
    );
    assert_eq!(
        safe_cli_path(Path::new("normal.pdf")),
        std::path::PathBuf::from("normal.pdf")
    );
    assert_eq!(
        safe_cli_path(Path::new("/tmp/-evil.pdf")),
        std::path::PathBuf::from("/tmp/-evil.pdf")
    );
}

#[test]
fn paginate_extracted_text_handles_bounds_and_truncation() {
    use std::path::Path;
    let p = Path::new("doc.pdf");
    let text = "a\nb\nc\nd";
    let tail = paginate_extracted_text(p, "pdf_text", text, -2, 10, 100);
    assert_eq!(tail["start_line"], json!(2));
    assert_eq!(tail["content"], json!("c\nd"));
    assert_eq!(tail["truncated"], json!(false));

    let min_off = paginate_extracted_text(p, "pdf_text", text, i64::MIN, 10, 100);
    assert_eq!(min_off["start_line"], json!(0));
    assert_eq!(min_off["content"], json!("a\nb\nc\nd"));

    let max_off = paginate_extracted_text(p, "pdf_text", text, i64::MAX, 10, 100);
    assert_eq!(max_off["start_line"], json!(4));
    assert_eq!(max_off["content"], json!(""));

    let trunc = paginate_extracted_text(p, "pdf_text", text, 0, 4, 3);
    assert_eq!(trunc["truncated"], json!(true));
    assert_eq!(trunc["content"], json!("a\nb"));
}

#[cfg(unix)]
#[tokio::test]
async fn fs_read_rejects_fifo_without_blocking_and_allows_regular_symlink() {
    use std::os::unix::fs::symlink;
    let dir = std::env::temp_dir().join(format!("mini_mcpd_rd_fifo_{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let (fifo, img_fifo, pdf_fifo) = (dir.join("p.txt"), dir.join("p.png"), dir.join("p.pdf"));
    for p in [&fifo, &img_fifo, &pdf_fifo] {
        assert!(std::process::Command::new("mkfifo")
            .arg(p)
            .status()
            .unwrap()
            .success());
    }
    let (reg, link_reg, link_fifo) = (dir.join("r.txt"), dir.join("lr.txt"), dir.join("lf.txt"));
    fs::write(&reg, "ok\n").unwrap();
    symlink(&reg, &link_reg).unwrap();
    symlink(&fifo, &link_fifo).unwrap();
    let dev_null = std::path::PathBuf::from("/dev/null");
    let client = reqwest::Client::new();
    for p in [&fifo, &img_fifo, &pdf_fifo, &link_fifo, &dev_null] {
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            fs_read(&json!({"path": p.to_string_lossy()}), &client),
        )
        .await
        .expect("fs_read hung on FIFO");
        assert!(res
            .expect_err("expected FIFO err")
            .to_string()
            .contains("non-regular file"));
    }
    assert!(read_image_file_bounded(&img_fifo, "png", 64)
        .unwrap_err()
        .to_string()
        .contains("non-regular file"));
    let ok = fs_read(&json!({"path": link_reg.to_string_lossy()}), &client)
        .await
        .unwrap();
    assert_eq!(ok["content"], json!("ok"));
    let _ = fs::remove_dir_all(&dir);
}
