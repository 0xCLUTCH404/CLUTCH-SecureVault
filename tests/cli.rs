use std::{fs, io, process::Command, process::Stdio};

#[test]
fn rejects_missing_and_directory_sources_before_prompting() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let missing = directory.path().join("missing");
    let destination = directory.path().join("output");
    for action in ["encrypt", "decrypt"] {
        for source in [missing.as_path(), directory.path()] {
            let error = fs::metadata(source).err().map(|error| error.to_string());
            let output = Command::new(env!("CARGO_BIN_EXE_clutch-securevault"))
                .arg(action)
                .arg(source)
                .arg(&destination)
                .stdin(Stdio::null())
                .output()?;
            let stderr = String::from_utf8_lossy(&output.stderr);
            let expected = error.as_deref().unwrap_or("expected a regular file");
            assert_eq!(output.status.code(), Some(1));
            assert!(stderr.contains(expected), "{stderr}");
            assert!(output.stdout.is_empty());
            assert!(!destination.exists());
        }
    }
    Ok(())
}

#[test]
fn oversized_input_reports_actual_size_and_limit() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("large");
    let destination = directory.path().join("output");
    let limit = 64 * 1024 * 1024;
    fs::File::create(&source)?.set_len(limit + 1)?;
    let output = Command::new(env!("CARGO_BIN_EXE_clutch-securevault"))
        .arg("encrypt")
        .arg(&source)
        .arg(&destination)
        .stdin(Stdio::null())
        .output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr.contains(&format!("source is {} bytes", limit + 1)),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!("limit of {limit} bytes")),
        "{stderr}"
    );
    assert!(!destination.exists());
    Ok(())
}

#[test]
fn truncated_vault_is_rejected_before_prompting() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("truncated.vault");
    let destination = directory.path().join("output");
    fs::write(&source, b"CLUTCHSV")?;
    let output = Command::new(env!("CARGO_BIN_EXE_clutch-securevault"))
        .arg("decrypt")
        .arg(&source)
        .arg(&destination)
        .stdin(Stdio::null())
        .output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr.contains("invalid or truncated vault"), "{stderr}");
    assert!(!destination.exists());
    Ok(())
}

#[test]
fn rejects_wrong_magic_and_unsupported_version_before_prompting() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let source = directory.path().join("invalid.vault");
    let destination = directory.path().join("output");
    // Minimal format length: magic + version + salt + nonce + authentication tag.
    let mut vault = [0u8; 8 + 1 + 16 + 24 + 16];
    vault[..8].copy_from_slice(b"CLUTCHSV");
    for (magic, version, expected) in [
        (b"NOTVAULT", 1, "invalid or truncated vault"),
        (b"CLUTCHSV", 2, "unsupported vault version"),
    ] {
        vault[..8].copy_from_slice(magic);
        vault[8] = version;
        fs::write(&source, vault)?;
        let output = Command::new(env!("CARGO_BIN_EXE_clutch-securevault"))
            .arg("decrypt")
            .arg(&source)
            .arg(&destination)
            .stdin(Stdio::null())
            .output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1));
        assert!(stderr.contains(expected), "{stderr}");
        assert!(!destination.exists());
    }
    Ok(())
}
