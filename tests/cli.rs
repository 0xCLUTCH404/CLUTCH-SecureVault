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
