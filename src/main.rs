mod vault;

use std::{
    env,
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
    process::ExitCode,
};
use zeroize::Zeroizing;

const USAGE: &str = "Usage: clutch-securevault <encrypt|decrypt> <source> <destination>";

fn check_destination(destination: &Path) -> io::Result<()> {
    match fs::symlink_metadata(destination) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "destination already exists",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let parent = vault::destination_directory(destination);
    if !fs::metadata(parent)?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            "destination parent is not a directory",
        ));
    }
    Ok(())
}

fn run() -> io::Result<ExitCode> {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    if matches!(args.as_slice(), [flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let [action, source, destination] = args.as_slice() else {
        eprintln!("{USAGE}");
        return Ok(ExitCode::from(2));
    };
    let encrypt = match action.to_str() {
        Some("encrypt") => true,
        Some("decrypt") => false,
        _ => {
            eprintln!("{USAGE}");
            return Ok(ExitCode::from(2));
        }
    };
    let source = PathBuf::from(source);
    let destination = PathBuf::from(destination);
    check_destination(&destination)?;
    vault::check_source(&source, encrypt)?;
    let password = Zeroizing::new(rpassword::prompt_password("Passphrase: ")?);
    if encrypt {
        let confirmation = Zeroizing::new(rpassword::prompt_password("Confirm passphrase: ")?);
        if *password != *confirmation {
            return Err(io::Error::other("passphrases do not match"));
        }
        vault::encrypt_file(&source, &destination, password.as_bytes())?;
    } else {
        vault::decrypt_file(&source, &destination, password.as_bytes())?;
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run() {
        Ok(status) => status,
        Err(error) => {
            eprintln!("SecureVault: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_existing_destinations_and_accepts_a_new_path() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let existing = directory.path().join("existing");
        fs::write(&existing, b"keep")?;
        for path in [&existing, directory.path()] {
            assert_eq!(
                check_destination(path).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
        }
        check_destination(&directory.path().join("new"))?;
        assert_eq!(fs::read(existing)?, b"keep");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_dangling_destination_symlink() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let destination = directory.path().join("dangling");
        std::os::unix::fs::symlink(directory.path().join("missing"), &destination)?;
        assert_eq!(
            check_destination(&destination).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        Ok(())
    }

    #[test]
    fn refuses_destinations_without_a_parent_directory() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let missing = directory.path().join("missing").join("output");
        assert_eq!(
            check_destination(&missing).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );

        let file = directory.path().join("file");
        fs::write(&file, b"keep")?;
        assert!(check_destination(&file.join("output")).is_err());
        assert_eq!(fs::read(file)?, b"keep");
        assert_eq!(
            vault::destination_directory(Path::new("output")),
            Path::new(".")
        );
        Ok(())
    }
}
