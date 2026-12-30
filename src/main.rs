mod vault;

use std::{
    env,
    ffi::OsString,
    fs, io,
    io::{BufRead, Read},
    path::{Path, PathBuf},
    process::ExitCode,
};
use zeroize::Zeroizing;

const USAGE: &str =
    "Usage: clutch-securevault [--passphrase-stdin] <encrypt|decrypt> <source> <destination>\n       clutch-securevault [--passphrase-stdin] verify <source>";

// The desktop client sends UTF-8 passphrases via an anonymous pipe, never argv.
fn read_pipe_password(reader: &mut impl BufRead) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut password = Zeroizing::new(Vec::new());
    (&mut *reader).take(4098).read_until(b'\n', &mut password)?;
    if password.last() != Some(&b'\n') || password.len() > 4097 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected one LF-terminated passphrase of at most 4096 bytes",
        ));
    }
    password.pop();
    if password.is_empty() || std::str::from_utf8(&password).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a nonempty UTF-8 passphrase",
        ));
    }
    Ok(password)
}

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
    let mut args: Vec<OsString> = env::args_os().skip(1).collect();
    let pipe = args.first().is_some_and(|arg| arg == "--passphrase-stdin");
    if pipe {
        args.remove(0);
    }
    if matches!(args.as_slice(), [flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let (action, source, destination) = match args.as_slice() {
        [action, source] if action == "verify" => (action, source, None),
        [action, source, destination] if action == "encrypt" || action == "decrypt" => {
            (action, source, Some(PathBuf::from(destination)))
        }
        _ => {
            eprintln!("{USAGE}");
            return Ok(ExitCode::from(2));
        }
    };
    let encrypt = action == "encrypt";
    let source = PathBuf::from(source);
    if let Some(destination) = destination.as_deref() {
        check_destination(destination)?;
    }
    vault::check_source(&source, encrypt)?;
    let stdin = io::stdin();
    let mut reader = if pipe { Some(stdin.lock()) } else { None };
    let mut get_password = |prompt: &str| {
        if let Some(reader) = reader.as_mut() {
            read_pipe_password(reader)
        } else {
            rpassword::prompt_password(prompt).map(|password| Zeroizing::new(password.into_bytes()))
        }
    };
    let password = get_password("Passphrase: ")?;
    if encrypt {
        let confirmation = get_password("Confirm passphrase: ")?;
        if *password != *confirmation {
            return Err(io::Error::other("passphrases do not match"));
        }
    }
    match (encrypt, destination.as_deref()) {
        (true, Some(destination)) => vault::encrypt_file(&source, destination, &password)?,
        (false, Some(destination)) => vault::decrypt_file(&source, destination, &password)?,
        (false, None) => {
            vault::verify_file(&source, &password)?;
            println!("Vault authentication succeeded. No output written.");
        }
        (true, None) => return Err(io::Error::other("missing encryption destination")),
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
    fn pipe_password_is_bounded_and_requires_complete_lines() {
        let mut reader = io::Cursor::new(b"first\nsecond\n");
        assert_eq!(&*read_pipe_password(&mut reader).unwrap(), b"first");
        assert_eq!(&*read_pipe_password(&mut reader).unwrap(), b"second");
        assert!(read_pipe_password(&mut reader).is_err());
        assert!(read_pipe_password(&mut io::Cursor::new(b"\n")).is_err());
        assert!(read_pipe_password(&mut io::Cursor::new(vec![b'x'; 4098])).is_err());
    }

    #[test]
    fn pipe_password_enforces_utf8_and_the_exact_byte_limit() {
        let mut maximum = vec![b'x'; 4096];
        maximum.push(b'\n');
        assert_eq!(
            read_pipe_password(&mut io::Cursor::new(maximum))
                .unwrap()
                .len(),
            4096
        );

        let mut excessive = vec![b'x'; 4097];
        excessive.push(b'\n');
        assert!(read_pipe_password(&mut io::Cursor::new(excessive)).is_err());
        assert!(read_pipe_password(&mut io::Cursor::new(b"\xff\n")).is_err());
        assert!(read_pipe_password(&mut io::Cursor::new(b"unterminated")).is_err());

        let unicode = "phrase de test 🦊";
        let line = format!("{unicode}\n");
        assert_eq!(
            &*read_pipe_password(&mut io::Cursor::new(line.as_bytes())).unwrap(),
            unicode.as_bytes()
        );
    }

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
