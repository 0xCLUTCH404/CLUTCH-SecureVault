mod vault;

use std::{env, ffi::OsString, io, path::PathBuf, process::ExitCode};
use zeroize::Zeroizing;

const USAGE: &str = "Usage: clutch-securevault <encrypt|decrypt> <source> <destination>";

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
