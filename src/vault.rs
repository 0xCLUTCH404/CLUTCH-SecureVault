use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{aead::AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"CLUTCHSV";
const VERSION: u8 = 1;
const SALT_START: usize = MAGIC.len() + 1;
const NONCE_START: usize = SALT_START + 16;
const HEADER_LEN: usize = NONCE_START + 24;
const TAG_LEN: usize = 16;
const MAX_FILE_LEN: usize = 64 * 1024 * 1024;
const MAX_VAULT_LEN: usize = HEADER_LEN + MAX_FILE_LEN + TAG_LEN;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn cipher(password: &[u8], salt: &[u8]) -> io::Result<XChaCha20Poly1305> {
    if password.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "passphrase must not be empty",
        ));
    }
    // V1 uses the low-memory profile from RFC 9106 with a 32-byte key.
    let params = Params::new(64 * 1024, 3, 4, Some(32))
        .map_err(|_| io::Error::other("invalid key derivation configuration"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0; 32]);
    argon2
        .hash_password_into(password, salt, &mut *key)
        .map_err(|_| io::Error::other("key derivation failed"))?;
    Ok(XChaCha20Poly1305::new((&*key).into()))
}

fn checked_source_size(path: &Path, limit: usize) -> io::Result<usize> {
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(invalid("expected a regular file"));
    }
    if metadata.len() > limit as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "source is {} bytes, exceeding the limit of {limit} bytes",
                metadata.len()
            ),
        ));
    }
    Ok(metadata.len() as usize)
}

fn validate_header_prefix(prefix: &[u8]) -> io::Result<()> {
    if prefix.len() < SALT_START || !prefix.starts_with(MAGIC) {
        return Err(invalid("invalid or truncated vault"));
    }
    if prefix[MAGIC.len()] != VERSION {
        return Err(invalid("unsupported vault version"));
    }
    Ok(())
}

pub(crate) fn check_source(path: &Path, encrypt: bool) -> io::Result<()> {
    let limit = if encrypt { MAX_FILE_LEN } else { MAX_VAULT_LEN };
    let size = checked_source_size(path, limit)?;
    if !encrypt {
        if size < HEADER_LEN + TAG_LEN {
            return Err(invalid("invalid or truncated vault"));
        }
        let mut prefix = [0; SALT_START];
        File::open(path)?.read_exact(&mut prefix)?;
        validate_header_prefix(&prefix)?;
    }
    Ok(())
}

fn read_bounded(path: &Path, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let size = checked_source_size(path, limit)?;
    let mut file = File::open(path)?;
    let mut data = Zeroizing::new(vec![0; size]);
    file.read_exact(&mut data)?;
    if file.read(&mut [0])? != 0 {
        return Err(invalid("source file grew while reading"));
    }
    Ok(data)
}

pub(crate) fn destination_directory(destination: &Path) -> &Path {
    destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn write_new(destination: &Path, parts: &[&[u8]]) -> io::Result<()> {
    let mut temporary = NamedTempFile::new_in(destination_directory(destination))?;
    for part in parts {
        temporary.write_all(part)?;
    }
    temporary.as_file().sync_all()?;
    temporary
        .persist_noclobber(destination)
        .map_err(|error| error.error)?;
    Ok(())
}

pub fn encrypt_file(source: &Path, destination: &Path, password: &[u8]) -> io::Result<()> {
    let mut contents = read_bounded(source, MAX_FILE_LEN)?;
    let mut header = [0; HEADER_LEN];
    header[..MAGIC.len()].copy_from_slice(MAGIC);
    header[MAGIC.len()] = VERSION;
    getrandom::fill(&mut header[SALT_START..])
        .map_err(|_| io::Error::other("could not obtain operating-system randomness"))?;
    let cipher = cipher(password, &header[SALT_START..NONCE_START])?;
    let nonce =
        XNonce::try_from(&header[NONCE_START..]).map_err(|_| invalid("invalid nonce length"))?;
    let tag = cipher
        .encrypt_inout_detached(&nonce, &header, contents.as_mut_slice().into())
        .map_err(|_| io::Error::other("encryption failed"))?;
    write_new(destination, &[&header, &contents, &tag])
}

fn authenticate(source: &Path, password: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut contents = read_bounded(source, MAX_VAULT_LEN)?;
    if contents.len() < HEADER_LEN + TAG_LEN {
        return Err(invalid("invalid or truncated vault"));
    }
    validate_header_prefix(&contents[..SALT_START])?;
    let (header, payload) = contents.split_at_mut(HEADER_LEN);
    let (ciphertext, tag) = payload.split_at_mut(payload.len() - TAG_LEN);
    let cipher = cipher(password, &header[SALT_START..NONCE_START])?;
    let nonce =
        XNonce::try_from(&header[NONCE_START..]).map_err(|_| invalid("invalid nonce length"))?;
    let tag = Tag::try_from(&*tag).map_err(|_| invalid("invalid authentication tag length"))?;
    cipher
        .decrypt_inout_detached(&nonce, header, ciphertext.into(), &tag)
        .map_err(|_| invalid("authentication failed: wrong passphrase or damaged vault"))?;
    Ok(contents)
}

/// Authenticate a complete vault without creating a plaintext file.
pub fn verify_file(source: &Path, password: &[u8]) -> io::Result<()> {
    // The verified buffer is zeroized when dropped; no output path is opened.
    authenticate(source, password).map(|_| ())
}

pub fn decrypt_file(source: &Path, destination: &Path, password: &[u8]) -> io::Result<()> {
    let verified = authenticate(source, password)?;
    write_new(
        destination,
        &[&verified[HEADER_LEN..verified.len() - TAG_LEN]],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &[u8] = b"test passphrase";

    #[test]
    fn decrypts_an_independently_generated_v1_fixture() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("fixture.vault");
        let destination = directory.path().join("plaintext");
        // Synthetic fixture generated with Python cryptography (Argon2id)
        // and PyNaCl (XChaCha20-Poly1305), using the documented v1 format.
        fs::write(&source, include_bytes!("../tests/fixtures/v1.vault"))?;
        decrypt_file(&source, &destination, b"fixture passphrase")?;
        assert_eq!(
            fs::read(destination)?,
            b"SecureVault v1 interoperability fixture\n"
        );
        Ok(())
    }

    #[test]
    fn verify_authenticates_without_creating_any_output() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("vault");
        let fixture = include_bytes!("../tests/fixtures/v1.vault");
        fs::write(&source, fixture)?;
        verify_file(&source, b"fixture passphrase")?;
        assert!(verify_file(&source, b"incorrect").is_err());
        assert_eq!(fs::read(&source)?, fixture);
        let mut tampered = fixture.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        fs::write(&source, &tampered)?;
        assert!(verify_file(&source, b"fixture passphrase").is_err());
        assert_eq!(fs::read(&source)?, tampered);
        assert_eq!(fs::read_dir(directory.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn round_trips_empty_text_and_binary_files() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("source");
        for (index, original) in [b"".as_slice(), b"hello world\n", b"\x00\xff\x10\x80"]
            .into_iter()
            .enumerate()
        {
            let encrypted = directory.path().join(format!("{index}.vault"));
            let decrypted = directory.path().join(format!("{index}.out"));
            fs::write(&source, original)?;
            encrypt_file(&source, &encrypted, PASSWORD)?;
            decrypt_file(&encrypted, &decrypted, PASSWORD)?;
            assert_eq!(fs::read(decrypted)?, original);
            assert_eq!(fs::read(&source)?, original);
        }
        Ok(())
    }

    #[test]
    fn rejects_wrong_password_tampering_and_truncation_without_output() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("source");
        let encrypted = directory.path().join("encrypted");
        let damaged = directory.path().join("damaged");
        let output = directory.path().join("output");
        fs::write(&source, b"example content")?;
        encrypt_file(&source, &encrypted, PASSWORD)?;
        assert!(decrypt_file(&encrypted, &output, b"wrong password").is_err());
        assert!(!output.exists());
        let original = fs::read(encrypted)?;
        for offset in [
            0,
            MAGIC.len(),
            SALT_START,
            NONCE_START,
            HEADER_LEN,
            original.len() - 1,
        ] {
            let mut corrupted = original.clone();
            corrupted[offset] ^= 1;
            fs::write(&damaged, corrupted)?;
            assert!(decrypt_file(&damaged, &output, PASSWORD).is_err());
            assert!(!output.exists());
        }
        for length in [HEADER_LEN - 1, original.len() - 1] {
            fs::write(&damaged, &original[..length])?;
            assert!(decrypt_file(&damaged, &output, PASSWORD).is_err());
            assert!(!output.exists());
        }
        Ok(())
    }

    #[test]
    fn rejects_trailing_bytes_in_v1_fixture_without_creating_output() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("appended.vault");
        let destination = directory.path().join("plaintext");
        let mut fixture = include_bytes!("../tests/fixtures/v1.vault").to_vec();
        fixture.push(0);
        fs::write(&source, &fixture)?;

        let error = decrypt_file(&source, &destination, b"fixture passphrase").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("authentication failed"));
        assert!(!destination.exists());
        assert_eq!(fs::read(&source)?, fixture);
        assert_eq!(fs::read_dir(directory.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn source_preflight_enforces_exact_size_boundaries() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let plaintext = directory.path().join("plain");
        let vault = directory.path().join("vault");
        let plain_file = File::create(&plaintext)?;
        plain_file.set_len(MAX_FILE_LEN as u64)?;
        assert!(check_source(&plaintext, true).is_ok());
        plain_file.set_len((MAX_FILE_LEN + 1) as u64)?;
        assert!(check_source(&plaintext, true).is_err());

        let mut vault_file = File::create(&vault)?;
        vault_file.write_all(include_bytes!("../tests/fixtures/v1.vault"))?;
        vault_file.set_len(MAX_VAULT_LEN as u64)?;
        // Preflight checks only the length, magic and version; not authentication.
        assert!(check_source(&vault, false).is_ok());
        vault_file.set_len((MAX_VAULT_LEN + 1) as u64)?;
        assert!(check_source(&vault, false).is_err());
        Ok(())
    }

    #[test]
    fn uses_fresh_randomness_and_refuses_to_overwrite() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("source");
        let first = directory.path().join("first");
        let second = directory.path().join("second");
        fs::write(&source, b"preserve me")?;
        encrypt_file(&source, &first, PASSWORD)?;
        encrypt_file(&source, &second, PASSWORD)?;
        let first_bytes = fs::read(&first)?;
        let second_bytes = fs::read(&second)?;
        assert_ne!(
            &first_bytes[SALT_START..NONCE_START],
            &second_bytes[SALT_START..NONCE_START]
        );
        assert_ne!(
            &first_bytes[NONCE_START..HEADER_LEN],
            &second_bytes[NONCE_START..HEADER_LEN]
        );
        assert_ne!(&first_bytes[HEADER_LEN..], &second_bytes[HEADER_LEN..]);
        assert_eq!(
            encrypt_file(&source, &first, PASSWORD).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(
            decrypt_file(&first, &source, PASSWORD).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(first)?, first_bytes);
        assert_eq!(fs::read(source)?, b"preserve me");
        Ok(())
    }

    #[test]
    fn rejects_empty_password_and_oversized_input() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("source");
        let output = directory.path().join("output");
        fs::write(&source, b"")?;
        assert!(encrypt_file(&source, &output, b"").is_err());
        File::options()
            .write(true)
            .open(&source)?
            .set_len((MAX_VAULT_LEN + 1) as u64)?;
        assert!(encrypt_file(&source, &output, PASSWORD).is_err());
        assert!(decrypt_file(&source, &output, PASSWORD).is_err());
        assert!(!output.exists());
        Ok(())
    }
}
