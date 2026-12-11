//! Cartella della cassaforte, blocco, scrittura atomica e copie (design §2, §8).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use crate::crypto::NONCE_LEN;
use crate::error::VaultError;
use crate::format::{CONTENT_NONCE_OFFSET, HEADER_LEN, MAX_VAULT_FILE_LEN};

pub(crate) const VAULT_FILE: &str = "vault";
pub(crate) const TMP_FILE: &str = "vault.tmp";
pub(crate) const LOCK_FILE: &str = ".lock";
pub(crate) const ATTACHMENTS_DIR: &str = "allegati";
pub(crate) const BACKUPS: [&str; 3] = ["vault.bak1", "vault.bak2", "vault.bak3"];

/// Crea la cartella della cassaforte (0700) e `allegati/`. Non sovrascrive mai.
pub(crate) fn create_vault_dir(dir: &Path) -> Result<(), VaultError> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists => VaultError::AlreadyExists,
        kind => VaultError::Io(kind),
    })?;
    builder.create(dir.join(ATTACHMENTS_DIR))?;
    Ok(())
}

/// Apre un file nuovo, con permessi 0600 su Unix. Fallisce se esiste già.
pub(crate) fn create_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Prende il blocco esclusivo su `.lock`, tenuto finché il `File` restituito esiste.
pub(crate) fn acquire_lock(dir: &Path) -> Result<File, VaultError> {
    let path = dir.join(LOCK_FILE);
    let file = match create_private(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            OpenOptions::new().write(true).open(&path)?
        }
        Err(e) => return Err(e.into()),
    };
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => Err(VaultError::AlreadyOpen),
        Err(fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

/// Legge il file `vault`, rifiutando file oltre la dimensione massima prima di leggerli.
pub(crate) fn read_vault_file(dir: &Path) -> Result<Vec<u8>, VaultError> {
    let mut file = File::open(dir.join(VAULT_FILE))?;
    let len = file.metadata()?.len();
    if len > MAX_VAULT_FILE_LEN as u64 {
        return Err(VaultError::TooLarge);
    }
    let mut bytes = Vec::with_capacity(len as usize);
    // `take` protegge anche da un file che cresce durante la lettura.
    (&mut file)
        .take(MAX_VAULT_FILE_LEN as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_VAULT_FILE_LEN {
        return Err(VaultError::TooLarge);
    }
    Ok(bytes)
}

/// `nonce_contenuto` del file su disco, oppure `None` se il file non c'è o è troppo corto.
pub(crate) fn disk_content_nonce(dir: &Path) -> Result<Option<[u8; NONCE_LEN]>, VaultError> {
    let mut file = match File::open(dir.join(VAULT_FILE)) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut header = [0u8; HEADER_LEN];
    match file.read_exact(&mut header) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let nonce = header
        .get(CONTENT_NONCE_OFFSET..CONTENT_NONCE_OFFSET + NONCE_LEN)
        .and_then(|s| <[u8; NONCE_LEN]>::try_from(s).ok());
    Ok(nonce)
}

pub(crate) fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

fn rename_if_exists(from: &Path, to: &Path) -> io::Result<()> {
    match fs::rename(from, to) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

#[cfg(unix)]
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
pub(crate) fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// Scrive `bytes` come nuovo file `vault` in modo atomico (design §8):
/// `vault.tmp` + fsync, rotazione delle copie, `rename`, fsync della cartella.
/// Un'interruzione in qualsiasi punto lascia un `vault` valido, il vecchio o il nuovo.
pub(crate) fn write_atomic(dir: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let tmp = dir.join(TMP_FILE);
    // Un `.tmp` rimasto da un'interruzione precedente non è mai stato un `vault` valido:
    // lo si può togliere, perché il blocco garantisce che nessun altro stia scrivendo.
    remove_if_exists(&tmp)?;
    {
        let mut file = create_private(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }

    let vault = dir.join(VAULT_FILE);
    let [bak1, bak2, bak3] = BACKUPS.map(|name| dir.join(name));
    rename_if_exists(&bak2, &bak3)?;
    rename_if_exists(&bak1, &bak2)?;
    match fs::copy(&vault, &bak1) {
        Ok(_) => File::open(&bak1)?.sync_all()?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }

    fs::rename(&tmp, &vault)?;
    sync_dir(dir)?;
    Ok(())
}
