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
/// Copia della versione corrente, preparata prima del `rename` ed entrata in `vault.bak1`
/// con la rotazione (design §8).
pub(crate) const BACKUP_TMP: &str = "vault.bak1.tmp";

/// Punti del salvataggio in cui i test simulano un errore (design §10). Nel codice di
/// produzione [`fault`] non fa nulla.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub(crate) enum Fault {
    /// Scrittura di `vault.tmp`.
    TmpWrite = 1,
    /// Copia di `vault` in `vault.bak1.tmp`.
    BackupCopy = 1 << 1,
    /// Sincronizzazione della cartella prima del `rename`.
    DirSyncBeforeRename = 1 << 2,
    /// `rename` fallito: il file non si è spostato.
    RenameFails = 1 << 3,
    /// `rename` riuscito, ma segnalato come errore.
    RenameFailsAfterMove = 1 << 4,
    /// Rotazione: `vault.bak2` → `vault.bak3`.
    RotateBak3 = 1 << 5,
    /// Rotazione: `vault.bak1` → `vault.bak2`.
    RotateBak2 = 1 << 6,
    /// Rotazione: `vault.bak1.tmp` → `vault.bak1`.
    RotateBak1 = 1 << 7,
    /// Sincronizzazione della cartella dopo il `rename`.
    DirSyncAfterRename = 1 << 8,
    /// Rilettura di `vault` per capire se il `rename` è avvenuto.
    ReadBack = 1 << 9,
}

#[cfg(test)]
thread_local! {
    static FAULTS: std::cell::Cell<u16> = const { std::cell::Cell::new(0) };
}

/// Programma gli errori simulati per il thread corrente: ognuno scatta una volta sola.
#[cfg(test)]
pub(crate) fn inject_faults(faults: &[Fault]) {
    let bits = faults.iter().fold(0u16, |acc, f| acc | *f as u16);
    FAULTS.with(|c| c.set(bits));
}

/// Errore simulato, solo nei test.
fn fault(point: Fault) -> io::Result<()> {
    #[cfg(test)]
    {
        let bit = point as u16;
        let hit = FAULTS.with(|c| {
            let bits = c.get();
            c.set(bits & !bit);
            bits & bit != 0
        });
        if hit {
            return Err(io::Error::other("errore simulato"));
        }
    }
    #[cfg(not(test))]
    let _ = point;
    Ok(())
}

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
    content_nonce_of(&dir.join(VAULT_FILE))
}

fn content_nonce_of(path: &Path) -> Result<Option<[u8; NONCE_LEN]>, VaultError> {
    let mut file = match File::open(path) {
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

fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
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

/// Esito della scrittura del file `vault`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WriteOutcome {
    /// Nulla è cambiato: `vault` e copie sono quelli di prima. Restano al massimo file
    /// temporanei, che il salvataggio successivo riconosce e toglie.
    NotWritten(VaultError),
    /// Il nuovo `vault` è al suo posto. `synced` è falso se il `rename` ha segnalato un
    /// errore, se la rotazione delle copie non è finita o se la cartella non si è sincronizzata.
    Written { synced: bool },
    /// Non si sa se il nuovo `vault` è al suo posto: il `rename` ha dato errore e il file
    /// non si rilegge.
    Unknown,
}

/// Scrive `bytes` come nuovo file `vault` in modo atomico (design §8).
///
/// `current` è il `nonce_contenuto` del `vault` su disco (`None` alla creazione), `new`
/// quello di `bytes`. Ordine:
/// 1. completa una rotazione delle copie rimasta a metà;
/// 2. `vault.tmp` + fsync;
/// 3. copia di `vault` in `vault.bak1.tmp` + fsync;
/// 4. fsync della cartella;
/// 5. `rename(vault.tmp → vault)`;
/// 6. rotazione con soli `rename`: `bak2 → bak3`, `bak1 → bak2`, `bak1.tmp → bak1`;
/// 7. fsync della cartella.
///
/// Prima del passo 5 le copie non si toccano: un salvataggio fallito non ne perde nessuna.
/// Un'interruzione in qualsiasi punto lascia un `vault` valido, il vecchio o il nuovo.
pub(crate) fn write_atomic(
    dir: &Path,
    bytes: &[u8],
    current: Option<&[u8; NONCE_LEN]>,
    new: &[u8; NONCE_LEN],
) -> WriteOutcome {
    if let Err(e) = prepare(dir, bytes, current) {
        return WriteOutcome::NotWritten(e);
    }

    let mut synced = true;
    let renamed = fault(Fault::RenameFails)
        .and_then(|()| fs::rename(dir.join(TMP_FILE), dir.join(VAULT_FILE)))
        .and_then(|()| fault(Fault::RenameFailsAfterMove));
    if let Err(e) = renamed {
        // Di solito un `rename` fallito non è avvenuto, ma non è garantito: si rilegge.
        let on_disk = fault(Fault::ReadBack)
            .map_err(VaultError::from)
            .and_then(|()| disk_content_nonce(dir));
        match on_disk {
            Ok(Some(nonce)) if nonce == *new => synced = false,
            Ok(Some(nonce)) if Some(&nonce) == current => {
                return WriteOutcome::NotWritten(e.into());
            }
            Ok(None) if current.is_none() => return WriteOutcome::NotWritten(e.into()),
            _ => return WriteOutcome::Unknown,
        }
    }

    // Da qui il nuovo `vault` è al suo posto: gli errori non annullano il salvataggio.
    if current.is_some() && rotate(dir).is_err() {
        synced = false;
    }
    if fault(Fault::DirSyncAfterRename)
        .and_then(|()| sync_dir(dir))
        .is_err()
    {
        synced = false;
    }
    WriteOutcome::Written { synced }
}

/// Passi 1–4 di [`write_atomic`]: nulla di visibile cambia su disco.
fn prepare(dir: &Path, bytes: &[u8], current: Option<&[u8; NONCE_LEN]>) -> Result<(), VaultError> {
    if let Some(current) = current {
        finish_pending_rotation(dir, current)?;
    }

    // Un `.tmp` rimasto da un'interruzione precedente non è mai stato un `vault` valido:
    // lo si può togliere, perché il blocco garantisce che nessun altro stia scrivendo.
    let tmp = dir.join(TMP_FILE);
    remove_if_exists(&tmp)?;
    {
        fault(Fault::TmpWrite)?;
        let mut file = create_private(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }

    if current.is_some() {
        let backup = dir.join(BACKUP_TMP);
        remove_if_exists(&backup)?;
        fault(Fault::BackupCopy)?;
        let mut source = File::open(dir.join(VAULT_FILE))?;
        let mut copy = create_private(&backup)?;
        io::copy(&mut source, &mut copy)?;
        copy.sync_all()?;
    }

    fault(Fault::DirSyncBeforeRename)?;
    sync_dir(dir)?;
    Ok(())
}

/// Un `vault.bak1.tmp` rimasto da un salvataggio precedente:
/// - se è una copia del `vault` attuale (o è incompleto), quel salvataggio è fallito prima
///   del `rename` e la copia non serve più;
/// - se contiene un'altra versione, il `rename` era avvenuto e la rotazione si è fermata
///   a metà: la si completa.
fn finish_pending_rotation(dir: &Path, current: &[u8; NONCE_LEN]) -> Result<(), VaultError> {
    let backup = dir.join(BACKUP_TMP);
    match content_nonce_of(&backup)? {
        Some(nonce) if nonce != *current => rotate(dir)?,
        _ => remove_if_exists(&backup)?,
    }
    Ok(())
}

/// Passo 6: `vault.bak1.tmp` entra in `vault.bak1` e le copie scalano di un posto fino al
/// primo posto libero; solo se non ce n'è uno, la copia più vecchia (`bak3`) esce.
///
/// Sono soli `rename`, e ognuno crea il posto libero per il successivo: dopo
/// un'interruzione la stessa funzione riprende dal punto in cui si era fermata.
fn rotate(dir: &Path) -> io::Result<()> {
    let backup = dir.join(BACKUP_TMP);
    if !exists(&backup)? {
        return Ok(());
    }
    let [bak1, bak2, bak3] = BACKUPS.map(|name| dir.join(name));
    if exists(&bak1)? {
        if exists(&bak2)? {
            fault(Fault::RotateBak3)?;
            fs::rename(&bak2, &bak3)?;
        }
        fault(Fault::RotateBak2)?;
        fs::rename(&bak1, &bak2)?;
    }
    fault(Fault::RotateBak1)?;
    fs::rename(&backup, &bak1)?;
    Ok(())
}
