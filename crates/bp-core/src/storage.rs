//! Cartella della cassaforte, blocco, scrittura atomica e copie (design §2, §8).

use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{self, Read};
use std::path::Path;
use std::time::SystemTime;

use crate::crypto::NONCE_LEN;
use crate::error::VaultError;
use crate::faults::{self, Fault, fault};
use crate::format::{CONTENT_NONCE_OFFSET, HEADER_LEN, MAX_VAULT_FILE_LEN};

pub(crate) const VAULT_FILE: &str = "vault";
pub(crate) const TMP_FILE: &str = "vault.tmp";
pub(crate) const LOCK_FILE: &str = ".lock";
pub(crate) const ATTACHMENTS_DIR: &str = "allegati";
pub(crate) const BACKUPS: [&str; 3] = ["vault.bak1", "vault.bak2", "vault.bak3"];
/// Copia della versione corrente, preparata prima del `rename` ed entrata in `vault.bak1`
/// con la rotazione (design §8).
pub(crate) const BACKUP_TMP: &str = "vault.bak1.tmp";

/// Crea la cartella della cassaforte (0700) e `allegati/`. Non sovrascrive mai.
pub(crate) fn create_vault_dir(dir: &Path) -> Result<(), VaultError> {
    // Su Unix con i permessi 0700; su Windows il costruttore non cambia, quindi senza `mut`.
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
    };
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();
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

/// Errore `not_regular` se `path` esiste ma non è un file regolare (FIFO, collegamento
/// simbolico, cartella, dispositivo): aprirlo potrebbe bloccare o portare altrove.
/// `Io(NotFound)` se non esiste. Non segue i collegamenti simbolici.
pub(crate) fn ensure_regular(path: &Path, not_regular: VaultError) -> Result<(), VaultError> {
    if fs::symlink_metadata(path)?.file_type().is_file() {
        Ok(())
    } else {
        Err(not_regular)
    }
}

/// Apre `path` con `options` e verifica sul file aperto (`fstat`) che sia un file regolare.
///
/// Il controllo con [`ensure_regular`] da solo lascia una finestra: tra il controllo e
/// l'apertura il percorso può diventare una FIFO, e l'apertura resterebbe bloccata. Per
/// questo su Unix l'apertura usa `O_NONBLOCK`, che con una FIFO ritorna subito, e
/// `O_NOFOLLOW`, che rifiuta un collegamento simbolico invece di seguirlo. Solo dopo il
/// controllo con `fstat` si toglie `O_NONBLOCK`.
#[cfg(unix)]
fn open_checked(
    path: &Path,
    options: &mut OpenOptions,
    not_regular: VaultError,
) -> Result<File, VaultError> {
    use std::os::unix::fs::OpenOptionsExt;
    options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    let file = match options.open(path) {
        Ok(f) => f,
        // ELOOP: collegamento simbolico con O_NOFOLLOW. ENXIO: FIFO aperta in scrittura
        // senza nessuno all'altro capo, oppure socket.
        Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENXIO)) => {
            return Err(not_regular);
        }
        Err(e) => return Err(e.into()),
    };
    if !file.metadata()?.file_type().is_file() {
        return Err(not_regular);
    }
    Ok(clear_nonblocking(file)?)
}

/// Toglie `O_NONBLOCK` da un file aperto, senza `unsafe`.
///
/// La libreria standard non offre `fcntl`, e `libc::fcntl` richiederebbe `unsafe`.
/// `UnixStream::set_nonblocking` invece è sicuro e usa `ioctl(FIONBIO)` (o `fcntl` su
/// alcune piattaforme), che Linux (quindi Android), macOS e iOS applicano a qualsiasi
/// descrittore, anche a quello di un file regolare. Il descrittore resta lo stesso e
/// torna subito un `File`; un test verifica che il flag sia davvero tolto.
#[cfg(unix)]
fn clear_nonblocking(file: File) -> io::Result<File> {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    let stream = UnixStream::from(OwnedFd::from(file));
    stream.set_nonblocking(false)?;
    Ok(File::from(OwnedFd::from(stream)))
}

/// Su Windows non ci sono FIFO nelle cartelle: basta il controllo sul file aperto.
#[cfg(not(unix))]
fn open_checked(
    path: &Path,
    options: &mut OpenOptions,
    not_regular: VaultError,
) -> Result<File, VaultError> {
    let file = options.open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(not_regular);
    }
    Ok(file)
}

/// Apre in lettura un file che deve essere regolare (vedi [`ensure_regular`] e
/// [`open_checked`]).
pub(crate) fn open_regular(path: &Path, not_regular: VaultError) -> Result<File, VaultError> {
    ensure_regular(path, not_regular)?;
    faults::race_window(path);
    open_checked(path, OpenOptions::new().read(true), not_regular)
}

/// Prende il blocco esclusivo su `.lock`, tenuto finché il `File` restituito esiste.
pub(crate) fn acquire_lock(dir: &Path) -> Result<File, VaultError> {
    let path = dir.join(LOCK_FILE);
    let file = match create_private(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            ensure_regular(&path, VaultError::NotAVault)?;
            faults::race_window(&path);
            open_checked(&path, OpenOptions::new().write(true), VaultError::NotAVault)?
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
    read_capped(
        &dir.join(VAULT_FILE),
        MAX_VAULT_FILE_LEN,
        VaultError::NotAVault,
        VaultError::TooLarge,
    )
}

/// Legge un file che deve essere regolare (vedi [`open_regular`]). Oltre `max` byte dà
/// `too_large`, prima di leggerlo.
pub(crate) fn read_capped(
    path: &Path,
    max: usize,
    not_regular: VaultError,
    too_large: VaultError,
) -> Result<Vec<u8>, VaultError> {
    let mut file = open_regular(path, not_regular)?;
    let len = file.metadata()?.len();
    if len > max as u64 {
        return Err(too_large);
    }
    let mut bytes = Vec::with_capacity(len as usize);
    // `take` protegge anche da un file che cresce durante la lettura.
    (&mut file).take(max as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(too_large);
    }
    Ok(bytes)
}

/// Scrive `bytes` in un file nuovo (0600 su Unix), con le date `times` se indicate, e lo
/// porta su disco; poi lo rilegge e lo confronta byte per byte (design della beta, §4.3).
/// Una rilettura diversa dà `Io(InvalidData)`: per esempio una chiavetta che ha scritto male.
pub(crate) fn write_verified(
    path: &Path,
    bytes: &[u8],
    times: Option<SystemTime>,
) -> Result<(), VaultError> {
    {
        fault(Fault::CopyWrite)?;
        let mut file = create_private(path)?;
        faults::write_all(Fault::CopyWrite, &mut file, bytes)?;
        if let Some(time) = times {
            file.set_times(FileTimes::new().set_accessed(time).set_modified(time))?;
        }
        file.sync_all()?;
    }
    fault(Fault::CopyReadBack)?;
    faults::after_copy_write(path);
    let mut file = open_regular(path, VaultError::Io(io::ErrorKind::InvalidData))?;
    let mut back = Vec::with_capacity(bytes.len());
    (&mut file)
        .take(bytes.len() as u64 + 1)
        .read_to_end(&mut back)?;
    if back != bytes {
        return Err(VaultError::Io(io::ErrorKind::InvalidData));
    }
    Ok(())
}

/// Vero se `path` ha esattamente i permessi `mode` (i bit 0o777), senza seguire i
/// collegamenti. Su exFAT e FAT32 il sistema li ignora senza errori (design della beta, §4.9).
/// Non è mai un errore: se i permessi non si leggono, conta come non applicati. Su Windows i
/// permessi Unix non ci sono, ed è sempre vero.
pub(crate) fn has_mode(path: &Path, mode: u32) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(path).is_ok_and(|m| m.permissions().mode() & 0o777 == mode)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        true
    }
}

/// `nonce_contenuto` del file su disco, oppure `None` se il file non c'è o è troppo corto.
pub(crate) fn disk_content_nonce(dir: &Path) -> Result<Option<[u8; NONCE_LEN]>, VaultError> {
    content_nonce_of(&dir.join(VAULT_FILE))
}

/// Come [`disk_content_nonce`] per un file qualsiasi; `None` anche se non è un file regolare.
fn content_nonce_of(path: &Path) -> Result<Option<[u8; NONCE_LEN]>, VaultError> {
    let mut file = match open_regular(path, VaultError::NotAVault) {
        Ok(f) => f,
        Err(VaultError::Io(io::ErrorKind::NotFound) | VaultError::NotAVault) => return Ok(None),
        Err(e) => return Err(e),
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

/// `fsync` della cartella che contiene una cassaforte appena creata.
pub(crate) fn sync_parent(parent: &Path) -> io::Result<()> {
    fault(Fault::ParentDirSync)?;
    sync_dir(parent)
}

/// `O_DIRECTORY`: se al posto della cartella c'è altro (per esempio una FIFO), l'apertura
/// fallisce subito invece di bloccarsi.
#[cfg(unix)]
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NONBLOCK)
        .open(dir)?
        .sync_all()
}

#[cfg(not(unix))]
pub(crate) fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// Esito della scrittura del file `vault`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WriteOutcome {
    /// `vault` è quello di prima e nessuna copia è persa; il passo 1 può solo aver completato
    /// la rotazione di un salvataggio precedente. Restano al massimo file temporanei, che il
    /// salvataggio successivo riconosce e toglie.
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
/// Nei passi 2–4 le copie non si toccano, e il passo 1 le sposta solo per completare la
/// rotazione di un salvataggio precedente, senza toglierne nessuna: un salvataggio fallito
/// non perde copie.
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

/// Ritenta la conferma di un salvataggio il cui `rename` è riuscito ma che non è stato
/// sincronizzato (design §8): solo l'`fsync` della cartella, senza scrivere né ruotare.
///
/// `false` se l'`fsync` non riesce, oppure se la rotazione delle copie è rimasta a metà
/// (`vault.bak1.tmp` c'è ancora): quella la completa il prossimo salvataggio con modifiche.
pub(crate) fn retry_dir_sync(dir: &Path) -> bool {
    if exists(&dir.join(BACKUP_TMP)).unwrap_or(true) {
        return false;
    }
    fault(Fault::DirSyncAfterRename)
        .and_then(|()| sync_dir(dir))
        .is_ok()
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
        faults::write_all(Fault::TmpWrite, &mut file, bytes)?;
        file.sync_all()?;
    }

    if current.is_some() {
        let backup = dir.join(BACKUP_TMP);
        remove_if_exists(&backup)?;
        fault(Fault::BackupCopy)?;
        let mut source = open_regular(&dir.join(VAULT_FILE), VaultError::ModifiedOnDisk)?;
        let mut copy = create_private(&backup)?;
        faults::copy(Fault::BackupCopy, &mut source, &mut copy)?;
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

// `cfg(test)` da solo: clippy riconosce così il modulo di test (unwrap ammessi).
#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;

    /// Flag del file aperto (`fcntl(F_GETFL)`), solo per verificare `O_NONBLOCK`.
    #[allow(unsafe_code)]
    fn status_flags(file: &File) -> libc::c_int {
        use std::os::fd::AsRawFd;
        // SAFETY: `F_GETFL` legge soltanto i flag di un descrittore valido, tenuto aperto
        // da `file` per tutta la chiamata.
        unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) }
    }

    fn cartella() -> std::path::PathBuf {
        let nome: String = crate::crypto::random_array::<8>()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let dir = std::env::temp_dir().join(format!("bp-core-storage-{nome}"));
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn i_file_aperti_non_restano_in_o_nonblock() {
        let dir = cartella();
        fs::write(dir.join(VAULT_FILE), b"contenuto").unwrap();
        let file = open_regular(&dir.join(VAULT_FILE), VaultError::NotAVault).unwrap();
        let flags = status_flags(&file);
        assert!(flags >= 0);
        assert_eq!(flags & libc::O_NONBLOCK, 0, "O_NONBLOCK non tolto");
        let lock = acquire_lock(&dir).unwrap();
        drop(lock);
        // `.lock` esiste ora: il secondo blocco passa per `open_checked`.
        let lock = acquire_lock(&dir).unwrap();
        assert_eq!(status_flags(&lock) & libc::O_NONBLOCK, 0);
        drop((file, lock));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn open_checked_rifiuta_collegamenti_senza_seguirli() {
        // Il caso della finestra: il percorso diventa un collegamento dopo il controllo
        // con `symlink_metadata`. Qui si chiama `open_checked` direttamente.
        use std::os::unix::fs::symlink;
        let dir = cartella();
        fs::write(dir.join("vero"), b"x").unwrap();
        symlink(dir.join("vero"), dir.join("link")).unwrap();
        for options in [
            OpenOptions::new().read(true),
            OpenOptions::new().write(true),
        ] {
            assert_eq!(
                open_checked(
                    &dir.join("link"),
                    &mut options.clone(),
                    VaultError::NotAVault
                )
                .err(),
                Some(VaultError::NotAVault)
            );
        }
        // Una cartella aperta in lettura: rifiutata dopo `fstat`.
        assert_eq!(
            open_checked(&dir, OpenOptions::new().read(true), VaultError::NotAVault).err(),
            Some(VaultError::NotAVault)
        );
        assert_eq!(fs::read(dir.join("vero")).unwrap(), b"x");
        fs::remove_dir_all(&dir).unwrap();
    }
}
