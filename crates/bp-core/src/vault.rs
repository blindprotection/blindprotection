//! API pubblica della cassaforte (design §5, §8, §9).

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::attachments;
use crate::crypto::{self, KEY_LEN, SecretKey, TAG_LEN};
use crate::error::VaultError;
use crate::faults::{Fault, fault};
use crate::format::{self, CONTENT_NONCE_OFFSET, HEADER_LEN, Header, PasswordSlot, Slot};
use crate::kdf::{self, KdfParams};
use crate::payload::{AttachmentEntry, Payload, Tombstone};
use crate::secret::{Password, SecretBytes};
use crate::storage::{self, WriteOutcome};

/// Indice dello slot password in v1.
const PASSWORD_SLOT_INDEX: u8 = 0;

/// Cassaforte aperta. Tiene in memoria la chiave dati e il contenuto, azzerati al drop,
/// e il blocco su `.lock` finché esiste. Nessun `Clone`; `Debug` non mostra dati.
pub struct UnlockedVault {
    dir: PathBuf,
    // Tenuto solo per il blocco: rilasciato al drop.
    _lock: File,
    /// Intestazione così com'è su disco.
    header: Header,
    dek: SecretKey,
    payload: Payload,
    /// Un salvataggio ha avuto esito sconosciuto: niente più modifiche fino alla riapertura.
    needs_reopen: bool,
    /// Ci sono modifiche non ancora scritte: `save` deve scrivere.
    dirty: bool,
    /// L'ultimo `rename` è riuscito ma il salvataggio non è stato confermato (`fsync` della
    /// cartella o rotazione delle copie non riusciti): `save` senza modifiche ritenta solo
    /// l'`fsync`, senza riscrivere né ruotare (design §8).
    unsynced: bool,
}

/// Esito di un'operazione che ha salvato il file `vault`.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveOutcome {
    /// Salvato e confermato su disco, copie comprese.
    Saved,
    /// Salvato: la modifica è attiva (per `change_password`, vale già la nuova password).
    /// Però il sistema non ha confermato tutto: la sincronizzazione della cartella non è
    /// riuscita, oppure le copie `vault.bakN` non sono state aggiornate. Uno spegnimento
    /// improvviso potrebbe riportare alla versione precedente. L'interfaccia lo mostra come
    /// avviso; il salvataggio successivo completa le copie.
    SavedNotSynced,
}

/// Esito di [`UnlockedVault::save_copy`] (design della beta, §4.3).
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopyReport {
    /// `SavedNotSynced` se la cartella che contiene la copia non ha confermato il `rename`.
    pub outcome: SaveOutcome,
    /// Falso se il disco non ha applicato i permessi 0700 e 0600, per esempio una chiavetta
    /// exFAT o FAT32: chi usa il computer con un altro account può vedere i file della copia,
    /// che restano cifrati (design della beta, §4.9). Non è mai un errore.
    pub permissions_applied: bool,
}

impl fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedVault").finish_non_exhaustive()
    }
}

/// Crea uno slot password che cifra `dek` con la KEK ricavata da `password`.
fn new_password_slot(
    vault_id: &[u8; 16],
    password: &Password,
    params: KdfParams,
    dek: &[u8; KEY_LEN],
) -> Result<PasswordSlot, VaultError> {
    let salt = crypto::random_array::<16>()?;
    let nonce = crypto::random_array()?;
    let kek = kdf::derive_kek(password, &salt, params)?;
    let mut slot = PasswordSlot {
        params,
        salt,
        nonce,
        wrapped_dek: [0u8; KEY_LEN + TAG_LEN],
    };
    // L'AAD copre i byte 0..56 dello slot, non la DEK cifrata: si può calcolare prima.
    let aad = format::password_slot_aad(vault_id, PASSWORD_SLOT_INDEX, &slot);
    // La DEK si cifra sul posto, dentro lo slot: nessun'altra copia in chiaro.
    slot.wrapped_dek[..KEY_LEN].copy_from_slice(dek);
    let tag = crypto::seal_in_place(&kek, &nonce, &aad, &mut slot.wrapped_dek[..KEY_LEN])?;
    slot.wrapped_dek[KEY_LEN..].copy_from_slice(&tag);
    Ok(slot)
}

/// Apre lo slot password: restituisce la DEK oppure `WrongPasswordOrTampered`.
fn open_password_slot(
    vault_id: &[u8; 16],
    slot: &PasswordSlot,
    password: &Password,
) -> Result<SecretKey, VaultError> {
    let kek = kdf::derive_kek(password, &slot.salt, slot.params)?;
    let aad = format::password_slot_aad(vault_id, PASSWORD_SLOT_INDEX, slot);
    // Si decifra direttamente nel box della DEK.
    let mut dek = crypto::zeroed_key();
    dek.copy_from_slice(&slot.wrapped_dek[..KEY_LEN]);
    let tag: [u8; TAG_LEN] = slot.wrapped_dek[KEY_LEN..]
        .try_into()
        .map_err(|_| VaultError::InvalidHeader)?;
    crypto::open_in_place(&kek, &slot.nonce, &aad, &mut dek[..], &tag)
        .map_err(|_| VaultError::WrongPasswordOrTampered)?;
    Ok(dek)
}

/// Cifra il contenuto con un nonce nuovo. Restituisce la nuova intestazione e i byte del file.
fn encrypt_file(
    template: &Header,
    dek: &[u8; KEY_LEN],
    payload: &Payload,
    generation: u64,
) -> Result<(Header, Vec<u8>), VaultError> {
    let mut buffer = payload.serialize(generation)?;
    let mut header = template.clone();
    header.content_nonce = crypto::random_array()?;
    header.content_len = (buffer.len() + TAG_LEN) as u64;
    let header_bytes = header.to_bytes();
    let tag = crypto::seal_in_place(dek, &header.content_nonce, &header_bytes, &mut buffer[..])?;

    let mut file = Vec::with_capacity(HEADER_LEN + buffer.len() + TAG_LEN);
    file.extend_from_slice(&header_bytes);
    file.extend_from_slice(&buffer);
    file.extend_from_slice(&tag);
    Ok((header, file))
}

/// Crea una nuova cassaforte nella cartella `dir`, che non deve esistere.
///
/// La cassaforte si costruisce in una cartella temporanea nascosta accanto a `dir`
/// (`.bpv-creazione-<casuale>`), completa e sincronizzata; poi un solo `rename` la
/// mette al suo posto e si sincronizza la cartella che la contiene. Un'interruzione non
/// lascia mai una cassaforte a metà al posto di `dir`. Il `rename` non sostituisce mai
/// una cartella che contiene qualcosa.
///
/// Restituisce `SavedNotSynced` se la sincronizzazione della cartella che la contiene non
/// è riuscita: la cassaforte esiste, ma uno spegnimento improvviso potrebbe farla sparire.
///
/// # Errors
/// `AlreadyExists` se `dir` esiste già, `WeakParams` con parametri fuori dai limiti,
/// `OutOfMemory`, `Io` o `Rng` se il sistema non risponde. Con un errore prima del
/// `rename` non resta nulla, né in `dir` né nella cartella temporanea. Gli errori del
/// blocco su `.lock`, che si prende dopo il `rename`, arrivano invece con la cassaforte già
/// al suo posto: `AlreadyOpen` (un'altra istanza l'ha aperta in quell'istante) o `Io`. In
/// quel caso la si apre con [`unlock`].
pub fn create(
    dir: &Path,
    password: &Password,
    params: KdfParams,
) -> Result<(UnlockedVault, SaveOutcome), VaultError> {
    if !params.is_within_bounds() {
        return Err(VaultError::WeakParams);
    }
    match fs::symlink_metadata(dir) {
        Ok(_) => return Err(VaultError::AlreadyExists),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    if dir.file_name().is_none() {
        return Err(VaultError::Io(io::ErrorKind::InvalidInput));
    }
    let parent = parent_of(dir);
    // Il nome temporaneo non contiene quello della cassaforte: un nome lungo fino al
    // massimo del file system (255 byte) resta valido.
    let staging = parent.join(format!(".bpv-creazione-{}", random_suffix()?));

    storage::create_vault_dir(&staging)?;
    let (header, dek, payload) = match build_vault(&staging, password, params) {
        Ok(parts) => parts,
        Err(e) => {
            // La cartella temporanea l'abbiamo creata noi: si toglie.
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
    };
    if let Err(e) = fs::rename(&staging, dir) {
        let _ = fs::remove_dir_all(&staging);
        return Err(match e.kind() {
            io::ErrorKind::AlreadyExists
            | io::ErrorKind::DirectoryNotEmpty
            | io::ErrorKind::NotADirectory => VaultError::AlreadyExists,
            kind => VaultError::Io(kind),
        });
    }
    let outcome = if storage::sync_parent(parent).is_ok() {
        SaveOutcome::Saved
    } else {
        SaveOutcome::SavedNotSynced
    };
    // Il blocco si prende dopo il `rename`: su Windows una cartella con file aperti
    // non si può rinominare.
    let lock = storage::acquire_lock(dir)?;
    let vault = UnlockedVault {
        dir: dir.to_path_buf(),
        _lock: lock,
        header,
        dek,
        payload,
        needs_reopen: false,
        dirty: false,
        unsynced: false,
    };
    Ok((vault, outcome))
}

/// Scrive una cassaforte vuota, completa e sincronizzata, nella cartella temporanea `staging`.
fn build_vault(
    staging: &Path,
    password: &Password,
    params: KdfParams,
) -> Result<(Header, SecretKey, Payload), VaultError> {
    let vault_id = crypto::random_array::<16>()?;
    let dek = crypto::random_key()?;
    let slot = new_password_slot(&vault_id, password, params, &dek)?;
    let template = Header {
        vault_id,
        slots: [Slot::Password(slot), Slot::Empty, Slot::Empty, Slot::Empty],
        content_nonce: [0u8; crypto::NONCE_LEN],
        content_len: 0,
    };
    let payload = Payload::new_empty();
    let (header, file) = encrypt_file(&template, &dek, &payload, payload.generation)?;
    match storage::write_atomic(staging, &file, None, &header.content_nonce) {
        WriteOutcome::Written { synced: true } => Ok((header, dek, payload)),
        WriteOutcome::NotWritten(e) => Err(e),
        // Nella cartella temporanea tutto deve essere confermato prima del `rename`.
        WriteOutcome::Written { synced: false } | WriteOutcome::Unknown => {
            Err(VaultError::Io(io::ErrorKind::Other))
        }
    }
}

/// Apre la cassaforte nella cartella `dir`.
///
/// I controlli strutturali avvengono prima di Argon2; poi si apre lo slot password
/// e si verifica il contenuto.
///
/// # Errors
/// `AlreadyOpen`, `NotAVault`, `UnsupportedVersion`, `InvalidHeader`, `TooLarge`,
/// `WrongPasswordOrTampered`, `Corrupted`, `Io`.
pub fn unlock(dir: &Path, password: &Password) -> Result<UnlockedVault, VaultError> {
    // Niente `.lock` in una cartella che non contiene una cassaforte. `vault` deve essere
    // un file regolare: una FIFO bloccherebbe la lettura, un collegamento porterebbe altrove.
    storage::ensure_regular(&dir.join(storage::VAULT_FILE), VaultError::NotAVault)?;
    let lock = storage::acquire_lock(dir)?;
    let file = storage::read_vault_file(dir)?;
    let header = Header::parse(&file)?;
    if file.len() as u64 != HEADER_LEN as u64 + header.content_len {
        // Troncato o con byte in più. La password non è ancora stata verificata, quindi
        // non è `Corrupted` (che vuol dire "chiave dati giusta, contenuto non valido").
        return Err(VaultError::InvalidHeader);
    }

    let dek = open_password_slot(&header.vault_id, header.password_slot()?, password)?;
    let payload = decrypt_content(&file, &header, &dek)?;

    // Un `.tmp` in `allegati/` non è mai diventato un allegato (design §7.4): si toglie.
    if let Ok(listing) = attachments::list(dir) {
        for tmp in listing.temporaries {
            let _ = fs::remove_file(tmp);
        }
    }

    Ok(UnlockedVault {
        dir: dir.to_path_buf(),
        _lock: lock,
        header,
        dek,
        payload,
        needs_reopen: false,
        dirty: false,
        unsynced: false,
    })
}

/// Decifra e legge il contenuto di un file `vault` di cui `header` è l'intestazione già letta.
/// `Corrupted` se non è autentico con la chiave dati `dek`.
fn decrypt_content(file: &[u8], header: &Header, dek: &SecretKey) -> Result<Payload, VaultError> {
    let header_bytes = file.get(..HEADER_LEN).ok_or(VaultError::Corrupted)?;
    let body = file.get(HEADER_LEN..).ok_or(VaultError::Corrupted)?;
    let split = body
        .len()
        .checked_sub(TAG_LEN)
        .ok_or(VaultError::Corrupted)?;
    let (ciphertext, tag) = body.split_at(split);
    let tag: [u8; TAG_LEN] = tag.try_into().map_err(|_| VaultError::Corrupted)?;

    // Si decifra direttamente in un buffer azzerabile di capacità esatta.
    let mut plain = Zeroizing::new(ciphertext.to_vec());
    crypto::open_in_place(
        dek,
        &header.content_nonce,
        header_bytes,
        &mut plain[..],
        &tag,
    )
    .map_err(|_| VaultError::Corrupted)?;
    Payload::parse(&plain)
}

/// La cartella che contiene `path`: `.` per un nome senza cartella.
fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// 16 cifre esadecimali casuali, per i nomi delle cartelle temporanee.
fn random_suffix() -> Result<String, VaultError> {
    Ok(crypto::random_array::<8>()?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// Identificativo di un allegato: 16 byte casuali. Non è un segreto (è il nome del file).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AttachmentId([u8; 16]);

impl AttachmentId {
    pub(crate) const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub(crate) const fn to_bytes(self) -> [u8; 16] {
        self.0
    }
}

/// Un allegato nell'indice: id e dimensione dei dati in chiaro.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachmentInfo {
    pub id: AttachmentId,
    pub size: u64,
}

/// Numero di salvataggi dopo i quali il file di un allegato rimosso non è più citato
/// da nessuna copia `vault.bakN` (design §7.4).
const BACKUP_COUNT: u64 = storage::BACKUPS.len() as u64;

/// Risultato interno di [`UnlockedVault::persist`].
enum Persisted {
    /// Il nuovo `vault` è al suo posto.
    Written(SaveOutcome),
    /// Nulla è cambiato su disco.
    NotWritten(VaultError),
    /// Non si sa: la cassaforte va riaperta.
    Unknown,
}

impl Persisted {
    fn into_result(self) -> Result<SaveOutcome, VaultError> {
        match self {
            Self::Written(outcome) => Ok(outcome),
            Self::NotWritten(e) => Err(e),
            Self::Unknown => Err(VaultError::ReopenRequired),
        }
    }
}

impl UnlockedVault {
    /// Identificativo della cassaforte: 16 byte casuali scelti alla creazione, scritti in
    /// chiaro nell'intestazione. Non è un segreto; serve a riconoscere la stessa cassaforte
    /// anche se il file viene spostato o copiato.
    #[must_use]
    pub fn vault_id(&self) -> [u8; 16] {
        self.header.vault_id
    }

    /// Generazione del contenuto aperto o salvato per ultimo: cresce di 1 a ogni salvataggio
    /// riuscito. Confrontata con quella vista in passato, rivela il ritorno a una versione
    /// precedente della cassaforte (design fase 1, §3.5).
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.payload.generation
    }

    /// I record della cassaforte (formato definito dalla fase 1).
    #[must_use]
    pub fn records(&self) -> &SecretBytes {
        &self.payload.records
    }

    /// Sostituisce i record. Diventano definitivi con [`UnlockedVault::save`].
    pub fn set_records(&mut self, data: SecretBytes) {
        self.payload.records = data;
        self.dirty = true;
    }

    /// Errore `ModifiedOnDisk` se il file su disco non è quello aperto o salvato da noi.
    fn ensure_not_modified(&self) -> Result<(), VaultError> {
        match storage::disk_content_nonce(&self.dir)? {
            Some(nonce) if nonce == self.header.content_nonce => Ok(()),
            _ => Err(VaultError::ModifiedOnDisk),
        }
    }

    /// Controlli prima di ogni modifica su disco.
    fn ensure_writable(&self) -> Result<(), VaultError> {
        if self.needs_reopen {
            return Err(VaultError::ReopenRequired);
        }
        self.ensure_not_modified()
    }

    fn next_generation(&self) -> Result<u64, VaultError> {
        self.payload
            .generation
            .checked_add(1)
            .ok_or(VaultError::TooLarge)
    }

    /// Cifra e scrive il file `vault` con la generazione successiva.
    ///
    /// Lo stato in memoria segue sempre quello su disco: cambia se e solo se il nuovo file
    /// è al suo posto. Con esito sconosciuto la cassaforte va riaperta.
    fn persist(&mut self, template: &Header, new_dek: Option<SecretKey>) -> Persisted {
        let generation = match self.next_generation() {
            Ok(g) => g,
            Err(e) => return Persisted::NotWritten(e),
        };
        let dek: &[u8; KEY_LEN] = match &new_dek {
            Some(key) => key,
            None => &self.dek,
        };
        let (header, file) = match encrypt_file(template, dek, &self.payload, generation) {
            Ok(x) => x,
            Err(e) => return Persisted::NotWritten(e),
        };
        let current = self.header.content_nonce;
        match storage::write_atomic(&self.dir, &file, Some(&current), &header.content_nonce) {
            WriteOutcome::NotWritten(e) => Persisted::NotWritten(e),
            WriteOutcome::Unknown => {
                self.needs_reopen = true;
                Persisted::Unknown
            }
            WriteOutcome::Written { synced } => {
                self.header = header;
                self.payload.generation = generation;
                // Il `rename` è riuscito: le modifiche sono scritte. Se non è confermato,
                // il prossimo `save` senza modifiche ritenta solo l'`fsync`.
                self.dirty = false;
                self.unsynced = !synced;
                if let Some(dek) = new_dek {
                    self.dek = dek;
                }
                if synced {
                    // Solo con le copie ruotate e tutto sincronizzato si sa che nessuna
                    // `vault.bakN` cita più i file da eliminare.
                    self.collect_removed();
                    Persisted::Written(SaveOutcome::Saved)
                } else {
                    Persisted::Written(SaveOutcome::SavedNotSynced)
                }
            }
        }
    }

    /// Elimina i file degli allegati rimossi da almeno 3 salvataggi: nessuna copia
    /// `vault.bakN` li cita più. Un errore non blocca il salvataggio: si riprova al prossimo.
    fn collect_removed(&mut self) {
        let generation = self.payload.generation;
        let dir = &self.dir;
        self.payload.tombstones.retain(|t| {
            if t.removed_at.saturating_add(BACKUP_COUNT) > generation {
                return true;
            }
            match fs::remove_file(attachments::path_of(dir, &t.id)) {
                Ok(()) => false,
                Err(e) => e.kind() != io::ErrorKind::NotFound,
            }
        });
    }

    /// Ricifra il contenuto con un nonce nuovo e lo salva in modo atomico.
    /// Non richiede la password e non riesegue Argon2.
    ///
    /// Senza modifiche non scrive nulla e non ruota le copie: con il salvataggio automatico
    /// le copie restano versioni diverse. Se l'ultimo salvataggio non era confermato, ritenta
    /// solo l'`fsync` della cartella: `Saved` se riesce, altrimenti di nuovo `SavedNotSynced`.
    ///
    /// # Errors
    /// `ModifiedOnDisk` se un altro programma ha cambiato il file; `ReopenRequired`;
    /// `TooLarge`; `Io`; `Rng`. Con questi errori `vault` è quello di prima e nessuna copia
    /// è persa; può solo essersi completata la rotazione delle copie di un salvataggio
    /// precedente. Fa eccezione `ReopenRequired` dopo un esito sconosciuto: allora non si sa
    /// se su disco ci sia il `vault` vecchio o il nuovo.
    pub fn save(&mut self) -> Result<SaveOutcome, VaultError> {
        if self.needs_reopen {
            return Err(VaultError::ReopenRequired);
        }
        if !self.dirty {
            if !self.unsynced {
                return Ok(SaveOutcome::Saved);
            }
            // Confermare permette di eliminare i file rimossi: solo se `vault` è il nostro.
            self.ensure_not_modified()?;
            if !storage::retry_dir_sync(&self.dir) {
                return Ok(SaveOutcome::SavedNotSynced);
            }
            self.unsynced = false;
            self.collect_removed();
            return Ok(SaveOutcome::Saved);
        }
        self.ensure_writable()?;
        let template = self.header.clone();
        self.persist(&template, None).into_result()
    }

    /// Cambia la password. Genera una nuova chiave dati, la cifra in ogni slot attivo
    /// e salva. I file degli allegati non vengono toccati (design §5).
    ///
    /// Se restituisce `Ok`, vale la nuova password; con un errore vale ancora la vecchia,
    /// tranne con `ReopenRequired`, quando non si può sapere quale delle due vale.
    ///
    /// # Errors
    /// `WeakParams`, `UnsupportedSlot`, `WrongPasswordOrTampered` se `current` è errata,
    /// `ModifiedOnDisk`, `ReopenRequired`, `Io`, `Rng`.
    pub fn change_password(
        &mut self,
        current: &Password,
        new: &Password,
        params: KdfParams,
    ) -> Result<SaveOutcome, VaultError> {
        if self.needs_reopen {
            return Err(VaultError::ReopenRequired);
        }
        if !params.is_within_bounds() {
            return Err(VaultError::WeakParams);
        }
        // In v1 si sanno aggiornare solo gli slot password: con uno slot di recupero
        // ci si ferma prima di qualsiasi calcolo.
        if self
            .header
            .slots
            .iter()
            .any(|s| matches!(s, Slot::Recovery(_)))
        {
            return Err(VaultError::UnsupportedSlot);
        }
        open_password_slot(&self.header.vault_id, self.header.password_slot()?, current)?;
        self.ensure_writable()?;

        let new_dek = crypto::random_key()?;
        let slot = new_password_slot(&self.header.vault_id, new, params, &new_dek)?;
        let mut template = self.header.clone();
        template.slots[usize::from(PASSWORD_SLOT_INDEX)] = Slot::Password(slot);
        self.persist(&template, Some(new_dek)).into_result()
    }

    /// Gli allegati nell'indice.
    #[must_use]
    pub fn attachments(&self) -> Vec<AttachmentInfo> {
        self.payload
            .attachments
            .iter()
            .map(|a| AttachmentInfo {
                id: AttachmentId(a.id),
                size: a.size,
            })
            .collect()
    }

    fn position(&self, id: AttachmentId) -> Result<usize, VaultError> {
        self.payload
            .attachments
            .iter()
            .position(|a| a.id == id.0)
            .ok_or(VaultError::AttachmentNotFound)
    }

    /// Cifra i dati in un nuovo file allegato e salva `vault`: alla fine l'aggiunta è
    /// definitiva. Salva anche eventuali modifiche ai record ancora in sospeso.
    ///
    /// # Errors
    /// `TooLarge` oltre 64 MiB, `ModifiedOnDisk`, `ReopenRequired`, `Io`, `Rng`. Con un
    /// errore il file dell'allegato viene tolto, perché nessun `vault` lo cita; con
    /// `ReopenRequired` resta, perché potrebbe essere citato.
    pub fn add_attachment(
        &mut self,
        data: SecretBytes,
    ) -> Result<(AttachmentId, SaveOutcome), VaultError> {
        let size = data.expose().len();
        if size > attachments::MAX_ATTACHMENT_LEN {
            return Err(VaultError::TooLarge);
        }
        self.ensure_writable()?;
        let id = crypto::random_array::<16>()?;
        let key = crypto::random_key()?;
        let path = attachments::write(&self.dir, &self.header.vault_id, &id, &key, data.expose())?;
        drop(data);

        #[cfg(test)]
        if let Some(hook) = AFTER_ATTACHMENT_WRITE.with(std::cell::Cell::take) {
            hook(&self.dir);
        }
        // Scrivere fino a 64 MiB richiede tempo: si ricontrolla subito prima di salvare.
        if let Err(e) = self.ensure_not_modified() {
            let _ = fs::remove_file(&path);
            return Err(e);
        }

        self.payload.attachments.push(AttachmentEntry {
            id,
            key,
            size: size as u64,
        });
        let template = self.header.clone();
        match self.persist(&template, None) {
            Persisted::Written(outcome) => Ok((AttachmentId(id), outcome)),
            Persisted::NotWritten(e) => {
                self.payload.attachments.pop();
                // Nessun file `vault` lo cita: toglierlo non fa perdere dati.
                let _ = fs::remove_file(&path);
                Err(e)
            }
            Persisted::Unknown => {
                // Forse il `vault` su disco lo cita già: non si cancella nulla.
                self.payload.attachments.pop();
                Err(VaultError::ReopenRequired)
            }
        }
    }

    /// Legge e decifra un allegato.
    ///
    /// # Errors
    /// `AttachmentNotFound`, `AttachmentMissing`, `AttachmentCorrupted`, `UnsupportedVersion`, `Io`.
    pub fn read_attachment(&self, id: AttachmentId) -> Result<SecretBytes, VaultError> {
        let entry = self
            .payload
            .attachments
            .get(self.position(id)?)
            .ok_or(VaultError::AttachmentNotFound)?;
        attachments::read(
            &self.dir,
            &self.header.vault_id,
            &entry.id,
            &entry.key,
            entry.size,
        )
    }

    /// Toglie l'allegato dall'indice e salva. Il file resta su disco finché una copia
    /// `vault.bakN` lo cita, poi viene eliminato da un salvataggio successivo (design §7.4).
    ///
    /// # Errors
    /// `AttachmentNotFound`, `ModifiedOnDisk`, `ReopenRequired`, `Io`, `Rng`.
    pub fn remove_attachment(&mut self, id: AttachmentId) -> Result<SaveOutcome, VaultError> {
        let pos = self.position(id)?;
        self.ensure_writable()?;
        let generation = self.next_generation()?;
        let entry = self.payload.attachments.remove(pos);
        self.payload.tombstones.push(Tombstone {
            id: id.0,
            removed_at: generation,
        });
        let template = self.header.clone();
        let persisted = self.persist(&template, None);
        if !matches!(persisted, Persisted::Written(_)) {
            self.payload.tombstones.pop();
            self.payload.attachments.insert(pos, entry);
        }
        persisted.into_result()
    }

    /// Numero di file in `allegati/` che l'indice non cita (design §7.4): né tra gli
    /// allegati né tra i rimossi in attesa di eliminazione. Non vengono mai cancellati
    /// in automatico.
    ///
    /// # Errors
    /// `ReopenRequired` dopo un salvataggio con esito sconosciuto; `NotAVault` se
    /// `allegati/` non è una cartella vera; `Io` se la cartella non si legge.
    pub fn orphan_count(&self) -> Result<usize, VaultError> {
        // Dopo un esito sconosciuto non si sa quale `vault` sia su disco: un `.bpatt` che
        // per la memoria è orfano potrebbe essere citato dal file.
        if self.needs_reopen {
            return Err(VaultError::ReopenRequired);
        }
        let known: HashSet<[u8; 16]> = self
            .payload
            .attachments
            .iter()
            .map(|a| a.id)
            .chain(self.payload.tombstones.iter().map(|t| t.id))
            .collect();
        let listing = attachments::list(&self.dir)?;
        Ok(listing
            .attachments
            .iter()
            .filter(|id| !known.contains(*id))
            .count())
    }

    /// Salva una copia della cassaforte in `dest`, che non deve esistere: `vault` e gli
    /// allegati dell'indice così come sono su disco, cifrati (design della beta, §4.3). La
    /// copia si apre con la stessa password e ha la stessa generazione. Non ci vanno le
    /// versioni precedenti, gli allegati rimossi in attesa di eliminazione, gli orfani,
    /// `.lock` e i file "._".
    ///
    /// La copia si costruisce in una cartella temporanea nascosta accanto a `dest`
    /// (`.bpv-copia-<casuale>`): `vault` si controlla con la chiave dati della cassaforte
    /// aperta, ogni allegato con la sua chiave, e ogni file si scrive, si porta su disco e si
    /// rilegge byte per byte. Poi un solo `rename` la mette al suo posto, e si sincronizza la
    /// cartella che la contiene: se questo non riesce, `SavedNotSynced`. La cassaforte aperta
    /// non cambia: niente salvataggio, niente rotazione, niente generazione nuova.
    ///
    /// I permessi si chiedono solo creando cartelle e file, e alla fine si rileggono: su un
    /// disco che non li applica, `permissions_applied` è falso, ma non è un errore (§4.9).
    ///
    /// # Errors
    /// `ReopenRequired`; `UnsavedChanges` se ci sono modifiche non ancora salvate;
    /// `AlreadyExists` se `dest` esiste, anche come cartella vuota o come collegamento;
    /// `Io(NotFound)` se la cartella che la conterrebbe non esiste; `CopyInsideVault` se,
    /// risolti i collegamenti, quella cartella sta nella cassaforte; `ModifiedOnDisk`;
    /// `Corrupted` se `vault` non è autentico o non è quello aperto; `AttachmentMissing`,
    /// `AttachmentCorrupted`; `Io(InvalidData)` se un file scritto si rilegge diverso; `Io`,
    /// `Rng`. Con un errore la cartella temporanea si toglie e `dest` non esiste.
    pub fn save_copy(&mut self, dest: &Path) -> Result<CopyReport, VaultError> {
        if self.needs_reopen {
            return Err(VaultError::ReopenRequired);
        }
        if self.dirty {
            return Err(VaultError::UnsavedChanges);
        }
        match fs::symlink_metadata(dest) {
            Ok(_) => return Err(VaultError::AlreadyExists),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        if dest.file_name().is_none() {
            return Err(VaultError::Io(io::ErrorKind::InvalidInput));
        }
        let parent = parent_of(dest);
        // Risolti i collegamenti, la copia non deve finire tra i file della cassaforte.
        if fs::canonicalize(parent)?.starts_with(fs::canonicalize(&self.dir)?) {
            return Err(VaultError::CopyInsideVault);
        }
        self.ensure_not_modified()?;

        // Come per la creazione, il nome temporaneo non contiene quello della copia.
        let staging = parent.join(format!(".bpv-copia-{}", random_suffix()?));
        storage::create_vault_dir(&staging)?;
        let permissions_applied = match self.fill_copy(&staging) {
            Ok(applied) => applied,
            Err(e) => {
                // La cartella temporanea l'abbiamo creata noi: si toglie, con i file "._"
                // che il sistema ci avesse messo.
                let _ = fs::remove_dir_all(&staging);
                return Err(e);
            }
        };
        if let Err(e) = fault(Fault::CopyRename).and_then(|()| fs::rename(&staging, dest)) {
            let _ = fs::remove_dir_all(&staging);
            return Err(match e.kind() {
                io::ErrorKind::AlreadyExists
                | io::ErrorKind::DirectoryNotEmpty
                | io::ErrorKind::NotADirectory => VaultError::AlreadyExists,
                kind => VaultError::Io(kind),
            });
        }
        let outcome = if storage::sync_parent(parent).is_ok() {
            SaveOutcome::Saved
        } else {
            SaveOutcome::SavedNotSynced
        };
        Ok(CopyReport {
            outcome,
            permissions_applied,
        })
    }

    /// Passi 5–7 e 10 di [`Self::save_copy`] nella cartella temporanea `staging`, che ha
    /// già `allegati/`. Restituisce se i permessi sono applicati.
    fn fill_copy(&self, staging: &Path) -> Result<bool, VaultError> {
        let file = storage::read_vault_file(&self.dir)?;
        self.check_own_vault_file(&file)?;
        let vault_copy = staging.join(storage::VAULT_FILE);
        storage::write_verified(&vault_copy, &file, None)?;
        drop(file);
        let attachments_copy = attachments::dir_of(staging);
        let mut applied = storage::has_mode(staging, 0o700)
            && storage::has_mode(&attachments_copy, 0o700)
            && storage::has_mode(&vault_copy, 0o600);

        let time = attachments::constant_file_time();
        for entry in &self.payload.attachments {
            let bytes = attachments::read_raw(&self.dir, &entry.id)?;
            let path = attachments::path_of(staging, &entry.id);
            storage::write_verified(&path, &bytes, Some(time))?;
            // La copia si legge con la chiave dell'allegato, con tutti i controlli di una
            // lettura vera; i dati decifrati si azzerano subito.
            attachments::read(
                staging,
                &self.header.vault_id,
                &entry.id,
                &entry.key,
                entry.size,
            )?;
            applied &= storage::has_mode(&path, 0o600);
        }

        fault(Fault::CopyDirSync)?;
        storage::sync_dir(&attachments_copy)?;
        storage::sync_dir(staging)?;
        Ok(applied)
    }

    /// Il file `vault` letto dal disco è quello aperto o salvato da noi: lo stesso nonce del
    /// contenuto, altrimenti `ModifiedOnDisk`; poi la stessa intestazione, la lunghezza giusta,
    /// il contenuto autentico con la nostra chiave dati e la stessa generazione, altrimenti
    /// `Corrupted`.
    fn check_own_vault_file(&self, file: &[u8]) -> Result<(), VaultError> {
        let nonce = file.get(CONTENT_NONCE_OFFSET..CONTENT_NONCE_OFFSET + crypto::NONCE_LEN);
        if nonce != Some(&self.header.content_nonce[..]) {
            return Err(VaultError::ModifiedOnDisk);
        }
        let header = Header::parse(file).map_err(|_| VaultError::Corrupted)?;
        if header != self.header || file.len() as u64 != HEADER_LEN as u64 + header.content_len {
            return Err(VaultError::Corrupted);
        }
        let payload = decrypt_content(file, &header, &self.dek)?;
        if payload.generation != self.payload.generation {
            return Err(VaultError::Corrupted);
        }
        Ok(())
    }

    /// Vero se il disco ha applicato i permessi privati della cassaforte: 0700 alla cartella
    /// e 0600 a `vault`. Falso su exFAT e FAT32, dove chi usa il computer con un altro account
    /// può vedere e cancellare i file, che restano cifrati (design della beta, §4.9). Su
    /// Windows è sempre vero. Non è mai un errore: se i permessi non si leggono, è falso.
    #[must_use]
    pub fn permissions_applied(&self) -> bool {
        storage::has_mode(&self.dir, 0o700)
            && storage::has_mode(&self.dir.join(storage::VAULT_FILE), 0o600)
    }

    /// Chiude la cassaforte: azzera chiave dati, chiavi degli allegati e contenuto,
    /// e rilascia il blocco. Dopo `lock` il compilatore impedisce di usarla ancora.
    /// Anche il drop azzera.
    pub fn lock(self) {
        drop(self);
    }
}

#[cfg(test)]
impl UnlockedVault {
    pub(crate) fn dek_for_tests(&self) -> [u8; KEY_LEN] {
        **self.dek
    }

    /// L'intestazione da modificare: il prossimo `save` la scrive.
    pub(crate) fn header_for_tests(&mut self) -> &mut Header {
        self.dirty = true;
        &mut self.header
    }

    pub(crate) fn tombstones_for_tests(&self) -> Vec<(AttachmentId, u64)> {
        self.payload
            .tombstones
            .iter()
            .map(|t| (AttachmentId(t.id), t.removed_at))
            .collect()
    }

    /// Copia della chiave di un allegato, sullo stack: nessuna allocazione.
    pub(crate) fn attachment_key_for_tests(&self, index: usize) -> [u8; KEY_LEN] {
        let mut out = [0u8; KEY_LEN];
        if let Some(entry) = self.payload.attachments.get(index) {
            out.copy_from_slice(&entry.key[..]);
        }
        out
    }

    pub(crate) fn password_salt_for_tests(&self) -> [u8; 16] {
        self.header
            .password_slot()
            .map(|s| s.salt)
            .unwrap_or_default()
    }
}

#[cfg(test)]
thread_local! {
    /// Eseguito da `add_attachment` dopo aver scritto il `.bpatt`, prima di salvare `vault`:
    /// i test lo usano per simulare un altro programma che cambia il file in quell'istante.
    pub(crate) static AFTER_ATTACHMENT_WRITE: std::cell::Cell<Option<fn(&Path)>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
impl AttachmentId {
    pub(crate) fn bytes_for_tests(self) -> [u8; 16] {
        self.0
    }
}
