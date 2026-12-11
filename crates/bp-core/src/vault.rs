//! API pubblica della cassaforte (design §5, §8, §9).

use std::fmt;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::crypto::{self, KEY_LEN, SecretKey, TAG_LEN};
use crate::error::VaultError;
use crate::format::{self, HEADER_LEN, Header, PasswordSlot, Slot};
use crate::kdf::{self, KdfParams};
use crate::payload::Payload;
use crate::secret::{Password, SecretBytes};
use crate::storage;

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
    let aad = format::password_slot_aad(vault_id, PASSWORD_SLOT_INDEX, &slot);
    let mut buffer: SecretKey = Zeroizing::new(*dek);
    let tag = crypto::seal_in_place(&kek, &nonce, &aad, &mut buffer[..])?;
    slot.wrapped_dek[..KEY_LEN].copy_from_slice(&buffer[..]);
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
    let mut dek: SecretKey = Zeroizing::new([0u8; KEY_LEN]);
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
/// # Errors
/// `AlreadyExists` se `dir` esiste già, `WeakParams` con parametri fuori dai limiti,
/// `Io` o `Rng` se il sistema non risponde.
pub fn create(
    dir: &Path,
    password: &Password,
    params: KdfParams,
) -> Result<UnlockedVault, VaultError> {
    if !params.is_within_bounds() {
        return Err(VaultError::WeakParams);
    }
    storage::create_vault_dir(dir)?;
    let result = create_in(dir, password, params);
    if result.is_err() {
        // La cartella l'abbiamo appena creata noi ed è incompleta: si toglie, così
        // un nuovo tentativo non trova `AlreadyExists`.
        let _ = fs::remove_dir_all(dir);
    }
    result
}

fn create_in(
    dir: &Path,
    password: &Password,
    params: KdfParams,
) -> Result<UnlockedVault, VaultError> {
    let lock = storage::acquire_lock(dir)?;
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
    storage::write_atomic(dir, &file)?;
    Ok(UnlockedVault {
        dir: dir.to_path_buf(),
        _lock: lock,
        header,
        dek,
        payload,
    })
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
    // Niente `.lock` in una cartella che non contiene una cassaforte.
    fs::metadata(dir.join(storage::VAULT_FILE))?;
    let lock = storage::acquire_lock(dir)?;
    let file = storage::read_vault_file(dir)?;
    let header = Header::parse(&file)?;
    if file.len() as u64 != HEADER_LEN as u64 + header.content_len {
        // Troncato o con byte in più.
        return Err(VaultError::Corrupted);
    }

    let dek = open_password_slot(&header.vault_id, header.password_slot()?, password)?;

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
        &dek,
        &header.content_nonce,
        header_bytes,
        &mut plain[..],
        &tag,
    )
    .map_err(|_| VaultError::Corrupted)?;
    let payload = Payload::parse(&plain)?;

    Ok(UnlockedVault {
        dir: dir.to_path_buf(),
        _lock: lock,
        header,
        dek,
        payload,
    })
}

impl UnlockedVault {
    /// I record della cassaforte (formato definito dalla fase 1).
    #[must_use]
    pub fn records(&self) -> &SecretBytes {
        &self.payload.records
    }

    /// Sostituisce i record. Diventano definitivi con [`UnlockedVault::save`].
    pub fn set_records(&mut self, data: SecretBytes) {
        self.payload.records = data;
    }

    /// Errore `ModifiedOnDisk` se il file su disco non è quello aperto o salvato da noi.
    fn ensure_not_modified(&self) -> Result<(), VaultError> {
        match storage::disk_content_nonce(&self.dir)? {
            Some(nonce) if nonce == self.header.content_nonce => Ok(()),
            _ => Err(VaultError::ModifiedOnDisk),
        }
    }

    fn next_generation(&self) -> Result<u64, VaultError> {
        self.payload
            .generation
            .checked_add(1)
            .ok_or(VaultError::TooLarge)
    }

    /// Ricifra il contenuto con un nonce nuovo e lo salva in modo atomico.
    /// Non richiede la password e non riesegue Argon2.
    ///
    /// # Errors
    /// `ModifiedOnDisk` se un altro programma ha cambiato il file; `TooLarge`; `Io`; `Rng`.
    pub fn save(&mut self) -> Result<(), VaultError> {
        self.ensure_not_modified()?;
        let generation = self.next_generation()?;
        let (header, file) = encrypt_file(&self.header, &self.dek, &self.payload, generation)?;
        storage::write_atomic(&self.dir, &file)?;
        // Lo stato in memoria cambia solo dopo una scrittura riuscita.
        self.header = header;
        self.payload.generation = generation;
        Ok(())
    }

    /// Cambia la password. Genera una nuova chiave dati, la cifra in ogni slot attivo
    /// e salva. I file degli allegati non vengono toccati (design §5).
    ///
    /// # Errors
    /// `WeakParams`, `UnsupportedSlot`, `WrongPasswordOrTampered` se `current` è errata,
    /// `ModifiedOnDisk`, `Io`, `Rng`. In caso di errore nulla cambia, né su disco né in memoria.
    pub fn change_password(
        &mut self,
        current: &Password,
        new: &Password,
        params: KdfParams,
    ) -> Result<(), VaultError> {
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
        self.ensure_not_modified()?;

        let new_dek = crypto::random_key()?;
        let slot = new_password_slot(&self.header.vault_id, new, params, &new_dek)?;
        let mut template = self.header.clone();
        template.slots[usize::from(PASSWORD_SLOT_INDEX)] = Slot::Password(slot);

        let generation = self.next_generation()?;
        let (header, file) = encrypt_file(&template, &new_dek, &self.payload, generation)?;
        storage::write_atomic(&self.dir, &file)?;
        self.header = header;
        self.dek = new_dek;
        self.payload.generation = generation;
        Ok(())
    }

    /// Chiude la cassaforte: azzera chiave dati e contenuto e rilascia il blocco.
    /// Dopo `lock` il compilatore impedisce di usarla ancora. Anche il drop azzera.
    pub fn lock(self) {
        drop(self);
    }
}

#[cfg(test)]
impl UnlockedVault {
    pub(crate) fn dek_for_tests(&self) -> [u8; KEY_LEN] {
        *self.dek
    }

    pub(crate) fn generation_for_tests(&self) -> u64 {
        self.payload.generation
    }

    pub(crate) fn header_for_tests(&mut self) -> &mut Header {
        &mut self.header
    }
}
