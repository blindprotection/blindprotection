//! La cassaforte aperta e le azioni dei comandi (design fase 1, §2–4), senza Tauri.
//!
//! Il guscio è l'unico a tenere la cassaforte aperta: `Mutex<Option<Session>>`. Ogni comando
//! sulla cassaforte prima controlla il timer del blocco, così il blocco non dipende dal
//! tempismo del thread che controlla ogni 5 secondi. Il tempo riparte solo con le azioni
//! dell'utente, non con le richieste automatiche dell'interfaccia (§3.2).
//!
//! Ordine dei lock, per non bloccarsi a vicenda: prima la sessione, poi la configurazione.
//! Gli appunti non si toccano mai tenendo il lock della sessione, perché su macOS passano dal
//! thread principale.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use bp_core::{
    Entries, EntryId, EntryKind, FieldClass, FieldKey, FieldValues, KdfParams, SaveOutcome,
    UnlockedVault, check_password_rules,
};
use zeroize::Zeroizing;

use crate::autolock::{LockReason, LockTimer, lock_timeout};
use crate::clipboard::{CLEAR_AFTER, ClipboardAccess};
use crate::clock::Clock;
use crate::config::ConfigStore;
use crate::dto::{
    AppStatus, ChosenVault, CopyResult, CreateResult, EntryDetail, EntryResult, EntryRow,
    FieldInput, LockSave, SaveReport, SecretInput, Text, UnlockResult, VaultLocked, Warning,
    bytes_to_hex, id_from_hex,
};
use crate::errors::CommandError;

/// Estensione delle cartelle delle cassaforti.
pub const VAULT_EXTENSION: &str = "bpvault";
/// Nome proposto per una cassaforte nuova (§6.1).
pub const DEFAULT_VAULT_FILE_NAME: &str = "Blind Protection.bpvault";
/// Nome proposto per una copia, se l'interfaccia non ne propone uno valido.
const DEFAULT_COPY_NAME: &str = "Copia della cassaforte";
/// Lunghezza massima, in caratteri, del nome proposto per una copia.
const MAX_COPY_NAME_CHARS: usize = 120;

/// Avvisi del guscio all'interfaccia (`vault-locked`, `save-warning`, §2.4).
pub trait Notifier: Send + Sync {
    fn vault_locked(&self, event: &VaultLocked);
    fn save_warning(&self);
}

/// Una copia negli appunti in attesa di essere svuotata.
#[derive(Clone, Copy)]
struct PendingCopy {
    id: u64,
    deadline: Instant,
}

/// La cassaforte aperta. Al drop la cassaforte azzera chiavi e record, e le voci i valori.
struct Session {
    vault: UnlockedVault,
    entries: Entries,
    /// `vault_id` in esadecimale, per la generazione ricordata (§3.5).
    vault_id: String,
    name: String,
    timer: LockTimer,
    copy: Option<PendingCopy>,
    /// Le voci in memoria hanno modifiche non salvate: l'ultimo salvataggio è fallito.
    unsaved: bool,
    /// L'ultimo salvataggio non è stato confermato su disco.
    unconfirmed: bool,
}

impl Session {
    fn new(vault: UnlockedVault, entries: Entries, name: String, timer: LockTimer) -> Self {
        Self {
            vault_id: bytes_to_hex(&vault.vault_id()),
            vault,
            entries,
            name,
            timer,
            copy: None,
            unsaved: false,
            unconfirmed: false,
        }
    }

    /// Scrive le voci nella cassaforte e salva. Se non riesce, la modifica resta in memoria e
    /// si riprova al prossimo salvataggio e al blocco (§3.3).
    fn commit(&mut self) -> Result<SaveOutcome, CommandError> {
        let result = self.entries.to_records().and_then(|records| {
            self.vault.set_records(records);
            self.vault.save()
        });
        match result {
            Ok(outcome) => {
                self.unsaved = false;
                self.unconfirmed = outcome == SaveOutcome::SavedNotSynced;
                Ok(outcome)
            }
            Err(err) => {
                self.unsaved = true;
                Err(err.into())
            }
        }
    }

    fn rows(&self) -> Vec<EntryRow> {
        self.entries.iter().map(EntryRow::new).collect()
    }

    fn row(&self, id: EntryId) -> Result<EntryRow, CommandError> {
        self.entries
            .get(id)
            .map(EntryRow::new)
            .ok_or_else(CommandError::internal)
    }

    /// Il valore di un campo ammesso per il tipo della voce.
    fn field(&self, id: EntryId, key: FieldKey) -> Result<Option<&str>, CommandError> {
        let entry = self.entries.get(id).ok_or(CommandError::code("NotFound"))?;
        if !entry.kind().fields().contains(&key) {
            return Err(CommandError::code("InvalidField"));
        }
        Ok(entry.field(key))
    }
}

/// Lo stato del guscio e le azioni dei comandi.
pub struct Shell {
    session: Mutex<Option<Session>>,
    config: Mutex<ConfigStore>,
    /// Dove creare la prossima cassaforte, scelto con `vault_choose_location`.
    create_location: Mutex<Option<PathBuf>>,
    clock: Box<dyn Clock>,
    kdf: KdfParams,
    clipboard: Box<dyn ClipboardAccess>,
    notifier: Box<dyn Notifier>,
}

impl Shell {
    pub fn new(
        config: ConfigStore,
        clock: Box<dyn Clock>,
        kdf: KdfParams,
        clipboard: Box<dyn ClipboardAccess>,
        notifier: Box<dyn Notifier>,
    ) -> Self {
        Self {
            session: Mutex::new(None),
            config: Mutex::new(config),
            create_location: Mutex::new(None),
            clock,
            kdf,
            clipboard,
            notifier,
        }
    }

    // --- Lock e controlli comuni ---

    /// La sessione. Se un comando è andato in panic tenendola, la sessione si considera persa:
    /// si chiude, e l'interfaccia torna allo sblocco (§2.2).
    fn session(&self) -> MutexGuard<'_, Option<Session>> {
        loop {
            match self.session.lock() {
                Ok(guard) => return guard,
                Err(poisoned) => {
                    let mut guard = poisoned.into_inner();
                    let lost = guard.take();
                    self.session.clear_poison();
                    drop(guard);
                    if let Some(session) = lost {
                        self.finish_lock(session, LockReason::Error);
                    }
                }
            }
        }
    }

    fn config(&self) -> MutexGuard<'_, ConfigStore> {
        self.config.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn location(&self) -> MutexGuard<'_, Option<PathBuf>> {
        self.create_location
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// Esegue `action` sulla sessione aperta, dopo aver controllato il timer. Con `activity`
    /// è un'azione dell'utente, e il tempo del blocco riparte.
    fn with_session<T>(
        &self,
        activity: bool,
        action: impl FnOnce(&mut Session, &Self) -> Result<T, CommandError>,
    ) -> Result<T, CommandError> {
        let now = self.clock.now();
        let mut guard = self.session();
        let reason = match guard.as_mut() {
            None => return Err(CommandError::locked()),
            Some(session) => session.timer.check(now),
        };
        if let Some(reason) = reason {
            let session = guard.take();
            drop(guard);
            if let Some(session) = session {
                self.finish_lock(session, reason);
            }
            return Err(CommandError::locked());
        }
        let Some(session) = guard.as_mut() else {
            return Err(CommandError::locked());
        };
        if activity {
            session.timer.activity(now);
        }
        action(session, self)
    }

    fn ensure_locked(&self) -> Result<(), CommandError> {
        if self.session().is_some() {
            return Err(CommandError::code("AlreadyUnlocked"));
        }
        Ok(())
    }

    /// Dopo un salvataggio riuscito: la generazione ricordata e l'avviso se non è confermato.
    fn after_save(&self, session: &Session, outcome: SaveOutcome) -> SaveReport {
        if outcome == SaveOutcome::SavedNotSynced {
            self.notifier.save_warning();
        }
        let mut config = self.config();
        let config_saved = if config.remember_max(&session.vault_id, session.vault.generation()) {
            config.save()
        } else {
            true
        };
        SaveReport::new(outcome, config_saved)
    }

    // --- Stato e scelta della cassaforte ---

    pub fn app_status(&self) -> AppStatus {
        if let Ok(name) = self.with_session(false, |s, _| Ok(s.name.clone())) {
            return AppStatus {
                state: "unlocked",
                vault_name: Some(name),
            };
        }
        match &self.config().get().vault_path {
            Some(path) => AppStatus {
                state: "locked",
                vault_name: Some(vault_name(path)),
            },
            None => AppStatus {
                state: "none",
                vault_name: None,
            },
        }
    }

    /// Ricorda dove creare la prossima cassaforte (finestra di sistema di
    /// `vault_choose_location`). La cartella prende l'estensione `.bpvault`.
    pub fn set_create_location(&self, path: PathBuf) -> Result<String, CommandError> {
        self.ensure_locked()?;
        let path = with_vault_extension(path)?;
        let name = vault_name(&path);
        *self.location() = Some(path);
        Ok(name)
    }

    /// Ricorda una cassaforte esistente, senza aprirla (`vault_open_other`).
    pub fn remember_vault(&self, path: PathBuf) -> Result<ChosenVault, CommandError> {
        self.ensure_locked()?;
        if !path.join("vault").is_file() {
            return Err(CommandError::code("NotAVault"));
        }
        let vault_name = vault_name(&path);
        let mut config = self.config();
        config.set_vault_path(path);
        Ok(ChosenVault {
            vault_name,
            config_saved: config.save(),
        })
    }

    // --- Creazione, apertura, blocco ---

    /// Crea la cassaforte nel luogo scelto e la apre. Esegue Argon2id: va chiamata fuori
    /// dal thread dell'interfaccia.
    pub fn create(
        &self,
        password: SecretInput,
        confirmation: SecretInput,
    ) -> Result<CreateResult, CommandError> {
        self.ensure_locked()?;
        let dir = self
            .location()
            .clone()
            .ok_or(CommandError::code("NoLocation"))?;
        let password = password.into_inner();
        let confirmation = confirmation.into_inner();
        if *password != *confirmation {
            return Err(CommandError::code("PasswordMismatch"));
        }
        drop(confirmation);
        let password = into_password(password);
        check_password_rules(&password)?;
        let (vault, outcome) = bp_core::create(&dir, &password, self.kdf)?;
        drop(password);
        // Su exFAT e FAT32 i permessi non si applicano: lo dice un avviso, non un errore
        // (design della beta, §4.9).
        let warnings = if vault.permissions_applied() {
            Vec::new()
        } else {
            vec![Warning::PermissionsNotApplied]
        };

        let timeout = lock_timeout(self.config().get().lock_minutes);
        let session = Session::new(
            vault,
            Entries::new(),
            vault_name(&dir),
            LockTimer::new(self.clock.now(), timeout),
        );
        let vault_name = session.name.clone();
        let mut guard = self.session();
        if guard.is_some() {
            return Err(CommandError::code("AlreadyUnlocked"));
        }
        if outcome == SaveOutcome::SavedNotSynced {
            self.notifier.save_warning();
        }
        let config_saved = {
            let mut config = self.config();
            config.set_vault_path(dir);
            config.remember_max(&session.vault_id, session.vault.generation());
            config.save()
        };
        *guard = Some(session);
        drop(guard);
        *self.location() = None;
        Ok(CreateResult {
            vault_name,
            save: SaveReport::new(outcome, config_saved),
            warnings,
        })
    }

    /// Apre la cassaforte nota. Esegue Argon2id: va chiamata fuori dal thread
    /// dell'interfaccia.
    pub fn unlock(&self, password: SecretInput) -> Result<UnlockResult, CommandError> {
        self.ensure_locked()?;
        let (dir, timeout) = {
            let config = self.config();
            let dir = config
                .get()
                .vault_path
                .clone()
                .ok_or(CommandError::code("NoVault"))?;
            (dir, lock_timeout(config.get().lock_minutes))
        };
        let password = password.into_password();
        let vault = bp_core::unlock(&dir, &password)?;
        drop(password);
        let entries = Entries::from_records(vault.records())?;
        let mut session = Session::new(
            vault,
            entries,
            vault_name(&dir),
            LockTimer::new(self.clock.now(), timeout),
        );

        let mut warnings = Vec::new();
        let mut guard = self.session();
        if guard.is_some() {
            return Err(CommandError::code("AlreadyUnlocked"));
        }
        let mut config = self.config();

        // Ritorno a una versione precedente (§3.5), con la generazione letta all'apertura.
        let file_generation = session.vault.generation();
        let older = match config.remembered_generation(&session.vault_id) {
            Some(remembered) if file_generation < remembered => {
                warnings.push(Warning::OlderVersion {
                    file_generation,
                    remembered_generation: remembered,
                });
                true
            }
            _ => false,
        };

        // Riferimenti ad allegati che non esistono più (§1.4): si tolgono e si salva.
        let attachments = session.vault.attachments();
        let removed = session.entries.remove_missing_attachments(&attachments);
        if removed > 0 {
            warnings.push(Warning::MissingAttachments { count: removed });
            match session.commit() {
                Ok(SaveOutcome::Saved) => {}
                Ok(SaveOutcome::SavedNotSynced) => {
                    self.notifier.save_warning();
                    warnings.push(Warning::SaveNotConfirmed);
                }
                Err(err) => warnings.push(Warning::SaveFailed { code: err.code }),
            }
        }

        let to_review = session.entries.iter().filter(|e| e.needs_review()).count();
        if to_review > 0 {
            warnings.push(Warning::EntriesToReview { count: to_review });
        }

        // Finché l'avviso è attivo la generazione ricordata non cambia.
        if !older
            && config.remember_max(&session.vault_id, session.vault.generation())
            && !config.save()
        {
            warnings.push(Warning::ConfigNotSaved);
        }
        drop(config);

        let result = UnlockResult {
            vault_name: session.name.clone(),
            entries: session.rows(),
            warnings,
        };
        *guard = Some(session);
        Ok(result)
    }

    /// L'utente conferma di aver rimesso lui una copia più vecchia: si accetta la generazione
    /// attuale (§3.5). Vero se la configurazione è stata scritta.
    pub fn accept_older(&self) -> Result<bool, CommandError> {
        self.with_session(true, |s, shell| {
            let mut config = shell.config();
            config.accept_generation(&s.vault_id, s.vault.generation());
            Ok(config.save())
        })
    }

    /// Blocca la cassaforte, se è aperta.
    pub fn lock(&self, reason: LockReason) {
        let session = self.session().take();
        if let Some(session) = session {
            self.finish_lock(session, reason);
        }
    }

    /// I passi del blocco (§3.3), con la sessione già tolta dallo stato.
    fn finish_lock(&self, mut session: Session, reason: LockReason) {
        // 1. Gli appunti, se contengono ancora l'ultima copia.
        let _ = self.clipboard.clear_if_ours(None);

        // 2. Una modifica non salvata o un salvataggio non confermato: un tentativo.
        let save = if session.unsaved {
            match session.commit() {
                Ok(outcome) => {
                    let _ = self.after_save(&session, outcome);
                    LockSave::Saved {
                        confirmed: outcome == SaveOutcome::Saved,
                    }
                }
                Err(err) => LockSave::Failed { code: err.code },
            }
        } else if session.unconfirmed {
            match session.vault.save() {
                Ok(outcome) => LockSave::Saved {
                    confirmed: outcome == SaveOutcome::Saved,
                },
                Err(err) => LockSave::Failed {
                    code: CommandError::from(err).code,
                },
            }
        } else {
            LockSave::Clean
        };

        // 3. Chiude la cassaforte: chiavi, record e voci azzerati, `.lock` rilasciato.
        let Session { vault, entries, .. } = session;
        vault.lock();
        drop(entries);

        // 4. L'evento per l'interfaccia.
        self.notifier.vault_locked(&VaultLocked { reason, save });
    }

    /// Controlla che la cassaforte sia aperta prima di aprire una finestra di sistema: è
    /// un'azione dell'utente, e il tempo del blocco riparte.
    pub fn ensure_unlocked(&self) -> Result<(), CommandError> {
        self.with_session(true, |_, _| Ok(()))
    }

    /// "Salva una copia" (design della beta, §4.4): salva una copia della cassaforte aperta in
    /// `path`, scelto con la finestra di sistema, con l'estensione `.bpvault` se manca. Con
    /// modifiche non salvate prima le salva: la copia è la versione su disco. Non sovrascrive
    /// mai: un nome che esiste dà `AlreadyExists`, anche se nella finestra si è scelto
    /// "Sostituisci".
    pub fn save_copy(&self, path: PathBuf) -> Result<CopyResult, CommandError> {
        let path = with_vault_extension(path)?;
        let copy_name = vault_name(&path);
        self.with_session(true, |s, shell| {
            let save = if s.unsaved {
                let outcome = s.commit().map_err(CommandError::with_unsaved)?;
                Some(shell.after_save(s, outcome))
            } else {
                None
            };
            let report = s.vault.save_copy(&path)?;
            Ok(CopyResult {
                copy_name,
                confirmed: report.outcome == SaveOutcome::Saved,
                permissions_applied: report.permissions_applied,
                save,
            })
        })
    }

    /// Il controllo periodico del thread del guscio: gli appunti scaduti ogni volta, il
    /// blocco ogni 5 secondi.
    pub fn tick(&self) {
        let now = self.clock.now();
        let mut guard = self.session();
        let Some(session) = guard.as_mut() else {
            return;
        };
        let expired = match session.copy {
            Some(copy) if now.mono >= copy.deadline => {
                session.copy = None;
                Some(copy.id)
            }
            _ => None,
        };
        let reason = if session.timer.check_due(now) {
            session.timer.check(now)
        } else {
            None
        };
        let to_lock = reason.and_then(|reason| guard.take().map(|s| (s, reason)));
        drop(guard);
        if let Some(id) = expired {
            let _ = self.clipboard.clear_if_ours(Some(id));
        }
        if let Some((session, reason)) = to_lock {
            self.finish_lock(session, reason);
        }
    }

    // --- Voci ---

    /// Le righe dell'elenco. È una richiesta automatica: non conta come attività.
    pub fn entry_list(&self) -> Result<Vec<EntryRow>, CommandError> {
        self.with_session(false, |s, _| Ok(s.rows()))
    }

    pub fn entry_get(&self, id: &str) -> Result<EntryDetail, CommandError> {
        let id = id_from_hex(id)?;
        self.with_session(true, |s, _| {
            s.entries
                .get(id)
                .map(EntryDetail::new)
                .ok_or(CommandError::code("NotFound"))
        })
    }

    pub fn entry_add(
        &self,
        kind: u8,
        fields: Vec<FieldInput>,
    ) -> Result<EntryResult, CommandError> {
        let kind = EntryKind::from_code(kind).ok_or(CommandError::code("InvalidKind"))?;
        let values = parse_fields(fields)?;
        self.with_session(true, |s, shell| {
            let was_unsaved = s.unsaved;
            let id = s.entries.add(kind, values)?;
            match s.commit() {
                Ok(outcome) => Ok(EntryResult {
                    entry: s.row(id)?,
                    save: shell.after_save(s, outcome),
                }),
                Err(err) if err.code == "TooLarge" => {
                    // Non entrerà mai: la voce si toglie, la cassaforte resta com'era.
                    let _ = s.entries.remove(id);
                    s.unsaved = was_unsaved;
                    Err(err)
                }
                Err(err) => Err(err.with_unsaved()),
            }
        })
    }

    /// Cambia i campi indicati. Un campo segreto lasciato vuoto resta com'è; per svuotarlo
    /// va indicato in `clear` (§2.3).
    pub fn entry_update(
        &self,
        id: &str,
        fields: Vec<FieldInput>,
        clear: Vec<u16>,
    ) -> Result<EntryResult, CommandError> {
        let id = id_from_hex(id)?;
        let mut values = FieldValues::new();
        for field in fields {
            let key = field_key(field.key)?;
            let value = field.value.into_inner();
            if value.is_empty() && key.class() == FieldClass::Secret && !clear.contains(&field.key)
            {
                continue;
            }
            values.push((key, value));
        }
        for code in clear {
            let key = field_key(code)?;
            if !values.iter().any(|(k, _)| *k == key) {
                values.push((key, Zeroizing::new(String::new())));
            }
        }
        self.with_session(true, |s, shell| {
            s.entries.update(id, values)?;
            match s.commit() {
                Ok(outcome) => Ok(EntryResult {
                    entry: s.row(id)?,
                    save: shell.after_save(s, outcome),
                }),
                Err(err) => Err(err.with_unsaved()),
            }
        })
    }

    pub fn entry_delete(&self, id: &str) -> Result<SaveReport, CommandError> {
        let id = id_from_hex(id)?;
        self.with_session(true, |s, shell| {
            let removed = s.entries.remove(id)?;
            let outcome = s.commit().map_err(CommandError::with_unsaved)?;
            let mut report = shell.after_save(s, outcome);
            // Gli allegati della voce: un allegato non tolto resta orfano, senza danni.
            for attachment in removed.attachments() {
                if let Ok(outcome) = s.vault.remove_attachment(*attachment) {
                    report = shell.after_save(s, outcome);
                }
            }
            Ok(report)
        })
    }

    // --- Campi ---

    /// Il valore di un campo segreto, solo con "Mostra" (§1.3).
    pub fn field_reveal(&self, id: &str, key: u16) -> Result<Option<Text>, CommandError> {
        let id = id_from_hex(id)?;
        let key = field_key(key)?;
        if key.class() != FieldClass::Secret {
            return Err(CommandError::code("NotSecret"));
        }
        self.with_session(true, |s, _| Ok(s.field(id, key)?.map(Text::new)))
    }

    /// Copia un campo negli appunti: il valore non attraversa il confine (§4).
    pub fn field_copy(&self, id: &str, key: u16) -> Result<(), CommandError> {
        let id = id_from_hex(id)?;
        let key = field_key(key)?;
        let value = self.with_session(true, |s, _| {
            let value = s.field(id, key)?.ok_or(CommandError::code("EmptyField"))?;
            let mut copy = Zeroizing::new(String::with_capacity(value.len()));
            copy.push_str(value);
            Ok(copy)
        })?;
        // Gli appunti si toccano senza il lock della sessione: su macOS passano dal thread
        // principale.
        let copy_id = self
            .clipboard
            .copy(value)
            .map_err(|e| CommandError::code(e.code()))?;
        let deadline = self.clock.now().mono + CLEAR_AFTER;
        let mut guard = self.session();
        match guard.as_mut() {
            Some(session) => {
                session.copy = Some(PendingCopy {
                    id: copy_id,
                    deadline,
                });
                Ok(())
            }
            None => {
                // Bloccata nel frattempo: la copia non resta negli appunti.
                drop(guard);
                let _ = self.clipboard.clear_if_ours(Some(copy_id));
                Err(CommandError::locked())
            }
        }
    }

    /// Attività dell'utente nell'interfaccia: tastiera, mouse, tocco (§3.2).
    pub fn activity(&self) -> Result<(), CommandError> {
        self.with_session(true, |_, _| Ok(()))
    }
}

/// La password principale dal valore scritto, senza copie.
fn into_password(mut value: Zeroizing<String>) -> bp_core::Password {
    bp_core::Password::new(std::mem::take(&mut *value))
}

fn field_key(code: u16) -> Result<FieldKey, CommandError> {
    FieldKey::from_code(code).ok_or(CommandError::code("InvalidField"))
}

fn parse_fields(fields: Vec<FieldInput>) -> Result<FieldValues, CommandError> {
    fields
        .into_iter()
        .map(|f| Ok((field_key(f.key)?, f.value.into_inner())))
        .collect()
}

/// Il nome della cassaforte per l'interfaccia: il nome della cartella senza `.bpvault`.
pub fn vault_name(path: &Path) -> String {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let name = file_name
        .strip_suffix(".bpvault")
        .unwrap_or(&file_name)
        .trim();
    if name.is_empty() {
        "Cassaforte".to_owned()
    } else {
        name.to_owned()
    }
}

/// Il nome da proporre nella finestra di sistema per una copia (design della beta, §4.2): quello
/// scritto dall'interfaccia, con la data, senza barre né caratteri di controllo, al massimo
/// 120 caratteri, con `.bpvault`. È solo una proposta: il nome vero è quello scelto.
pub fn copy_file_name(suggested: &str) -> String {
    let clean: String = suggested
        .chars()
        .filter(|c| !matches!(c, '/' | '\\' | ':') && !c.is_control())
        .take(MAX_COPY_NAME_CHARS)
        .collect();
    let name = clean.trim().trim_start_matches('.').trim();
    let name = if name.is_empty() {
        DEFAULT_COPY_NAME
    } else {
        name
    };
    format!("{name}.{VAULT_EXTENSION}")
}

/// La cartella con l'estensione `.bpvault`, aggiunta se manca.
fn with_vault_extension(path: PathBuf) -> Result<PathBuf, CommandError> {
    let file_name = path
        .file_name()
        .ok_or(CommandError::code("InvalidLocation"))?
        .to_string_lossy()
        .into_owned();
    if path.extension().is_some_and(|e| e == VAULT_EXTENSION) {
        return Ok(path);
    }
    Ok(path.with_file_name(format!("{file_name}.{VAULT_EXTENSION}")))
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
