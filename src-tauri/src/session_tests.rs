//! Test della sessione e dei comandi, senza Tauri: orologio finto, appunti finti, cassaforti
//! vere in cartelle temporanee.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bp_core::{FieldKey, KdfParams, Password, SecretBytes};

use super::*;
use crate::autolock::{CHECK_INTERVAL, LockReason, WAKE_THRESHOLD};
use crate::clipboard::DirectClipboard;
use crate::clipboard::fake::{FakeBackend, FakeState};
use crate::clock::Now;
use crate::clock::fake::FakeClock;
use crate::config::CONFIG_FILE;
use crate::dto::{FieldInput, LockSave, SecretInput, VaultLocked, Warning};
use crate::test_support::TempDir;

const PASSWORD: &str = "una frase lunga per la prova";
/// I parametri di Argon2id più leggeri che il codice di produzione accetta.
const TEST_KDF: KdfParams = KdfParams {
    m_cost_kib: 19_456,
    t_cost: 2,
    p_cost: 1,
};

struct SharedClock(Arc<FakeClock>);

impl Clock for SharedClock {
    fn now(&self) -> Now {
        self.0.now()
    }
}

#[derive(Default)]
struct Recorded {
    locked: Mutex<Vec<VaultLocked>>,
    save_warnings: AtomicUsize,
}

struct RecordingNotifier(Arc<Recorded>);

impl Notifier for RecordingNotifier {
    fn vault_locked(&self, event: &VaultLocked) {
        self.0
            .locked
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(event.clone());
    }
    fn save_warning(&self) {
        self.0.save_warnings.fetch_add(1, Ordering::Relaxed);
    }
}

struct Fixture {
    shell: Shell,
    clock: Arc<FakeClock>,
    recorded: Arc<Recorded>,
    clipboard: Arc<Mutex<FakeState>>,
    dir: TempDir,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let dir = TempDir::new(name);
        let clock = Arc::new(FakeClock::new());
        let recorded = Arc::new(Recorded::default());
        let (backend, clipboard) = FakeBackend::new();
        let shell = Shell::new(
            ConfigStore::load(Some(dir.path().join("config").join(CONFIG_FILE))),
            Box::new(SharedClock(clock.clone())),
            TEST_KDF,
            Box::new(DirectClipboard::new(Box::new(backend))),
            Box::new(RecordingNotifier(recorded.clone())),
        );
        Self {
            shell,
            clock,
            recorded,
            clipboard,
            dir,
        }
    }

    fn vault_dir(&self) -> PathBuf {
        self.dir.path().join("Famiglia.bpvault")
    }

    /// Crea e apre la cassaforte "Famiglia".
    fn create(&self) -> CreateResult {
        assert_eq!(
            self.shell
                .set_create_location(self.dir.path().join("Famiglia")),
            Ok("Famiglia".to_owned())
        );
        match self
            .shell
            .create(SecretInput::new(PASSWORD), SecretInput::new(PASSWORD))
        {
            Ok(result) => result,
            Err(err) => panic!("creazione non riuscita: {err:?}"),
        }
    }

    fn unlock(&self) -> UnlockResult {
        match self.shell.unlock(SecretInput::new(PASSWORD)) {
            Ok(result) => result,
            Err(err) => panic!("apertura non riuscita: {err:?}"),
        }
    }

    fn add_password_entry(&self) -> String {
        let result = self.shell.entry_add(
            EntryKind::Password.code(),
            vec![
                field(FieldKey::Title, "Banca"),
                field(FieldKey::Username, "mario"),
                field(FieldKey::Website, "banca.example"),
                field(FieldKey::Password, "s3greta!"),
                field(FieldKey::Notes, "pin 1234"),
            ],
        );
        match result {
            Ok(r) => r.entry.id,
            Err(err) => panic!("voce non aggiunta: {err:?}"),
        }
    }

    fn locked_events(&self) -> Vec<VaultLocked> {
        self.recorded
            .locked
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn clipboard_content(&self) -> Option<String> {
        self.clipboard
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .content
            .clone()
    }

    /// Fa avanzare l'orologio di un secondo alla volta, con il controllo del guscio.
    fn run_for(&self, total: Duration) {
        let mut elapsed = Duration::ZERO;
        while elapsed < total {
            self.clock.advance(Duration::from_secs(1));
            elapsed += Duration::from_secs(1);
            self.shell.tick();
        }
    }
}

fn field(key: FieldKey, value: &str) -> FieldInput {
    FieldInput {
        key: key.code(),
        value: SecretInput::new(value),
    }
}

fn code<T>(result: Result<T, CommandError>) -> &'static str {
    match result {
        Ok(_) => "Ok",
        Err(err) => err.code,
    }
}

fn json<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

fn reveal(f: &Fixture, id: &str, key: FieldKey) -> Option<String> {
    match f.shell.field_reveal(id, key.code()) {
        Ok(value) => value.map(|t| t.as_str().to_owned()),
        Err(err) => panic!("mostra non riuscito: {err:?}"),
    }
}

// --- Creazione, apertura, blocco ---

#[test]
fn crea_blocca_e_riapre() {
    let f = Fixture::new("ciclo");
    assert_eq!(
        f.shell.app_status(),
        AppStatus {
            state: "none",
            vault_name: None
        }
    );
    let created = f.create();
    assert_eq!(created.vault_name, "Famiglia");
    assert!(created.save.config_saved);
    assert!(f.vault_dir().join("vault").is_file());
    assert_eq!(f.shell.app_status().state, "unlocked");

    f.shell.lock(LockReason::Manual);
    assert_eq!(
        f.locked_events(),
        vec![VaultLocked {
            reason: LockReason::Manual,
            save: LockSave::Clean
        }]
    );
    assert_eq!(
        f.shell.app_status(),
        AppStatus {
            state: "locked",
            vault_name: Some("Famiglia".to_owned())
        }
    );
    let unlocked = f.unlock();
    assert_eq!(unlocked.vault_name, "Famiglia");
    assert!(unlocked.entries.is_empty());
    assert!(unlocked.warnings.is_empty());
    assert_eq!(
        code(f.shell.unlock(SecretInput::new(PASSWORD))),
        "AlreadyUnlocked"
    );
}

#[test]
fn la_cassaforte_nota_resta_dopo_il_riavvio() {
    let f = Fixture::new("riavvio");
    f.create();
    f.shell.lock(LockReason::WindowClosed);
    // Una nuova istanza legge la stessa configurazione.
    let again = Shell::new(
        ConfigStore::load(Some(f.dir.path().join("config").join(CONFIG_FILE))),
        Box::new(SharedClock(f.clock.clone())),
        TEST_KDF,
        Box::new(DirectClipboard::new(Box::new(FakeBackend::new().0))),
        Box::new(RecordingNotifier(Arc::new(Recorded::default()))),
    );
    assert_eq!(
        again.app_status(),
        AppStatus {
            state: "locked",
            vault_name: Some("Famiglia".to_owned())
        }
    );
    assert_eq!(code(again.unlock(SecretInput::new(PASSWORD))), "Ok");
}

#[test]
fn lo_stato_non_rivela_il_percorso() {
    let f = Fixture::new("percorso");
    f.create();
    f.shell.lock(LockReason::Manual);
    let status = json(&f.shell.app_status());
    let dir = f.dir.path().to_string_lossy().into_owned();
    assert!(!status.contains(&dir), "{status}");
    assert!(!status.contains(".bpvault"), "{status}");
}

#[test]
fn regole_della_password_controllate_dal_rust() {
    let f = Fixture::new("regole");
    // Senza luogo scelto.
    assert_eq!(
        code(
            f.shell
                .create(SecretInput::new(PASSWORD), SecretInput::new(PASSWORD))
        ),
        "NoLocation"
    );
    assert_eq!(
        f.shell.set_create_location(f.dir.path().join("Famiglia")),
        Ok("Famiglia".to_owned())
    );
    let cases = [
        (PASSWORD, "una frase lunga per la prov", "PasswordMismatch"),
        ("breve", "breve", "PasswordTooShort"),
        ("0000000000000000", "0000000000000000", "PasswordCommon"),
    ];
    for (password, confirmation, expected) in cases {
        assert_eq!(
            code(
                f.shell
                    .create(SecretInput::new(password), SecretInput::new(confirmation))
            ),
            expected
        );
    }
    assert!(!f.vault_dir().exists(), "nessuna cassaforte creata");
    assert_eq!(f.shell.app_status().state, "none");
}

#[test]
fn la_cassaforte_esiste_gia() {
    let f = Fixture::new("esiste");
    f.create();
    f.shell.lock(LockReason::Manual);
    assert_eq!(
        f.shell
            .set_create_location(f.dir.path().join("Famiglia.bpvault")),
        Ok("Famiglia".to_owned())
    );
    assert_eq!(
        code(
            f.shell
                .create(SecretInput::new(PASSWORD), SecretInput::new(PASSWORD))
        ),
        "AlreadyExists"
    );
}

#[test]
fn password_sbagliata() {
    let f = Fixture::new("sbagliata");
    f.create();
    f.shell.lock(LockReason::Manual);
    assert_eq!(
        code(f.shell.unlock(SecretInput::new("un'altra frase lunga"))),
        "WrongPasswordOrTampered"
    );
    assert_eq!(f.shell.app_status().state, "locked");
    assert_eq!(code(f.shell.entry_list()), "Locked");
}

#[test]
fn senza_cassaforte_nota() {
    let f = Fixture::new("nessuna");
    assert_eq!(code(f.shell.unlock(SecretInput::new(PASSWORD))), "NoVault");
}

#[test]
fn apri_un_altra_cassaforte_la_ricorda_senza_aprirla() {
    let f = Fixture::new("altra");
    f.create();
    assert_eq!(
        code(f.shell.remember_vault(f.vault_dir())),
        "AlreadyUnlocked"
    );
    f.shell.lock(LockReason::Manual);
    assert_eq!(
        code(f.shell.remember_vault(f.dir.path().to_path_buf())),
        "NotAVault"
    );
    assert_eq!(
        f.shell.remember_vault(f.vault_dir()),
        Ok(ChosenVault {
            vault_name: "Famiglia".to_owned(),
            config_saved: true
        })
    );
    assert_eq!(f.shell.app_status().state, "locked");
}

#[test]
fn comandi_senza_sessione() {
    let f = Fixture::new("senza-sessione");
    f.create();
    let id = f.add_password_entry();
    f.shell.lock(LockReason::Manual);
    let p = FieldKey::Password.code();
    assert_eq!(code(f.shell.entry_list()), "Locked");
    assert_eq!(code(f.shell.entry_get(&id)), "Locked");
    assert_eq!(
        code(f.shell.entry_add(1, vec![field(FieldKey::Title, "x")])),
        "Locked"
    );
    assert_eq!(code(f.shell.entry_update(&id, vec![], vec![])), "Locked");
    assert_eq!(code(f.shell.entry_delete(&id)), "Locked");
    assert_eq!(code(f.shell.field_reveal(&id, p)), "Locked");
    assert_eq!(code(f.shell.field_copy(&id, p)), "Locked");
    assert_eq!(code(f.shell.activity()), "Locked");
    assert_eq!(code(f.shell.accept_older()), "Locked");
}

// --- Voci e confine ---

#[test]
fn i_segreti_non_attraversano_il_confine_con_elenco_e_dettaglio() {
    let f = Fixture::new("confine");
    f.create();
    let id = f.add_password_entry();

    let rows = f.shell.entry_list().unwrap_or_default();
    assert_eq!(rows.len(), 1);
    let row = json(&rows[0]);
    assert!(row.contains(r#""title":"Banca""#), "{row}");
    assert!(row.contains(r#""subtitle":"mario""#), "{row}");
    assert!(row.contains(r#""needsReview":false"#), "{row}");
    for hidden in ["s3greta!", "pin 1234", "banca.example"] {
        assert!(!row.contains(hidden), "{row}");
    }

    let detail = f.shell.entry_get(&id).map(|d| json(&d)).unwrap_or_default();
    assert!(detail.contains("banca.example"), "{detail}");
    assert!(
        detail.contains(r#"{"key":12,"class":"secret","filled":true,"value":null}"#),
        "{detail}"
    );
    assert!(
        detail.contains(r#"{"key":2,"class":"secret","filled":true,"value":null}"#),
        "{detail}"
    );
    for hidden in ["s3greta!", "pin 1234"] {
        assert!(!detail.contains(hidden), "{detail}");
    }

    // I segreti escono uno alla volta, solo con Mostra.
    assert_eq!(
        reveal(&f, &id, FieldKey::Password).as_deref(),
        Some("s3greta!")
    );
    assert_eq!(
        reveal(&f, &id, FieldKey::Notes).as_deref(),
        Some("pin 1234")
    );
    assert_eq!(
        code(f.shell.field_reveal(&id, FieldKey::Website.code())),
        "NotSecret"
    );
    assert_eq!(
        code(f.shell.field_reveal(&id, FieldKey::Iban.code())),
        "InvalidField"
    );
    assert_eq!(code(f.shell.field_reveal(&id, 999)), "InvalidField");
    assert_eq!(
        code(f.shell.field_reveal("zz", FieldKey::Password.code())),
        "InvalidId"
    );
}

#[test]
fn le_voci_restano_dopo_il_blocco() {
    let f = Fixture::new("persistenza");
    f.create();
    let id = f.add_password_entry();
    f.shell.lock(LockReason::Manual);
    let unlocked = f.unlock();
    assert_eq!(unlocked.entries.len(), 1);
    assert_eq!(unlocked.entries[0].id, id);
    assert_eq!(
        reveal(&f, &id, FieldKey::Password).as_deref(),
        Some("s3greta!")
    );
}

#[test]
fn errori_di_validazione_con_i_campi() {
    let f = Fixture::new("validazione");
    f.create();
    let result = f.shell.entry_add(
        EntryKind::BankAccount.code(),
        vec![
            field(FieldKey::Iban, "IT00 0000"),
            field(FieldKey::Username, "x"),
        ],
    );
    let err = match result {
        Ok(_) => panic!("doveva fallire"),
        Err(err) => err,
    };
    assert_eq!(err.code, "Invalid");
    assert!(!err.unsaved);
    let fields: Vec<(u16, &str)> = err.fields.iter().map(|i| (i.key, i.problem)).collect();
    assert_eq!(
        fields,
        vec![(1, "Required"), (10, "NotAllowed"), (42, "InvalidIban")]
    );
    // Nessun valore nell'errore.
    assert!(!json(&err).contains("IT00"));
    assert_eq!(f.shell.entry_list().map(|r| r.len()), Ok(0));
    assert_eq!(code(f.shell.entry_add(9, vec![])), "InvalidKind");
    assert_eq!(
        code(f.shell.entry_add(1, vec![field_raw(7, "x")])),
        "InvalidField"
    );
}

fn field_raw(key: u16, value: &str) -> FieldInput {
    FieldInput {
        key,
        value: SecretInput::new(value),
    }
}

#[test]
fn modifica_con_segreti_lasciati_vuoti() {
    let f = Fixture::new("modifica");
    f.create();
    let id = f.add_password_entry();

    // Un segreto lasciato vuoto resta com'è; il titolo cambia.
    let result = f.shell.entry_update(
        &id,
        vec![
            field(FieldKey::Title, "Banca nuova"),
            field(FieldKey::Password, ""),
            field(FieldKey::Notes, ""),
        ],
        vec![],
    );
    assert!(result.is_ok_and(|r| json(&r.entry).contains("Banca nuova")));
    assert_eq!(
        reveal(&f, &id, FieldKey::Password).as_deref(),
        Some("s3greta!")
    );
    assert_eq!(
        reveal(&f, &id, FieldKey::Notes).as_deref(),
        Some("pin 1234")
    );

    // Per svuotarlo serve la richiesta esplicita; la password è obbligatoria.
    assert_eq!(
        code(
            f.shell
                .entry_update(&id, vec![], vec![FieldKey::Notes.code()])
        ),
        "Ok"
    );
    assert_eq!(reveal(&f, &id, FieldKey::Notes), None);
    let err = f.shell.entry_update(
        &id,
        vec![field(FieldKey::Password, "")],
        vec![FieldKey::Password.code()],
    );
    assert!(err.is_err_and(|e| {
        e.code == "Invalid"
            && e.fields
                .iter()
                .any(|i| i.key == 12 && i.problem == "Required")
    }));
    assert_eq!(
        reveal(&f, &id, FieldKey::Password).as_deref(),
        Some("s3greta!")
    );
    // Un campo non segreto vuoto si toglie.
    assert_eq!(
        code(
            f.shell
                .entry_update(&id, vec![field(FieldKey::Username, "")], vec![])
        ),
        "Ok"
    );
    let rows = f.shell.entry_list().unwrap_or_default();
    assert!(json(&rows).contains(r#""subtitle":null"#));
}

#[test]
fn elimina_una_voce() {
    let f = Fixture::new("elimina");
    f.create();
    let id = f.add_password_entry();
    assert!(f.shell.entry_delete(&id).is_ok_and(|r| r.confirmed));
    assert_eq!(f.shell.entry_list().map(|r| r.len()), Ok(0));
    assert_eq!(code(f.shell.entry_get(&id)), "NotFound");
    assert_eq!(code(f.shell.entry_delete(&id)), "NotFound");
    f.shell.lock(LockReason::Manual);
    assert!(f.unlock().entries.is_empty());
}

// --- Blocco automatico ---

#[test]
fn blocco_per_inattivita() {
    let f = Fixture::new("inattivita");
    f.create();
    f.run_for(Duration::from_secs(295));
    assert_eq!(f.shell.app_status().state, "unlocked");
    f.run_for(CHECK_INTERVAL);
    assert_eq!(f.shell.app_status().state, "locked");
    assert_eq!(
        f.locked_events(),
        vec![VaultLocked {
            reason: LockReason::Inactivity,
            save: LockSave::Clean
        }]
    );
}

#[test]
fn solo_le_azioni_dell_utente_fanno_ripartire_il_tempo() {
    let f = Fixture::new("attivita");
    f.create();
    let id = f.add_password_entry();
    f.run_for(Duration::from_secs(240));
    // Le richieste automatiche non contano.
    assert!(f.shell.entry_list().is_ok());
    assert_eq!(f.shell.app_status().state, "unlocked");
    f.run_for(Duration::from_secs(60));
    assert_eq!(f.shell.app_status().state, "locked");

    f.unlock();
    f.run_for(Duration::from_secs(240));
    assert!(f.shell.activity().is_ok());
    f.run_for(Duration::from_secs(240));
    assert!(f.shell.entry_get(&id).is_ok());
    f.run_for(Duration::from_secs(240));
    assert_eq!(f.shell.app_status().state, "unlocked");
    f.run_for(Duration::from_secs(60));
    assert_eq!(f.shell.app_status().state, "locked");
}

#[test]
fn blocco_al_risveglio() {
    let f = Fixture::new("risveglio");
    f.create();
    f.clock
        .advance_split(CHECK_INTERVAL, CHECK_INTERVAL + WAKE_THRESHOLD);
    f.shell.tick();
    assert_eq!(f.shell.app_status().state, "locked");
    assert_eq!(f.locked_events()[0].reason, LockReason::Wake);
}

#[test]
fn un_comando_dopo_la_scadenza_blocca_invece_di_eseguire() {
    let f = Fixture::new("scadenza");
    f.create();
    let id = f.add_password_entry();
    // Il thread di controllo non ha ancora girato.
    f.clock.advance(Duration::from_secs(301));
    assert_eq!(
        code(f.shell.field_reveal(&id, FieldKey::Password.code())),
        "Locked"
    );
    assert_eq!(f.locked_events()[0].reason, LockReason::Inactivity);
    // Anche dopo un risveglio, prima del controllo periodico.
    f.unlock();
    f.clock.advance_split(
        Duration::from_secs(1),
        Duration::from_secs(1) + WAKE_THRESHOLD,
    );
    assert_eq!(code(f.shell.activity()), "Locked");
    assert_eq!(f.locked_events()[1].reason, LockReason::Wake);
}

#[test]
fn un_panic_con_la_sessione_in_mano_la_chiude() {
    let f = Fixture::new("panic");
    f.create();
    let shell = &f.shell;
    let joined = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let _guard = shell.session.lock();
                panic!("panic simulato con la sessione in mano");
            })
            .join()
    });
    assert!(joined.is_err());
    assert_eq!(code(f.shell.entry_list()), "Locked");
    assert_eq!(f.locked_events()[0].reason, LockReason::Error);
    // La cassaforte si riapre: il `.lock` è stato rilasciato.
    f.unlock();
}

// --- Appunti ---

#[test]
fn appunti_svuotati_dopo_trenta_secondi() {
    let f = Fixture::new("appunti");
    f.create();
    let id = f.add_password_entry();
    assert_eq!(
        code(f.shell.field_copy(&id, FieldKey::Password.code())),
        "Ok"
    );
    assert_eq!(f.clipboard_content().as_deref(), Some("s3greta!"));
    f.run_for(Duration::from_secs(29));
    assert_eq!(f.clipboard_content().as_deref(), Some("s3greta!"));
    f.run_for(Duration::from_secs(1));
    assert_eq!(f.clipboard_content(), None);
    assert_eq!(f.shell.app_status().state, "unlocked");
}

#[test]
fn una_nuova_copia_ha_i_suoi_trenta_secondi() {
    let f = Fixture::new("appunti-nuova");
    f.create();
    let id = f.add_password_entry();
    assert_eq!(
        code(f.shell.field_copy(&id, FieldKey::Password.code())),
        "Ok"
    );
    f.run_for(Duration::from_secs(20));
    assert_eq!(
        code(f.shell.field_copy(&id, FieldKey::Password.code())),
        "Ok"
    );
    f.run_for(Duration::from_secs(20));
    assert_eq!(f.clipboard_content().as_deref(), Some("s3greta!"));
    f.run_for(Duration::from_secs(10));
    assert_eq!(f.clipboard_content(), None);
}

#[test]
fn appunti_svuotati_al_blocco_ma_non_cio_che_l_utente_ha_copiato_dopo() {
    let f = Fixture::new("appunti-blocco");
    f.create();
    let id = f.add_password_entry();
    assert_eq!(
        code(f.shell.field_copy(&id, FieldKey::Username.code())),
        "Ok"
    );
    assert_eq!(f.clipboard_content().as_deref(), Some("mario"));
    f.shell.lock(LockReason::Manual);
    assert_eq!(f.clipboard_content(), None);

    f.unlock();
    assert_eq!(
        code(f.shell.field_copy(&id, FieldKey::Password.code())),
        "Ok"
    );
    if let Ok(mut state) = f.clipboard.lock() {
        state.content = Some("testo dell'utente".to_owned());
    }
    f.run_for(Duration::from_secs(30));
    f.shell.lock(LockReason::Manual);
    assert_eq!(f.clipboard_content().as_deref(), Some("testo dell'utente"));
}

#[test]
fn copia_non_possibile() {
    let f = Fixture::new("appunti-errori");
    f.create();
    let id = f.add_password_entry();
    assert_eq!(
        code(f.shell.field_copy(&id, FieldKey::Bic.code())),
        "InvalidField"
    );
    assert_eq!(
        code(
            f.shell
                .entry_update(&id, vec![field(FieldKey::Username, "")], vec![])
        ),
        "Ok"
    );
    assert_eq!(
        code(f.shell.field_copy(&id, FieldKey::Username.code())),
        "EmptyField"
    );
    if let Ok(mut state) = f.clipboard.lock() {
        state.fail = true;
    }
    assert_eq!(
        code(f.shell.field_copy(&id, FieldKey::Password.code())),
        "ClipboardUnavailable"
    );
}

// --- Avvisi all'apertura ---

#[test]
fn avviso_di_versione_precedente() {
    let f = Fixture::new("versione");
    f.create();
    f.add_password_entry();
    f.shell.lock(LockReason::Manual);
    // L'ultima generazione vista è più alta di quella del file: qualcuno ha rimesso una copia
    // più vecchia.
    let (vault_id, file_generation) = {
        let vault = bp_core::unlock(&f.vault_dir(), &Password::new(PASSWORD.to_owned()));
        let Ok(vault) = vault else {
            panic!("apertura diretta non riuscita");
        };
        (bytes_to_hex(&vault.vault_id()), vault.generation())
    };
    assert_eq!(
        f.shell.config().remembered_generation(&vault_id),
        Some(file_generation)
    );
    f.shell
        .config()
        .accept_generation(&vault_id, file_generation + 5);

    let unlocked = f.unlock();
    assert_eq!(
        unlocked.warnings,
        vec![Warning::OlderVersion {
            file_generation,
            remembered_generation: file_generation + 5
        }]
    );
    // Un salvataggio non abbassa la generazione ricordata: l'avviso si ripete.
    f.add_password_entry();
    assert_eq!(
        f.shell.config().remembered_generation(&vault_id),
        Some(file_generation + 5)
    );
    f.shell.lock(LockReason::Manual);
    assert!(matches!(
        f.unlock().warnings.as_slice(),
        [Warning::OlderVersion { .. }]
    ));
    // "Ho rimesso io una copia": l'avviso non si ripete.
    assert_eq!(f.shell.accept_older(), Ok(true));
    f.shell.lock(LockReason::Manual);
    assert!(f.unlock().warnings.is_empty());
}

#[test]
fn voci_da_verificare_all_apertura() {
    let f = Fixture::new("da-verificare");
    f.create();
    f.shell.lock(LockReason::Manual);
    // Record scritti da una versione con regole diverse: il seme del fuzzing con tre voci
    // fuori regola.
    {
        let password = Password::new(PASSWORD.to_owned());
        let Ok(mut vault) = bp_core::unlock(&f.vault_dir(), &password) else {
            panic!("apertura diretta non riuscita");
        };
        vault.set_records(SecretBytes::new(
            include_bytes!("../../fuzz/seeds/records/da-verificare").to_vec(),
        ));
        assert!(vault.save().is_ok());
    }
    let unlocked = f.unlock();
    assert_eq!(
        unlocked.warnings,
        vec![Warning::EntriesToReview { count: 3 }]
    );
    assert!(unlocked.entries.iter().all(|r| r.needs_review));
    let id = unlocked.entries[1].id.clone();
    let detail = match f.shell.entry_get(&id) {
        Ok(d) => d,
        Err(err) => panic!("dettaglio non riuscito: {err:?}"),
    };
    assert!(!detail.problems.is_empty());
    let problems = json(&detail.problems);
    assert!(problems.contains("InvalidDate"), "{problems}");
    // Chiave e problema, mai il valore.
    assert!(
        !problems.contains("2023") && !problems.contains("2030"),
        "{problems}"
    );
}

#[cfg(unix)]
#[test]
fn un_salvataggio_fallito_resta_da_salvare_e_si_riprova_al_blocco() {
    use std::os::unix::fs::PermissionsExt;

    let f = Fixture::new("salvataggio");
    f.create();
    let dir = f.vault_dir();
    let set_mode = |mode: u32| {
        assert!(std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).is_ok());
    };
    // La cartella non accetta file nuovi: il salvataggio non riesce.
    set_mode(0o555);
    let result = f.shell.entry_add(
        EntryKind::EmergencyContact.code(),
        vec![field(FieldKey::Title, "Giulia")],
    );
    set_mode(0o755);
    let err = match result {
        Ok(_) => panic!("il salvataggio doveva fallire"),
        Err(err) => err,
    };
    assert_eq!(err.code, "Io");
    assert!(err.unsaved);
    // La voce è nella cassaforte aperta, e il blocco la salva.
    assert_eq!(f.shell.entry_list().map(|r| r.len()), Ok(1));
    f.shell.lock(LockReason::Manual);
    assert_eq!(
        f.locked_events(),
        vec![VaultLocked {
            reason: LockReason::Manual,
            save: LockSave::Saved { confirmed: true }
        }]
    );
    assert_eq!(f.unlock().entries.len(), 1);
}

// --- Nomi e luoghi ---

#[test]
fn nome_ed_estensione_della_cassaforte() {
    assert_eq!(vault_name(Path::new("/a/Famiglia.bpvault")), "Famiglia");
    assert_eq!(vault_name(Path::new("/a/Famiglia")), "Famiglia");
    assert_eq!(vault_name(Path::new("/a/.bpvault")), "Cassaforte");
    assert_eq!(vault_name(Path::new("/")), "Cassaforte");
    assert_eq!(
        with_vault_extension(PathBuf::from("/a/Famiglia")),
        Ok(PathBuf::from("/a/Famiglia.bpvault"))
    );
    assert_eq!(
        with_vault_extension(PathBuf::from("/a/Famiglia.bpvault")),
        Ok(PathBuf::from("/a/Famiglia.bpvault"))
    );
    assert_eq!(
        with_vault_extension(PathBuf::from("/a/Conti 2026.txt")),
        Ok(PathBuf::from("/a/Conti 2026.txt.bpvault"))
    );
    assert_eq!(
        code(with_vault_extension(PathBuf::from("/"))),
        "InvalidLocation"
    );
}

#[test]
fn creazione_non_permessa_con_una_cassaforte_aperta() {
    let f = Fixture::new("gia-aperta");
    f.create();
    assert_eq!(
        code(f.shell.set_create_location(f.dir.path().join("Altra"))),
        "AlreadyUnlocked"
    );
    assert_eq!(
        code(
            f.shell
                .create(SecretInput::new(PASSWORD), SecretInput::new(PASSWORD))
        ),
        "AlreadyUnlocked"
    );
    assert_eq!(f.recorded.save_warnings.load(Ordering::Relaxed), 0);
}

// --- Copia di sicurezza (design della beta, §4.4) ---

/// Le voci di una copia, aperta direttamente con bp-core.
fn entries_in_copy(dir: &Path) -> usize {
    let vault = match bp_core::unlock(dir, &Password::new(PASSWORD.to_owned())) {
        Ok(v) => v,
        Err(err) => panic!("copia non aperta: {err:?}"),
    };
    match Entries::from_records(vault.records()) {
        Ok(entries) => entries.iter().count(),
        Err(err) => panic!("voci della copia non lette: {err:?}"),
    }
}

#[test]
fn copia_con_estensione_aggiunta_e_mai_sovrascritta() {
    let f = Fixture::new("copia");
    assert!(f.create().warnings.is_empty());
    f.add_password_entry();
    let result = f.shell.save_copy(f.dir.path().join("Famiglia 2026-12-18"));
    assert_eq!(
        result,
        Ok(CopyResult {
            copy_name: "Famiglia 2026-12-18".to_owned(),
            confirmed: true,
            permissions_applied: true,
            save: None,
        })
    );
    let copy = f.dir.path().join("Famiglia 2026-12-18.bpvault");
    assert_eq!(entries_in_copy(&copy), 1);
    // Lo stesso nome, anche dopo "Sostituisci" nella finestra: mai sovrascritto.
    assert_eq!(
        code(
            f.shell
                .save_copy(f.dir.path().join("Famiglia 2026-12-18.bpvault"))
        ),
        "AlreadyExists"
    );
    assert_eq!(
        code(f.shell.save_copy(f.vault_dir().join("Dentro"))),
        "CopyInsideVault"
    );
    // La cassaforte aperta resta quella di prima, e la copia non è la cassaforte nota.
    assert_eq!(f.shell.entry_list().map(|r| r.len()), Ok(1));
    f.shell.lock(LockReason::Manual);
    assert_eq!(f.shell.app_status().vault_name.as_deref(), Some("Famiglia"));
}

#[cfg(unix)]
#[test]
fn copia_con_modifiche_non_salvate_le_salva_prima() {
    use std::os::unix::fs::PermissionsExt;

    let f = Fixture::new("copia-non-salvata");
    f.create();
    let dir = f.vault_dir();
    let set_mode = |mode: u32| {
        assert!(std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).is_ok());
    };
    set_mode(0o555);
    let result = f.shell.entry_add(
        EntryKind::EmergencyContact.code(),
        vec![field(FieldKey::Title, "Giulia")],
    );
    set_mode(0o755);
    assert!(result.is_err_and(|e| e.unsaved));
    let result = match f.shell.save_copy(f.dir.path().join("Copia")) {
        Ok(r) => r,
        Err(err) => panic!("copia non riuscita: {err:?}"),
    };
    assert_eq!(
        result.save,
        Some(SaveReport {
            confirmed: true,
            config_saved: true
        })
    );
    // La voce è nella copia: prima della copia il guscio l'ha salvata.
    assert_eq!(entries_in_copy(&f.dir.path().join("Copia.bpvault")), 1);
    // E il blocco non ha più nulla da salvare.
    f.shell.lock(LockReason::Manual);
    assert_eq!(
        f.locked_events(),
        vec![VaultLocked {
            reason: LockReason::Manual,
            save: LockSave::Clean
        }]
    );
}

#[test]
fn copia_con_la_cassaforte_bloccata() {
    let f = Fixture::new("copia-bloccata");
    f.create();
    f.shell.lock(LockReason::Manual);
    assert_eq!(code(f.shell.ensure_unlocked()), "Locked");
    assert_eq!(
        code(f.shell.save_copy(f.dir.path().join("Copia"))),
        "Locked"
    );

    // Bloccata per inattività mentre la finestra di sistema era aperta.
    f.unlock();
    assert_eq!(f.shell.ensure_unlocked(), Ok(()));
    f.clock.advance(Duration::from_secs(301));
    assert_eq!(
        code(f.shell.save_copy(f.dir.path().join("Copia"))),
        "Locked"
    );
    assert!(!f.dir.path().join("Copia.bpvault").exists());
}

#[test]
fn nome_proposto_per_la_copia() {
    assert_eq!(
        copy_file_name("Famiglia 2026-12-18"),
        "Famiglia 2026-12-18.bpvault"
    );
    assert_eq!(copy_file_name("../a/b\\c:d\n"), "abcd.bpvault");
    assert_eq!(copy_file_name("  .nascosta  "), "nascosta.bpvault");
    assert_eq!(copy_file_name(""), "Copia della cassaforte.bpvault");
    assert_eq!(copy_file_name("///"), "Copia della cassaforte.bpvault");
    let lungo = copy_file_name(&"è".repeat(500));
    assert_eq!(lungo.chars().count(), 120 + ".bpvault".len());
}

#[test]
fn risultati_della_copia_in_json() {
    let result = CopyResult {
        copy_name: "Famiglia 2026-12-18".to_owned(),
        confirmed: false,
        permissions_applied: false,
        save: None,
    };
    assert_eq!(
        json(&result),
        r#"{"copyName":"Famiglia 2026-12-18","confirmed":false,"permissionsApplied":false,"save":null}"#
    );
    assert_eq!(
        json(&Warning::PermissionsNotApplied),
        r#"{"kind":"permissionsNotApplied"}"#
    );
}
