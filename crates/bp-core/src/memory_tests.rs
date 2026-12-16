//! Test di sviluppo dell'azzeramento della memoria (design §9.1, CLAUDE.md regola 4).
//!
//! Un allocatore spia copia ogni blocco **nel momento in cui viene liberato**. Alla fine del
//! test cerca in tutte le copie ogni segreto noto (DEK, KEK, chiavi degli allegati, password,
//! record, dati di un allegato): se ne trova uno, qualcuno lo ha lasciato in memoria senza
//! azzerarlo. Cercando alla fine, conta anche ciò che è stato liberato prima che il test
//! conoscesse il segreto: la DEK e la KEK durante `create`, la chiave di un allegato durante
//! `add_attachment`. Per la memoria di lavoro di Argon2, che è pseudocasuale, controlla
//! invece che i blocchi di quella dimensione siano tutti a zero.
//!
//! La cassaforte aperta passa più volte per il heap ([`attraverso_il_heap`]): il blocco del
//! `Box`, liberato subito, contiene una copia byte per byte della struttura, quindi un
//! segreto tenuto per valore nella struttura (invece che dietro un `Box` suo) verrebbe
//! trovato.
//!
//! È l'unico punto di bp-core con `unsafe`, compilato solo nei test: un allocatore globale
//! non si può scrivere senza. Lo spia guarda solo il thread del test che lo arma, così gli
//! altri test, che girano in parallelo, non lo disturbano.
//!
//! Un secondo test fa lo stesso con i valori delle voci (aggiunta, modifica, lettura e
//! scrittura dei record) e con la password principale passata a `check_password_rules`.
//!
//! Limiti: non vede la memoria che resta allocata alla fine del test, lo stack e i registri,
//! né le copie fatte dal sistema operativo (swap, ibernazione). Cerca i primi 32 byte di
//! ogni segreto, così come sono: non trova un frammento più corto né una copia trasformata.

#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::{fs, mem};

use argon2::Block;
use zeroize::Zeroizing;

use crate::crypto::{self, KEY_LEN};
use crate::kdf::{self, KdfParams};
use crate::{
    Entries, EntryKind, FieldKey, Password, PasswordRuleError, SaveOutcome, SecretBytes,
    check_password_rules, create, unlock,
};

struct Spy;

const MAX_PATTERNS: usize = 32;
const PATTERN_LEN: usize = 32;

// Valori con inizializzazione `const`: l'accesso non alloca, quindi si possono leggere dentro
// l'allocatore. `FREED` ha un `Drop`: lo si tocca una prima volta in `arm`, fuori
// dall'allocatore, così il distruttore del thread si registra lì.
thread_local! {
    /// Copia di ogni blocco liberato mentre lo spia è armato.
    static FREED: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static PATTERNS: RefCell<[[u8; PATTERN_LEN]; MAX_PATTERNS]> =
        const { RefCell::new([[0; PATTERN_LEN]; MAX_PATTERNS]) };
    static PATTERN_COUNT: Cell<usize> = const { Cell::new(0) };
    static WATCH_SIZE: Cell<usize> = const { Cell::new(0) };
    static WATCHED_FREES: Cell<usize> = const { Cell::new(0) };
    static WATCHED_DIRTY: Cell<usize> = const { Cell::new(0) };
}

fn inspect(bytes: &[u8]) {
    if WATCH_SIZE.with(Cell::get) == bytes.len() {
        WATCHED_FREES.with(|c| c.set(c.get() + 1));
        if bytes.iter().any(|b| *b != 0) {
            WATCHED_DIRTY.with(|c| c.set(c.get() + 1));
        }
    }
    // Lo spia è disarmato: la copia e l'eventuale riallocazione di `FREED` non passano di qui.
    let _ = FREED.try_with(|f| f.borrow_mut().push(bytes.to_vec()));
}

// SAFETY: inoltra ogni richiesta all'allocatore di sistema senza cambiarla; `dealloc` legge
// il blocco (valido per `layout.size()` byte) prima di restituirlo. `realloc` resta quello
// predefinito (alloc + copia + dealloc), così anche i blocchi riallocati passano dallo spia.
unsafe impl GlobalAlloc for Spy {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: stessi requisiti del chiamante.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.try_with(Cell::get).unwrap_or(false) {
            // Disarmato durante l'ispezione: niente ricorsione se il controllo allocasse.
            ARMED.with(|a| a.set(false));
            // SAFETY: `ptr` è un blocco vivo di `layout.size()` byte fino al `dealloc` qui sotto.
            // Può contenere byte mai scritti: per uno strumento di test è accettabile.
            let bytes = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            inspect(bytes);
            ARMED.with(|a| a.set(true));
        }
        // SAFETY: stessi requisiti del chiamante.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static SPY: Spy = Spy;

fn arm(watch_size: usize) {
    disarm();
    FREED.with(|f| f.borrow_mut().clear());
    PATTERN_COUNT.with(|c| c.set(0));
    WATCH_SIZE.with(|c| c.set(watch_size));
    WATCHED_FREES.with(|c| c.set(0));
    WATCHED_DIRTY.with(|c| c.set(0));
    ARMED.with(|a| a.set(true));
}

fn disarm() {
    ARMED.with(|a| a.set(false));
}

/// Registra i primi 32 byte di `secret` come segreto da cercare.
fn watch(secret: &[u8]) {
    let mut pattern = [0u8; PATTERN_LEN];
    pattern.copy_from_slice(&secret[..PATTERN_LEN]);
    PATTERNS.with(|p| {
        let n = PATTERN_COUNT.with(Cell::get);
        assert!(n < MAX_PATTERNS);
        p.borrow_mut()[n] = pattern;
        PATTERN_COUNT.with(|c| c.set(n + 1));
    });
}

/// Disarma lo spia e cerca ogni segreto registrato in ogni blocco liberato da `arm`.
/// Restituisce le coppie (blocco, segreto) trovate e il numero di blocchi esaminati.
fn scan() -> (usize, usize) {
    disarm();
    let count = PATTERN_COUNT.with(Cell::get);
    let patterns = PATTERNS.with(|p| *p.borrow());
    FREED.with(|f| {
        let freed = f.borrow();
        let hits = freed
            .iter()
            .map(|block| {
                patterns
                    .iter()
                    .take(count)
                    .filter(|p| block.windows(PATTERN_LEN).any(|w| w == *p))
                    .count()
            })
            .sum();
        (hits, freed.len())
    })
}

/// Sposta `value` in un `Box` e subito fuori: il blocco liberato contiene la struttura byte
/// per byte. `black_box` impedisce al compilatore di eliminare l'allocazione.
fn attraverso_il_heap<T>(value: T) -> T {
    *std::hint::black_box(Box::new(value))
}

struct TmpDir(PathBuf);

impl TmpDir {
    fn new() -> Self {
        let id: String = crypto::random_array::<8>()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let root = std::env::temp_dir().join(format!("bp-core-memoria-{id}"));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn data_byte(i: usize, seed: u8) -> u8 {
    (i as u8).wrapping_mul(97).wrapping_add(seed) ^ 0x5A
}

/// Dati riconoscibili per un allegato, con capacità esatta (nessuna riallocazione nel test).
fn data(seed: u8) -> Vec<u8> {
    (0..300usize).map(|i| data_byte(i, seed)).collect()
}

/// I primi 32 byte di `data(seed)`, sullo stack: registrarli non lascia copie nella memoria.
fn data_prefix(seed: u8) -> [u8; PATTERN_LEN] {
    std::array::from_fn(|i| data_byte(i, seed))
}

/// 72 KiB: una dimensione che nient'altro alloca in questo test.
const PARAMS: KdfParams = KdfParams {
    m_cost_kib: 72,
    t_cost: 1,
    p_cost: 1,
};
const PASSWORD: &str = "spia: una password lunga per il test della memoria";
const NEW_PASSWORD: &str = "spia: la nuova password, lunga anche lei, del test";
const RECORDS: &[u8] = b"spia: record riservati della cassaforte di prova, da non lasciare in giro";

#[test]
fn nessun_segreto_resta_nella_memoria_liberata() {
    let tmp = TmpDir::new();
    let dir = tmp.0.join("memoria.bpvault");
    let argon_bytes = PARAMS.m_cost_kib as usize * mem::size_of::<Block>();
    assert_eq!(argon_bytes, 72 * 1024);

    // Controlli dello spia, altrimenti il test non dimostrerebbe nulla. Deve trovare:
    // - un segreto liberato prima di essere registrato;
    // - un segreto tenuto per valore in una struttura passata per il heap (E3b del
    //   verificatore: così si vedeva una DEK non in `Box`);
    // - un blocco "di Argon2" non azzerato.
    arm(argon_bytes);
    let esca = [0xC3u8; PATTERN_LEN];
    drop(esca.to_vec());
    watch(&esca);
    struct InChiaro([u8; PATTERN_LEN]);
    let esca_per_valore = [0x3Cu8; PATTERN_LEN];
    watch(&esca_per_valore);
    let in_chiaro = attraverso_il_heap(InChiaro(esca_per_valore));
    assert_eq!(in_chiaro.0, esca_per_valore);
    drop(vec![1u8; argon_bytes]);
    let (trovati, _) = scan();
    assert_eq!(trovati, 2, "lo spia non vede i blocchi liberati");
    assert_eq!(
        WATCHED_DIRTY.with(Cell::get),
        1,
        "lo spia non vede la memoria di Argon2"
    );

    // Da qui ogni blocco liberato si confronta, alla fine, con tutti i segreti.
    arm(argon_bytes);
    watch(PASSWORD.as_bytes());
    watch(NEW_PASSWORD.as_bytes());
    watch(RECORDS);
    for seed in 0..6 {
        watch(&data_prefix(seed));
    }

    // Creazione: Argon2 e DEK. I segreti si registrano dopo, ma valgono anche per i blocchi
    // liberati durante `create`.
    let (v, esito) = create(&dir, &Password::new(PASSWORD.to_owned()), PARAMS).unwrap();
    assert_eq!(esito, SaveOutcome::Saved);
    let mut v = attraverso_il_heap(v);
    watch(&v.dek_for_tests());
    let kek = kdf::derive_kek(
        &Password::new(PASSWORD.to_owned()),
        &v.password_salt_for_tests(),
        PARAMS,
    )
    .unwrap();
    watch(&kek[..]);
    drop(kek);

    // Record e allegati: dal quinto allegato il vettore dell'indice si rialloca.
    v.set_records(SecretBytes::new(RECORDS.to_vec()));
    for seed in 0..6 {
        let (_, esito) = v.add_attachment(SecretBytes::new(data(seed))).unwrap();
        assert_eq!(esito, SaveOutcome::Saved);
        watch(&v.attachment_key_for_tests(usize::from(seed)));
    }
    let mut v = attraverso_il_heap(v);
    let lettura = v.attachments()[3].id;
    drop(v.read_attachment(lettura).unwrap());
    let rimosso = v.attachments()[1].id;
    assert_eq!(v.remove_attachment(rimosso), Ok(SaveOutcome::Saved));
    let ultimo = v.attachments()[4].id;
    assert_eq!(v.remove_attachment(ultimo), Ok(SaveOutcome::Saved));
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));

    // Cambio della password: due esecuzioni di Argon2, nuova DEK.
    let esito = v
        .change_password(
            &Password::new(PASSWORD.to_owned()),
            &Password::new(NEW_PASSWORD.to_owned()),
            PARAMS,
        )
        .unwrap();
    assert_eq!(esito, SaveOutcome::Saved);
    let v = attraverso_il_heap(v);
    watch(&v.dek_for_tests());
    let kek = kdf::derive_kek(
        &Password::new(NEW_PASSWORD.to_owned()),
        &v.password_salt_for_tests(),
        PARAMS,
    )
    .unwrap();
    watch(&kek[..]);
    drop(kek);
    v.lock();

    // Riapertura: Argon2, parsing dell'indice e delle chiavi, lettura di un allegato.
    let v = attraverso_il_heap(unlock(&dir, &Password::new(NEW_PASSWORD.to_owned())).unwrap());
    let id = v.attachments()[0].id;
    drop(v.read_attachment(id).unwrap());
    v.lock();

    let (trovati, blocchi) = scan();
    let liberati = WATCHED_FREES.with(Cell::get);
    let sporchi = WATCHED_DIRTY.with(Cell::get);
    let segreti = PATTERN_COUNT.with(Cell::get);
    FREED.with(|f| f.borrow_mut().clear());
    // 2 password, record, 6 dati, 2 DEK, 2 KEK, 6 chiavi di allegati.
    assert_eq!(segreti, 19, "segreti registrati: {segreti}");
    assert!(blocchi > 100, "blocchi liberati esaminati: {blocchi}");
    // create, KEK del test, change_password (2), KEK del test, unlock.
    assert!(liberati >= 6, "blocchi di Argon2 liberati: {liberati}");
    assert!(
        sporchi == 0 && trovati == 0,
        "memoria di Argon2 non azzerata in {sporchi} blocchi su {liberati}; \
         segreti trovati in memoria liberata: {trovati}"
    );
    // Il controllo del tipo di chiave: 32 byte.
    assert_eq!(KEY_LEN, PATTERN_LEN);
}

const VOCE_PASSWORD: &str = "spia: la password di un sito, da azzerare";
const VOCE_PASSWORD_NUOVA: &str = "spia: la password cambiata del sito, idem";
const VOCE_NOTE: &str = "spia: una nota con il PIN 0000\nsulla seconda riga";
const VOCE_IBAN_SCRITTO: &str = "lc55 hemm 0001 0001 0012 0012 0002 3015";
const VOCE_IBAN: &str = "LC55HEMM000100010012001200023015";
/// Un campo di dettaglio scritto in forma scomposta: si salva in NFC, in una nuova stringa.
const VOCE_INDIRIZZO_SCRITTO: &str = "Caffe\u{300} spia: indirizzo di casa da azzerare";
const VOCE_INDIRIZZO: &str = "Caff\u{e8} spia: indirizzo di casa da azzerare";
/// In minuscolo, così anche la copia in minuscolo di `check_password_rules` la contiene.
const PRINCIPALE: &str = "spia: una frase lunga per la regola della password";

#[test]
fn nessun_valore_delle_voci_resta_nella_memoria_liberata() {
    // Nessun controllo sui blocchi di una dimensione: qui non c'è Argon2.
    arm(0);
    // Controllo dello spia: un segreto liberato senza azzerarlo si trova.
    let esca = [0xA5u8; PATTERN_LEN];
    drop(esca.to_vec());
    watch(&esca);
    for s in [
        VOCE_PASSWORD,
        VOCE_PASSWORD_NUOVA,
        VOCE_NOTE,
        VOCE_IBAN_SCRITTO,
        VOCE_IBAN,
        VOCE_INDIRIZZO_SCRITTO,
        VOCE_INDIRIZZO,
        PRINCIPALE,
    ] {
        watch(s.as_bytes());
    }

    let valore = |s: &str| Zeroizing::new(s.to_owned());
    let mut voci = Entries::new();
    let id = voci
        .add(
            EntryKind::Password,
            vec![
                (FieldKey::Title, valore("Posta")),
                (FieldKey::Password, valore(VOCE_PASSWORD)),
                (FieldKey::Notes, valore(VOCE_NOTE)),
            ],
        )
        .unwrap();
    // L'IBAN scritto con spazi e in minuscolo e l'intestatario scritto in forma scomposta
    // si normalizzano in nuove stringhe.
    voci.add(
        EntryKind::BankAccount,
        vec![
            (FieldKey::Title, valore("Conto")),
            (FieldKey::Iban, valore(VOCE_IBAN_SCRITTO)),
            (FieldKey::AccountHolder, valore(VOCE_INDIRIZZO_SCRITTO)),
        ],
    )
    .unwrap();
    // Una modifica sostituisce il vecchio valore; una non valida scarta anche quello buono.
    voci.update(id, vec![(FieldKey::Password, valore(VOCE_PASSWORD_NUOVA))])
        .unwrap();
    assert!(
        voci.update(
            id,
            vec![
                (FieldKey::Password, valore(VOCE_PASSWORD)),
                (FieldKey::Website, valore("a\tb")),
            ],
        )
        .is_err()
    );
    let mut voci = attraverso_il_heap(voci);

    // Scrittura e lettura dei record.
    let record = voci.to_records().unwrap();
    let riletti = attraverso_il_heap(Entries::from_records(&record).unwrap());
    assert_eq!(riletti.to_records().unwrap().expose(), record.expose());
    drop(riletti);
    drop(record);
    drop(voci.remove(id).unwrap());
    drop(voci);

    // Regole sulla password principale: copia normalizzata e copia in minuscolo.
    assert_eq!(
        check_password_rules(&Password::new(PRINCIPALE.to_owned())),
        Ok(())
    );
    assert_eq!(
        check_password_rules(&Password::new("QWERTY123456".to_owned())),
        Err(PasswordRuleError::Common)
    );

    let (trovati, blocchi) = scan();
    let segreti = PATTERN_COUNT.with(Cell::get);
    FREED.with(|f| f.borrow_mut().clear());
    assert_eq!(segreti, 9, "segreti registrati: {segreti}");
    assert!(blocchi > 20, "blocchi liberati esaminati: {blocchi}");
    assert_eq!(
        trovati,
        1,
        "oltre all'esca, segreti trovati in memoria liberata: {}",
        trovati.saturating_sub(1)
    );
}
