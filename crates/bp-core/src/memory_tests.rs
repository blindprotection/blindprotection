//! Test di sviluppo dell'azzeramento della memoria (design §9.1, CLAUDE.md regola 4).
//!
//! Un allocatore spia esamina ogni blocco **nel momento in cui viene liberato**: se contiene
//! un segreto noto (DEK, KEK, chiavi degli allegati, password, record, dati di un allegato),
//! qualcuno lo ha lasciato in memoria senza azzerarlo. Per la memoria di lavoro di Argon2,
//! che è pseudocasuale, controlla invece che i blocchi di quella dimensione siano tutti a zero.
//!
//! È l'unico punto di bp-core con `unsafe`, compilato solo nei test: un allocatore globale
//! non si può scrivere senza. Lo spia guarda solo il thread del test che lo arma, così gli
//! altri test, che girano in parallelo, non lo disturbano.
//!
//! Limiti: non vede la memoria che resta allocata, lo stack e i registri, né le copie fatte
//! dal sistema operativo (swap, ibernazione).

#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::{fs, mem};

use argon2::Block;

use crate::crypto::{self, KEY_LEN};
use crate::kdf::{self, KdfParams};
use crate::{Password, SaveOutcome, SecretBytes, create, unlock};

struct Spy;

const MAX_PATTERNS: usize = 32;
const PATTERN_LEN: usize = 32;

// Solo valori con inizializzazione `const` e senza `Drop`: l'accesso non alloca mai,
// quindi si possono leggere dentro l'allocatore.
thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static PATTERNS: RefCell<[[u8; PATTERN_LEN]; MAX_PATTERNS]> =
        const { RefCell::new([[0; PATTERN_LEN]; MAX_PATTERNS]) };
    static PATTERN_COUNT: Cell<usize> = const { Cell::new(0) };
    static HITS: Cell<usize> = const { Cell::new(0) };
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
    let count = PATTERN_COUNT.with(Cell::get);
    let Ok(patterns) = PATTERNS.try_with(|p| *p.borrow()) else {
        return;
    };
    for pattern in patterns.iter().take(count) {
        if bytes.windows(PATTERN_LEN).any(|w| w == pattern) {
            HITS.with(|c| c.set(c.get() + 1));
        }
    }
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
    PATTERN_COUNT.with(|c| c.set(0));
    HITS.with(|c| c.set(0));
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

fn hits() -> usize {
    HITS.with(Cell::get)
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

    arm(argon_bytes);

    // Controlli dello spia: deve vedere un segreto lasciato in un blocco liberato
    // e un blocco "di Argon2" non azzerato. Altrimenti il test non dimostrerebbe nulla.
    let esca = [0xC3u8; PATTERN_LEN];
    watch(&esca);
    drop(esca.to_vec());
    assert_eq!(hits(), 1, "lo spia non vede i blocchi liberati");
    drop(vec![1u8; argon_bytes]);
    assert_eq!(
        WATCHED_DIRTY.with(Cell::get),
        1,
        "lo spia non vede la memoria di Argon2"
    );
    arm(argon_bytes);

    watch(PASSWORD.as_bytes());
    watch(NEW_PASSWORD.as_bytes());
    watch(RECORDS);
    for seed in 0..6 {
        watch(&data_prefix(seed));
    }

    // Creazione: Argon2 e DEK.
    let (mut v, esito) = create(&dir, &Password::new(PASSWORD.to_owned()), PARAMS).unwrap();
    assert_eq!(esito, SaveOutcome::Saved);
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
    let v = unlock(&dir, &Password::new(NEW_PASSWORD.to_owned())).unwrap();
    let id = v.attachments()[0].id;
    drop(v.read_attachment(id).unwrap());
    v.lock();

    disarm();
    let liberati = WATCHED_FREES.with(Cell::get);
    let sporchi = WATCHED_DIRTY.with(Cell::get);
    let trovati = hits();
    let segreti = PATTERN_COUNT.with(Cell::get);
    assert!(segreti >= 15, "segreti registrati: {segreti}");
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
