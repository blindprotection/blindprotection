//! Test della cassaforte attraverso l'API pubblica (design §10, regola 6).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::crypto;
use crate::format::{HEADER_LEN, SLOT_LEN, Slot};
use crate::storage::{BACKUPS, TMP_FILE, VAULT_FILE};
use crate::{
    KdfParams, Password, SaveOutcome, SecretBytes, UnlockedVault, VaultError, create, unlock,
};

/// Parametri bassi, ammessi solo nei test.
const PARAMS: KdfParams = KdfParams {
    m_cost_kib: 8,
    t_cost: 1,
    p_cost: 1,
};
const PASSWORD: &str = "una password di prova";

fn pw(s: &str) -> Password {
    Password::new(s.to_owned())
}

/// Crea una cassaforte con i parametri dei test e verifica che sia confermata su disco.
fn nuova(dir: &Path, password: &Password) -> UnlockedVault {
    let (v, esito) = create(dir, password, PARAMS).unwrap();
    assert_eq!(esito, SaveOutcome::Saved);
    v
}

/// Cartella temporanea con nome casuale, rimossa alla fine del test.
struct Tmp {
    root: PathBuf,
}

impl Tmp {
    fn new() -> Self {
        let id: String = crypto::random_array::<8>()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let root = std::env::temp_dir().join(format!("bp-core-test-{id}"));
        fs::create_dir(&root).unwrap();
        Self { root }
    }

    fn vault(&self) -> PathBuf {
        self.root.join("prova.bpvault")
    }

    /// Una seconda cassaforte che contiene solo il file `vault` dato.
    fn copy_as_vault(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let dir = self.root.join(name);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join(VAULT_FILE), bytes).unwrap();
        dir
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn read(dir: &Path) -> Vec<u8> {
    fs::read(dir.join(VAULT_FILE)).unwrap()
}

fn write(dir: &Path, bytes: &[u8]) {
    fs::write(dir.join(VAULT_FILE), bytes).unwrap();
}

/// Crea una cassaforte con alcuni record, la salva e la chiude.
fn vault_with(dir: &Path, records: &[u8]) {
    let mut v = nuova(dir, &pw(PASSWORD));
    v.set_records(SecretBytes::new(records.to_vec()));
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    v.lock();
}

/// Cambia i record e salva: senza modifiche `save` non scrive. Verifica che il salvataggio
/// abbia scritto davvero (la generazione aumenta), così nessun test si appoggia per sbaglio
/// a un `save` a vuoto (E4 del verificatore).
fn modifica_e_salva(v: &mut UnlockedVault) {
    let g = v.generation_for_tests();
    v.set_records(SecretBytes::new(
        format!("generazione {}", g + 1).into_bytes(),
    ));
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    assert_eq!(
        v.generation_for_tests(),
        g + 1,
        "il salvataggio non ha scritto"
    );
}

fn records_of(v: &UnlockedVault) -> Vec<u8> {
    v.records().expose().to_vec()
}

// ---------------------------------------------------------------- andata e ritorno

#[test]
fn crea_e_riapre_una_cassaforte_vuota() {
    let t = Tmp::new();
    nuova(&t.vault(), &pw(PASSWORD)).lock();
    let v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    assert!(v.records().expose().is_empty());
    assert_eq!(v.generation_for_tests(), 0);
    assert!(t.vault().join("allegati").is_dir());
}

#[test]
fn record_di_varie_dimensioni() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    for size in [0usize, 1, 4096 - 34, 4096 - 33, 4096, 100_000] {
        let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        v.set_records(SecretBytes::new(data.clone()));
        assert_eq!(v.save(), Ok(SaveOutcome::Saved));
        v.lock();
        v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
        assert_eq!(records_of(&v), data, "dimensione {size}");
    }
}

#[test]
fn il_padding_nasconde_la_dimensione_dei_record() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    v.set_records(SecretBytes::new(vec![1]));
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    let piccolo = read(&t.vault()).len();
    v.set_records(SecretBytes::new(vec![1; 3000]));
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    let grande = read(&t.vault()).len();
    assert_eq!(piccolo, grande);
    assert_eq!(piccolo, HEADER_LEN + 4096 + 16);
}

#[test]
fn la_password_normalizzata_apre_la_stessa_cassaforte() {
    let t = Tmp::new();
    nuova(&t.vault(), &pw("caff\u{e8} amaro")).lock();
    unlock(&t.vault(), &pw("caffe\u{300} amaro")).unwrap();
}

// ---------------------------------------------------------------- password sbagliata

#[test]
fn password_sbagliata() {
    let t = Tmp::new();
    vault_with(&t.vault(), b"segreto");
    for sbagliata in [
        "",
        "una password di prov",
        "una password di prova ",
        "UNA PASSWORD DI PROVA",
    ] {
        assert_eq!(
            unlock(&t.vault(), &pw(sbagliata)).err(),
            Some(VaultError::WrongPasswordOrTampered),
            "{sbagliata:?}"
        );
    }
}

#[test]
fn gli_errori_non_contengono_la_password() {
    let t = Tmp::new();
    vault_with(&t.vault(), b"segreto");
    let err = unlock(&t.vault(), &pw("password-sbagliata-123")).unwrap_err();
    let testo = format!("{err} {err:?}");
    assert!(!testo.contains("password-sbagliata-123"));
    assert!(!testo.contains(PASSWORD));
    assert!(!testo.contains("segreto"));
}

// ---------------------------------------------------------------- manomissioni

#[test]
fn ogni_byte_dell_intestazione_alterato_viene_rifiutato() {
    let t = Tmp::new();
    vault_with(&t.vault(), b"dati da proteggere");
    let originale = read(&t.vault());
    for i in 0..HEADER_LEN {
        for mask in [0x01u8, 0x80] {
            let mut b = originale.clone();
            b[i] ^= mask;
            write(&t.vault(), &b);
            let r = unlock(&t.vault(), &pw(PASSWORD));
            assert!(r.is_err(), "byte {i} ^ {mask:#04x} accettato");
        }
    }
    write(&t.vault(), &originale);
    let v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    assert_eq!(records_of(&v), b"dati da proteggere");
}

#[test]
fn contenuto_cifrato_alterato() {
    let t = Tmp::new();
    vault_with(&t.vault(), b"dati da proteggere");
    let originale = read(&t.vault());
    let n = originale.len();
    let mut posizioni = vec![HEADER_LEN, n - 17, n - 16, n - 1];
    posizioni.extend((HEADER_LEN..n).step_by(101));
    for i in posizioni {
        let mut b = originale.clone();
        b[i] ^= 0x01;
        write(&t.vault(), &b);
        assert_eq!(
            unlock(&t.vault(), &pw(PASSWORD)).err(),
            Some(VaultError::Corrupted),
            "byte {i}"
        );
    }
}

#[test]
fn file_troncato_a_ogni_lunghezza_dell_intestazione_e_oltre() {
    let t = Tmp::new();
    vault_with(&t.vault(), b"dati da proteggere");
    let originale = read(&t.vault());
    let n = originale.len();
    let mut lunghezze: Vec<usize> = (0..=HEADER_LEN).collect();
    lunghezze.extend([
        HEADER_LEN + 1,
        HEADER_LEN + 100,
        n / 2,
        n - 17,
        n - 16,
        n - 1,
    ]);
    for len in lunghezze {
        write(&t.vault(), &originale[..len]);
        // Con la password giusta o sbagliata, l'errore è lo stesso: la password non è
        // ancora stata verificata, quindi non può essere `Corrupted` (revisione, punto 7).
        for password in [PASSWORD, "sbagliata"] {
            let atteso = if len < 8 {
                VaultError::NotAVault
            } else {
                VaultError::InvalidHeader
            };
            assert_eq!(
                unlock(&t.vault(), &pw(password)).err(),
                Some(atteso),
                "lunghezza {len}"
            );
        }
    }
}

#[test]
fn byte_aggiunti_in_coda() {
    let t = Tmp::new();
    vault_with(&t.vault(), b"dati");
    let mut b = read(&t.vault());
    b.push(0);
    write(&t.vault(), &b);
    assert_eq!(
        unlock(&t.vault(), &pw(PASSWORD)).err(),
        Some(VaultError::InvalidHeader)
    );
    b.extend_from_slice(&[0; 4095]);
    write(&t.vault(), &b);
    assert_eq!(
        unlock(&t.vault(), &pw(PASSWORD)).err(),
        Some(VaultError::InvalidHeader)
    );
}

#[test]
fn errori_strutturali_immediati_senza_argon2() {
    let t = Tmp::new();
    vault_with(&t.vault(), b"dati");
    let originale = read(&t.vault());
    let casi: [(usize, &[u8], VaultError); 4] = [
        (8, &2u16.to_le_bytes(), VaultError::UnsupportedVersion(2)),
        (10, &1u16.to_le_bytes(), VaultError::InvalidHeader),
        // m_cost oltre 1 GiB: se Argon2 partisse userebbe 4 TiB di memoria.
        (32, &u32::MAX.to_le_bytes(), VaultError::InvalidHeader),
        (36, &1000u32.to_le_bytes(), VaultError::InvalidHeader),
    ];
    for (offset, valore, atteso) in casi {
        let mut b = originale.clone();
        b[offset..offset + valore.len()].copy_from_slice(valore);
        write(&t.vault(), &b);
        let inizio = Instant::now();
        assert_eq!(unlock(&t.vault(), &pw(PASSWORD)).err(), Some(atteso));
        assert!(inizio.elapsed() < Duration::from_secs(2));
    }
}

#[test]
fn aprire_una_cartella_qualsiasi_non_la_modifica() {
    let t = Tmp::new();
    let cartella = t.root.join("documenti");
    fs::create_dir(&cartella).unwrap();
    assert_eq!(
        unlock(&cartella, &pw(PASSWORD)).err(),
        Some(VaultError::Io(std::io::ErrorKind::NotFound))
    );
    assert_eq!(fs::read_dir(&cartella).unwrap().count(), 0);
}

#[test]
fn file_che_non_sono_cassaforti() {
    let t = Tmp::new();
    vault_with(&t.vault(), b"dati");
    write(&t.vault(), b"");
    assert_eq!(
        unlock(&t.vault(), &pw(PASSWORD)).err(),
        Some(VaultError::NotAVault)
    );
    write(&t.vault(), &crypto::random_array::<1000>().unwrap());
    assert_eq!(
        unlock(&t.vault(), &pw(PASSWORD)).err(),
        Some(VaultError::NotAVault)
    );
    fs::remove_file(t.vault().join(VAULT_FILE)).unwrap();
    assert_eq!(
        unlock(&t.vault(), &pw(PASSWORD)).err(),
        Some(VaultError::Io(std::io::ErrorKind::NotFound))
    );
}

#[test]
fn file_oltre_la_dimensione_massima() {
    let t = Tmp::new();
    vault_with(&t.vault(), b"dati");
    let f = fs::OpenOptions::new()
        .write(true)
        .open(t.vault().join(VAULT_FILE))
        .unwrap();
    f.set_len(64 * 1024 * 1024 + 1).unwrap();
    drop(f);
    assert_eq!(
        unlock(&t.vault(), &pw(PASSWORD)).err(),
        Some(VaultError::TooLarge)
    );
}

// ---------------------------------------------------------------- slot

fn slot_di_recupero_finto() -> [u8; SLOT_LEN] {
    let mut raw = [0u8; SLOT_LEN];
    raw[0] = 2;
    for (i, b) in raw[4..116].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7).wrapping_add(1);
    }
    raw
}

#[test]
fn slot_di_recupero_conservato_e_change_password_rifiutato() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    v.set_records(SecretBytes::new(b"dati".to_vec()));
    let raw = slot_di_recupero_finto();
    v.header_for_tests().slots[1] = Slot::Recovery(Box::new(raw));
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    v.lock();

    // L'apertura e il salvataggio funzionano e lo slot resta identico byte per byte. Il
    // salvataggio cambia davvero i record, quindi riscrive l'intestazione letta dal disco
    // (con un `save` a vuoto non si riscriverebbe nulla: revisione 2, N4).
    let mut v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    assert_eq!(records_of(&v), b"dati");
    let generazione = v.generation_for_tests();
    v.set_records(SecretBytes::new(b"altri dati".to_vec()));
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    assert_eq!(v.generation_for_tests(), generazione + 1);
    let file = read(&t.vault());
    assert_eq!(&file[156..284], &raw[..]);

    // change_password si ferma e non cambia nulla.
    assert_eq!(
        v.change_password(&pw(PASSWORD), &pw("nuova"), PARAMS).err(),
        Some(VaultError::UnsupportedSlot)
    );
    assert_eq!(read(&t.vault()), file);
    v.lock();
    unlock(&t.vault(), &pw(PASSWORD)).unwrap();
}

#[test]
fn lo_slot_di_recupero_e_autenticato_dal_contenuto() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    v.header_for_tests().slots[1] = Slot::Recovery(Box::new(slot_di_recupero_finto()));
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    v.lock();
    let mut b = read(&t.vault());
    b[156 + 50] ^= 0x01; // un byte della chiave pubblica di recupero
    write(&t.vault(), &b);
    assert_eq!(
        unlock(&t.vault(), &pw(PASSWORD)).err(),
        Some(VaultError::Corrupted)
    );
}

// ---------------------------------------------------------------- change_password

#[test]
fn change_password_cambia_password_e_chiave_dati() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    v.set_records(SecretBytes::new(b"conto corrente".to_vec()));
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    let dek_prima = v.dek_for_tests();
    let file_prima = read(&t.vault());

    assert_eq!(
        v.change_password(&pw(PASSWORD), &pw("nuova password"), PARAMS),
        Ok(SaveOutcome::Saved)
    );
    assert_ne!(v.dek_for_tests(), dek_prima);
    assert_eq!(records_of(&v), b"conto corrente");
    v.lock();

    assert_eq!(
        unlock(&t.vault(), &pw(PASSWORD)).err(),
        Some(VaultError::WrongPasswordOrTampered)
    );
    let v = unlock(&t.vault(), &pw("nuova password")).unwrap();
    assert_eq!(records_of(&v), b"conto corrente");
    assert_ne!(v.dek_for_tests(), dek_prima);
    v.lock();

    // La copia precedente (bak1) si apre solo con la vecchia password.
    let bak1 = fs::read(t.vault().join(BACKUPS[0])).unwrap();
    assert_eq!(bak1, file_prima);
    let vecchia = t.copy_as_vault("vecchia.bpvault", &bak1);
    assert_eq!(
        unlock(&vecchia, &pw("nuova password")).err(),
        Some(VaultError::WrongPasswordOrTampered)
    );
    let v = unlock(&vecchia, &pw(PASSWORD)).unwrap();
    assert_eq!(v.dek_for_tests(), dek_prima);
}

#[test]
fn change_password_con_password_attuale_sbagliata_non_cambia_nulla() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    let dek = v.dek_for_tests();
    let file = read(&t.vault());
    assert_eq!(
        v.change_password(&pw("sbagliata"), &pw("nuova"), PARAMS)
            .err(),
        Some(VaultError::WrongPasswordOrTampered)
    );
    assert_eq!(v.dek_for_tests(), dek);
    assert_eq!(read(&t.vault()), file);
    // Si salva ancora con la stessa chiave dati e si riapre con la vecchia password.
    modifica_e_salva(&mut v);
    assert_ne!(read(&t.vault()), file);
    let attesi = records_of(&v);
    v.lock();
    let v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    assert_eq!(v.dek_for_tests(), dek);
    assert_eq!(records_of(&v), attesi);
}

#[test]
fn change_password_con_parametri_deboli() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    let file = read(&t.vault());
    let deboli = KdfParams {
        m_cost_kib: 4,
        ..PARAMS
    };
    assert_eq!(
        v.change_password(&pw(PASSWORD), &pw("nuova"), deboli).err(),
        Some(VaultError::WeakParams)
    );
    assert_eq!(read(&t.vault()), file);
}

// ---------------------------------------------------------------- salvataggio

fn content_nonce(file: &[u8]) -> [u8; 24] {
    file[540..564].try_into().unwrap()
}

#[test]
fn ogni_salvataggio_usa_un_nonce_nuovo_e_aumenta_la_generazione() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    let mut visti = vec![content_nonce(&read(&t.vault()))];
    for atteso in 1..=5u64 {
        modifica_e_salva(&mut v);
        assert_eq!(v.generation_for_tests(), atteso);
        let n = content_nonce(&read(&t.vault()));
        assert!(!visti.contains(&n));
        visti.push(n);
    }
    v.lock();
    assert_eq!(
        unlock(&t.vault(), &pw(PASSWORD))
            .unwrap()
            .generation_for_tests(),
        5
    );
}

#[test]
fn tre_copie_con_le_versioni_precedenti() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    for i in 1..=4u8 {
        v.set_records(SecretBytes::new(vec![b'0' + i]));
        assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    }
    v.lock();
    assert!(!t.vault().join("vault.bak4").exists());
    for (nome, atteso) in [(BACKUPS[0], b"3"), (BACKUPS[1], b"2"), (BACKUPS[2], b"1")] {
        let copia = t.copy_as_vault(nome, &fs::read(t.vault().join(nome)).unwrap());
        let c = unlock(&copia, &pw(PASSWORD)).unwrap();
        assert_eq!(records_of(&c), atteso, "{nome}");
    }
}

#[test]
fn un_tmp_rimasto_da_un_interruzione_non_disturba() {
    let t = Tmp::new();
    vault_with(&t.vault(), b"dati");
    fs::write(t.vault().join(TMP_FILE), b"scrittura interrotta").unwrap();
    let mut v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    assert_eq!(records_of(&v), b"dati");
    modifica_e_salva(&mut v);
    assert!(!t.vault().join(TMP_FILE).exists());
}

#[test]
fn un_errore_durante_il_salvataggio_lascia_intatto_il_file() {
    let t = Tmp::new();
    vault_with(&t.vault(), b"versione buona");
    let file = read(&t.vault());
    let mut v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    // Una cartella al posto di vault.tmp fa fallire la scrittura.
    fs::create_dir(t.vault().join(TMP_FILE)).unwrap();
    fs::write(t.vault().join(TMP_FILE).join("x"), b"x").unwrap();
    v.set_records(SecretBytes::new(b"versione nuova".to_vec()));
    assert!(matches!(v.save(), Err(VaultError::Io(_))));
    assert_eq!(read(&t.vault()), file);
    let generazione = v.generation_for_tests();
    v.lock();
    let v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    assert_eq!(records_of(&v), b"versione buona");
    assert_eq!(v.generation_for_tests(), generazione);
}

// ---------------------------------------------------------------- concorrenza

#[test]
fn una_sola_apertura_alla_volta() {
    let t = Tmp::new();
    let v = nuova(&t.vault(), &pw(PASSWORD));
    assert_eq!(
        unlock(&t.vault(), &pw(PASSWORD)).err(),
        Some(VaultError::AlreadyOpen)
    );
    v.lock();
    let v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    assert_eq!(
        unlock(&t.vault(), &pw(PASSWORD)).err(),
        Some(VaultError::AlreadyOpen)
    );
    drop(v);
    unlock(&t.vault(), &pw(PASSWORD)).unwrap();
}

#[test]
fn modifica_esterna_rilevata() {
    let t = Tmp::new();
    vault_with(&t.vault(), b"uno");
    let mut v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    modifica_e_salva(&mut v);
    // Un altro programma rimette al suo posto una versione precedente.
    let bak = fs::read(t.vault().join(BACKUPS[0])).unwrap();
    write(&t.vault(), &bak);
    v.set_records(SecretBytes::new(b"due".to_vec()));
    assert_eq!(v.save().err(), Some(VaultError::ModifiedOnDisk));
    assert_eq!(
        v.change_password(&pw(PASSWORD), &pw("nuova"), PARAMS).err(),
        Some(VaultError::ModifiedOnDisk)
    );
    assert_eq!(read(&t.vault()), bak);
    // Oppure lo cancella.
    fs::remove_file(t.vault().join(VAULT_FILE)).unwrap();
    assert_eq!(v.save().err(), Some(VaultError::ModifiedOnDisk));
}

// ---------------------------------------------------------------- creazione

#[test]
fn create_non_sovrascrive_mai() {
    let t = Tmp::new();
    vault_with(&t.vault(), b"dati importanti");
    assert_eq!(
        create(&t.vault(), &pw("altra"), PARAMS).err(),
        Some(VaultError::AlreadyExists)
    );
    let vuota = t.root.join("cartella-esistente");
    fs::create_dir(&vuota).unwrap();
    assert_eq!(
        create(&vuota, &pw("altra"), PARAMS).err(),
        Some(VaultError::AlreadyExists)
    );
    let v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    assert_eq!(records_of(&v), b"dati importanti");
}

#[test]
fn create_con_parametri_deboli_non_crea_nulla() {
    let t = Tmp::new();
    for deboli in [
        KdfParams {
            m_cost_kib: 4,
            ..PARAMS
        },
        KdfParams {
            t_cost: 0,
            ..PARAMS
        },
        KdfParams {
            p_cost: 9,
            ..PARAMS
        },
        KdfParams {
            m_cost_kib: 2_000_000,
            ..PARAMS
        },
    ] {
        assert_eq!(
            create(&t.vault(), &pw(PASSWORD), deboli).err(),
            Some(VaultError::WeakParams)
        );
        assert!(!t.vault().exists());
    }
}

#[cfg(unix)]
#[test]
fn permessi_privati() {
    use std::os::unix::fs::PermissionsExt;
    let t = Tmp::new();
    vault_with(&t.vault(), b"dati");
    let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(t.vault()), 0o700);
    assert_eq!(mode(t.vault().join("allegati")), 0o700);
    assert_eq!(mode(t.vault().join(VAULT_FILE)), 0o600);
    assert_eq!(mode(t.vault().join(BACKUPS[0])), 0o600);
    assert_eq!(mode(t.vault().join(".lock")), 0o600);
}

// ---------------------------------------------------------------- vettore fisso

const VETTORE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/v1-prova.vault");
const VETTORE_PASSWORD: &str = "vettore di prova v1 \u{e8}";
const VETTORE_RECORD: &[u8] = b"Blind Protection: vettore di prova del formato v1";

/// Rigenera il vettore. Da eseguire solo per un cambio di formato voluto, con una nuova versione:
/// `cargo test -p bp-core -- --ignored genera_vettore_di_prova`
#[test]
#[ignore = "rigenera il vettore di prova fisso"]
fn genera_vettore_di_prova() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(VETTORE_PASSWORD));
    v.set_records(SecretBytes::new(VETTORE_RECORD.to_vec()));
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    v.lock();
    fs::create_dir_all(Path::new(VETTORE).parent().unwrap()).unwrap();
    fs::write(VETTORE, read(&t.vault())).unwrap();
}

#[test]
fn vettore_di_prova_v1() {
    let bytes = fs::read(VETTORE).unwrap();
    assert_eq!(bytes.len(), HEADER_LEN + 4096 + 16);
    assert_eq!(&bytes[..8], b"BPVAULT\0");
    let header = crate::format::Header::parse(&bytes).unwrap();
    assert_eq!(header.to_bytes()[..], bytes[..HEADER_LEN]);
    assert_eq!(header.password_slot().unwrap().params, PARAMS);

    let t = Tmp::new();
    let dir = t.copy_as_vault("vettore.bpvault", &bytes);
    let v = unlock(&dir, &pw(VETTORE_PASSWORD)).unwrap();
    assert_eq!(records_of(&v), VETTORE_RECORD);
    assert_eq!(v.generation_for_tests(), 1);
}

// ================================================================ allegati (passo B)

use crate::AttachmentId;
use crate::attachments::{self, HEADER_LEN as ATT_HEADER_LEN, MAX_ATTACHMENT_LEN};

fn dati(n: usize, seme: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seme))
        .collect()
}

/// Aggiunge un allegato e verifica che il salvataggio sia completo.
fn aggiungi(v: &mut UnlockedVault, data: Vec<u8>) -> AttachmentId {
    let (id, esito) = v.add_attachment(SecretBytes::new(data)).unwrap();
    assert_eq!(esito, SaveOutcome::Saved);
    id
}

fn bpatt(dir: &Path, id: AttachmentId) -> PathBuf {
    attachments::path_of(dir, &id.bytes_for_tests())
}

fn file_in_allegati(dir: &Path) -> usize {
    fs::read_dir(dir.join("allegati")).map_or(0, |d| d.count())
}

fn copia_cartella(da: &Path, a: &Path) {
    fs::create_dir_all(a).unwrap();
    for entry in fs::read_dir(da).unwrap() {
        let entry = entry.unwrap();
        let dest = a.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copia_cartella(&entry.path(), &dest);
        } else {
            fs::copy(entry.path(), dest).unwrap();
        }
    }
}

/// Apre `vault` e ogni copia `vault.bakN` insieme agli allegati presenti su disco,
/// e verifica che ognuna legga tutti gli allegati del proprio indice.
fn ogni_copia_trova_i_suoi_allegati(t: &Tmp, dir: &Path) -> usize {
    let mut aperte = 0;
    for nome in [VAULT_FILE, BACKUPS[0], BACKUPS[1], BACKUPS[2]] {
        let Ok(bytes) = fs::read(dir.join(nome)) else {
            continue;
        };
        let copia = t.root.join(format!(
            "copia-{nome}-{}",
            aperte + 100 * file_in_allegati(dir)
        ));
        let _ = fs::remove_dir_all(&copia);
        copia_cartella(&dir.join("allegati"), &copia.join("allegati"));
        fs::write(copia.join(VAULT_FILE), bytes).unwrap();
        let v = unlock(&copia, &pw(PASSWORD)).unwrap();
        for a in v.attachments() {
            let letto = v.read_attachment(a.id);
            assert!(letto.is_ok(), "{nome}: {:?}", letto.err());
        }
        aperte += 1;
    }
    aperte
}

#[test]
fn allegati_andata_e_ritorno() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    // Confini di Padmé: `b - 8` byte riempiono esattamente il blocco, `b - 7` passano al successivo.
    let b = attachments::padded_body_len(5000).unwrap();
    assert_eq!(b, 5120);
    let dimensioni = [0usize, 1, 4088, 4089, b - 8, b - 7, (1 << 20) + 3];
    let mut ids = Vec::new();
    for (i, n) in dimensioni.iter().enumerate() {
        ids.push(aggiungi(&mut v, dati(*n, i as u8)));
    }
    v.lock();

    let v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    let elenco = v.attachments();
    assert_eq!(elenco.len(), dimensioni.len());
    for (i, (n, id)) in dimensioni.iter().zip(&ids).enumerate() {
        assert_eq!(elenco[i].id, *id);
        assert_eq!(elenco[i].size, *n as u64);
        assert_eq!(
            v.read_attachment(*id).unwrap().expose(),
            &dati(*n, i as u8)[..]
        );
        // Dimensione del file: intestazione + Padmé (minimo 4096) + tag.
        let atteso = ATT_HEADER_LEN + attachments::padded_body_len(*n).unwrap() + 16;
        assert_eq!(
            fs::metadata(bpatt(&t.vault(), *id)).unwrap().len(),
            atteso as u64
        );
    }
}

#[test]
fn allegato_al_limite_dei_64_mib() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    assert_eq!(
        v.add_attachment(SecretBytes::new(vec![7; MAX_ATTACHMENT_LEN + 1]))
            .err(),
        Some(VaultError::TooLarge)
    );
    assert_eq!(file_in_allegati(&t.vault()), 0);
    let id = aggiungi(&mut v, vec![7; MAX_ATTACHMENT_LEN]);
    let letto = v.read_attachment(id).unwrap();
    assert_eq!(letto.expose().len(), MAX_ATTACHMENT_LEN);
    assert!(letto.expose().iter().all(|b| *b == 7));
}

#[test]
fn stesso_contenuto_file_diversi() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    let a = aggiungi(&mut v, dati(3000, 1));
    let b = aggiungi(&mut v, dati(3000, 1));
    assert_ne!(a, b);
    let fa = fs::read(bpatt(&t.vault(), a)).unwrap();
    let fb = fs::read(bpatt(&t.vault(), b)).unwrap();
    assert_eq!(fa.len(), fb.len());
    assert_ne!(fa[ATT_HEADER_LEN..], fb[ATT_HEADER_LEN..]);
}

#[test]
fn ogni_byte_di_un_allegato_alterato_viene_rifiutato() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    let id = aggiungi(&mut v, dati(3000, 9));
    let path = bpatt(&t.vault(), id);
    let originale = fs::read(&path).unwrap();
    let n = originale.len();
    let mut posizioni: Vec<usize> = (0..ATT_HEADER_LEN).collect();
    posizioni.extend([ATT_HEADER_LEN, n - 17, n - 16, n - 1]);
    posizioni.extend((ATT_HEADER_LEN..n).step_by(97));
    for i in posizioni {
        let mut b = originale.clone();
        b[i] ^= 0x01;
        fs::write(&path, &b).unwrap();
        let r = v.read_attachment(id);
        assert!(
            matches!(
                r,
                Err(VaultError::AttachmentCorrupted | VaultError::UnsupportedVersion(_))
            ),
            "byte {i}: {:?}",
            r.err()
        );
    }
    fs::write(&path, &originale).unwrap();
    assert_eq!(v.read_attachment(id).unwrap().expose(), &dati(3000, 9)[..]);
}

#[test]
fn allegato_troncato_o_allungato() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    let id = aggiungi(&mut v, dati(3000, 2));
    let path = bpatt(&t.vault(), id);
    let originale = fs::read(&path).unwrap();
    let n = originale.len();
    let mut lunghezze: Vec<usize> = (0..=ATT_HEADER_LEN).collect();
    lunghezze.extend([ATT_HEADER_LEN + 1, n / 2, n - 16, n - 1]);
    for len in lunghezze {
        fs::write(&path, &originale[..len]).unwrap();
        assert_eq!(
            v.read_attachment(id).err(),
            Some(VaultError::AttachmentCorrupted),
            "lunghezza {len}"
        );
    }
    let mut lungo = originale.clone();
    lungo.push(0);
    fs::write(&path, &lungo).unwrap();
    assert_eq!(
        v.read_attachment(id).err(),
        Some(VaultError::AttachmentCorrupted)
    );
}

#[test]
fn allegati_scambiati_o_di_un_altra_cassaforte() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    let a = aggiungi(&mut v, dati(100, 1));
    let b = aggiungi(&mut v, dati(100, 2));
    let (pa, pb) = (bpatt(&t.vault(), a), bpatt(&t.vault(), b));
    let (fa, fb) = (fs::read(&pa).unwrap(), fs::read(&pb).unwrap());
    fs::write(&pa, &fb).unwrap();
    fs::write(&pb, &fa).unwrap();
    assert_eq!(
        v.read_attachment(a).err(),
        Some(VaultError::AttachmentCorrupted)
    );
    assert_eq!(
        v.read_attachment(b).err(),
        Some(VaultError::AttachmentCorrupted)
    );
    fs::write(&pa, &fa).unwrap();
    fs::write(&pb, &fb).unwrap();

    // Un allegato di un'altra cassaforte, messo al posto di uno dei nostri.
    let altra = t.root.join("altra.bpvault");
    let mut w = nuova(&altra, &pw(PASSWORD));
    let x = aggiungi(&mut w, dati(100, 1));
    assert_ne!(w.vault_id_for_tests(), v.vault_id_for_tests());
    fs::write(&pa, fs::read(bpatt(&altra, x)).unwrap()).unwrap();
    assert_eq!(
        v.read_attachment(a).err(),
        Some(VaultError::AttachmentCorrupted)
    );

    // Un id che questa cassaforte non conosce.
    assert_eq!(
        v.read_attachment(x).err(),
        Some(VaultError::AttachmentNotFound)
    );
    assert_eq!(
        v.remove_attachment(x).err(),
        Some(VaultError::AttachmentNotFound)
    );
}

#[test]
fn allegato_mancante() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    let id = aggiungi(&mut v, dati(10, 0));
    fs::remove_file(bpatt(&t.vault(), id)).unwrap();
    assert_eq!(
        v.read_attachment(id).err(),
        Some(VaultError::AttachmentMissing)
    );
}

#[test]
fn la_rimozione_aspetta_che_nessuna_copia_citi_il_file() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD)); // generazione 0
    let a = aggiungi(&mut v, dati(500, 1)); // 1
    let b = aggiungi(&mut v, dati(500, 2)); // 2
    assert_eq!(v.remove_attachment(a), Ok(SaveOutcome::Saved)); // 3: rimosso da qui
    assert_eq!(v.generation_for_tests(), 3);
    assert_eq!(v.tombstones_for_tests(), vec![(a, 3)]);
    assert_eq!(v.attachments().len(), 1);
    assert_eq!(
        v.read_attachment(a).err(),
        Some(VaultError::AttachmentNotFound)
    );
    assert_eq!(v.read_attachment(b).unwrap().expose(), &dati(500, 2)[..]);

    for generazione in 3..=5 {
        // bak3 ha la generazione `generazione - 3` < 3: cita ancora `a`.
        assert!(bpatt(&t.vault(), a).exists(), "generazione {generazione}");
        assert_eq!(ogni_copia_trova_i_suoi_allegati(&t, &t.vault()), 4);
        modifica_e_salva(&mut v);
    }
    // Generazione 6: bak3 è la 3, che non cita più `a`.
    assert_eq!(v.generation_for_tests(), 6);
    assert!(!bpatt(&t.vault(), a).exists());
    assert!(bpatt(&t.vault(), b).exists());
    assert!(v.tombstones_for_tests().is_empty());
    assert_eq!(ogni_copia_trova_i_suoi_allegati(&t, &t.vault()), 4);
    assert_eq!(v.orphan_count().unwrap(), 0);
    modifica_e_salva(&mut v);
    v.lock();
    let v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    assert!(v.tombstones_for_tests().is_empty());
}

#[test]
fn orfani_conservati_e_tmp_eliminati() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    aggiungi(&mut v, dati(10, 0));
    // Interruzione tra la scrittura dell'allegato e il salvataggio di `vault`.
    let orfano = crypto::random_array::<16>().unwrap();
    let chiave = crypto::random_key().unwrap();
    attachments::write(&t.vault(), &v.vault_id_for_tests(), &orfano, &chiave, b"x").unwrap();
    // Interruzione durante la scrittura di un allegato.
    let tmp = t
        .vault()
        .join("allegati")
        .join(format!("{}.tmp", "ab".repeat(16)));
    fs::write(&tmp, b"scrittura interrotta").unwrap();
    assert_eq!(v.orphan_count().unwrap(), 1);
    // Cinque salvataggi veri (ognuno cambia i record): nessuno tocca l'orfano.
    let generazione = v.generation_for_tests();
    for _ in 0..5 {
        modifica_e_salva(&mut v);
        assert!(attachments::path_of(&t.vault(), &orfano).exists());
    }
    assert_eq!(v.generation_for_tests(), generazione + 5);
    v.lock();

    let v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    assert!(!tmp.exists());
    assert!(attachments::path_of(&t.vault(), &orfano).exists());
    assert_eq!(v.orphan_count().unwrap(), 1);
}

#[test]
fn change_password_non_tocca_i_file_degli_allegati() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    let id = aggiungi(&mut v, dati(4000, 3));
    let prima = fs::read(bpatt(&t.vault(), id)).unwrap();
    assert_eq!(
        v.change_password(&pw(PASSWORD), &pw("nuova"), PARAMS),
        Ok(SaveOutcome::Saved)
    );
    assert_eq!(fs::read(bpatt(&t.vault(), id)).unwrap(), prima);
    v.lock();
    let v = unlock(&t.vault(), &pw("nuova")).unwrap();
    assert_eq!(v.read_attachment(id).unwrap().expose(), &dati(4000, 3)[..]);
}

#[test]
fn data_di_modifica_costante() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    let id = aggiungi(&mut v, dati(10, 0));
    let modificato = fs::metadata(bpatt(&t.vault(), id))
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(modificato, attachments::constant_file_time());
}

#[cfg(unix)]
#[test]
fn permessi_privati_degli_allegati() {
    use std::os::unix::fs::PermissionsExt;
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    let id = aggiungi(&mut v, dati(10, 0));
    let mode = fs::metadata(bpatt(&t.vault(), id))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn add_attachment_salva_anche_i_record_in_sospeso() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    v.set_records(SecretBytes::new(b"polizza casa: vedi allegato".to_vec()));
    aggiungi(&mut v, dati(10, 0));
    v.lock();
    let v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    assert_eq!(records_of(&v), b"polizza casa: vedi allegato");
    assert_eq!(v.attachments().len(), 1);
}

#[test]
fn add_attachment_con_modifica_esterna_non_scrive_nulla() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    modifica_e_salva(&mut v);
    write(&t.vault(), &fs::read(t.vault().join(BACKUPS[0])).unwrap());
    assert_eq!(
        v.add_attachment(SecretBytes::new(dati(10, 0))).err(),
        Some(VaultError::ModifiedOnDisk)
    );
    assert_eq!(file_in_allegati(&t.vault()), 0);
    assert!(v.attachments().is_empty());
}

fn blocca_la_scrittura_di_vault(dir: &Path) {
    fs::create_dir(dir.join(TMP_FILE)).unwrap();
    fs::write(dir.join(TMP_FILE).join("x"), b"x").unwrap();
}

#[test]
fn add_attachment_con_salvataggio_fallito_toglie_il_file() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    blocca_la_scrittura_di_vault(&t.vault());
    assert!(matches!(
        v.add_attachment(SecretBytes::new(dati(10, 0))),
        Err(VaultError::Io(_))
    ));
    assert_eq!(file_in_allegati(&t.vault()), 0);
    assert!(v.attachments().is_empty());
    v.lock();
    assert!(
        unlock(&t.vault(), &pw(PASSWORD))
            .unwrap()
            .attachments()
            .is_empty()
    );
}

#[test]
fn remove_attachment_con_salvataggio_fallito_non_cambia_nulla() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    let id = aggiungi(&mut v, dati(10, 4));
    blocca_la_scrittura_di_vault(&t.vault());
    assert!(matches!(v.remove_attachment(id), Err(VaultError::Io(_))));
    assert_eq!(v.attachments().len(), 1);
    assert!(v.tombstones_for_tests().is_empty());
    assert_eq!(v.read_attachment(id).unwrap().expose(), &dati(10, 4)[..]);
}

#[test]
fn allegati_in_una_cassaforte_copiata_senza_cartella_allegati() {
    let t = Tmp::new();
    vault_with(&t.vault(), b"dati");
    let copia = t.copy_as_vault("copiata.bpvault", &read(&t.vault()));
    let mut v = unlock(&copia, &pw(PASSWORD)).unwrap();
    assert_eq!(v.orphan_count().unwrap(), 0);
    let id = aggiungi(&mut v, dati(10, 5));
    assert_eq!(v.read_attachment(id).unwrap().expose(), &dati(10, 5)[..]);
}

const VETTORE_ALLEGATO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/v1-allegato");
const VETTORE_ALLEGATO_RECORD: &[u8] = b"Blind Protection: vettore v1 con un allegato";
const VETTORE_ALLEGATO_DATI: &[u8] = b"%PDF-1.7 finto: condizioni di polizza, vettore di prova v1";

/// Rigenera il vettore con allegato (stesse avvertenze di `genera_vettore_di_prova`):
/// `cargo test -p bp-core -- --ignored genera_vettore_con_allegato`
#[test]
#[ignore = "rigenera il vettore di prova con allegato"]
fn genera_vettore_con_allegato() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(VETTORE_PASSWORD));
    v.set_records(SecretBytes::new(VETTORE_ALLEGATO_RECORD.to_vec()));
    let id = aggiungi(&mut v, VETTORE_ALLEGATO_DATI.to_vec());
    v.lock();
    let dest = Path::new(VETTORE_ALLEGATO);
    let _ = fs::remove_dir_all(dest);
    fs::create_dir_all(dest.join("allegati")).unwrap();
    fs::write(dest.join(VAULT_FILE), read(&t.vault())).unwrap();
    let nome = bpatt(&t.vault(), id);
    fs::copy(&nome, dest.join("allegati").join(nome.file_name().unwrap())).unwrap();
}

#[test]
fn vettore_di_prova_v1_con_allegato() {
    let t = Tmp::new();
    let dir = t.root.join("vettore-allegato.bpvault");
    copia_cartella(Path::new(VETTORE_ALLEGATO), &dir);
    let v = unlock(&dir, &pw(VETTORE_PASSWORD)).unwrap();
    assert_eq!(records_of(&v), VETTORE_ALLEGATO_RECORD);
    let elenco = v.attachments();
    assert_eq!(elenco.len(), 1);
    assert_eq!(elenco[0].size, VETTORE_ALLEGATO_DATI.len() as u64);
    assert_eq!(
        v.read_attachment(elenco[0].id).unwrap().expose(),
        VETTORE_ALLEGATO_DATI
    );
    assert_eq!(v.orphan_count().unwrap(), 0);
}

// ================================================ esiti dei salvataggi (errori simulati)

use crate::faults::{Fault, SimulatedCrash, fail_always, inject_crash, inject_faults};
use crate::storage::BACKUP_TMP;

const PRIMA_DEL_RENAME: [Fault; 4] = [
    Fault::TmpWrite,
    Fault::BackupCopy,
    Fault::DirSyncBeforeRename,
    Fault::RenameFails,
];
const DOPO_IL_RENAME: [Fault; 5] = [
    Fault::RenameFailsAfterMove,
    Fault::RotateBak3,
    Fault::RotateBak2,
    Fault::RotateBak1,
    Fault::DirSyncAfterRename,
];

/// `vault` e le tre copie, nell'ordine; `None` se il file non c'è.
fn istantanea(dir: &Path) -> [Option<Vec<u8>>; 4] {
    [VAULT_FILE, BACKUPS[0], BACKUPS[1], BACKUPS[2]].map(|n| fs::read(dir.join(n)).ok())
}

/// Cassaforte aperta con 4 salvataggi: `vault` e tre copie tutte diverse.
fn con_tre_copie(dir: &Path) -> UnlockedVault {
    let mut v = nuova(dir, &pw(PASSWORD));
    for i in 0..4 {
        v.set_records(SecretBytes::new(format!("versione {i}").into_bytes()));
        assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    }
    let s = istantanea(dir);
    assert!(s.iter().all(Option::is_some));
    v
}

fn nessun_temporaneo(dir: &Path) {
    assert!(!dir.join(TMP_FILE).exists());
    assert!(!dir.join(BACKUP_TMP).exists());
}

#[test]
fn errore_prima_del_rename_non_cambia_ne_vault_ne_copie() {
    for guasto in PRIMA_DEL_RENAME {
        let t = Tmp::new();
        let mut v = con_tre_copie(&t.vault());
        let prima = istantanea(&t.vault());
        let generazione = v.generation_for_tests();

        inject_faults(&[guasto]);
        v.set_records(SecretBytes::new(b"nuova".to_vec()));
        assert!(matches!(v.save(), Err(VaultError::Io(_))), "{guasto:?}");
        assert_eq!(istantanea(&t.vault()), prima, "{guasto:?}: file cambiati");
        assert_eq!(v.generation_for_tests(), generazione);

        // Il salvataggio successivo riesce e ruota le copie come se nulla fosse successo.
        assert_eq!(v.save(), Ok(SaveOutcome::Saved), "{guasto:?}");
        let dopo = istantanea(&t.vault());
        assert_eq!(dopo[1], prima[0], "{guasto:?}: bak1");
        assert_eq!(dopo[2], prima[1], "{guasto:?}: bak2");
        assert_eq!(dopo[3], prima[2], "{guasto:?}: bak3");
        nessun_temporaneo(&t.vault());
        v.lock();
        let v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
        assert_eq!(records_of(&v), b"nuova");
    }
}

#[test]
fn errore_dopo_il_rename_salvato_ma_non_sincronizzato() {
    for guasto in DOPO_IL_RENAME {
        let t = Tmp::new();
        let mut v = con_tre_copie(&t.vault());
        let prima = istantanea(&t.vault());
        let generazione = v.generation_for_tests();

        inject_faults(&[guasto]);
        v.set_records(SecretBytes::new(b"nuova".to_vec()));
        assert_eq!(v.save(), Ok(SaveOutcome::SavedNotSynced), "{guasto:?}");
        assert_eq!(v.generation_for_tests(), generazione + 1);
        let nuova = read(&t.vault());
        assert_ne!(Some(&nuova), prima[0].as_ref(), "{guasto:?}");
        // Nessuna delle versioni che devono restare è andata persa: al più è ancora
        // in `vault.bak1.tmp`, in attesa di entrare nelle copie.
        let presenti: Vec<Vec<u8>> = [BACKUPS[0], BACKUPS[1], BACKUPS[2], BACKUP_TMP]
            .iter()
            .filter_map(|n| fs::read(t.vault().join(n)).ok())
            .collect();
        for versione in prima[..3].iter().flatten() {
            assert!(presenti.contains(versione), "{guasto:?}: copia persa");
        }

        // Chiusura e riapertura (come dopo un crash): il salvataggio successivo
        // completa la rotazione e le copie tornano in ordine.
        v.lock();
        let mut v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
        assert_eq!(records_of(&v), b"nuova");
        v.set_records(SecretBytes::new(b"ancora".to_vec()));
        assert_eq!(v.save(), Ok(SaveOutcome::Saved), "{guasto:?}");
        let dopo = istantanea(&t.vault());
        assert_eq!(dopo[1].as_ref(), Some(&nuova), "{guasto:?}: bak1");
        assert_eq!(dopo[2], prima[0], "{guasto:?}: bak2");
        assert_eq!(dopo[3], prima[1], "{guasto:?}: bak3");
        nessun_temporaneo(&t.vault());
    }
}

#[test]
fn change_password_riuscito_anche_con_errore_dopo_il_rename() {
    for guasto in DOPO_IL_RENAME {
        let t = Tmp::new();
        let mut v = con_tre_copie(&t.vault());
        inject_faults(&[guasto]);
        assert_eq!(
            v.change_password(&pw(PASSWORD), &pw("nuova"), PARAMS),
            Ok(SaveOutcome::SavedNotSynced),
            "{guasto:?}"
        );
        v.lock();
        assert_eq!(
            unlock(&t.vault(), &pw(PASSWORD)).err(),
            Some(VaultError::WrongPasswordOrTampered)
        );
        let v = unlock(&t.vault(), &pw("nuova")).unwrap();
        assert_eq!(records_of(&v), b"versione 3");
    }
    for guasto in PRIMA_DEL_RENAME {
        let t = Tmp::new();
        let mut v = con_tre_copie(&t.vault());
        let dek = v.dek_for_tests();
        inject_faults(&[guasto]);
        assert!(matches!(
            v.change_password(&pw(PASSWORD), &pw("nuova"), PARAMS),
            Err(VaultError::Io(_))
        ));
        assert_eq!(v.dek_for_tests(), dek);
        // Il salvataggio successivo scrive davvero, con la vecchia chiave dati.
        modifica_e_salva(&mut v);
        let attesi = records_of(&v);
        v.lock();
        let v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
        assert_eq!(v.dek_for_tests(), dek, "{guasto:?}");
        assert_eq!(records_of(&v), attesi);
    }
}

#[test]
fn allegati_con_errori_prima_e_dopo_il_rename() {
    for guasto in PRIMA_DEL_RENAME {
        let t = Tmp::new();
        let mut v = con_tre_copie(&t.vault());
        let id = aggiungi(&mut v, dati(10, 1));
        inject_faults(&[guasto]);
        assert!(v.add_attachment(SecretBytes::new(dati(10, 2))).is_err());
        assert_eq!(
            file_in_allegati(&t.vault()),
            1,
            "{guasto:?}: file non tolto"
        );
        inject_faults(&[guasto]);
        assert!(v.remove_attachment(id).is_err());
        assert_eq!(v.attachments().len(), 1);
        assert!(v.tombstones_for_tests().is_empty());
    }
    for guasto in DOPO_IL_RENAME {
        let t = Tmp::new();
        let mut v = con_tre_copie(&t.vault());
        inject_faults(&[guasto]);
        let (id, esito) = v.add_attachment(SecretBytes::new(dati(10, 3))).unwrap();
        assert_eq!(esito, SaveOutcome::SavedNotSynced, "{guasto:?}");
        assert_eq!(v.read_attachment(id).unwrap().expose(), &dati(10, 3)[..]);
        // Un salvataggio con modifiche chiude la rotazione rimasta a metà: altrimenti il
        // guasto successivo scatterebbe lì, prima del `rename`. (Un `save` a vuoto non
        // ruota: ritenta solo l'`fsync`.)
        modifica_e_salva(&mut v);
        inject_faults(&[guasto]);
        assert_eq!(v.remove_attachment(id), Ok(SaveOutcome::SavedNotSynced));
        assert_eq!(v.tombstones_for_tests().len(), 1);
        v.lock();
        let v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
        assert!(v.attachments().is_empty());
        assert_eq!(v.tombstones_for_tests().len(), 1);
        assert!(bpatt(&t.vault(), id).exists());
    }
}

#[test]
fn esito_sconosciuto_chiede_di_riaprire_e_non_cancella_nulla() {
    // Il `rename` è avvenuto ma ha dato errore, e il file non si rilegge.
    let t = Tmp::new();
    let mut v = con_tre_copie(&t.vault());
    inject_faults(&[Fault::RenameFailsAfterMove, Fault::ReadBack]);
    assert_eq!(
        v.add_attachment(SecretBytes::new(dati(10, 4))).err(),
        Some(VaultError::ReopenRequired)
    );
    assert_eq!(
        file_in_allegati(&t.vault()),
        1,
        "il file dell'allegato è stato tolto"
    );
    assert_eq!(v.save().err(), Some(VaultError::ReopenRequired));
    // Per la memoria il `.bpatt` appena scritto è orfano, ma il `vault` su disco lo cita:
    // niente numero, che un futuro "elimina orfani" userebbe (revisione 2, N6).
    assert_eq!(v.orphan_count(), Err(VaultError::ReopenRequired));
    assert_eq!(
        v.change_password(&pw(PASSWORD), &pw("nuova"), PARAMS).err(),
        Some(VaultError::ReopenRequired)
    );
    assert_eq!(
        v.add_attachment(SecretBytes::new(dati(1, 0))).err(),
        Some(VaultError::ReopenRequired)
    );
    v.lock();
    let v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    assert_eq!(v.orphan_count(), Ok(0));
    let elenco = v.attachments();
    assert_eq!(elenco.len(), 1);
    assert_eq!(
        v.read_attachment(elenco[0].id).unwrap().expose(),
        &dati(10, 4)[..]
    );
    drop(v);

    // Il `rename` non è avvenuto e il file non si rilegge: l'allegato resta come orfano.
    let t = Tmp::new();
    let mut v = con_tre_copie(&t.vault());
    inject_faults(&[Fault::RenameFails, Fault::ReadBack]);
    assert_eq!(
        v.add_attachment(SecretBytes::new(dati(10, 5))).err(),
        Some(VaultError::ReopenRequired)
    );
    v.lock();
    let v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    assert!(v.attachments().is_empty());
    assert_eq!(v.orphan_count().unwrap(), 1);

    // Con `change_password` non si può sapere quale password vale: l'errore lo dice.
    let messaggio = VaultError::ReopenRequired.to_string();
    assert!(messaggio.contains("riapri") && messaggio.contains("password"));
}

/// Generatore pseudocasuale deterministico, solo per scegliere operazioni e guasti.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

#[test]
fn nessuna_copia_perde_i_suoi_allegati_anche_con_errori_a_ogni_passo() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    let mut caso = Lcg(0x05EE_DB1D);
    let guasti: Vec<Vec<Fault>> = PRIMA_DEL_RENAME
        .iter()
        .chain(DOPO_IL_RENAME.iter())
        .map(|f| vec![*f])
        .chain([
            vec![Fault::RenameFailsAfterMove, Fault::ReadBack],
            vec![Fault::RenameFails, Fault::ReadBack],
            vec![Fault::RotateBak2, Fault::DirSyncAfterRename],
        ])
        .collect();
    let mut esiti = [0usize; 4]; // riuscito, non sincronizzato, errore, da riaprire
    let mut scritti = 0usize;
    for passo in 0..80u8 {
        if caso.next(2) == 0 {
            inject_faults(&guasti[caso.next(guasti.len() as u64) as usize]);
        }
        let esito = match caso.next(3) {
            0 => {
                let r = v
                    .add_attachment(SecretBytes::new(dati(50, passo)))
                    .map(|(_, e)| e);
                // Il file resta su disco se l'aggiunta è riuscita o se l'esito è sconosciuto.
                if matches!(r, Ok(_) | Err(VaultError::ReopenRequired)) {
                    scritti += 1;
                }
                r
            }
            1 if !v.attachments().is_empty() => {
                let elenco = v.attachments();
                let id = elenco[caso.next(elenco.len() as u64) as usize].id;
                v.remove_attachment(id)
            }
            _ => {
                v.set_records(SecretBytes::new(vec![passo; 20]));
                v.save()
            }
        };
        inject_faults(&[]);
        match esito {
            Ok(SaveOutcome::Saved) => esiti[0] += 1,
            Ok(SaveOutcome::SavedNotSynced) => esiti[1] += 1,
            Err(VaultError::ReopenRequired) => {
                esiti[3] += 1;
                v.lock();
                v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
            }
            Err(VaultError::Io(_)) => esiti[2] += 1,
            Err(e) => panic!("passo {passo}: errore inatteso {e:?}"),
        }
        let presenti = istantanea(&t.vault()).iter().flatten().count();
        assert_eq!(
            ogni_copia_trova_i_suoi_allegati(&t, &t.vault()),
            presenti,
            "passo {passo}"
        );
        for a in v.attachments() {
            assert!(v.read_attachment(a.id).is_ok(), "passo {passo}");
        }
    }
    // La sequenza deve aver toccato tutti i casi, altrimenti il test non prova nulla.
    assert!(esiti.iter().all(|n| *n > 0), "esiti: {esiti:?}");
    // Alcuni file di allegati rimossi sono stati davvero eliminati: la regola dei 3
    // salvataggi è stata messa alla prova, non solo rimandata.
    let su_disco = file_in_allegati(&t.vault());
    assert!(
        su_disco < scritti,
        "file su disco {su_disco}, scritti {scritti}"
    );
}

// ================================================================ robustezza

use crate::vault::AFTER_ATTACHMENT_WRITE;

#[test]
fn create_interrotto_non_lascia_nulla() {
    for guasto in [
        Fault::TmpWrite,
        Fault::DirSyncBeforeRename,
        Fault::ArgonMemory,
    ] {
        let t = Tmp::new();
        inject_faults(&[guasto]);
        let r = create(&t.vault(), &pw(PASSWORD), PARAMS);
        assert!(r.is_err(), "{guasto:?}");
        if guasto == Fault::ArgonMemory {
            assert_eq!(r.err(), Some(VaultError::OutOfMemory));
        }
        // Né la cassaforte né la cartella temporanea.
        assert_eq!(fs::read_dir(&t.root).unwrap().count(), 0, "{guasto:?}");
        // Un nuovo tentativo riesce.
        nuova(&t.vault(), &pw(PASSWORD)).lock();
        assert_eq!(fs::read_dir(&t.root).unwrap().count(), 1);
    }
}

#[test]
fn create_con_fsync_della_cartella_madre_fallito() {
    let t = Tmp::new();
    inject_faults(&[Fault::ParentDirSync]);
    let (v, esito) = create(&t.vault(), &pw(PASSWORD), PARAMS).unwrap();
    assert_eq!(esito, SaveOutcome::SavedNotSynced);
    v.lock();
    unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    assert_eq!(fs::read_dir(&t.root).unwrap().count(), 1);
}

#[test]
fn create_con_percorso_senza_nome() {
    assert_eq!(
        create(Path::new("/"), &pw(PASSWORD), PARAMS).err(),
        Some(VaultError::AlreadyExists)
    );
    assert_eq!(
        create(Path::new(""), &pw(PASSWORD), PARAMS).err(),
        Some(VaultError::Io(std::io::ErrorKind::InvalidInput))
    );
}

fn rimetti_la_copia(dir: &Path) {
    let bak = fs::read(dir.join(BACKUPS[0])).unwrap();
    fs::write(dir.join(VAULT_FILE), bak).unwrap();
}

#[test]
fn add_attachment_ricontrolla_il_disco_prima_di_salvare() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    modifica_e_salva(&mut v);
    // Un altro programma rimette la copia precedente mentre l'allegato si scrive.
    AFTER_ATTACHMENT_WRITE.with(|h| h.set(Some(rimetti_la_copia)));
    assert_eq!(
        v.add_attachment(SecretBytes::new(dati(1000, 7))).err(),
        Some(VaultError::ModifiedOnDisk)
    );
    assert_eq!(
        file_in_allegati(&t.vault()),
        0,
        "il file dell'allegato è rimasto"
    );
    assert!(v.attachments().is_empty());
    // Il file dell'altro programma non è stato sovrascritto.
    assert_eq!(
        read(&t.vault()),
        fs::read(t.vault().join(BACKUPS[0])).unwrap()
    );
}

#[test]
fn memoria_insufficiente_per_argon2() {
    let t = Tmp::new();
    vault_with(&t.vault(), b"dati");
    inject_faults(&[Fault::ArgonMemory]);
    assert_eq!(
        unlock(&t.vault(), &pw(PASSWORD)).err(),
        Some(VaultError::OutOfMemory)
    );
    let mut v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    let file = read(&t.vault());
    inject_faults(&[Fault::ArgonMemory]);
    assert_eq!(
        v.change_password(&pw(PASSWORD), &pw("nuova"), PARAMS).err(),
        Some(VaultError::OutOfMemory)
    );
    assert_eq!(read(&t.vault()), file);
    assert!(
        VaultError::OutOfMemory.to_string().contains("memoria"),
        "messaggio distinto da WeakParams"
    );
}

#[test]
fn m_cost_oltre_256_mib_rifiutato_senza_argon2() {
    let t = Tmp::new();
    vault_with(&t.vault(), b"dati");
    let originale = read(&t.vault());
    // m_cost dello slot password: offset 28 + 4.
    for (m, atteso) in [
        (262_145u32, Some(VaultError::InvalidHeader)),
        (1_048_576, Some(VaultError::InvalidHeader)),
    ] {
        let mut b = originale.clone();
        b[32..36].copy_from_slice(&m.to_le_bytes());
        write(&t.vault(), &b);
        let inizio = Instant::now();
        assert_eq!(unlock(&t.vault(), &pw(PASSWORD)).err(), atteso, "m = {m}");
        assert!(inizio.elapsed() < Duration::from_millis(500));
    }
    let deboli = KdfParams {
        m_cost_kib: 262_145,
        ..PARAMS
    };
    assert_eq!(
        create(&t.root.join("altra"), &pw(PASSWORD), deboli).err(),
        Some(VaultError::WeakParams)
    );
}

#[test]
fn save_senza_modifiche_non_scrive_e_non_ruota_le_copie() {
    let t = Tmp::new();
    let mut v = con_tre_copie(&t.vault());
    let prima = istantanea(&t.vault());
    let generazione = v.generation_for_tests();
    for _ in 0..5 {
        assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    }
    assert_eq!(istantanea(&t.vault()), prima);
    assert_eq!(v.generation_for_tests(), generazione);
    // Una modifica, anche uguale al contenuto attuale, si salva.
    v.set_records(SecretBytes::new(b"versione 3".to_vec()));
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    assert_eq!(v.generation_for_tests(), generazione + 1);
    // Dopo un'apertura, nessuna modifica.
    v.lock();
    let mut v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    let prima = istantanea(&t.vault());
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    assert_eq!(istantanea(&t.vault()), prima);
}

#[test]
fn dopo_un_salvataggio_non_confermato_save_ritenta_solo_l_fsync() {
    let t = Tmp::new();
    let mut v = con_tre_copie(&t.vault());
    inject_faults(&[Fault::DirSyncAfterRename]);
    v.set_records(SecretBytes::new(b"nuova".to_vec()));
    assert_eq!(v.save(), Ok(SaveOutcome::SavedNotSynced));
    let generazione = v.generation_for_tests();
    let prima = istantanea(&t.vault());
    // Nessuna modifica nuova: il `rename` era riuscito, quindi non si riscrive né si
    // ruota; si ritenta l'`fsync` della cartella, che ora riesce.
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    assert_eq!(v.generation_for_tests(), generazione);
    assert_eq!(istantanea(&t.vault()), prima);
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    assert_eq!(istantanea(&t.vault()), prima);
    v.lock();
    assert_eq!(
        records_of(&unlock(&t.vault(), &pw(PASSWORD)).unwrap()),
        b"nuova"
    );
}

// Le FIFO si provano in tests/file_speciali.rs, un binario separato: crearle richiede di
// lanciare `mkfifo`, e un processo figlio eredita per un istante i descrittori aperti,
// compreso il `.lock` bloccato di un altro test che gira in parallelo (falso `AlreadyOpen`).

#[cfg(unix)]
#[test]
fn vault_e_lock_devono_essere_file_regolari() {
    use std::os::unix::fs::symlink;
    let t = Tmp::new();
    vault_with(&t.vault(), b"dati");
    let vault = t.vault().join(VAULT_FILE);
    let altrove = t.root.join("vault-altrove");
    fs::rename(&vault, &altrove).unwrap();

    // Collegamento simbolico a un `vault` valido: rifiutato, non seguito.
    symlink(&altrove, &vault).unwrap();
    assert_eq!(
        unlock(&t.vault(), &pw(PASSWORD)).err(),
        Some(VaultError::NotAVault)
    );
    fs::remove_file(&vault).unwrap();
    // Cartella.
    fs::create_dir(&vault).unwrap();
    assert_eq!(
        unlock(&t.vault(), &pw(PASSWORD)).err(),
        Some(VaultError::NotAVault)
    );
    fs::remove_dir(&vault).unwrap();
    fs::rename(&altrove, &vault).unwrap();

    let lock = t.vault().join(".lock");
    let _ = fs::remove_file(&lock);
    symlink(t.root.join("lock-altrove"), &lock).unwrap();
    assert_eq!(
        unlock(&t.vault(), &pw(PASSWORD)).err(),
        Some(VaultError::NotAVault)
    );
    assert!(
        !t.root.join("lock-altrove").exists(),
        "il collegamento è stato seguito"
    );
    fs::remove_file(&lock).unwrap();
    fs::create_dir(&lock).unwrap();
    assert_eq!(
        unlock(&t.vault(), &pw(PASSWORD)).err(),
        Some(VaultError::NotAVault)
    );
    fs::remove_dir(&lock).unwrap();
    unlock(&t.vault(), &pw(PASSWORD)).unwrap();
}

#[cfg(unix)]
#[test]
fn allegati_devono_essere_file_regolari_in_una_cartella_vera() {
    use std::os::unix::fs::symlink;
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    let id = aggiungi(&mut v, dati(100, 1));
    let path = bpatt(&t.vault(), id);
    let altrove = t.root.join("allegato-altrove");
    fs::rename(&path, &altrove).unwrap();

    symlink(&altrove, &path).unwrap();
    assert_eq!(
        v.read_attachment(id).err(),
        Some(VaultError::AttachmentCorrupted)
    );
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert_eq!(
        v.read_attachment(id).err(),
        Some(VaultError::AttachmentCorrupted)
    );
    fs::remove_dir(&path).unwrap();
    fs::rename(&altrove, &path).unwrap();
    assert_eq!(v.read_attachment(id).unwrap().expose(), &dati(100, 1)[..]);

    // `allegati/` sostituita da un collegamento a un'altra cartella.
    let cartella = t.vault().join("allegati");
    let copia = t.root.join("allegati-altrove");
    fs::rename(&cartella, &copia).unwrap();
    symlink(&copia, &cartella).unwrap();
    assert_eq!(v.orphan_count().err(), Some(VaultError::NotAVault));
    assert_eq!(v.read_attachment(id).err(), Some(VaultError::NotAVault));
    assert_eq!(
        v.add_attachment(SecretBytes::new(dati(10, 2))).err(),
        Some(VaultError::NotAVault)
    );
    assert_eq!(
        fs::read_dir(&copia).unwrap().count(),
        1,
        "scritto nella cartella collegata"
    );
}

#[test]
fn remove_attachment_con_modifica_esterna_non_cambia_nulla() {
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    let a = aggiungi(&mut v, dati(300, 1));
    modifica_e_salva(&mut v);
    // Un altro programma rimette la copia precedente.
    rimetti_la_copia(&t.vault());
    let prima = istantanea(&t.vault());
    assert_eq!(v.remove_attachment(a), Err(VaultError::ModifiedOnDisk));
    // Su disco non è cambiato nulla, nemmeno le copie; in memoria l'allegato c'è ancora.
    assert_eq!(istantanea(&t.vault()), prima);
    assert_eq!(v.attachments().len(), 1);
    assert!(v.tombstones_for_tests().is_empty());
    assert_eq!(v.read_attachment(a).unwrap().expose(), &dati(300, 1)[..]);
    assert!(bpatt(&t.vault(), a).exists());
}

// ================================================== revisione 2: salvataggi e creazione

/// Contenuti di `vault` e delle tre copie, che devono esserci tutti.
fn vault_e_tre_copie(dir: &Path) -> [Vec<u8>; 4] {
    istantanea(dir).map(|f| f.expect("manca vault o una copia"))
}

#[test]
fn fsync_della_cartella_sempre_fallito_non_riscrive_ne_ruota() {
    // E5 del verificatore: un file system su cui l'`fsync` delle cartelle dopo il `rename`
    // non riesce mai. Prima, ogni `save` a vuoto riscriveva e ruotava: dopo dieci, le tre
    // copie erano identiche e il file rimosso non veniva mai eliminato.
    let t = Tmp::new();
    let mut v = con_tre_copie(&t.vault());
    let a = aggiungi(&mut v, dati(200, 3));
    assert_eq!(v.remove_attachment(a), Ok(SaveOutcome::Saved));
    let rimosso_a = v.generation_for_tests();

    fail_always(&[Fault::DirSyncAfterRename]);
    for i in 0..3 {
        // Le modifiche si scrivono e ruotano le copie, ma non sono confermate.
        let g = v.generation_for_tests();
        v.set_records(SecretBytes::new(format!("non confermata {i}").into_bytes()));
        assert_eq!(v.save(), Ok(SaveOutcome::SavedNotSynced));
        assert_eq!(v.generation_for_tests(), g + 1);
    }
    assert!(v.generation_for_tests() >= rimosso_a + 3);
    // Mai eliminato senza conferma: le copie potrebbero non essere su disco.
    assert!(bpatt(&t.vault(), a).exists());

    let prima = vault_e_tre_copie(&t.vault());
    let generazione = v.generation_for_tests();
    for _ in 0..10 {
        assert_eq!(v.save(), Ok(SaveOutcome::SavedNotSynced));
    }
    // Nessuna scrittura e nessuna rotazione.
    assert_eq!(vault_e_tre_copie(&t.vault()), prima);
    assert_eq!(v.generation_for_tests(), generazione);
    assert!(bpatt(&t.vault(), a).exists());
    nessun_temporaneo(&t.vault());

    // L'`fsync` torna a funzionare: il `save` a vuoto conferma, sempre senza scrivere, e
    // solo ora il file rimosso si elimina.
    fail_always(&[]);
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    assert_eq!(vault_e_tre_copie(&t.vault()), prima);
    assert_eq!(v.generation_for_tests(), generazione);
    assert!(!bpatt(&t.vault(), a).exists());
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    assert_eq!(ogni_copia_trova_i_suoi_allegati(&t, &t.vault()), 4);
}

#[test]
fn salvataggio_non_confermato_e_modifica_esterna() {
    let t = Tmp::new();
    let mut v = con_tre_copie(&t.vault());
    inject_faults(&[Fault::DirSyncAfterRename]);
    v.set_records(SecretBytes::new(b"nuova".to_vec()));
    assert_eq!(v.save(), Ok(SaveOutcome::SavedNotSynced));
    // Prima di confermare (e quindi di eliminare file) si ricontrolla il disco.
    rimetti_la_copia(&t.vault());
    let prima = istantanea(&t.vault());
    assert_eq!(v.save(), Err(VaultError::ModifiedOnDisk));
    assert_eq!(istantanea(&t.vault()), prima);
}

#[test]
fn rotazione_a_meta_completata_solo_dal_salvataggio_con_modifiche() {
    let t = Tmp::new();
    let mut v = con_tre_copie(&t.vault());
    let prima = vault_e_tre_copie(&t.vault());
    inject_faults(&[Fault::RotateBak2]);
    v.set_records(SecretBytes::new(b"versione 4".to_vec()));
    assert_eq!(v.save(), Ok(SaveOutcome::SavedNotSynced));
    assert!(t.vault().join(BACKUP_TMP).exists());
    let a_meta = istantanea(&t.vault());
    let generazione = v.generation_for_tests();

    // Senza modifiche: nessuna rotazione, nemmeno per completare quella rimasta a metà.
    for _ in 0..3 {
        assert_eq!(v.save(), Ok(SaveOutcome::SavedNotSynced));
    }
    assert_eq!(istantanea(&t.vault()), a_meta);
    assert!(t.vault().join(BACKUP_TMP).exists());
    assert_eq!(v.generation_for_tests(), generazione);

    // La prima modifica completa la rotazione e poi salva: nessuna copia persa.
    v.set_records(SecretBytes::new(b"versione 5".to_vec()));
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    nessun_temporaneo(&t.vault());
    let dopo = istantanea(&t.vault()).map(Option::unwrap);
    assert_eq!(dopo[2], prima[0], "bak2 = versione 3");
    assert_eq!(dopo[3], prima[1], "bak3 = versione 2");
    assert_eq!(v.generation_for_tests(), generazione + 1);
}

#[test]
fn create_con_nomi_lunghi_e_percorsi_strani() {
    // E6 del verificatore: con `.<nome>.creazione-…` un nome oltre 227 byte superava il
    // massimo del file system (255 byte).
    let t = Tmp::new();
    for lunghezza in [228usize, 240, 255] {
        let dir = t.root.join("a".repeat(lunghezza));
        nuova(&dir, &pw(PASSWORD)).lock();
        unlock(&dir, &pw(PASSWORD)).unwrap();
    }
    // Barra finale: la cassaforte prende il nome senza barra.
    let mut con_barra = t.root.join("con-barra").into_os_string();
    con_barra.push("/");
    nuova(Path::new(&con_barra), &pw(PASSWORD)).lock();
    unlock(&t.root.join("con-barra"), &pw(PASSWORD)).unwrap();
    let elementi = fs::read_dir(&t.root).unwrap().count();

    // `nome/.` non è un nome valido per una cartella nuova: errore, e non resta nulla.
    assert!(create(&t.root.join("punto").join("."), &pw(PASSWORD), PARAMS).is_err());
    assert_eq!(fs::read_dir(&t.root).unwrap().count(), elementi);
    assert!(!t.root.join("punto").exists());
    // Nessuna cartella temporanea rimasta.
    let temporanee = fs::read_dir(&t.root)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".bpv-creazione-")
        })
        .count();
    assert_eq!(temporanee, 0);
}

/// Esegue `save` con un crash simulato: la cassaforte sparisce senza nessuna pulizia, come
/// se il processo fosse terminato in quel momento.
fn salva_con_crash(mut v: UnlockedVault, punto: Fault, scritti: u64) {
    inject_crash(punto, scritti);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _ = v.save();
    }));
    let payload = r.expect_err("il crash simulato non è avvenuto");
    assert!(payload.downcast_ref::<SimulatedCrash>().is_some());
}

/// 10a: scrittura parziale di `vault.tmp` (`TmpWrite`) o di `vault.bak1.tmp`
/// (`BackupCopy`) seguita da un crash, con `scritti` byte arrivati su disco.
fn crash_durante(punto: Fault, scritti: u64) {
    let t = Tmp::new();
    let mut v = con_tre_copie(&t.vault());
    let prima = vault_e_tre_copie(&t.vault());
    v.set_records(SecretBytes::new(b"mai salvata".to_vec()));
    salva_con_crash(v, punto, scritti);

    // `vault` e copie intatti; resta il file temporaneo troncato.
    assert_eq!(istantanea(&t.vault()).map(Option::unwrap), prima);
    let tmp = fs::read(t.vault().join(TMP_FILE)).unwrap();
    if punto == Fault::TmpWrite {
        assert_eq!(tmp.len() as u64, scritti);
        assert!(!t.vault().join(BACKUP_TMP).exists());
    } else {
        let copia = fs::read(t.vault().join(BACKUP_TMP)).unwrap();
        assert_eq!(copia.len() as u64, scritti);
        assert_eq!(&copia[..], &prima[0][..copia.len()]);
    }

    // Alla riapertura vale la versione di prima; il salvataggio successivo toglie i
    // temporanei e ruota le copie senza perderne nessuna.
    let mut v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    assert_eq!(records_of(&v), b"versione 3");
    v.set_records(SecretBytes::new(b"versione 4".to_vec()));
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    nessun_temporaneo(&t.vault());
    let dopo = istantanea(&t.vault()).map(Option::unwrap);
    assert_eq!(
        dopo[1..],
        prima[..3],
        "{punto:?}, {scritti} byte: copie perse"
    );
    v.lock();
    assert_eq!(
        records_of(&unlock(&t.vault(), &pw(PASSWORD)).unwrap()),
        b"versione 4"
    );
}

#[test]
fn crash_durante_la_scrittura_di_vault_tmp() {
    let n = HEADER_LEN as u64;
    for scritti in [0, 1, 300, n - 1, n, n + 1, n + 2000, 4 * 1024] {
        crash_durante(Fault::TmpWrite, scritti);
    }
}

#[test]
fn crash_durante_la_copia_in_bak1_tmp() {
    let n = HEADER_LEN as u64;
    for scritti in [0, 1, 300, n - 1, n, n + 1, n + 2000, 4 * 1024] {
        crash_durante(Fault::BackupCopy, scritti);
    }
}

// ======================================= revisione 2: FIFO e collegamenti nella finestra

/// Crea una FIFO senza lanciare `mkfifo`: nessun processo figlio, quindi nessun `.lock`
/// ereditato per un istante (il motivo per cui tests/file_speciali.rs è separato).
#[cfg(unix)]
#[allow(unsafe_code)]
fn crea_fifo(path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c` è una stringa C valida, viva per tutta la chiamata.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0, "mkfifo");
}

/// Sposta il file vero accanto (`<nome>.vero`) e mette una FIFO al suo posto.
#[cfg(unix)]
fn sostituisci_con_fifo(path: &Path) {
    fs::rename(path, path.with_extension("vero")).unwrap();
    crea_fifo(path);
}

/// Come sopra, ma con un collegamento simbolico al file vero.
#[cfg(unix)]
fn sostituisci_con_collegamento(path: &Path) {
    let vero = path.with_extension("vero");
    fs::rename(path, &vero).unwrap();
    std::os::unix::fs::symlink(&vero, path).unwrap();
}

/// Rimette il file vero al suo posto.
#[cfg(unix)]
fn ripristina(path: &Path) {
    fs::remove_file(path).unwrap();
    fs::rename(path.with_extension("vero"), path).unwrap();
}

/// Esegue `prova` in un altro thread con `hook` nella finestra tra il controllo e
/// l'apertura. Fallisce se l'apertura resta bloccata.
#[cfg(unix)]
fn senza_bloccarsi<T: Send + 'static>(
    hook: fn(&Path),
    prova: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        crate::faults::in_the_race_window(hook);
        let _ = tx.send(prova());
    });
    rx.recv_timeout(Duration::from_secs(10))
        .expect("apertura bloccata su una FIFO messa dopo il controllo")
}

#[cfg(unix)]
#[test]
fn file_sostituito_dopo_il_controllo_rifiutato_senza_bloccarsi() {
    // E7 del verificatore, in modo deterministico: la FIFO arriva esattamente tra
    // `symlink_metadata` e l'apertura. Prima di `O_NONBLOCK` l'apertura restava bloccata.
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    let id = aggiungi(&mut v, dati(100, 1));
    v.lock();
    let dir = t.vault();
    for hook in [
        sostituisci_con_fifo as fn(&Path),
        sostituisci_con_collegamento,
    ] {
        // `vault`, aperto in lettura. Senza `.lock`, che `unlock` crea senza controllo, la
        // prima apertura controllata è quella di `vault`.
        fs::remove_file(dir.join(".lock")).unwrap();
        let d = dir.clone();
        let r = senza_bloccarsi(hook, move || unlock(&d, &pw(PASSWORD)).err());
        assert_eq!(r, Some(VaultError::NotAVault));
        ripristina(&dir.join(VAULT_FILE));

        // `.lock`, aperto in scrittura: c'è già, quindi passa per il controllo.
        let d = dir.clone();
        let r = senza_bloccarsi(hook, move || unlock(&d, &pw(PASSWORD)).err());
        assert_eq!(r, Some(VaultError::NotAVault));
        ripristina(&dir.join(".lock"));

        // Un `.bpatt`. L'aggancio scatta alla prima apertura controllata dopo `unlock`.
        let v = unlock(&dir, &pw(PASSWORD)).unwrap();
        let r = senza_bloccarsi(hook, move || v.read_attachment(id).err());
        assert_eq!(r, Some(VaultError::AttachmentCorrupted));
        ripristina(&bpatt(&dir, id));
    }
    let v = unlock(&dir, &pw(PASSWORD)).unwrap();
    assert_eq!(v.read_attachment(id).unwrap().expose(), &dati(100, 1)[..]);
}

#[test]
fn orphan_count_non_conta_i_rimossi_in_attesa() {
    // §10 lo dichiara (revisione 2, N10): un allegato rimosso resta su disco finché una
    // copia lo cita, ma non è un orfano.
    let t = Tmp::new();
    let mut v = nuova(&t.vault(), &pw(PASSWORD));
    let a = aggiungi(&mut v, dati(50, 1));
    let b = aggiungi(&mut v, dati(50, 2));
    assert_eq!(v.remove_attachment(a), Ok(SaveOutcome::Saved));
    assert!(bpatt(&t.vault(), a).exists());
    assert_eq!(v.tombstones_for_tests().len(), 1);
    assert_eq!(v.orphan_count(), Ok(0));
    // Anche dopo una riapertura, quando i rimossi si leggono dal disco.
    v.lock();
    let mut v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    assert_eq!(v.orphan_count(), Ok(0));
    // Un orfano vero si conta, accanto al rimosso in attesa.
    let orfano = crypto::random_array::<16>().unwrap();
    let chiave = crypto::random_key().unwrap();
    attachments::write(&t.vault(), &v.vault_id_for_tests(), &orfano, &chiave, b"x").unwrap();
    assert_eq!(v.orphan_count(), Ok(1));
    // Quando il rimosso viene eliminato, l'orfano resta l'unico contato.
    for _ in 0..3 {
        modifica_e_salva(&mut v);
    }
    assert!(!bpatt(&t.vault(), a).exists());
    assert!(bpatt(&t.vault(), b).exists());
    assert_eq!(v.orphan_count(), Ok(1));
}
