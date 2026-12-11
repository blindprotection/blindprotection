//! Test della cassaforte attraverso l'API pubblica (design §10, regola 6).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::crypto;
use crate::format::{HEADER_LEN, SLOT_LEN, Slot};
use crate::storage::{BACKUPS, TMP_FILE, VAULT_FILE};
use crate::{KdfParams, Password, SecretBytes, UnlockedVault, VaultError, create, unlock};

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
    let mut v = create(dir, &pw(PASSWORD), PARAMS).unwrap();
    v.set_records(SecretBytes::new(records.to_vec()));
    v.save().unwrap();
    v.lock();
}

fn records_of(v: &UnlockedVault) -> Vec<u8> {
    v.records().expose().to_vec()
}

// ---------------------------------------------------------------- andata e ritorno

#[test]
fn crea_e_riapre_una_cassaforte_vuota() {
    let t = Tmp::new();
    create(&t.vault(), &pw(PASSWORD), PARAMS).unwrap().lock();
    let v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    assert!(v.records().expose().is_empty());
    assert_eq!(v.generation_for_tests(), 0);
    assert!(t.vault().join("allegati").is_dir());
}

#[test]
fn record_di_varie_dimensioni() {
    let t = Tmp::new();
    let mut v = create(&t.vault(), &pw(PASSWORD), PARAMS).unwrap();
    for size in [0usize, 1, 4096 - 34, 4096 - 33, 4096, 100_000] {
        let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        v.set_records(SecretBytes::new(data.clone()));
        v.save().unwrap();
        v.lock();
        v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
        assert_eq!(records_of(&v), data, "dimensione {size}");
    }
}

#[test]
fn il_padding_nasconde_la_dimensione_dei_record() {
    let t = Tmp::new();
    let mut v = create(&t.vault(), &pw(PASSWORD), PARAMS).unwrap();
    v.set_records(SecretBytes::new(vec![1]));
    v.save().unwrap();
    let piccolo = read(&t.vault()).len();
    v.set_records(SecretBytes::new(vec![1; 3000]));
    v.save().unwrap();
    let grande = read(&t.vault()).len();
    assert_eq!(piccolo, grande);
    assert_eq!(piccolo, HEADER_LEN + 4096 + 16);
}

#[test]
fn la_password_normalizzata_apre_la_stessa_cassaforte() {
    let t = Tmp::new();
    create(&t.vault(), &pw("caff\u{e8} amaro"), PARAMS)
        .unwrap()
        .lock();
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
        let r = unlock(&t.vault(), &pw(PASSWORD));
        assert!(r.is_err(), "lunghezza {len} accettata");
        if len < 8 {
            assert_eq!(r.err(), Some(VaultError::NotAVault));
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
        Some(VaultError::Corrupted)
    );
    b.extend_from_slice(&[0; 4095]);
    write(&t.vault(), &b);
    assert_eq!(
        unlock(&t.vault(), &pw(PASSWORD)).err(),
        Some(VaultError::Corrupted)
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
    let mut v = create(&t.vault(), &pw(PASSWORD), PARAMS).unwrap();
    v.set_records(SecretBytes::new(b"dati".to_vec()));
    let raw = slot_di_recupero_finto();
    v.header_for_tests().slots[1] = Slot::Recovery(Box::new(raw));
    v.save().unwrap();
    v.lock();

    // L'apertura e il salvataggio funzionano e lo slot resta identico byte per byte.
    let mut v = unlock(&t.vault(), &pw(PASSWORD)).unwrap();
    assert_eq!(records_of(&v), b"dati");
    v.save().unwrap();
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
    let mut v = create(&t.vault(), &pw(PASSWORD), PARAMS).unwrap();
    v.header_for_tests().slots[1] = Slot::Recovery(Box::new(slot_di_recupero_finto()));
    v.save().unwrap();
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
    let mut v = create(&t.vault(), &pw(PASSWORD), PARAMS).unwrap();
    v.set_records(SecretBytes::new(b"conto corrente".to_vec()));
    v.save().unwrap();
    let dek_prima = v.dek_for_tests();
    let file_prima = read(&t.vault());

    v.change_password(&pw(PASSWORD), &pw("nuova password"), PARAMS)
        .unwrap();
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
    let mut v = create(&t.vault(), &pw(PASSWORD), PARAMS).unwrap();
    let dek = v.dek_for_tests();
    let file = read(&t.vault());
    assert_eq!(
        v.change_password(&pw("sbagliata"), &pw("nuova"), PARAMS)
            .err(),
        Some(VaultError::WrongPasswordOrTampered)
    );
    assert_eq!(v.dek_for_tests(), dek);
    assert_eq!(read(&t.vault()), file);
    v.save().unwrap();
    v.lock();
    unlock(&t.vault(), &pw(PASSWORD)).unwrap();
}

#[test]
fn change_password_con_parametri_deboli() {
    let t = Tmp::new();
    let mut v = create(&t.vault(), &pw(PASSWORD), PARAMS).unwrap();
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
    let mut v = create(&t.vault(), &pw(PASSWORD), PARAMS).unwrap();
    let mut visti = vec![content_nonce(&read(&t.vault()))];
    for atteso in 1..=5u64 {
        v.save().unwrap();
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
    let mut v = create(&t.vault(), &pw(PASSWORD), PARAMS).unwrap();
    for i in 1..=4u8 {
        v.set_records(SecretBytes::new(vec![b'0' + i]));
        v.save().unwrap();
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
    v.save().unwrap();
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
    let v = create(&t.vault(), &pw(PASSWORD), PARAMS).unwrap();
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
    v.save().unwrap();
    // Un altro programma rimette al suo posto una versione precedente.
    let bak = fs::read(t.vault().join(BACKUPS[0])).unwrap();
    write(&t.vault(), &bak);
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
    let mut v = create(&t.vault(), &pw(VETTORE_PASSWORD), PARAMS).unwrap();
    v.set_records(SecretBytes::new(VETTORE_RECORD.to_vec()));
    v.save().unwrap();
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
