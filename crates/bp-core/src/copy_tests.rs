//! Test della copia di sicurezza, `UnlockedVault::save_copy` (design della beta, §4.3 e §4.9;
//! regola 6). È un modulo dentro `tests.rs`, di cui usa gli aiuti.

use std::io::ErrorKind;

use super::*;
use crate::CopyReport;

/// Copia confermata, con i permessi applicati: su un disco normale, e sempre su Windows.
const RIUSCITA: CopyReport = CopyReport {
    outcome: SaveOutcome::Saved,
    permissions_applied: true,
};

fn destinazione(t: &Tmp) -> PathBuf {
    t.root.join("copia.bpvault")
}

/// I nomi in una cartella, in ordine.
fn nomi(dir: &Path) -> Vec<String> {
    let mut nomi: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    nomi.sort();
    nomi
}

/// Le cartelle temporanee delle copie rimaste in `root`.
fn cartelle_temporanee(root: &Path) -> usize {
    nomi(root)
        .iter()
        .filter(|n| n.starts_with(".bpv-copia-"))
        .count()
}

/// Dopo un errore: al posto della copia non c'è nulla, e non resta la cartella temporanea.
fn nulla_rimasto(t: &Tmp, dest: &Path) {
    assert!(fs::symlink_metadata(dest).is_err(), "{dest:?} esiste");
    assert_eq!(
        cartelle_temporanee(&t.root),
        0,
        "cartella temporanea rimasta"
    );
}

/// Il nome del file di un allegato.
fn nome_di(dir: &Path, id: AttachmentId) -> String {
    bpatt(dir, id)
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned()
}

/// Un collegamento simbolico `link` verso `a`. Su Windows creare collegamenti richiede
/// permessi speciali: `false`, e il caso si salta.
#[cfg(unix)]
fn collegamento(a: &Path, link: &Path) -> bool {
    std::os::unix::fs::symlink(a, link).unwrap();
    true
}

#[cfg(not(unix))]
fn collegamento(_: &Path, _: &Path) -> bool {
    false
}

/// Cassaforte aperta con record, tre versioni precedenti, due allegati, un allegato rimosso
/// in attesa di eliminazione e un orfano. Restituisce anche gli allegati dell'indice, con i
/// loro dati.
fn completa(dir: &Path) -> (UnlockedVault, Vec<(AttachmentId, Vec<u8>)>) {
    let mut v = con_tre_copie(dir);
    let a = aggiungi(&mut v, dati(5000, 1));
    let b = aggiungi(&mut v, dati(10, 2));
    let rimosso = aggiungi(&mut v, dati(20, 3));
    assert_eq!(v.remove_attachment(rimosso), Ok(SaveOutcome::Saved));
    assert!(bpatt(dir, rimosso).exists());
    let orfano = crypto::random_array::<16>().unwrap();
    let chiave = crypto::random_key().unwrap();
    attachments::write(dir, &v.vault_id(), &orfano, &chiave, b"orfano").unwrap();
    assert_eq!(v.orphan_count(), Ok(1));
    v.set_records(SecretBytes::new(b"record della copia".to_vec()));
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    (v, vec![(a, dati(5000, 1)), (b, dati(10, 2))])
}

#[test]
fn la_copia_si_apre_con_la_stessa_password_e_ha_solo_la_versione_attuale() {
    let t = Tmp::new();
    let (mut v, allegati) = completa(&t.vault());
    let prima = istantanea(&t.vault());
    let generazione = v.generation();
    let dest = destinazione(&t);
    assert_eq!(v.save_copy(&dest), Ok(RIUSCITA));
    assert_eq!(cartelle_temporanee(&t.root), 0);

    // La cassaforte aperta non cambia: niente salvataggio, rotazione o generazione nuova.
    assert_eq!(istantanea(&t.vault()), prima);
    assert_eq!(v.generation(), generazione);

    // Nella copia solo `vault` e gli allegati dell'indice: niente versioni precedenti,
    // `.lock`, allegato rimosso o orfano. Ogni file è uguale all'originale.
    assert_eq!(nomi(&dest), ["allegati", "vault"]);
    let mut attesi: Vec<String> = allegati.iter().map(|(id, _)| nome_di(&dest, *id)).collect();
    attesi.sort();
    assert_eq!(nomi(&dest.join("allegati")), attesi);
    assert_eq!(read(&dest), read(&t.vault()));
    for (id, _) in &allegati {
        assert_eq!(
            fs::read(bpatt(&dest, *id)).unwrap(),
            fs::read(bpatt(&t.vault(), *id)).unwrap()
        );
    }

    // Si apre con la stessa password: stessi record, allegati, identificativo e generazione.
    let copia = unlock(&dest, &pw(PASSWORD)).unwrap();
    assert_eq!(records_of(&copia), b"record della copia");
    assert_eq!(copia.generation(), generazione);
    assert_eq!(copia.vault_id(), v.vault_id());
    assert_eq!(copia.attachments(), v.attachments());
    for (id, data) in &allegati {
        assert_eq!(copia.read_attachment(*id).unwrap().expose(), &data[..]);
    }
    assert_eq!(copia.orphan_count(), Ok(0));
    drop(copia);
    assert_eq!(
        unlock(&dest, &pw("un'altra password")).err(),
        Some(VaultError::WrongPasswordOrTampered)
    );

    // Dopo la copia la cassaforte aperta salva e ruota le versioni precedenti come prima.
    modifica_e_salva(&mut v);
    assert_eq!(istantanea(&t.vault())[1..], prima[..3]);
}

#[cfg(unix)]
#[test]
fn permessi_privati_e_date_costanti_nella_copia() {
    use std::os::unix::fs::PermissionsExt;
    let t = Tmp::new();
    let (mut v, allegati) = completa(&t.vault());
    let dest = destinazione(&t);
    assert_eq!(v.save_copy(&dest), Ok(RIUSCITA));
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dest), 0o700);
    assert_eq!(mode(&dest.join("allegati")), 0o700);
    assert_eq!(mode(&dest.join(VAULT_FILE)), 0o600);
    for (id, _) in &allegati {
        let file = bpatt(&dest, *id);
        assert_eq!(mode(&file), 0o600);
        assert_eq!(
            fs::metadata(&file).unwrap().modified().unwrap(),
            attachments::constant_file_time()
        );
    }
}

#[cfg(unix)]
#[test]
fn permissions_applied_rilegge_i_permessi_della_cassaforte() {
    use std::os::unix::fs::PermissionsExt;
    let t = Tmp::new();
    let v = nuova(&t.vault(), &pw(PASSWORD));
    assert!(v.permissions_applied());
    // Come su exFAT e FAT32, dove ogni file risulta `rwx------` (§4.9).
    let file = t.vault().join(VAULT_FILE);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!v.permissions_applied());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(v.permissions_applied());
    fs::set_permissions(t.vault(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!v.permissions_applied());
    fs::set_permissions(t.vault(), fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn una_destinazione_che_esiste_non_si_sovrascrive_mai() {
    let t = Tmp::new();
    let (mut v, _) = completa(&t.vault());
    let file = t.root.join("file.bpvault");
    fs::write(&file, b"altro").unwrap();
    let piena = t.root.join("piena.bpvault");
    fs::create_dir(&piena).unwrap();
    fs::write(piena.join("x"), b"x").unwrap();
    let vuota = t.root.join("vuota.bpvault");
    fs::create_dir(&vuota).unwrap();
    let mut casi = vec![file.clone(), piena.clone(), vuota.clone()];
    // Un collegamento che punta a qualcosa che non c'è: nemmeno lì si crea nulla.
    let link = t.root.join("collegamento.bpvault");
    if collegamento(&t.root.join("non esiste"), &link) {
        casi.push(link);
    }
    for dest in &casi {
        assert_eq!(
            v.save_copy(dest),
            Err(VaultError::AlreadyExists),
            "{dest:?}"
        );
    }
    assert_eq!(fs::read(&file).unwrap(), b"altro");
    assert_eq!(nomi(&piena), ["x"]);
    assert!(nomi(&vuota).is_empty());
    assert!(!t.root.join("non esiste").exists());
    assert_eq!(cartelle_temporanee(&t.root), 0);

    // La cartella che dovrebbe contenerla non esiste.
    let manca = t.root.join("manca").join("copia.bpvault");
    assert_eq!(
        v.save_copy(&manca),
        Err(VaultError::Io(ErrorKind::NotFound))
    );
    assert!(!t.root.join("manca").exists());

    assert_eq!(v.save_copy(&destinazione(&t)), Ok(RIUSCITA));
}

#[test]
fn la_copia_non_va_dentro_la_cassaforte() {
    let t = Tmp::new();
    let (mut v, _) = completa(&t.vault());
    let dir = t.vault();
    let prima = (nomi(&dir), nomi(&dir.join("allegati")));
    let mut casi = vec![
        dir.join("copia.bpvault"),
        dir.join("allegati").join("copia.bpvault"),
    ];
    // Attraverso un collegamento alla cassaforte.
    let link = t.root.join("scorciatoia");
    if collegamento(&dir, &link) {
        casi.push(link.join("copia.bpvault"));
        casi.push(link.join("allegati").join("copia.bpvault"));
    }
    for dest in &casi {
        assert_eq!(
            v.save_copy(dest),
            Err(VaultError::CopyInsideVault),
            "{dest:?}"
        );
    }
    assert_eq!((nomi(&dir), nomi(&dir.join("allegati"))), prima);
    assert_eq!(cartelle_temporanee(&dir), 0);
}

#[test]
fn nomi_lunghi_e_con_spazi_e_accenti() {
    let t = Tmp::new();
    let (mut v, _) = completa(&t.vault());
    // 255 byte, il massimo dei file system: il nome temporaneo non lo contiene.
    let lungo = format!("{}.bpvault", "a".repeat(255 - ".bpvault".len()));
    for nome in [
        "Blind Protection 2026-12-18.bpvault".to_owned(),
        "Cassaforte è già qui.bpvault".to_owned(),
        lungo,
    ] {
        let dest = t.root.join(&nome);
        assert_eq!(v.save_copy(&dest), Ok(RIUSCITA), "{nome}");
        assert!(unlock(&dest, &pw(PASSWORD)).is_ok());
    }
}

/// Primo aggancio, al controllo del passo 3: prepara il secondo per la lettura del passo 5.
fn alla_lettura(_: &Path) {
    crate::faults::in_the_race_window(sostituisci_vault);
}

/// Mette al posto di `vault` quello della cassaforte `altra.bpvault` accanto.
fn sostituisci_vault(path: &Path) {
    let root = path.parent().unwrap().parent().unwrap();
    fs::copy(root.join("altra.bpvault").join(VAULT_FILE), path).unwrap();
}

#[test]
fn vault_cambiato_troncato_o_alterato_ferma_la_copia() {
    let t = Tmp::new();
    vault_with(&t.root.join("altra.bpvault"), b"un'altra cassaforte");
    let altra = read(&t.root.join("altra.bpvault"));
    let (mut v, _) = completa(&t.vault());
    let dest = destinazione(&t);
    let buono = read(&t.vault());
    let n = buono.len();
    let alterato = |i: usize| {
        let mut b = buono.clone();
        b[i] ^= 1;
        b
    };
    let mut allungato = buono.clone();
    allungato.push(0);
    let casi: Vec<(Vec<u8>, VaultError)> = vec![
        (altra, VaultError::ModifiedOnDisk),
        // Troncato prima del nonce del contenuto: non si riconosce più come il nostro.
        (buono[..100].to_vec(), VaultError::ModifiedOnDisk),
        (buono[..HEADER_LEN].to_vec(), VaultError::Corrupted),
        (buono[..n - 1].to_vec(), VaultError::Corrupted),
        (allungato, VaultError::Corrupted),
        // Un byte dello slot password, uno del contenuto, uno dell'etichetta finale.
        (alterato(100), VaultError::Corrupted),
        (alterato(HEADER_LEN + 10), VaultError::Corrupted),
        (alterato(n - 1), VaultError::Corrupted),
    ];
    for (i, (bytes, atteso)) in casi.into_iter().enumerate() {
        write(&t.vault(), &bytes);
        assert_eq!(v.save_copy(&dest), Err(atteso), "caso {i}");
        nulla_rimasto(&t, &dest);
    }
    write(&t.vault(), &buono);

    // Cambiato da un altro programma tra il controllo del passo 3 e la lettura del passo 5.
    crate::faults::in_the_race_window(alla_lettura);
    assert_eq!(v.save_copy(&dest), Err(VaultError::ModifiedOnDisk));
    nulla_rimasto(&t, &dest);
    write(&t.vault(), &buono);

    assert_eq!(v.save_copy(&dest), Ok(RIUSCITA));
}

#[test]
fn errori_simulati_non_lasciano_nulla_al_posto_della_copia() {
    for guasto in [
        Fault::CopyWrite,
        Fault::CopyReadBack,
        Fault::CopyDirSync,
        Fault::CopyRename,
    ] {
        let t = Tmp::new();
        let (mut v, _) = completa(&t.vault());
        let prima = istantanea(&t.vault());
        let dest = destinazione(&t);
        inject_faults(&[guasto]);
        assert_eq!(
            v.save_copy(&dest),
            Err(VaultError::Io(ErrorKind::Other)),
            "{guasto:?}"
        );
        nulla_rimasto(&t, &dest);
        assert_eq!(istantanea(&t.vault()), prima);
        // Il tentativo successivo riesce.
        assert_eq!(v.save_copy(&dest), Ok(RIUSCITA), "{guasto:?}");
        assert!(unlock(&dest, &pw(PASSWORD)).is_ok());
    }
}

#[test]
fn fsync_della_cartella_che_contiene_la_copia_fallito() {
    let t = Tmp::new();
    let (mut v, _) = completa(&t.vault());
    let dest = destinazione(&t);
    inject_faults(&[Fault::ParentDirSync]);
    assert_eq!(
        v.save_copy(&dest),
        Ok(CopyReport {
            outcome: SaveOutcome::SavedNotSynced,
            permissions_applied: true,
        })
    );
    assert!(unlock(&dest, &pw(PASSWORD)).is_ok());
}

#[test]
fn crash_durante_la_scrittura_della_copia() {
    let n = HEADER_LEN as u64;
    for scritti in [0, 1, n - 1, n, n + 100] {
        let t = Tmp::new();
        let (mut v, _) = completa(&t.vault());
        let prima = istantanea(&t.vault());
        let dest = destinazione(&t);
        inject_crash(Fault::CopyWrite, scritti);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = v.save_copy(&dest);
        }));
        let payload = r.expect_err("il crash simulato non è avvenuto");
        assert!(payload.downcast_ref::<SimulatedCrash>().is_some());

        // Al posto della copia non c'è nulla. La cartella temporanea resta: è nascosta e
        // contiene una copia incompleta, che non si cancella in automatico.
        assert!(!dest.exists(), "{scritti} byte");
        assert_eq!(cartelle_temporanee(&t.root), 1);
        assert_eq!(istantanea(&t.vault()), prima);
        // Un nuovo tentativo riesce accanto alla cartella rimasta.
        assert_eq!(v.save_copy(&dest), Ok(RIUSCITA));
        v.lock();
        assert!(unlock(&dest, &pw(PASSWORD)).is_ok());
        assert!(unlock(&t.vault(), &pw(PASSWORD)).is_ok());
    }
}

/// Cambia un byte a metà del file: una scrittura rovinata, o un altro programma.
fn rovina(path: &Path) {
    let mut b = fs::read(path).unwrap();
    let k = b.len() / 2;
    b[k] ^= 1;
    fs::write(path, b).unwrap();
}

/// Il primo file scritto nella copia è `vault`: si rovina il secondo, un allegato.
fn al_secondo_file(_: &Path) {
    crate::faults::after_the_copy_write(rovina);
}

#[test]
fn allegati_mancanti_alterati_o_riscritti_male_fermano_la_copia() {
    let t = Tmp::new();
    let (mut v, allegati) = completa(&t.vault());
    let dest = destinazione(&t);
    let file = bpatt(&t.vault(), allegati[0].0);
    let buono = fs::read(&file).unwrap();

    // Manca dalla cartella.
    fs::rename(&file, t.root.join("via")).unwrap();
    assert_eq!(v.save_copy(&dest), Err(VaultError::AttachmentMissing));
    nulla_rimasto(&t, &dest);
    fs::rename(t.root.join("via"), &file).unwrap();

    // Alterato o troncato nella cassaforte: la copia non si verifica con la sua chiave.
    let mut alterato = buono.clone();
    let k = alterato.len() - 1;
    alterato[k] ^= 1;
    for bytes in [alterato, buono[..buono.len() - 1].to_vec()] {
        fs::write(&file, &bytes).unwrap();
        assert_eq!(v.save_copy(&dest), Err(VaultError::AttachmentCorrupted));
        nulla_rimasto(&t, &dest);
    }
    fs::write(&file, &buono).unwrap();

    // Cambiati nella copia dopo la scrittura: la rilettura è diversa, prima `vault` e poi
    // un allegato.
    for aggancio in [rovina as fn(&Path), al_secondo_file] {
        crate::faults::after_the_copy_write(aggancio);
        assert_eq!(
            v.save_copy(&dest),
            Err(VaultError::Io(ErrorKind::InvalidData))
        );
        nulla_rimasto(&t, &dest);
    }

    assert_eq!(v.save_copy(&dest), Ok(RIUSCITA));
}

#[test]
fn modifiche_non_salvate_o_esito_sconosciuto_fermano_la_copia() {
    let t = Tmp::new();
    let (mut v, _) = completa(&t.vault());
    let dest = destinazione(&t);
    v.set_records(SecretBytes::new(b"non ancora salvata".to_vec()));
    assert_eq!(v.save_copy(&dest), Err(VaultError::UnsavedChanges));
    nulla_rimasto(&t, &dest);
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    assert_eq!(v.save_copy(&dest), Ok(RIUSCITA));
    assert_eq!(
        records_of(&unlock(&dest, &pw(PASSWORD)).unwrap()),
        b"non ancora salvata"
    );

    // Dopo un esito sconosciuto non si sa quale `vault` sia su disco.
    let seconda = t.root.join("seconda.bpvault");
    inject_faults(&[Fault::RenameFailsAfterMove, Fault::ReadBack]);
    v.set_records(SecretBytes::new(b"forse salvata".to_vec()));
    assert_eq!(v.save(), Err(VaultError::ReopenRequired));
    assert_eq!(v.save_copy(&seconda), Err(VaultError::ReopenRequired));
    nulla_rimasto(&t, &seconda);
}

#[test]
fn la_copia_di_una_copia_si_apre_e_si_usa() {
    let t = Tmp::new();
    let (mut v, allegati) = completa(&t.vault());
    let prima = destinazione(&t);
    assert_eq!(v.save_copy(&prima), Ok(RIUSCITA));
    v.lock();

    // La copia aperta ha `.lock`, che non passa nella copia della copia.
    let mut c = unlock(&prima, &pw(PASSWORD)).unwrap();
    let seconda = t.root.join("copia della copia.bpvault");
    assert_eq!(c.save_copy(&seconda), Ok(RIUSCITA));
    c.lock();
    assert_eq!(nomi(&seconda), ["allegati", "vault"]);

    let mut c = unlock(&seconda, &pw(PASSWORD)).unwrap();
    for (id, data) in &allegati {
        assert_eq!(c.read_attachment(*id).unwrap().expose(), &data[..]);
    }
    // L'allegato rimosso è ancora tra quelli da eliminare, ma il suo file non è nella copia:
    // dopo tre salvataggi esce dall'elenco senza errori.
    assert_eq!(c.tombstones_for_tests().len(), 1);
    for _ in 0..3 {
        modifica_e_salva(&mut c);
    }
    assert!(c.tombstones_for_tests().is_empty());
    assert_eq!(c.orphan_count(), Ok(0));
}

#[test]
fn i_file_apple_double_non_sono_della_cassaforte() {
    // I file "._" che macOS crea su exFAT e FAT32 (§4.9): accanto ai file della cassaforte, e
    // anche senza il loro file, come dopo una cancellazione da un altro sistema.
    let t = Tmp::new();
    let (mut v, allegati) = completa(&t.vault());
    let dir = t.vault();
    let doppi = [
        dir.join("._vault"),
        dir.join("._vault.bak1"),
        dir.join("._allegati"),
        dir.join("._.lock"),
        dir.join("allegati")
            .join(format!("._{}", nome_di(&dir, allegati[0].0))),
        dir.join("allegati")
            .join(format!("._{}.bpatt", "ab".repeat(16))),
        dir.join("allegati")
            .join(format!("._{}.tmp", "cd".repeat(16))),
    ];
    for p in &doppi {
        fs::write(p, [0u8; 4096]).unwrap();
    }
    // Non sono allegati né orfani: resta solo l'orfano vero.
    assert_eq!(v.orphan_count(), Ok(1));

    // La copia li lascia fuori, e la verifica non si ferma.
    let dest = destinazione(&t);
    assert_eq!(v.save_copy(&dest), Ok(RIUSCITA));
    assert_eq!(nomi(&dest), ["allegati", "vault"]);
    let nella_copia = nomi(&dest.join("allegati"));
    assert_eq!(nella_copia.len(), allegati.len());
    assert!(nella_copia.iter().all(|n| !n.starts_with("._")));

    // Né i salvataggi né la riapertura li cancellano, nemmeno quello di un `.tmp`.
    for _ in 0..3 {
        modifica_e_salva(&mut v);
    }
    v.lock();
    let v = unlock(&dir, &pw(PASSWORD)).unwrap();
    assert_eq!(v.orphan_count(), Ok(1));
    for p in &doppi {
        assert!(p.exists(), "{p:?} cancellato");
    }
}

// ------------------------------------------------ prova a mano: exFAT e FAT32 (§4.9)

/// Un'immagine disco montata con `hdiutil`, smontata al drop anche se la prova fallisce.
#[cfg(target_os = "macos")]
struct Disco {
    punto: PathBuf,
}

#[cfg(target_os = "macos")]
fn esegui(programma: &str, argomenti: &[&std::ffi::OsStr]) {
    let stato = std::process::Command::new(programma)
        .args(argomenti)
        .status()
        .unwrap();
    assert!(stato.success(), "{programma} {argomenti:?}");
}

#[cfg(target_os = "macos")]
impl Disco {
    /// Crea in `root` un'immagine da 64 MB con il file system `tipo` e la monta in
    /// `root/punto`, senza mostrarla nel Finder.
    fn monta(root: &Path, tipo: &str, etichetta: &str) -> Self {
        let immagine = root.join("chiavetta.dmg");
        let punto = root.join("punto");
        fs::create_dir(&punto).unwrap();
        let s = |x: &'static str| std::ffi::OsStr::new(x);
        esegui(
            "hdiutil",
            &[
                s("create"),
                s("-quiet"),
                s("-size"),
                s("64m"),
                s("-fs"),
                std::ffi::OsStr::new(tipo),
                s("-volname"),
                std::ffi::OsStr::new(etichetta),
                s("-type"),
                s("UDIF"),
                immagine.as_os_str(),
            ],
        );
        let disco = Self { punto };
        esegui(
            "hdiutil",
            &[
                s("attach"),
                s("-quiet"),
                s("-nobrowse"),
                s("-mountpoint"),
                disco.punto.as_os_str(),
                immagine.as_os_str(),
            ],
        );
        disco
    }
}

#[cfg(target_os = "macos")]
impl Drop for Disco {
    fn drop(&mut self) {
        let _ = std::process::Command::new("hdiutil")
            .args(["detach", "-quiet", "-force"])
            .arg(&self.punto)
            .status();
    }
}

/// I nomi in una cartella senza i file "._". Controlla che ognuno accompagni un file vero:
/// macOS li crea per `com.apple.provenance`, l'attributo che mette su ogni file creato da un
/// programma arrivato da un download, e da quelli che esso lancia (§4.9).
#[cfg(target_os = "macos")]
fn nomi_senza_doppi(dir: &Path) -> Vec<String> {
    let tutti = nomi(dir);
    for n in &tutti {
        if let Some(vero) = n.strip_prefix("._") {
            assert!(tutti.iter().any(|m| m == vero), "{n} senza il suo file");
        }
    }
    tutti.into_iter().filter(|n| !n.starts_with("._")).collect()
}

/// Un attributo esteso su `path`: su exFAT e FAT32 macOS crea accanto il file `._<nome>`.
#[cfg(target_os = "macos")]
fn attributo_esteso(path: &Path) {
    let s = |x: &'static str| std::ffi::OsStr::new(x);
    esegui(
        "xattr",
        &[
            s("-w"),
            s("it.blindprotection.prova"),
            s("x"),
            path.as_os_str(),
        ],
    );
}

/// La prova del §4.9 su un volume montato in `punto`.
#[cfg(target_os = "macos")]
fn prova_su_chiavetta(punto: &Path) {
    let dir = punto.join("prova.bpvault");
    let mut v = nuova(&dir, &pw(PASSWORD));
    assert!(!v.permissions_applied(), "i permessi risultano applicati");
    for i in 0..4 {
        v.set_records(SecretBytes::new(format!("versione {i}").into_bytes()));
        assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    }
    let a = aggiungi(&mut v, dati(5000, 7));

    // I file "._", creati dal sistema e senza il loro file.
    for nome in [VAULT_FILE, BACKUPS[0], "allegati"] {
        attributo_esteso(&dir.join(nome));
    }
    attributo_esteso(&bpatt(&dir, a));
    assert!(
        dir.join("._vault").exists(),
        "il sistema non ha creato i file \"._\""
    );
    for nome in [
        format!("._{}.bpatt", "ab".repeat(16)),
        format!("._{}.tmp", "cd".repeat(16)),
    ] {
        fs::write(dir.join("allegati").join(nome), [0u8; 4096]).unwrap();
    }
    assert_eq!(v.orphan_count(), Ok(0));

    // Una copia che si ferma a metà, con `vault` già nella cartella temporanea: la cartella
    // si toglie del tutto, anche con i file "._" che il sistema ci ha creato.
    let via = punto.join("via");
    fs::rename(bpatt(&dir, a), &via).unwrap();
    let fallita = punto.join("fallita.bpvault");
    assert_eq!(v.save_copy(&fallita), Err(VaultError::AttachmentMissing));
    fs::rename(&via, bpatt(&dir, a)).unwrap();
    assert!(
        nomi(punto)
            .iter()
            .all(|n| !n.contains(".bpv-copia-") && !n.contains("fallita")),
        "resti della copia fallita: {:?}",
        nomi(punto)
    );

    // La copia, su un'altra cartella dello stesso volume. I file "._" che ci compaiono sono
    // del sistema, ognuno accanto al suo file.
    let dest = punto.join("copia.bpvault");
    let report = v.save_copy(&dest).unwrap();
    assert_eq!(report.outcome, SaveOutcome::Saved);
    assert!(
        !report.permissions_applied,
        "i permessi risultano applicati"
    );
    assert_eq!(nomi_senza_doppi(&dest), ["allegati", "vault"]);
    assert_eq!(
        nomi_senza_doppi(&dest.join("allegati")),
        [nome_di(&dest, a)]
    );
    let c = unlock(&dest, &pw(PASSWORD)).unwrap();
    assert_eq!(c.read_attachment(a).unwrap().expose(), &dati(5000, 7)[..]);
    assert_eq!(c.orphan_count(), Ok(0));
    c.lock();

    // La cassaforte si riapre, e gli orfani restano 0.
    v.lock();
    let v = unlock(&dir, &pw(PASSWORD)).unwrap();
    assert_eq!(v.orphan_count(), Ok(0));
    assert_eq!(v.read_attachment(a).unwrap().expose(), &dati(5000, 7)[..]);
}

/// Prova a mano del §4.9: crea con `hdiutil` un'immagine disco exFAT e una FAT32, e su
/// ciascuna prova la cassaforte, i file "._" e la copia. Solo macOS, ignorata di norma; si
/// lancia da sola, perché crea processi mentre una cassaforte è aperta:
/// `cargo test -p bp-core -- --ignored prova_a_mano_exfat_fat32`
#[cfg(target_os = "macos")]
#[test]
#[ignore = "prova a mano: crea e monta immagini disco con hdiutil"]
fn prova_a_mano_exfat_fat32() {
    for (tipo, etichetta) in [("ExFAT", "BPEXFAT"), ("MS-DOS FAT32", "BPFAT32")] {
        let t = Tmp::new();
        // Dichiarato dopo `t`, si smonta prima che `t` cancelli l'immagine.
        let disco = Disco::monta(&t.root, tipo, etichetta);
        prova_su_chiavetta(&disco.punto);
    }
}
