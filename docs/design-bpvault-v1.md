# Proposta di design: formato `.bpvault` v1 e API di `bp-core`

Stato: **PROPOSTA, in attesa di approvazione.** Nessun codice è ancora stato scritto.

## 1. Chiavi

```text
password ──NFC──► byte UTF-8 ──Argon2id(salt, m, t, p)──► KEK (32 byte, chiave di sblocco)
                                                            │
DEK (32 byte casuali, chiave dati, da getrandom) ◄──XChaCha20-Poly1305(KEK)── DEK cifrata nell'intestazione
 │
 └──XChaCha20-Poly1305(DEK)──► contenuto cifrato
```

- **KEK** (chiave di sblocco): esiste solo durante `create`, `unlock` e `change_password`, poi viene azzerata.
- **DEK** (chiave dati): resta in memoria finché la cassaforte è aperta, in un tipo `ZeroizeOnDrop`.
- Argon2id versione 0x13, uscita di 32 byte. Parametri predefiniti: m = 64 MiB, t = 3, p = 1.

## 2. Layout del file (little-endian, intestazione fissa di 144 byte)

| Offset | Byte | Campo | Note |
| ---: | ---: | --- | --- |
| 0 | 8 | magic | `"BPVAULT\0"` |
| 8 | 2 | versione | `1` |
| 10 | 2 | flag | `0`; qualunque altro valore viene rifiutato |
| 12 | 4 | argon2 m_cost (KiB) | accettato tra 19 456 (19 MiB) e 1 048 576 (1 GiB) |
| 16 | 4 | argon2 t_cost | accettato tra 2 e 10 |
| 20 | 4 | argon2 p_cost | accettato tra 1 e 4 |
| 24 | 16 | salt | casuale, nuovo a ogni `create` e `change_password` |
| 40 | 24 | nonce_chiave | casuale, nuovo a ogni nuova cifratura della DEK |
| 64 | 48 | DEK cifrata | 32 byte di chiave + 16 byte di tag Poly1305 |
| 112 | 24 | nonce_contenuto | casuale, **nuovo a ogni `save`** |
| 136 | 8 | lunghezza contenuto cifrato | deve coincidere con la dimensione del file − 144 |
| 144 | n | contenuto cifrato | testo in chiaro con padding + 16 byte di tag |

Algoritmi fissati dalla versione: nell'intestazione non c'è nessun campo "algoritmo". Per cambiare algoritmo serve la v2, con una migrazione testata (regola del piano).

**Il piano parla di "un nonce di 24 byte"**: ne servono due, uno per la DEK e uno per il contenuto, perché sono due cifrature diverse.

### Autenticazione dell'intestazione

- La DEK cifrata usa come dati associati (AAD) i byte `0..64`: magic, versione, flag, parametri, salt, nonce_chiave.
- Il contenuto usa come AAD **tutta l'intestazione**, byte `0..144`.

Qualsiasi byte modificato, nell'intestazione o nel contenuto, fa fallire almeno un tag. Siccome ogni `save` ricifra comunque il contenuto con un nonce nuovo, autenticare tutta l'intestazione non costa nulla.

### Testo in chiaro con padding

```text
[ lunghezza reale: u64 LE ][ dati ][ zeri fino al multiplo di 4 KiB successivo ]
```

Il padding nasconde la dimensione esatta del contenuto: chi vede il file capisce solo l'ordine di grandezza. All'apertura si verifica che il padding sia fatto solo di zeri.

### Controlli prima di eseguire Argon2

Magic, versione, flag, limiti dei parametri e lunghezza vengono verificati **prima** di eseguire Argon2. Così un file costruito ad arte (per esempio con m = 4 GiB) non può bloccare l'app. La dimensione massima del file in v1 è 256 MiB.

## 3. Salvataggio atomico e copie

1. Si scrive `nome.bpvault.tmp` nella stessa cartella (`create_new`, permessi 0600 su Unix), poi `fsync`.
2. Si ruotano le copie: `.bak2 → .bak3`, `.bak1 → .bak2`, poi si copia il file attuale in `.bak1`.
3. `rename(tmp → nome.bpvault)`, che è atomico, poi `fsync` della cartella.
4. Un'interruzione in qualsiasi punto lascia sempre un file valido: il vecchio oppure il nuovo.

**Conflitti.** Durante il salvataggio il file è bloccato con `File::lock` (libreria standard di Rust). Prima di sovrascrivere si rilegge `nonce_contenuto` dal disco. Se non coincide con quello letto all'apertura, qualcun altro ha modificato il file e `save` restituisce `ModifiedOnDisk` invece di sovrascrivere.

## 4. API pubblica

```rust
/// Password principale. Non implementa Display; Debug stampa "Password(***)". Azzerata al drop.
pub struct Password(/* Zeroizing<String> */);
impl Password { pub fn new(s: String) -> Self; }

/// Byte sensibili (contenuto della cassaforte). Debug non mostra il contenuto. Azzerati al drop.
pub struct SecretBytes(/* Zeroizing<Vec<u8>> */);
impl SecretBytes { pub fn new(v: Vec<u8>) -> Self; pub fn expose(&self) -> &[u8]; }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams { pub m_cost_kib: u32, pub t_cost: u32, pub p_cost: u32 }
impl Default for KdfParams { /* 64 MiB, 3, 1 */ }

/// Cassaforte aperta: tiene la DEK in memoria. Nessun Clone, nessun Debug che mostri dati.
pub struct UnlockedVault { /* path, dek, kdf, salt, nonce_chiave, DEK cifrata, contenuto, nonce letto */ }

/// Crea un nuovo file. Fallisce con AlreadyExists se esiste già: non sovrascrive mai.
pub fn create(path: &Path, password: &Password, params: KdfParams) -> Result<UnlockedVault, VaultError>;

/// Apre una cassaforte esistente.
pub fn unlock(path: &Path, password: &Password) -> Result<UnlockedVault, VaultError>;

impl UnlockedVault {
    pub fn contents(&self) -> &SecretBytes;
    pub fn set_contents(&mut self, data: SecretBytes);

    /// Ricifra con un nonce nuovo e salva in modo atomico. Non richiede la password
    /// e non riesegue Argon2: riusa la DEK cifrata già presente.
    pub fn save(&mut self) -> Result<(), VaultError>;

    /// Richiede la password attuale (verificata di nuovo con Argon2), genera salt,
    /// nonce e (vedi decisione 1) una nuova DEK, poi salva.
    pub fn change_password(&mut self, current: &Password, new: &Password,
                           params: KdfParams) -> Result<(), VaultError>;

    /// Chiude la cassaforte: consuma il valore e azzera DEK e contenuto.
    /// Dopo lock il compilatore impedisce di usarla ancora. Anche il drop azzera.
    pub fn lock(self);
}

#[non_exhaustive]
#[derive(Debug)]
pub enum VaultError {
    Io(std::io::ErrorKind),     // solo il tipo di errore: niente percorsi né contenuti
    AlreadyExists,
    NotAVault,                  // magic errato
    UnsupportedVersion(u16),
    InvalidHeader,              // flag, limiti, lunghezze, padding
    WrongPasswordOrTampered,    // tag della DEK non valido: indistinguibili per costruzione
    Corrupted,                  // DEK corretta ma contenuto non autentico o troncato
    ModifiedOnDisk,
    WeakParams,                 // create o change_password con parametri sotto il minimo
    Rng,                        // il generatore del sistema operativo non ha risposto
}
// Display in italiano, senza dati sensibili. Error implementato a mano, senza thiserror.
```

In v1 il contenuto è un blocco di byte opaco. Il modello dei dati (voci, documenti, polizze, IBAN) è lavoro della fase 1, sopra questa API.

Il guscio Tauri terrà `UnlockedVault` in uno stato protetto da `Mutex`. All'interfaccia non arriverà mai né la DEK né la password dopo `unlock`.

## 5. Test previsti (regola 6)

- Andata e ritorno: `create` → `save` → `unlock` → stesso contenuto, anche vuoto e anche al limite dei 4 KiB.
- Password sbagliata → `WrongPasswordOrTampered`.
- **Ogni byte** dell'intestazione alterato, uno alla volta → errore, mai un'apertura riuscita.
- Byte del contenuto cifrato alterati (primo, ultimo, nel tag, a campione) → `Corrupted`.
- File troncato a ogni lunghezza tra 0 e 144 e a campione oltre → errore. Anche byte aggiunti in coda → errore.
- Versione 2, flag ≠ 0, m_cost enorme → errore immediato, senza eseguire Argon2 (verificato con un limite di tempo).
- Due `save` consecutivi producono nonce diversi.
- `change_password`: la vecchia password non apre più, la nuova sì, la password attuale sbagliata viene rifiutata.
- Salvataggio atomico: con un `.tmp` rimasto o un errore simulato, il file originale resta apribile. Dopo 4 salvataggi esistono esattamente 3 copie.
- `ModifiedOnDisk` quando il file cambia tra l'apertura e il salvataggio.
- Vettori di test fissi (file v1 salvato nel repository) per accorgersi di qualunque cambiamento involontario del formato.
- Nei test Argon2 usa parametri bassi, possibili solo con `#[cfg(test)]`. Il codice di produzione rifiuta parametri sotto i limiti.

Dipendenze di produzione: `chacha20poly1305`, `argon2`, `getrandom`, `zeroize`, tutte già approvate. Per i file temporanei dei test niente `tempfile`: una cartella con nome casuale preso da `getrandom`.

## 6. Decisioni da prendere prima di implementare

1. **`change_password` genera anche una nuova DEK?** Consigliato: sì. Se la password viene cambiata perché è trapelata, chi ha una vecchia copia del file e la vecchia password ricava la DEK. Con la stessa DEK aprirebbe anche tutte le versioni future. Ricifrare tutto costa pochi millisecondi. Conseguenza: in fase 4 le quote Shamir andranno su uno slot di recupero dedicato, non sulla DEK, oppure andranno rigenerate. Le 3 copie `.bak` restano comunque apribili con la vecchia password: l'app dovrà dirlo e offrire di eliminarle.
2. **Normalizzazione Unicode della password (NFC).** La stessa "è" può arrivare come byte diversi a seconda della tastiera o del sistema. Senza normalizzazione, una persona potrebbe non riuscire più ad aprire la sua cassaforte da un altro dispositivo. Serve la crate `unicode-normalization` (progetto unicode-rs, molto diffusa, senza dipendenze di rete). Consigliato: sì. È una **nuova dipendenza**, quindi serve il tuo ok. Va decisa ora, perché cambiarla dopo renderebbe illeggibili le cassaforti esistenti.
3. **Padding a blocchi di 4 KiB.** Consigliato: sì. Costa al massimo 4 KiB per file.

## 7. Limiti noti della v1 (da dire apertamente)

- **Rollback:** chi ha accesso al disco può rimettere al suo posto una versione precedente e valida del file, e senza uno stato esterno non è rilevabile.
- La cassaforte intera sta in memoria: va bene per password e documenti piccoli. Per file grandi servirà una cifratura a blocchi (STREAM), quindi una v2.
- Nei metadati del file system restano visibili il nome del file, le date e la dimensione approssimativa.
