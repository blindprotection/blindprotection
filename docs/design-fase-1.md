# Design: fase 1, la cassaforte nell'app

Stato: **APPROVATO** con modifiche (revisione 1, 16 dicembre 2026). `arboard` è approvata per Windows e Linux; su macOS gli appunti si scrivono con `objc2-app-kit` e `objc2-foundation`, approvate anche loro (§4, §9). I dettagli del formato dei record sono fissati nel passo A (revisioni 2 e 3, §1.6). La revisione 4, proposta nel passo B, è approvata (§11, decisione 12), come la revisione 5 del passo C (decisione 13). Le decisioni sono nel §11, la storia delle revisioni nell'appendice A.

Si appoggia al formato `.bpvault` v1 e all'API di bp-core ([design-bpvault-v1.md](design-bpvault-v1.md)), che non cambiano. Il formato v1 lascia "opachi" i record dentro il file `vault`: questo documento ne definisce il contenuto (§1.4). A bp-core servono tre piccole aggiunte (§7). Le decisioni prese sono raccolte nel §11.

---

## 0. Perimetro

**Dentro questo documento:**

- il modello dei dati delle voci;
- il confine tra il guscio Tauri e l'interfaccia;
- il blocco automatico;
- gli appunti svuotati dopo la copia;
- le regole per la password e gli altri segreti nel JavaScript;
- la protezione della finestra dalle catture dello schermo e gli strumenti per sviluppatori disattivati (§2.8);
- le quattro schermate minime: crea cassaforte, sblocca, elenco con il dettaglio di una voce, aggiungi voce, con un'accessibilità minima (§6.5).

**Fuori**, ciascuno con una sua proposta più avanti:

- allegati nell'interfaccia: aggiunta e visualizzazione dei documenti. Il modello dei dati prevede già i riferimenti agli allegati;
- modifica di una voce dall'interfaccia (il comando esiste, la schermata no);
- cambio della password principale;
- backup ed esportazione;
- impostazioni;
- generatore di password;
- app per Android e iPhone.

## 1. Modello dei dati

### 1.1 La voce

Ogni elemento della cassaforte è una **voce**, di uno di cinque tipi. Campi comuni a tutti i tipi:

| Campo | Contenuto | Note |
| --- | --- | --- |
| id | 16 byte casuali | generato da bp-core; nell'interfaccia in esadecimale |
| tipo | Password, Documento, Polizza, Conto bancario, Contatto di emergenza | non cambia dopo la creazione |
| titolo | testo, obbligatorio, al massimo 200 caratteri | per un contatto è il nome della persona |
| creata, modificata | secondi Unix | cifrati con il resto, come ogni campo |
| note | testo libero, al massimo 10 000 caratteri | **segreto**: spesso ci finiscono PIN e codici |
| allegati | elenco di id di allegati di bp-core | solo riferimenti, verificati all'apertura |

### 1.2 Campi per tipo

Legenda delle classi (§1.3): **E** elenco, **D** dettaglio, **S** segreto.

**Password** (accesso a un sito o a un servizio)

| Campo | Classe | Obbligatorio | Limite e controllo |
| --- | --- | --- | --- |
| nome utente o email | E | no | 500 caratteri |
| sito o servizio | D | no | 500 caratteri, testo libero |
| password | S | sì | 1 000 caratteri |

**Documento** (identità e documenti di famiglia)

| Campo | Classe | Obbligatorio | Limite e controllo |
| --- | --- | --- | --- |
| tipo di documento | E | sì | carta d'identità, passaporto, patente, tessera sanitaria, codice fiscale, permesso di soggiorno, altro |
| intestatario | D | no | 200 caratteri |
| numero | S | no | 100 caratteri |
| rilasciato da | D | no | 200 caratteri |
| data di rilascio | D | no | data `AAAA-MM-GG` valida |
| scadenza | D | no | data `AAAA-MM-GG` valida |

**Polizza**

| Campo | Classe | Obbligatorio | Limite e controllo |
| --- | --- | --- | --- |
| compagnia | E | no | 200 caratteri |
| tipo di polizza | D | no | auto, casa, vita, salute, viaggio, altro |
| numero di polizza | S | no | 100 caratteri |
| contraente o assicurato | D | no | 200 caratteri |
| scadenza o rinnovo | D | no | data `AAAA-MM-GG` valida |
| numero per i sinistri | D | no | 50 caratteri |

**Conto bancario**

| Campo | Classe | Obbligatorio | Limite e controllo |
| --- | --- | --- | --- |
| banca | E | no | 200 caratteri |
| intestatario | D | no | 200 caratteri |
| IBAN | S | sì | si tolgono gli spazi e si passa in maiuscolo; 15–34 caratteri, due lettere di paese, controllo modulo 97 |
| BIC/SWIFT | D | no | 8 o 11 caratteri alfanumerici |

**Contatto di emergenza**

| Campo | Classe | Obbligatorio | Limite e controllo |
| --- | --- | --- | --- |
| relazione | E | no | 100 caratteri (es. "sorella", "medico di famiglia") |
| telefono | D | no | 50 caratteri |
| email | D | no | 200 caratteri |
| indirizzo | D | no | 500 caratteri |

Tutti i testi sono UTF-8 validi e senza caratteri di controllo, salvo l'a capo nelle note. I limiti contano i caratteri, non i byte, dopo la normalizzazione (§1.6). I controlli (date, IBAN, valori ammessi) li fa bp-core quando la voce entra nella cassaforte, non l'interfaccia: l'interfaccia mostra solo l'errore che riceve.

Per ora niente campi personalizzati: si possono aggiungere più avanti con una nuova versione dei record (§11, decisione 9).

### 1.3 Tre classi di campi

La classe decide quando un campo attraversa il confine verso l'interfaccia (§2).

- **Elenco (E):** titolo, tipo, un sottotitolo e la data di modifica. Il sottotitolo è il campo di classe E del tipo. Arrivano all'interfaccia tutti insieme, quando la cassaforte si apre, per mostrare l'elenco e cercarvi.
- **Dettaglio (D):** arrivano quando si apre una voce, e solo per quella voce.
- **Segreto (S):** non arrivano mai con il dettaglio; l'interfaccia sa solo se il campo è compilato. Il valore attraversa il confine solo con **Mostra**, un campo alla volta. Con **Copia** non lo attraversa affatto: lo copia il Rust (§4).

### 1.4 Formato dei record

È il contenuto dei byte di record del file `vault` (design v1, §6). Come il resto del formato: little-endian, parsing scritto a mano senza `serde`, limiti controllati su ogni campo.

```text
8 byte   magic "BPRECORD"
u16      versione = 1
u32      V voci, poi V volte:
  16 byte  id
  u8       tipo (1 Password, 2 Documento, 3 Polizza, 4 Conto bancario, 5 Contatto)
  u64      creata, u64 modificata (secondi Unix)
  u16      C campi, poi C volte: u16 chiave, u32 lunghezza, valore UTF-8
  u16      A allegati, poi A volte: 16 byte id
```

Regole:

- **Cassaforte nuova:** zero byte di record valgono "nessuna voce", così una cassaforte creata da bp-core si apre senza conversioni.
- **Chiavi dei campi:** devono essere ammesse per il tipo, senza ripetizioni, in ordine crescente. Gli id delle voci sono unici.
- **Valori:** ogni valore nuovo rispetta i controlli del §1.2, e il titolo c'è sempre. In lettura questi controlli non danno errori: un valore fuori regola si carica così com'è, e la voce è da verificare (§1.6).
- **Limiti:** al massimo 10 000 voci; il totale resta comunque sotto il limite di 64 MiB del file `vault`.
- **Errori:** un errore di struttura dà `Corrupted` (§1.6), come nel resto del contenuto. Una versione sconosciuta dà `UnsupportedVersion`.
- **Allegati mancanti:** un riferimento a un allegato che l'indice non contiene si toglie all'apertura e si segnala, ma non è un errore, perché la voce resta utile.
- **Serializzazione canonica:** campi in ordine e nessuna variante, così il fuzzing può verificare che rileggere e riscrivere dia gli stessi byte, anche con voci da verificare.

Cambiare questo formato richiederà una nuova versione dei record e una conversione testata, come per il formato del file (regola del progetto).

### 1.5 Dove vive

Un nuovo modulo `entries` in bp-core contiene i tipi (`Entry`, `EntryKind`, `FieldKey`), i controlli, la lettura e la scrittura del formato. Il motivo: bp-core è l'unico pezzo che vede i dati in chiaro, e ha già le regole per farlo bene (memoria azzerata, nessuna rete, niente `unsafe`, fuzzing). Ogni valore sta in un `Zeroizing<String>`, e la serializzazione usa un buffer `Zeroizing` di capacità calcolata in anticipo, come per il contenuto del file `vault` (design v1, §9.1).

### 1.6 Codici e dettagli del formato

Fissati con l'implementazione (passo A), dentro le regole del §1.4. Fanno parte del formato: cambiarli richiede una nuova versione dei record.

**Codici delle chiavi** (u16). Titolo e note sono comuni a tutti i tipi; ogni altra chiave appartiene a un solo tipo.

| Tipo (codice) | Chiavi |
| --- | --- |
| tutti | 1 titolo, 2 note |
| Password (1) | 10 nome utente o email, 11 sito o servizio, 12 password |
| Documento (2) | 20 tipo di documento, 21 intestatario, 22 numero, 23 rilasciato da, 24 data di rilascio, 25 scadenza |
| Polizza (3) | 30 compagnia, 31 tipo di polizza, 32 numero di polizza, 33 contraente o assicurato, 34 scadenza o rinnovo, 35 numero per i sinistri |
| Conto bancario (4) | 40 banca, 41 intestatario, 42 IBAN, 43 BIC/SWIFT |
| Contatto di emergenza (5) | 50 relazione, 51 telefono, 52 email, 53 indirizzo |

**Valori dei campi a scelta**, in ASCII; le etichette in italiano le mette l'interfaccia:

- tipo di documento: `carta_identita`, `passaporto`, `patente`, `tessera_sanitaria`, `codice_fiscale`, `permesso_soggiorno`, `altro`;
- tipo di polizza: `auto`, `casa`, `vita`, `salute`, `viaggio`, `altro`.

**Lettura: severa sulla struttura, tollerante sul contenuto** (revisione 3). Il motivo: una versione futura con regole o tabelle Unicode diverse non deve mai rifiutare una cassaforte integra. L'integrità la garantisce la cifratura autenticata del file `vault`; il parsing dei record controlla che i byte abbiano la forma del formato.

- **Errori di struttura, che danno `Corrupted`:**
  - magic sbagliato, byte mancanti o in più (una versione sconosciuta dà `UnsupportedVersion`);
  - zero voci sono zero byte: un'intestazione con V = 0 è `Corrupted`; V va da 1 a 10 000;
  - voci in ordine crescente di id, senza ripetizioni; tipo da 1 a 5;
  - chiavi conosciute e ammesse per il tipo, in ordine crescente, senza ripetizioni;
  - lunghezze coerenti con i byte presenti; valori in UTF-8 valido; un campo non compilato non c'è, quindi un valore di lunghezza zero è `Corrupted`;
  - al massimo 1 000 allegati per voce, in ordine crescente di id, senza ripetizioni.
- **Regole del contenuto,** controllate solo quando si aggiunge o si modifica una voce:
  - campi obbligatori presenti e non fatti di soli spazi;
  - limiti in caratteri e caratteri di controllo;
  - date, IBAN, BIC e valori a scelta conosciuti;
  - forma normalizzata: NFC per le classi elenco e dettaglio, IBAN e BIC senza spazi e in maiuscolo. I campi segreti si salvano esattamente come scritti, quindi non sono mai "da normalizzare".
- **Voci da verificare:**
  - **in lettura,** un valore che non rispetta le regole del contenuto si carica così com'è, byte per byte, senza normalizzarlo, e la voce è da verificare. bp-core lo dice con `Entry::needs_review()` e `Entry::problems()`: chiave e problema per ogni campo segnalato, mai il valore. Ai problemi della validazione si aggiunge `NotNormalized`, per un valore non in NFC;
  - **in aggiunta** (`entry_add`), le regole valgono per tutti i campi;
  - **in modifica** (`entry_update`), valgono per i campi indicati. Gli altri restano come sono, anche se segnalati: così una voce da verificare si corregge un campo alla volta, e si modifica senza dover rimandare i campi segreti, che l'interfaccia non ha. Svuotare un campo obbligatorio resta un errore;
  - una voce torna in regola quando tutti i campi segnalati sono corretti. Una voce aggiunta da questa versione non è mai da verificare.
- **Una sola forma per ogni insieme di voci:** rileggere e riscrivere dà sempre gli stessi byte, anche con voci da verificare. Il target di fuzzing `records` lo verifica, insieme a due proprietà:
  - una modifica senza campi lascia i byte identici;
  - una voce è da verificare esattamente quando i suoi valori, aggiunti come voce nuova, non sarebbero accettati così come sono.
- **Nell'interfaccia** (§2.3, §6.3): le righe dell'elenco dicono se la voce è da verificare, `vault_unlock` restituisce tra gli avvisi quante sono, e il dettaglio mostra il problema sotto ogni campo segnalato.
  - I valori si mostrano sempre come testo, mai come HTML: anche un valore fuori regola, per esempio con caratteri di controllo, non cambia la pagina.
  - Un titolo mancante si mostra come "(senza titolo)".

**Altri dettagli:**

- **NFC sui campi elenco e dettaglio:** titoli, nomi utente, siti, banche, intestatari, compagnie, relazioni, telefoni, email, indirizzi e gli altri campi di classe E o D si normalizzano in NFC, così la stessa lettera scritta in forma composta o scomposta è lo stesso testo, anche per la ricerca;
- **campi segreti esattamente come scritti:** note, password, numero di documento, numero di polizza e IBAN non passano per la NFC, perché una password di un sito va copiata byte per byte. L'IBAN ha solo la normalizzazione del §1.2: spazi tolti e maiuscolo, su caratteri che devono comunque essere ASCII;
- **valori dall'interfaccia:** a parte queste normalizzazioni, si salvano come arrivano, senza togliere spazi né cambiare maiuscole. I limiti si contano dopo la normalizzazione. Un valore vuoto vale "campo non compilato", anche in `entry_update`, dove toglie il campo;
- **campi obbligatori:** devono contenere almeno un carattere che non sia uno spazio;
- **caratteri di controllo:** quelli della categoria Unicode Cc, compresi tabulazione e `\r`; l'a capo `\n` è ammesso solo nelle note;
- **date:** anno da 0001 a 9999, giorno esistente nel calendario gregoriano;
- **lunghezze in lettura:** nessun limite oltre i byte presenti. Una lunghezza che va oltre la fine si rifiuta prima di allocare memoria; i limiti in caratteri sono regole del contenuto;
- **errori di validazione:** bp-core restituisce tutti i campi non accettati insieme, uno per chiave, ciascuno con il suo problema: non previsto per il tipo, ripetuto, obbligatorio, troppo lungo, carattere non ammesso, data, IBAN, BIC o valore a scelta non validi. Se un campo non è accettato, la voce non cambia. Gli stessi problemi, più `NotNormalized`, descrivono le voci da verificare.

## 2. Confine tra Tauri e interfaccia

### 2.1 Principi

1. **Il guscio Rust è l'unico a tenere la cassaforte aperta.** L'interfaccia mostra dati e raccoglie input; non decifra, non controlla, non decide quando bloccare.
2. **Comandi pochi e di alto livello.** Non esistono comandi generici come "leggi i record" o "leggi un file": ogni comando fa un'azione dell'utente.
3. **Il minimo indispensabile verso l'interfaccia**, e solo quando serve (§1.3).
4. **Ogni comando è permesso esplicitamente** (§2.6). Nessun altro accesso dell'interfaccia al sistema: niente file system, shell o rete da JavaScript.

### 2.2 Stato nel guscio

```text
Mutex<Option<Sessione>>
Sessione = { cassaforte: UnlockedVault, voci: Entries, nome: String,
             ultima_attività: (Instant, SystemTime), appunti: Option<CopiaInCorso> }
```

- **Argon2id:** i comandi che lo usano (creazione e apertura) girano in un thread a parte (`spawn_blocking`), così l'interfaccia non si blocca per il secondo circa che serve.
- **Mutex avvelenato:** se un comando va in panic con la sessione in mano, la sessione si considera persa: la si chiude e l'interfaccia torna allo sblocco. Mai `unwrap()`.

### 2.3 Comandi

| Comando | Riceve | Restituisce | Note |
| --- | --- | --- | --- |
| `app_status` | — | stato (nessuna cassaforte nota / bloccata / aperta), nome della cassaforte nota | all'avvio |
| `vault_choose_location` | — | nome, oppure niente se l'utente annulla | "Scegli dove salvarla" (§6.1; revisione 4). Apre dal Rust la finestra di sistema (§2.5) e ricorda il luogo; la cartella prende l'estensione `.bpvault` se manca |
| `vault_create` | password, conferma | nome, esito del salvataggio | crea la cassaforte nel luogo scelto con `vault_choose_location`; controlla che le due password coincidano e le regole sulla password (§5.2) |
| `vault_open_other` | — | nome, oppure niente se l'utente annulla | finestra di sistema per scegliere una cassaforte esistente; non la apre, la ricorda |
| `vault_unlock` | password | elenco delle voci (classe E), avvisi | errore uguale per password sbagliata e file manomesso (design v1); tra gli avvisi quello di versione precedente (§3.5) e quante voci sono da verificare (§1.6) |
| `vault_accept_older` | — | — | l'utente conferma di aver rimesso lui una copia più vecchia: l'app accetta la generazione attuale (§3.5) |
| `vault_lock` | — | — | blocco manuale (§3) |
| `entry_list` | — | elenco delle voci (classe E) | dopo ogni modifica; ogni riga dice anche se la voce è da verificare (§1.6) |
| `entry_get` | id | campi D; per i campi S solo "compilato sì/no"; i problemi della voce da verificare | per ogni campo segnalato solo chiave e problema, mai il valore, anche per i campi S |
| `entry_add` | tipo, campi (titolo e note sono campi anche loro) | riga dell'elenco della nuova voce, esito del salvataggio | controlli in bp-core; salva subito |
| `entry_update` | id, campi cambiati, campi da svuotare | come `entry_add` | un campo S lasciato vuoto resta com'è; per svuotarlo va indicato tra i campi da svuotare |
| `entry_delete` | id | esito del salvataggio | conferma nell'interfaccia prima della chiamata |
| `field_reveal` | id, campo | il valore di **un** campo S | conta come attività; il valore torna nascosto dopo 20 s (§5.3) |
| `field_copy` | id, campo | — | copia nel Rust: il valore non attraversa il confine (§4) |
| `activity` | — | — | segnala attività dell'utente (§3), al massimo una volta ogni 15 s |

Ogni comando sulla cassaforte, se non c'è una sessione aperta, restituisce l'errore `Locked`, e l'interfaccia torna alla schermata di sblocco.

### 2.4 Eventi dal Rust all'interfaccia

- `vault-locked`, con il motivo (manuale, inattività, risveglio del sistema, chiusura della finestra o errore) e l'esito del salvataggio fatto al blocco (§3.3): nessuno, riuscito, oppure fallito con il codice.
- `save-warning`: un salvataggio è riuscito ma non è stato confermato su disco (`SavedNotSynced`); l'interfaccia mostra un avviso che resta finché un salvataggio successivo non viene confermato.

### 2.5 Che cosa attraversa il confine

| Direzione | Che cosa | Quando |
| --- | --- | --- |
| interfaccia → Rust | password principale | solo all'invio, in `vault_create` e `vault_unlock` |
| interfaccia → Rust | valori dei campi, compresi i segreti scritti dall'utente | solo all'invio, in `entry_add` e `entry_update` |
| interfaccia → Rust | id, chiavi dei campi, segnali di attività | quando servono |
| Rust → interfaccia | stato, nome della cassaforte, righe dell'elenco (classe E) | all'apertura e dopo le modifiche |
| Rust → interfaccia | campi D di una voce | quando la si apre |
| Rust → interfaccia | il valore di un campo S | solo con Mostra |
| Rust → interfaccia | esiti, avvisi, codici di errore, eventi | quando servono |

**Non attraversano mai il confine:**

- la password principale dal Rust verso l'interfaccia;
- DEK, KEK, chiavi degli allegati e qualsiasi byte cifrato;
- i record grezzi, cioè tutte le voci insieme con i segreti;
- i valori dei campi S copiati negli appunti;
- il percorso completo della cassaforte: le finestre di scelta le apre il Rust, e all'interfaccia arriva solo il nome. Il percorso sta nella configurazione dell'app (§3.4);
- dettagli degli errori: solo un codice, perché `VaultError` non contiene dati, per costruzione.

### 2.6 Permessi Tauri

- **Comandi:** ogni comando del §2.3 ha un permesso suo, dichiarato in `build.rs` (manifest dell'app di `tauri-build`), e la capability della finestra principale elenca esattamente questi.
- **Permessi di base:** si sostituisce `core:default` con i soli permessi che servono, cioè ricevere eventi e chiudere la finestra. Niente plugin `fs`, `shell`, `http`, né il plugin clipboard lato JavaScript.
- **Già in vigore e invariati:** la CSP restrittiva, `withGlobalTauri: false` e `freezePrototype` di `tauri.conf.json`.
- **Test:** un test confronta l'elenco dei comandi registrati con quello dei permessi, così un comando nuovo non può passare inosservato.

### 2.7 Errori

Il Rust traduce `VaultError`, gli errori di validazione delle voci e `Locked` in un codice, per esempio `WrongPasswordOrTampered`, `InvalidIban` o `ReopenRequired`. L'interfaccia ha una tabella di messaggi in italiano. Due casi richiedono un comportamento preciso:

- **`ReopenRequired`:** l'interfaccia blocca la cassaforte e chiede di riaprirla. Dopo un cambio di password, quando arriverà, si proveranno entrambe le password (design v1, §9).
- **`ModifiedOnDisk`:** un altro programma ha cambiato la cassaforte. Il salvataggio si ferma, e l'interfaccia invita a chiudere e riaprire, senza sovrascrivere.

### 2.8 Finestra e webview

- **Protezione dalle catture dello schermo.** La finestra principale ha `contentProtected: true` in `tauri.conf.json`:
  - su Windows Tauri usa `SetWindowDisplayAffinity`, e la finestra non compare in screenshot, registrazioni e condivisioni dello schermo (nera sulle versioni precedenti a Windows 10 2004);
  - su macOS usa `NSWindow.sharingType = none`. Le versioni recenti di macOS non la rispettano con tutte le API di cattura, quindi la protezione non è garantita e va verificata sulla versione in uso (§10);
  - su Linux non ha effetto.

  Il prezzo: anche l'utente non può fotografare o condividere la finestra, per esempio per farsi aiutare a distanza. È accettato, perché la finestra mostra segreti.
- **Strumenti per sviluppatori disattivati nelle build di rilascio.** In Tauri 2 il webview li offre nelle build di debug e, in quelle di rilascio, solo se è attiva la feature `devtools` della crate `tauri`. Un controllo nella CI fallisce se:
  - nelle feature risolte di `tauri` per `src-tauri` compare `devtools` (`cargo tree -e features`);
  - in `tauri.conf.json` una finestra ha `devtools: true`;
  - nel codice del guscio compare una chiamata a `open_devtools`.

## 3. Blocco automatico

### 3.1 Quando si blocca

- **Manuale:** pulsante sempre visibile e scorciatoia Cmd/Ctrl+L.
- **Inattività:** 5 minuti di default; scelte possibili 1, 5, 15 o 30 minuti, senza "mai". Finché non esiste la schermata delle impostazioni, vale il default.
- **Risveglio del sistema:** il Rust confronta due orologi, quello monotono (`Instant`) e quello di sistema (`SystemTime`), a ogni controllo, cioè ogni 5 secondi (§3.2):
  - **soglia:** se tra due controlli l'orologio di sistema è avanzato di **almeno 30 secondi più** di quello monotono, il computer è stato sospeso, e la cassaforte si blocca subito con il motivo "risveglio";
  - **perché 30 secondi:** ritardi dello scheduler e carico del sistema fanno avanzare entrambi gli orologi, quindi non creano differenze. Le correzioni dell'ora via NTP sono di norma sotto il secondo. Uno spostamento manuale dell'orologio in avanti di oltre 30 secondi blocca la cassaforte, ed è un falso positivo innocuo;
  - un salto **all'indietro** dell'orologio di sistema non blocca: si riparte dai valori attuali;
  - **perché serve:** se `Instant` conti o no il tempo di sospensione dipende dalla piattaforma (documentazione di `std::time::Instant`); su macOS e Linux non lo conta. Senza questo controllo, lì un'ora di sospensione non conterebbe come inattività. Dove `Instant` conta anche la sospensione, il controllo non scatta, ma basta il timer di inattività per sospensioni più lunghe del tempo di blocco.
- **Chiusura della finestra o uscita dall'app.**
- **Blocco dello schermo del sistema:** non c'è un'API comune in Tauri, quindi richiederebbe codice per piattaforma o un plugin. Fuori da questa fase, salvo decisione diversa (§11, decisione 7).

### 3.2 Chi decide

Solo il Rust. Un thread controlla ogni 5 secondi l'ultima attività e blocca quando il tempo è scaduto secondo **uno qualsiasi** dei due orologi (un salto indietro dell'orologio di sistema non conta). Il tempo riparte da zero solo con un'attività reale:

- un comando dell'interfaccia che corrisponde a un'azione dell'utente;
- `activity`, che l'interfaccia invia su tastiera, mouse e tocco, al massimo ogni 15 secondi.

Le richieste automatiche dell'interfaccia non contano: se l'interfaccia si blocca o viene manomessa, il timer continua a correre.

### 3.3 Che cosa fa il blocco

1. Se il contenuto degli appunti è ancora quello copiato dalla cassaforte, li svuota (§4).
2. Se c'è una modifica non salvata (perché il salvataggio precedente è fallito), prova a salvarla una volta. Se invece l'ultimo salvataggio non era confermato su disco, lo ripete una volta. Poi blocca comunque, e l'esito compare nella schermata di sblocco.
3. Chiude la cassaforte: `UnlockedVault::lock()` azzera chiavi e record e rilascia `.lock`. Le voci decifrate del guscio, in tipi `Zeroizing`, vengono azzerate.
4. Invia `vault-locked` con il motivo.
5. L'interfaccia cancella i valori mostrati e svuota i moduli. Poi smonta le schermate dell'elenco e mostra lo sblocco.

### 3.4 Configurazione dell'app

È un piccolo file nella cartella di configurazione dell'app, fuori dalla cassaforte e non cifrato. La cartella prende il nome dall'identificativo dell'app, `io.github.blindprotection` (revisione 5): su macOS è `~/Library/Application Support/io.github.blindprotection`. Contiene:

- il percorso dell'ultima cassaforte;
- il tempo di blocco;
- l'ultima generazione vista per ogni `vault_id`, per l'avviso del §3.5. Si ricordano al massimo 1 000 cassaforti; oltre, si dimentica quella con la generazione più bassa.

Non contiene nulla del contenuto. Chi ha accesso al disco vede però dove sta la cassaforte e quante volte è stata salvata, ed è da dire tra i limiti (§10). Si scrive in modo atomico (file temporaneo e `rename`); se non si riesce a scriverlo, la cassaforte funziona lo stesso e l'interfaccia lo segnala.

### 3.5 Avviso di versione precedente

È la difesa della fase 1 contro il ritorno a una versione precedente (design v1, §12). È un **avviso, non un blocco**: la cassaforte si apre comunque.

- **All'apertura:** il guscio confronta la generazione del file con quella ricordata per lo stesso `vault_id`. Se è più bassa, `vault_unlock` restituisce l'avviso `OlderVersion`, con le due generazioni.
- **Nell'interfaccia:** un riquadro che resta in cima all'elenco: "Questa cassaforte è più vecchia dell'ultima versione aperta su questo dispositivo. Se non hai rimesso tu una copia, qualcuno potrebbe averla sostituita." Due azioni: "Ho rimesso io una copia" (`vault_accept_older`) e "Chiudi la cassaforte".
- **Generazione ricordata:** si aggiorna al valore più alto visto, dopo ogni apertura senza avviso, dopo ogni salvataggio riuscito e dopo `vault_accept_older`. Finché l'avviso è attivo, la generazione ricordata non scende.
- **Il primo salvataggio** dopo l'avviso porta la generazione del file a quella attuale più 1, che può restare sotto quella ricordata: l'avviso si ripete alla prossima apertura finché l'utente non lo accetta. È voluto.
- **Limiti:** su un altro dispositivo, o dopo aver cancellato la configurazione dell'app, non c'è nulla da confrontare (§10).

## 4. Appunti svuotati dopo la copia

- **Chi copia:** `field_copy` legge il valore nel Rust e lo mette negli appunti, quindi il JavaScript non lo vede mai. Vale per tutti i campi, anche D, così il comportamento è uniforme.
- **Quando si svuotano:** dopo 30 secondi, al blocco e all'uscita dall'app.
- **Solo se il contenuto è ancora il nostro:** se l'utente nel frattempo ha copiato altro, il Rust non lo cancella. Per saperlo:
  - su macOS confronta il `changeCount` degli appunti con quello letto subito dopo la copia, senza tenere copie del valore;
  - su Windows e Linux confronta il contenuto attuale con la copia che tiene in un `Zeroizing<String>`.
- **Contenuto riservato:** si marca il contenuto come riservato, così gestori di appunti e cronologia lo saltano. Il supporto è verificato sul codice sorgente.
  - **macOS, senza `arboard`:** il guscio scrive gli appunti con `objc2-app-kit` 0.3, già nell'albero delle dipendenze. Le funzioni che servono sono tutte sicure, senza `unsafe`: `NSPasteboard::generalPasteboard`, `prepareForNewContentsWithOptions`, `setString_forType`, `changeCount` e `clearContents`.
    - I passi sono tre:
      1. `prepareForNewContentsWithOptions(CurrentHostOnly)`: gli appunti si svuotano e il contenuto che segue resta su questo Mac;
      2. `setString_forType` scrive una stringa vuota come `org.nspasteboard.ConcealedType`, la convenzione rispettata dai gestori di appunti di terze parti;
      3. `setString_forType` scrive il valore come `public.utf8-plain-text`.
    - **Il contrassegno prima del valore** (passo B): così non c'è un istante in cui il valore è negli appunti senza contrassegno, e un gestore che legge subito dopo il passo 1 non lo trova. Se una scrittura fallisce, gli appunti si svuotano.
    - **Nomi dei tipi:** si costruiscono con `NSString::from_str`. Le costanti di AppKit come `NSPasteboardTypeString` sono `extern static`, e leggerle richiederebbe `unsafe`.
    - **Prova** (16/12/2026): un programma con `#![forbid(unsafe_code)]` compila con `objc2-app-kit` 0.3.2 e `objc2-foundation` 0.3.2, senza feature predefinite e con le sole `NSPasteboard` e `NSString`. Su un pasteboard con nome unico, per non toccare gli appunti dell'utente, le due scritture riescono e i tre tipi sono presenti. Il `changeCount` cresce solo con la preparazione e con lo svuotamento, e `clearContents` toglie il valore.
    - **Prova su dispositivi veri** (17/12/2026, macOS 27.2.1, build 26B131): fatta a mano con un Mac e un iPhone vicino dello stesso account. Sul Mac gira il test ignorato `prova_a_mano_appunti_universali` del guscio, che copia una frase di prova con lo stesso codice dell'app e dopo 30 secondi svuota gli appunti.
      - **Controllo:** un testo copiato da Note arriva sull'iPhone, quindi Handoff è attivo e funziona.
      - **Copia del guscio:** la frase si incolla sul Mac ma non compare sull'iPhone.
      - **Dopo i 30 secondi:** il test segnala "Appunti svuotati", e incollando sul Mac non esce nulla.
  - **Windows, con `arboard` 3.7:** tutte e tre le esclusioni, cioè i formati `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0` e `CanUploadToCloudClipboard = 0`, cioè niente monitoraggio, niente cronologia (Win+V) e niente appunti nel cloud;
  - **Linux, con `arboard` 3.7:** il suggerimento `x-kde-passwordManagerHint = secret` su ogni copia, rispettato da KDE; altri gestori di appunti possono ignorarlo.
    - **Wayland senza la feature `wayland-data-control`:** `arboard` usa sempre il protocollo X11. In una sessione Wayland funziona attraverso XWayland, e il compositore passa il contenuto alle app Wayland. Se il suggerimento attraversi questo passaggio fino a un gestore di appunti Wayland non è verificato. Senza XWayland la copia non è disponibile, e l'interfaccia lo dice.
    - **Dopo l'uscita dall'app:** il contenuto lo serve il processo dell'app. Con il suggerimento attivo, quando l'app rilascia gli appunti `arboard` non lo passa al gestore degli appunti, e il contenuto sparisce. Resta solo se un gestore lo ha già salvato ignorando il suggerimento.
- **Appunti universali di Apple.** Con Handoff attivo, macOS copia gli appunti anche sugli altri dispositivi Apple dello stesso account iCloud vicini. Lo evita l'opzione `NSPasteboardContentsCurrentHostOnly` ("solo questo dispositivo"), che `arboard` non offre e il codice per macOS qui sopra usa a ogni copia.
  - La prova del passo B, qui sopra, mostra che sulla versione provata basta, quindi l'avviso non serve.
  - Se un'altra versione di macOS si comportasse diversamente, si torna all'avviso: alla prima copia l'app spiega che con Handoff attivo il valore può arrivare sugli altri dispositivi Apple, e come disattivarlo (Impostazioni di Sistema → Generali → AirDrop e Handoff). Il limite tornerebbe allora nel §10.
- **Thread:** su macOS le chiamate agli appunti si fanno sul thread principale, con `run_on_main_thread` di Tauri, come fa AppKit per l'interfaccia.
- **Nell'interfaccia:** un messaggio "Copiato, si cancella tra 30 secondi" con un conto alla rovescia.

**Limiti** (§10): durante quei 30 secondi qualsiasi programma può leggere gli appunti. Il valore passato al sistema (una `NSString` su macOS, i buffer di `arboard` altrove) non si può azzerare. Se il sistema sincronizza gli appunti tra dispositivi, o li salva in una cronologia che ignora il contrassegno, il valore può finire altrove prima della cancellazione.

## 5. Password e segreti nel JavaScript

Il JavaScript non può azzerare le stringhe, e il passaggio a Tauri ne fa copie (design v1, §12). Le regole servono a ridurre il numero di copie e il loro tempo di vita.

### 5.1 Regole per i campi di input

Valgono per la password principale e per ogni campo S (password, IBAN, numeri di documento e di polizza, note):

1. **Input non controllati.** Niente `value` né `onChange` legati a React: la password non entra mai nello stato (`useState`, context, store). La si legge con un `ref` al momento dell'invio e la si passa direttamente al comando Tauri, senza variabili intermedie.
2. **Campo svuotato subito dopo l'invio**, in un `finally`, anche se il comando fallisce. Con un errore l'utente la riscrive.
3. **Attributi del campo:**
   - `type="password"` per la password principale e per il campo password delle voci;
   - per tutti i campi S, `autocomplete="off"`, `autocorrect="off"`, `autocapitalize="off"` e `spellcheck="false"`, perché le tastiere non imparino i segreti e il webview non offra di salvarli.
4. **Nessun controllo dal vivo.** Niente indicatore di robustezza mentre si scrive: richiederebbe di leggere il valore a ogni tasto. Le regole si mostrano come testo, e le controlla il Rust all'invio (§5.2).
5. **Mai fuori dal campo e dalla chiamata:**
   - non in URL, `localStorage`, `sessionStorage` o IndexedDB;
   - non in `console`, né in messaggi di errore o titoli della finestra.
6. **Conferma della password:** anche il secondo campo si invia al Rust, che le confronta. Così le regole stanno in un posto solo.

### 5.2 Regole sul contenuto della password principale

Controllate da bp-core (nuova funzione, §7) su `vault_create`, e in futuro sul cambio di password:

- almeno **12 caratteri** dopo la normalizzazione NFC; al massimo 1 000;
- nessun obbligo di maiuscole, numeri o simboli: secondo le linee guida attuali (NIST SP 800-63B) conta la lunghezza, e il consiglio nell'interfaccia è una frase di quattro o cinque parole.

- **non tra le password più comuni:** bp-core contiene un elenco di **1 000 password comuni di almeno 12 caratteri**, come dati, senza dipendenze:
  - **fonte:** `Pwdb_top-1000000.txt` di SecLists ([danielmiessler/SecLists](https://github.com/danielmiessler/SecLists), commit `138fe7d`), che riprende i dati di [ignis-sec/Pwdb-Public](https://github.com/ignis-sec/Pwdb-Public): password ordinate per frequenza in raccolte di credenziali trapelate. Entrambi i progetti hanno licenza MIT, compatibile con la GPL-3.0; le due licenze e i passi dell'estrazione stanno accanto ai dati, in `crates/bp-core/data/`;
  - **estrazione:** si scorre il file in ordine di frequenza; ogni riga si normalizza in NFC e si porta in minuscolo; si tengono le righe di almeno 12 caratteri fatte solo di caratteri ASCII stampabili, senza ripetizioni, fino a 1 000. Si scartano i resti della raccolta che non sono password: la notazione `$hex[…]` di hashcat, i frammenti di indirizzi web (righe con `//`) e gli indirizzi email, che è meglio non ridistribuire. Sono 5 righe, e si arriva così alla riga 75 477 del file;
  - **confronto:** la password, normalizzata in NFC e portata in minuscolo, non deve comparire nell'elenco. Ricerca binaria su un elenco ordinato;
  - l'elenco è pubblico e non contiene nulla dell'utente; non sostituisce il controllo delle password trapelate della fase 2.

### 5.3 Valori in arrivo dal Rust

- **Mostra:** il valore di `field_reveal` si scrive direttamente nel DOM con un `ref` (`textContent`), mai nello stato di React. Si cancella dopo 20 secondi, quando si chiude la voce, quando si nasconde e al blocco.
- **Righe dell'elenco e campi D:** possono stare nello stato di React, perché non sono segreti. Al blocco si cancellano, ma restano in memoria finché il garbage collector non li libera (§10).

### 5.4 Come si verifica

- **Componenti:** due soli componenti gestiscono i segreti, `CampoSegreto` per l'input e `ValoreSegreto` per Mostra. Le regole stanno lì.
- **Controllo nella CI:** una ricerca, senza nuove dipendenze, fallisce se in `ui/src` compaiono `console.`, `localStorage`, `sessionStorage`, `indexedDB` o `dangerouslySetInnerHTML`. Dal passo C vieta anche `innerHTML`, `outerHTML`, `insertAdjacentHTML` e `document.write`, perché i valori si mostrano sempre come testo (§1.6).

## 6. Schermate minime

```text
avvio ─► nessuna cassaforte nota ─► Crea cassaforte ─────────────┐
     └─► cassaforte nota ─────────► Sblocca ──────────────────────┤
                                       ▲                          ▼
                                       └── blocco ◄──── Elenco (con dettaglio) ◄─► Aggiungi voce
```

### 6.1 Crea cassaforte

- **Introduzione:** una frase su che cosa succede: la cassaforte è una cartella cifrata sul dispositivo, e nessuno può aprirla senza la password.
- **Luogo:** il pulsante "Scegli dove salvarla" apre la finestra di sistema dal Rust. La proposta predefinita è la cartella Documenti, con il nome `Blind Protection.bpvault`.
- **Password e conferma:** due campi S, con le regole scritte sotto (§5.2).
- **Avviso obbligatorio, con una casella da spuntare:** "Se dimentichi la password, i dati sono persi: nessuno, nemmeno noi, può recuperarli."
- **Durante la creazione:** "Sto creando la cassaforte…", per il secondo circa di Argon2id.
- **Esiti:**
  - con `SavedNotSynced`, un avviso;
  - con un errore, il messaggio in italiano e i campi password vuoti;
  - con `AlreadyExists`, la proposta di scegliere un altro nome.
- **"Apri una cassaforte esistente"** (passo C): un link sotto il modulo, con `vault_open_other`. Serve a chi ha già una cassaforte ma su questo dispositivo non ne è nota nessuna, per esempio dopo aver cancellato la configurazione dell'app. La cassaforte scelta si apre poi dalla schermata di sblocco.

### 6.2 Sblocca

- **Contenuto:** il nome della cassaforte, un campo password, il pulsante "Apri" e il link "Apri un'altra cassaforte".
- **Messaggi di errore:**
  - "Password sbagliata, oppure il file è stato modificato": i due casi sono indistinguibili per costruzione;
  - "La cassaforte è già aperta in un'altra finestra o app";
  - "Questa cartella non è una cassaforte", oppure "è stata creata da una versione più recente dell'app".
- **Dopo un blocco:** una riga ne dice il motivo, per esempio "Bloccata dopo 5 minuti di inattività", ed eventualmente l'esito del salvataggio fatto prima di bloccare.

### 6.3 Elenco, con il dettaglio di una voce

- **In alto:**
  - il nome della cassaforte;
  - la ricerca, che filtra nell'interfaccia su titolo e sottotitolo;
  - i filtri per tipo: Tutte, Password, Documenti, Polizze, Conti, Contatti;
  - "Aggiungi";
  - "Blocca".
- **L'elenco:** icona del tipo, titolo e sottotitolo, ordinato per titolo. Con la cassaforte vuota, un invito ad aggiungere la prima voce.
- **Il dettaglio,** in un pannello accanto all'elenco su desktop, in una pagina su schermi stretti:
  - i campi D;
  - i campi S come `••••••••`, con "Mostra" e "Copia";
  - "Elimina", con conferma.
- **Voci da verificare** (§1.6):
  - nella riga, un'icona con il testo "Da verificare";
  - in alto, finché ce ne sono, un avviso con il loro numero: "Alcune voci hanno valori che questa versione non accetta più così come sono: aprile per correggerli";
  - nel dettaglio, sotto ogni campo segnalato, il problema in italiano. Si corregge un campo alla volta.
- **Avviso persistente** se l'ultimo salvataggio non è confermato (`save-warning`).

### 6.4 Aggiungi voce

- **Primo passo:** la scelta del tipo, con cinque pulsanti grandi.
- **Il modulo:** i campi del tipo (§1.2), con il titolo per primo e i campi S come `CampoSegreto`. Le date usano `input type="date"`; l'IBAN si mostra a gruppi di quattro mentre si scrive.
- **Salva:** chiama `entry_add`. Gli errori di validazione arrivano dal Rust con il nome del campo e compaiono sotto il campo giusto; i campi S si svuotano anche in caso di errore (§5.1).
- **Dopo il salvataggio:** la nuova voce si apre nel dettaglio.

### 6.5 Accessibilità minima

- **Etichette:**
  - ogni campo ha un'etichetta visibile collegata (`<label for>`);
  - l'obbligatorietà si scrive nel testo ("obbligatorio"), non solo con un colore o un asterisco;
  - i pulsanti con un'icona hanno un nome accessibile che dice il campo, per esempio "Copia la password", "Mostra l'IBAN".
- **Errori:**
  - il testo dell'errore sta sotto il campo, collegato con `aria-describedby`;
  - il riepilogo è annunciato con `role="alert"`;
  - il fuoco va sul primo campo con un errore.
- **Tastiera:**
  - tutto si fa con la tastiera: Tab e Maiusc+Tab in un ordine logico, Invio per inviare, Esc per chiudere il dettaglio e le conferme;
  - fuoco sempre visibile, nessuna trappola per il fuoco;
  - scorciatoie: Cmd/Ctrl+L per bloccare.
- **Contrasto e colore:**
  - livello WCAG 2.1 AA: almeno 4,5:1 per il testo, 3:1 per testo grande, componenti e indicatore del fuoco;
  - nessuna informazione affidata solo al colore: tipi di voce e avvisi hanno anche icona e testo.
- **Lettori di schermo:**
  - `lang="it"` nella pagina;
  - un campo segreto nascosto si annuncia come "nascosto", non come una serie di punti;
  - "Copiato", il conto alla rovescia degli appunti e il blocco si annunciano con `aria-live="polite"`.
- **Altro:**
  - la pagina resta usabile con lo zoom al 200 %;
  - bersagli di almeno 24 × 24 pixel;
  - animazioni ridotte con `prefers-reduced-motion`.
- **Tempi:** il blocco automatico e il valore mostrato per 20 secondi sono limiti di tempo per sicurezza, ammessi dalle WCAG. Il primo si regola e il secondo si ripete con "Mostra".
- **Verifica, nella PR del passo C:** un percorso completo fatto solo con la tastiera e una prova con VoiceOver su macOS. I rapporti di contrasto si scrivono accanto ai colori nel CSS.

## 7. Aggiunte a bp-core

- **Modulo `entries`** (§1.4–1.6): tipi, controlli, lettura e scrittura del formato dei record. La lettura è severa sulla struttura e tollerante sul contenuto, con le voci da verificare. Ha test e un nuovo target di fuzzing `records`.
- **`check_password_rules(&Password) -> Result<(), PasswordRuleError>`** (§5.2), con gli errori `TooShort`, `TooLong` e `Common`. L'elenco delle password comuni sta in `crates/bp-core/data/password-comuni.txt`, incluso con `include_str!`; un test verifica che sia ordinato, senza ripetizioni, ASCII, di 1 000 righe, tutte di almeno 12 caratteri.
- **`UnlockedVault::vault_id()` e `UnlockedVault::generation()`**, in sola lettura, per l'avviso di ritorno a una versione precedente. Nessuno dei due è un segreto: `vault_id` è scritto in chiaro nell'intestazione.

Il formato `.bpvault` v1 e le funzioni esistenti non cambiano.

## 8. Guscio Tauri

- **Dipendenza da bp-core:** `src-tauri` dipende da `bp-core` per percorso, così la CI controlla anche il guscio.
- **Struttura:** i comandi sono funzioni sottili. La logica (sessione, blocco, appunti, traduzione degli errori) sta in moduli Rust testabili senza Tauri, con un orologio iniettabile per provare il blocco senza aspettare minuti veri.
- **Regole come in bp-core:** nessun `unwrap()` o `expect()` (già imposto dai lint del guscio) e nessun segreto in log o messaggi.

## 9. Dipendenze approvate

Nessuna per bp-core. Per il guscio e l'interfaccia, tutte approvate:

| Dipendenza | Dove | A che cosa serve | Note |
| --- | --- | --- | --- |
| `serde` (con `derive`) e `serde_json` | src-tauri | tipi dei comandi e file di configurazione | già nell'albero tramite `tauri`; diventerebbero dirette |
| `zeroize` | src-tauri | voci decifrate e copia degli appunti | già usata da bp-core |
| `tauri-plugin-dialog` | src-tauri | finestre di sistema per scegliere la cartella | plugin ufficiale di Tauri; si usa solo dal Rust, senza permessi per il JavaScript |
| `arboard` 3.7 | src-tauri, solo Windows e Linux | scrivere e svuotare gli appunti dal Rust | **approvata** (16/12/2026), con tutte le esclusioni del §4. MIT OR Apache-2.0; la usa anche il plugin ufficiale degli appunti. Senza feature predefinite e senza Wayland, come dipendenza `cfg(any(target_os = "windows", target_os = "linux"))` (passo B: così non entra nelle build per altri sistemi). Approvate anche le crate collegate: su Windows `clipboard-win` ed `error-code`; su Linux `x11rb`, `x11rb-protocol`, `gethostname`, `rustix` e `linux-raw-sys`. Confermate con `cargo tree` nel passo B. `errno` compare nel `Cargo.lock` perché `rustix` la usa su altre piattaforme, ma non si compila su nessuno dei sistemi dell'app (macOS, Windows e Linux, x86_64 e aarch64) |
| `objc2-app-kit` 0.3.2 | src-tauri, solo macOS | appunti con "solo questo dispositivo" e "riservato" (§4) | **approvata** (16/12/2026) come dipendenza diretta `cfg(target_os = "macos")`, senza feature predefinite e con la sola feature `NSPasteboard`, l'unica che serve agli appunti. Si usa senza `unsafe`, come conferma la prova del §4. Zlib OR Apache-2.0 OR MIT; già nel `Cargo.lock` tramite Tauri, nessuna crate nuova |
| `objc2-foundation` 0.3.2 | src-tauri, solo macOS | `NSString` per i valori e i nomi dei tipi | **approvata** (16/12/2026) come dipendenza diretta `cfg(target_os = "macos")`, senza feature predefinite e con la sola feature `NSString`. MIT, dello stesso progetto di `objc2-app-kit`; già nel `Cargo.lock` tramite Tauri, nessuna crate nuova |
| `@tauri-apps/api` | ui | `invoke` e ricezione degli eventi | pacchetto ufficiale; senza, servirebbe un'API interna non documentata |

Le feature indicate sono quelle che il guscio chiede. Nell'app compilata possono essercene di più, perché Cargo unisce le feature chieste da tutte le crate, e Tauri ne chiede altre per le stesse dipendenze; il guscio non ne aggiunge.

## 10. Limiti di questa fase

Si aggiungono a quelli del design v1, §12:

- **Valori nell'interfaccia:** i valori scritti nei moduli e quelli mostrati con Mostra esistono in JavaScript e nel passaggio a Tauri, dove non si possono azzerare. Le regole del §5 ne riducono numero e durata, ma non li eliminano.
- **Righe dell'elenco e campi aperti:** restano nella memoria del webview finché il garbage collector non li libera, anche dopo il blocco.
- **Appunti:** finestra di 30 secondi, e possibile sincronizzazione o cronologia del sistema (§4). In particolare:
  - **appunti universali di Apple:** evitati con `NSPasteboardContentsCurrentHostOnly` (§4). Nella prova a mano del 17/12/2026, su macOS 27.2.1, la frase copiata dal guscio non è arrivata sull'iPhone, mentre una copia di controllo da Note sì. La prova vale per quella versione e per una sola coppia di dispositivi; se su un'altra versione non bastasse, il limite torna qui con l'avviso del §4;
  - **Linux:** il contrassegno "riservato" lo rispetta solo KDE.
- **Catture dello schermo:** la protezione della finestra non ha effetto su Linux e non è garantita sulle versioni recenti di macOS (§2.8). Chi controlla il dispositivo può comunque fotografare lo schermo con un altro apparecchio.
  - **Prova a mano su macOS 27.2.1** (17/12/2026, build 26B131):
    - screenshot della finestra con Cmd+Shift+4: l'app non compare;
    - registrazione dello schermo con Cmd+Shift+5: **non verificata**.
  - Le condivisioni dello schermo e i programmi di cattura di altri produttori non sono stati provati.
- **Blocco:** non scatta quando si blocca lo schermo del sistema senza sospensione, finché non c'è un'integrazione per piattaforma. Resta il timer di inattività.
- **Configurazione in chiaro:** il file rivela dove sta la cassaforte e quante volte è stata salvata.
- **Avviso di versione precedente:** funziona solo sul dispositivo che ricorda la generazione, e solo finché la configurazione dell'app non viene cancellata (§3.5). Chi può scrivere sul disco può anche modificare la configurazione.
- **Garanzie del Rust sulla memoria:** nel guscio la serializzazione verso l'interfaccia (JSON) produce buffer che non vengono azzerati, per i soli dati che attraversano il confine.

## 11. Decisioni approvate

Revisione 1 (16 dicembre 2026), con le modifiche richieste:

1. **Formato dei record** binario e versionato, scritto in bp-core senza nuove dipendenze (§1.4).
2. **Campi e classi** delle cinque voci come nel §1.2, con le note sempre segrete.
3. **Comandi ed eventi** del §2.3–2.4, con la copia fatta nel Rust e i segreti mostrati un campo alla volta.
4. **Blocco automatico:** 5 minuti di default, senza "mai"; blocco al risveglio dalla sospensione, con la soglia del §3.1; deciso solo dal Rust.
5. **Appunti:** svuotati dopo 30 secondi, solo se il contenuto è ancora il nostro, con il contrassegno "riservato" dove possibile.
6. **Password principale:** almeno 12 caratteri, senza regole di composizione, e **non tra le 1 000 password comuni** dell'elenco incluso in bp-core (§5.2). Il controllo delle password trapelate resta alla fase 2.
7. **Blocco con lo schermo del sistema:** rimandato, con il risveglio dalla sospensione come ripiego.
8. **Avviso di versione precedente:** da fare ora, come avviso e non come blocco (§3.5).
9. **Campi personalizzati:** rimandati a una versione successiva dei record.
10. **Dipendenze:** `serde`, `serde_json`, `zeroize`, `tauri-plugin-dialog` (solo dal Rust, nessun permesso al JavaScript) e `@tauri-apps/api`. `arboard` 3.7 approvata per Windows e Linux, senza feature predefinite e senza Wayland, con tutte le esclusioni e le crate collegate. Su macOS gli appunti si scrivono con `objc2-app-kit` 0.3.2 (feature `NSPasteboard`) e `objc2-foundation` 0.3.2 (feature `NSString`), dipendenze dirette solo su macOS, senza `unsafe`, con "solo questo dispositivo" e "riservato".

Aggiunte richieste con l'approvazione: protezione della finestra e strumenti per sviluppatori (§2.8), appunti universali di Apple (§4 e §10), soglia della sospensione (§3.1), accessibilità minima (§6.5).

Revisione 3 (16 dicembre 2026), approvata con le tre scelte proposte:

11. **Lettura dei record:** severa sulla struttura e tollerante sul contenuto (§1.6).
    - **In modifica** le regole del contenuto valgono solo per i campi che cambiano: gli altri restano come sono, anche se segnalati.
    - **Un campo obbligatorio mancante** è una regola del contenuto: la voce si carica ed è da verificare.
    - **I limiti di numero,** 10 000 voci e 1 000 allegati per voce, restano errori di struttura. Le lunghezze dei valori non hanno limiti in lettura oltre i byte presenti.

Revisione 4 (16 dicembre 2026), proposta nel passo B e approvata:

12. **Guscio Tauri.**
    - **Nuovo comando `vault_choose_location`** (§2.3). Il §6.1 ha un pulsante "Scegli dove salvarla" separato dalla password, che la tabella dei comandi non prevedeva. Con un comando a parte la password non resta nel guscio mentre la finestra di sistema è aperta.
    - **Appunti di macOS:** il contrassegno "riservato" si scrive prima del valore (§4).
    - **`arboard`** come dipendenza solo di Windows e Linux, invece di "tutto tranne macOS" (§9).
    - **Al blocco** si ripete anche un salvataggio non confermato (§3.3); `vault-locked` porta l'esito (§2.4).
    - **Configurazione:** al massimo 1 000 cassaforti ricordate (§3.4).

Revisione 5 (17 dicembre 2026), proposta nel passo C e approvata:

13. **Interfaccia.**
    - **"Apri una cassaforte esistente"** anche nella schermata di creazione (§6.1).
    - **Controllo nella CI:** vietati anche `innerHTML`, `outerHTML`, `insertAdjacentHTML` e `document.write` (§5.4).
    - **Identificativo dell'app:** `io.github.blindprotection` al posto di `org.blindprotection.desktop` (§3.4). È `blindprotection.github.io`, il dominio dell'account del progetto, scritto al contrario, e vale anche per le future app per Android e iPhone. Senza `.app` in fondo: Tauri lo sconsiglia, perché su macOS la cartella della configurazione avrebbe l'estensione delle applicazioni e il Finder la mostrerebbe come un'app.

---

## Appendice A. Storia delle revisioni

| Revisione | Data | Cambiamenti |
| --- | --- | --- |
| 0 | 16/12/2026 | Proposta: modello dei dati, confine, blocco, appunti, regole sul JavaScript, schermate minime. |
| 1 | 16/12/2026 | Approvata con modifiche: elenco di password comuni in bp-core, avviso di versione precedente subito, dipendenze approvate, `arboard` solo per Windows e Linux, appunti di macOS con `objc2-app-kit` e "solo questo dispositivo"; aggiunti protezione della finestra, strumenti per sviluppatori disattivati, appunti universali di Apple, soglia della sospensione, accessibilità. |
| 2 | 16/12/2026 | Passo A: codici e dettagli del formato dei record (§1.6), con la NFC sui campi elenco e dettaglio e i campi segreti esattamente come scritti; filtri dell'elenco delle password comuni (§5.2). Nessun cambiamento alle decisioni. |
| 3 | 16/12/2026 | Lettura dei record severa sulla struttura e tollerante sul contenuto: i valori fuori regola si caricano così come sono e la voce è da verificare; le regole del contenuto valgono in aggiunta e, per i campi indicati, in modifica (§1.4, §1.6); avvisi nell'interfaccia (§2.3, §6.3). Approvata con le tre scelte del §11, decisione 11. |
| 4 | 16/12/2026 | Passo B: comando `vault_choose_location`, contrassegno "riservato" prima del valore su macOS, `arboard` solo per Windows e Linux, ripetizione al blocco di un salvataggio non confermato, limite delle cassaforti ricordate. Approvata (§11, decisione 12). |
| 5 | 17/12/2026 | Passo C: "Apri una cassaforte esistente" nella schermata di creazione (§6.1), più usi vietati nel controllo della CI (§5.4), identificativo dell'app `io.github.blindprotection` (§3.4). Approvata (§11, decisione 13). |
