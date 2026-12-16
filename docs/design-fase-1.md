# Design: fase 1, la cassaforte nell'app

Stato: **PROPOSTA**, da approvare. Nessun codice scritto.

Si appoggia al formato `.bpvault` v1 e all'API di bp-core ([design-bpvault-v1.md](design-bpvault-v1.md)), che non cambiano. Il formato v1 lascia "opachi" i record dentro il file `vault`: questo documento ne definisce il contenuto (§1.4). A bp-core servono tre piccole aggiunte (§7). Le decisioni da prendere sono raccolte nel §11.

---

## 0. Perimetro

**Dentro questo documento:**

- il modello dei dati delle voci;
- il confine tra il guscio Tauri e l'interfaccia;
- il blocco automatico;
- gli appunti svuotati dopo la copia;
- le regole per la password e gli altri segreti nel JavaScript;
- le quattro schermate minime: crea cassaforte, sblocca, elenco con il dettaglio di una voce, aggiungi voce.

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

Tutti i testi sono UTF-8 validi e senza caratteri di controllo, salvo l'a capo nelle note. I limiti contano i caratteri, non i byte. I controlli (date, IBAN, valori ammessi) li fa bp-core quando la voce entra nella cassaforte, non l'interfaccia: l'interfaccia mostra solo l'errore che riceve.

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
- **Valori:** ogni valore rispetta i controlli del §1.2, e il titolo c'è sempre.
- **Limiti:** al massimo 10 000 voci; il totale resta comunque sotto il limite di 64 MiB del file `vault`.
- **Errori:** un'incoerenza dà `Corrupted`, come nel resto del contenuto. Una versione sconosciuta dà `UnsupportedVersion`.
- **Allegati mancanti:** un riferimento a un allegato che l'indice non contiene si toglie all'apertura e si segnala, ma non è un errore, perché la voce resta utile.
- **Serializzazione canonica:** campi in ordine e nessuna variante, così il fuzzing può verificare che rileggere e riscrivere dia gli stessi byte.

Cambiare questo formato richiederà una nuova versione dei record e una conversione testata, come per il formato del file (regola del progetto).

### 1.5 Dove vive

Un nuovo modulo `entries` in bp-core contiene i tipi (`Entry`, `EntryKind`, `FieldKey`), i controlli, la lettura e la scrittura del formato. Il motivo: bp-core è l'unico pezzo che vede i dati in chiaro, e ha già le regole per farlo bene (memoria azzerata, nessuna rete, niente `unsafe`, fuzzing). Ogni valore sta in un `Zeroizing<String>`, e la serializzazione usa un buffer `Zeroizing` di capacità calcolata in anticipo, come per il contenuto del file `vault` (design v1, §9.1).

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
| `vault_create` | password, conferma | nome, esito del salvataggio | la cartella si sceglie con la finestra di sistema aperta dal Rust (§2.5); controlla le regole sulla password (§5.2) |
| `vault_open_other` | — | nome | finestra di sistema per scegliere una cassaforte esistente; non la apre, la ricorda |
| `vault_unlock` | password | elenco delle voci (classe E), avvisi | errore uguale per password sbagliata e file manomesso (design v1) |
| `vault_lock` | — | — | blocco manuale (§3) |
| `entry_list` | — | elenco delle voci (classe E) | dopo ogni modifica |
| `entry_get` | id | campi D; per i campi S solo "compilato sì/no" | |
| `entry_add` | tipo, titolo, campi, note | riga dell'elenco della nuova voce, esito del salvataggio | controlli in bp-core; salva subito |
| `entry_update` | id, campi cambiati | come `entry_add` | un campo S lasciato vuoto resta com'è; per svuotarlo serve una richiesta esplicita |
| `entry_delete` | id | esito del salvataggio | conferma nell'interfaccia prima della chiamata |
| `field_reveal` | id, campo | il valore di **un** campo S | conta come attività; il valore torna nascosto dopo 20 s (§5.3) |
| `field_copy` | id, campo | — | copia nel Rust: il valore non attraversa il confine (§4) |
| `activity` | — | — | segnala attività dell'utente (§3), al massimo una volta ogni 15 s |

Ogni comando sulla cassaforte, se non c'è una sessione aperta, restituisce l'errore `Locked`, e l'interfaccia torna alla schermata di sblocco.

### 2.4 Eventi dal Rust all'interfaccia

- `vault-locked`, con il motivo: manuale, inattività, risveglio del sistema, chiusura della finestra o errore.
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

## 3. Blocco automatico

### 3.1 Quando si blocca

- **Manuale:** pulsante sempre visibile e scorciatoia Cmd/Ctrl+L.
- **Inattività:** 5 minuti di default; scelte possibili 1, 5, 15 o 30 minuti, senza "mai". Finché non esiste la schermata delle impostazioni, vale il default.
- **Risveglio del sistema:** il Rust confronta due orologi, quello monotono (`Instant`) e quello di sistema (`SystemTime`). Se l'orologio di sistema è andato avanti molto più di quello monotono, il computer è stato sospeso, e la cassaforte si blocca subito. Serve anche perché su macOS `Instant` si ferma durante la sospensione: senza questo controllo un'ora di sospensione non conterebbe come inattività.
- **Chiusura della finestra o uscita dall'app.**
- **Blocco dello schermo del sistema:** non c'è un'API comune in Tauri, quindi richiederebbe codice per piattaforma o un plugin. Fuori da questa fase, salvo decisione diversa (§11, decisione 7).

### 3.2 Chi decide

Solo il Rust. Un thread controlla ogni 5 secondi l'ultima attività e blocca quando il tempo è scaduto secondo **uno qualsiasi** dei due orologi (un salto indietro dell'orologio di sistema non conta). Il tempo riparte da zero solo con un'attività reale:

- un comando dell'interfaccia che corrisponde a un'azione dell'utente;
- `activity`, che l'interfaccia invia su tastiera, mouse e tocco, al massimo ogni 15 secondi.

Le richieste automatiche dell'interfaccia non contano: se l'interfaccia si blocca o viene manomessa, il timer continua a correre.

### 3.3 Che cosa fa il blocco

1. Se il contenuto degli appunti è ancora quello copiato dalla cassaforte, li svuota (§4).
2. Se c'è una modifica non salvata (perché il salvataggio precedente è fallito), prova a salvarla una volta. Poi blocca comunque, e l'esito compare nella schermata di sblocco.
3. Chiude la cassaforte: `UnlockedVault::lock()` azzera chiavi e record e rilascia `.lock`. Le voci decifrate del guscio, in tipi `Zeroizing`, vengono azzerate.
4. Invia `vault-locked` con il motivo.
5. L'interfaccia cancella i valori mostrati e svuota i moduli. Poi smonta le schermate dell'elenco e mostra lo sblocco.

### 3.4 Configurazione dell'app

È un piccolo file nella cartella di configurazione dell'app, fuori dalla cassaforte e non cifrato. Contiene:

- il percorso dell'ultima cassaforte;
- il tempo di blocco;
- se approvato (§11, decisione 8), l'ultima generazione vista per ogni `vault_id`, per l'avviso di ritorno a una versione precedente del design v1, §12.

Non contiene nulla del contenuto. Chi ha accesso al disco vede però dove sta la cassaforte, ed è da dire tra i limiti (§10).

## 4. Appunti svuotati dopo la copia

- **Chi copia:** `field_copy` legge il valore nel Rust e lo mette negli appunti, quindi il JavaScript non lo vede mai. Vale per tutti i campi, anche D, così il comportamento è uniforme.
- **Quando si svuotano:** dopo 30 secondi, al blocco e all'uscita dall'app.
- **Solo se il contenuto è ancora il nostro:** prima di svuotare, il Rust confronta il contenuto attuale con la copia che tiene in un `Zeroizing<String>`. Se l'utente nel frattempo ha copiato altro, non lo cancella.
- **Contenuto riservato:** dove il sistema lo permette, si marca il contenuto come riservato, così gestori di appunti e cronologia lo saltano:
  - su macOS il tipo `org.nspasteboard.ConcealedType`;
  - su Windows i formati che lo escludono dalla cronologia e dalla sincronizzazione nel cloud;
  - su Linux KDE il suggerimento `x-kde-passwordManagerHint`.

  Quali di questi offra la libreria scelta va verificato prima di approvarla (§9).
- **Nell'interfaccia:** un messaggio "Copiato, si cancella tra 30 secondi" con un conto alla rovescia.

**Limiti** (§10): durante quei 30 secondi qualsiasi programma può leggere gli appunti. Se il sistema sincronizza gli appunti tra dispositivi, o li salva in una cronologia che ignora il contrassegno, il valore può finire altrove prima della cancellazione.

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

Un controllo contro le password più comuni richiederebbe un dizionario, cioè una nuova dipendenza. È per la fase 2 (salute delle password), salvo decisione diversa (§11, decisione 6).

### 5.3 Valori in arrivo dal Rust

- **Mostra:** il valore di `field_reveal` si scrive direttamente nel DOM con un `ref` (`textContent`), mai nello stato di React. Si cancella dopo 20 secondi, quando si chiude la voce, quando si nasconde e al blocco.
- **Righe dell'elenco e campi D:** possono stare nello stato di React, perché non sono segreti. Al blocco si cancellano, ma restano in memoria finché il garbage collector non li libera (§10).

### 5.4 Come si verifica

- **Componenti:** due soli componenti gestiscono i segreti, `CampoSegreto` per l'input e `ValoreSegreto` per Mostra. Le regole stanno lì.
- **Controllo nella CI:** una ricerca, senza nuove dipendenze, fallisce se in `ui/src` compaiono `console.`, `localStorage`, `sessionStorage`, `indexedDB` o `dangerouslySetInnerHTML`.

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
- **Avviso persistente** se l'ultimo salvataggio non è confermato (`save-warning`).

### 6.4 Aggiungi voce

- **Primo passo:** la scelta del tipo, con cinque pulsanti grandi.
- **Il modulo:** i campi del tipo (§1.2), con il titolo per primo e i campi S come `CampoSegreto`. Le date usano `input type="date"`; l'IBAN si mostra a gruppi di quattro mentre si scrive.
- **Salva:** chiama `entry_add`. Gli errori di validazione arrivano dal Rust con il nome del campo e compaiono sotto il campo giusto; i campi S si svuotano anche in caso di errore (§5.1).
- **Dopo il salvataggio:** la nuova voce si apre nel dettaglio.

## 7. Aggiunte a bp-core

- **Modulo `entries`** (§1.4–1.5): tipi, controlli, lettura e scrittura del formato dei record. Ha test e un nuovo target di fuzzing `records`.
- **`check_password_rules(&Password) -> Result<(), PasswordRuleError>`** (§5.2).
- **`UnlockedVault::vault_id()` e `UnlockedVault::generation()`**, in sola lettura, per l'avviso di ritorno a una versione precedente. Nessuno dei due è un segreto: `vault_id` è scritto in chiaro nell'intestazione.

Il formato `.bpvault` v1 e le funzioni esistenti non cambiano.

## 8. Guscio Tauri

- **Dipendenza da bp-core:** `src-tauri` dipende da `bp-core` per percorso, così la CI controlla anche il guscio.
- **Struttura:** i comandi sono funzioni sottili. La logica (sessione, blocco, appunti, traduzione degli errori) sta in moduli Rust testabili senza Tauri, con un orologio iniettabile per provare il blocco senza aspettare minuti veri.
- **Regole come in bp-core:** nessun `unwrap()` o `expect()` (già imposto dai lint del guscio) e nessun segreto in log o messaggi.

## 9. Dipendenze da approvare

Nessuna per bp-core. Per il guscio e l'interfaccia:

| Dipendenza | Dove | A che cosa serve | Note |
| --- | --- | --- | --- |
| `serde` (con `derive`) e `serde_json` | src-tauri | tipi dei comandi e file di configurazione | già nell'albero tramite `tauri`; diventerebbero dirette |
| `zeroize` | src-tauri | voci decifrate e copia degli appunti | già usata da bp-core |
| `tauri-plugin-dialog` | src-tauri | finestre di sistema per scegliere la cartella | plugin ufficiale di Tauri; si usa solo dal Rust, senza permessi per il JavaScript |
| `arboard` | src-tauri | scrivere e svuotare gli appunti dal Rust | la usa anche il plugin ufficiale degli appunti; prima di approvarla va verificato quali contrassegni "riservato" supporti (§4) |
| `@tauri-apps/api` | ui | `invoke` e ricezione degli eventi | pacchetto ufficiale; senza, servirebbe un'API interna non documentata |

## 10. Limiti di questa fase

Si aggiungono a quelli del design v1, §12:

- **Valori nell'interfaccia:** i valori scritti nei moduli e quelli mostrati con Mostra esistono in JavaScript e nel passaggio a Tauri, dove non si possono azzerare. Le regole del §5 ne riducono numero e durata, ma non li eliminano.
- **Righe dell'elenco e campi aperti:** restano nella memoria del webview finché il garbage collector non li libera, anche dopo il blocco.
- **Appunti:** finestra di 30 secondi, e possibile sincronizzazione o cronologia del sistema (§4).
- **Blocco:** non scatta quando si blocca lo schermo del sistema senza sospensione, finché non c'è un'integrazione per piattaforma. Resta il timer di inattività.
- **Configurazione in chiaro:** il file rivela dove sta la cassaforte.
- **Garanzie del Rust sulla memoria:** nel guscio la serializzazione verso l'interfaccia (JSON) produce buffer che non vengono azzerati, per i soli dati che attraversano il confine.

## 11. Decisioni da prendere

1. **Formato dei record** binario e versionato, scritto in bp-core senza nuove dipendenze (§1.4). L'alternativa, `serde` con un formato come postcard, porta nuove dipendenze e copie non azzerate.
2. **Campi e classi** delle cinque voci come nel §1.2, con le note sempre segrete.
3. **Comandi ed eventi** del §2.3–2.4, con la copia fatta nel Rust e i segreti mostrati un campo alla volta.
4. **Blocco automatico:** 5 minuti di default, senza "mai"; blocco al risveglio dalla sospensione; deciso solo dal Rust.
5. **Appunti:** svuotati dopo 30 secondi, solo se il contenuto è ancora il nostro, con il contrassegno "riservato" dove possibile.
6. **Password principale:** almeno 12 caratteri, senza regole di composizione; il controllo contro le password comuni passa alla fase 2.
7. **Blocco con lo schermo del sistema:** rimandato, con il risveglio dalla sospensione come ripiego.
8. **Avviso di ritorno a una versione precedente** con la generazione ricordata nella configurazione dell'app (§3.4): da fare ora, o rimandare.
9. **Campi personalizzati:** rimandati a una versione successiva dei record.
10. **Dipendenze** del §9, ciascuna da approvare.
