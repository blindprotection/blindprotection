# Design: la beta per Mac

Stato: **APPROVATO** (revisione 5, 18 dicembre 2026). La revisione 6, una correzione del §4.9 trovata con la pull request del punto 3, è in attesa di approvazione. La revisione 0, proposta il 17 dicembre, è approvata con le dieci decisioni del §3 e con le dipendenze del §1.11. La revisione 1 aggiunge le tre richieste fatte con l'approvazione: la pagina della beta in due livelli, le segnalazioni senza account GitHub (§1.8) e la voce "Informazioni" (§2.8).

Copre i quattro punti della beta. I punti 3 e 4 (§4–§6) arrivano con la revisione 5, approvata con le dodici decisioni del §6 e con l'aggiunta sulle chiavette exFAT e FAT32 (§4.9).

Si appoggia al design della fase 1 ([design-fase-1.md](design-fase-1.md)) e al formato `.bpvault` v1 ([design-bpvault-v1.md](design-bpvault-v1.md)), che non cambiano.

---

## 0. Perimetro

**Ordine approvato** il 17 dicembre 2026:

1. distribuzione sul Mac senza account sviluppatore Apple;
2. modifica di una voce;
3. backup cifrato e ripristino;
4. cambio della password principale.

Gli allegati e l'esportazione in chiaro vengono dopo la beta.

**Solo Mac, all'inizio.** Windows arriverà quando la beta si allargherà. Intanto la CI continua a compilarlo, e "Guscio su Windows" resta un controllo obbligatorio.

**Già approvato** per i punti 1 e 2:

- **Distribuzione:**
  - firma ad hoc, senza notarizzazione;
  - una pre-release su GitHub con un `.dmg` universale, costruito dalla CI, con l'impronta SHA-256 e l'attestazione di GitHub;
  - nelle istruzioni, nessuna scorciatoia per togliere la quarantena o spegnere Gatekeeper;
  - niente Homebrew e nessun aggiornamento automatico.
- **Modifica:**
  - i campi segreti restano vuoti, e uno "Svuota" esplicito li cancella;
  - il tipo non si cambia;
  - le modifiche non salvate si perdono al blocco, e la schermata di sblocco lo dice;
  - per uscire con modifiche si chiede conferma.

---

## 1. Distribuzione sul Mac

### 1.1 Che cosa riceve chi prova

- **Il file:** `Blind-Protection-0.1.0.dmg`, universale (Apple Silicon e Intel), nella pagina Releases del repository. La release è segnata come pre-release e si chiama "Beta 1 (0.1.0)".
- **Accanto:** `SHA256SUMS.txt`, con l'impronta del file.
- **Requisito:** macOS 15 o successivo. Di solito Apple aggiorna l'ultima versione di macOS e le due precedenti, quindi oggi la 27, la 26 e la 15. Su tutte e tre il primo avvio (§1.6) si fa allo stesso modo.

### 1.2 Firma ad hoc

- **In `tauri.conf.json`:** `bundle.macOS.signingIdentity` vale `"-"` e `bundle.macOS.minimumSystemVersion` vale `"15.0"`.
- **Che cosa dà:**
  - sui Mac con Apple Silicon il codice deve essere firmato per partire;
  - la firma rivela anche un'app modificata dopo la firma.
- **Che cosa non dà:** non dice chi ha costruito l'app. L'origine la dicono l'impronta e l'attestazione (§1.5).
- **Nessun entitlement:** l'app non usa la rete né il portachiavi. macOS chiede però il permesso per le cartelle protette, come Documenti, quando la cassaforte sta lì (§1.6, revisione 3).

### 1.3 Versioni, tag e release

- **Numeri di versione:** solo cifre, senza suffissi come `-beta`: 0.1.0 per la beta 1, poi 0.1.1, 0.1.2 per le correzioni.
  - Su macOS il numero mostrato dall'app è fatto solo di cifre e punti; anche gli installatori di Windows accettano male i suffissi.
  - Che è una beta lo dicono la pre-release e il suo titolo.
- **Dove sta la versione:**
  - `version` del workspace in `Cargo.toml`;
  - `ui/package.json`;
  - `src-tauri/tauri.conf.json`.

  Si cambia con una pull request prima di ogni rilascio. Il flusso di rilascio controlla che le tre versioni coincidano.
- **Tag:** `v0.1.0`, creato su GitHub dal flusso di rilascio e legato al commit di main che è stato costruito. Nessun tag si pubblica dal Mac.
- **Release immutabili:** si attiva l'impostazione del repository. Dopo la pubblicazione, i file e il tag di una release non si possono più cambiare né spostare, e GitHub aggiunge una sua attestazione della release.
  - Una release sbagliata non si corregge: se ne pubblica un'altra con un numero nuovo.
  - Il nome di un tag usato non si può riusare.

### 1.4 Il flusso di rilascio

È un nuovo flusso, `.github/workflows/rilascio.yml`.

- **Avvio:** solo a mano (`workflow_dispatch`) e solo su main: il primo passo si ferma se `github.ref` non è `refs/heads/main`.
- **Primo job, "Costruzione":** gira su `macos-15-intel`, con i permessi `contents: read`, `id-token: write` e `attestations: write`.
  1. **Checkout** del commit, con `persist-credentials: false`.
  2. **Controlli preliminari:** le tre versioni coincidono, e il tag `v<versione>` non esiste ancora sul repository.
  3. **Bersaglio Apple Silicon:** `rustup target add aarch64-apple-darwin`, perché la macchina è Intel.
  4. **Controlli della CI:** `npm ci`, `cargo test --workspace --locked`, `cargo clippy --all-targets --locked -- -D warnings` e `npm run build -w ui`. Si ripetono perché il commit di merge non è mai stato provato da solo.
  5. **Costruzione:** `npm run tauri build -- --target universal-apple-darwin`, con i file di lock.
  6. **Verifiche del pacchetto:**
     - `codesign --verify --deep --strict` sull'app;
     - `codesign -dv` deve dire `Signature=adhoc`;
     - `lipo -archs` deve dare `x86_64 arm64`.
  7. **Nome e impronta:** il file diventa `Blind-Protection-<versione>.dmg`, e l'impronta va in `SHA256SUMS.txt` con `shasum -a 256`.
  8. **Attestazione:** `actions/attest` sul `.dmg`.
  9. **Passaggio al secondo job:** il `.dmg` e `SHA256SUMS.txt` passano con `actions/upload-artifact`, conservati per 7 giorni.
- **Secondo job, "Bozza della release":** gira su `ubuntu-24.04`, con il solo permesso `contents: write`.
  1. Scarica i due file con `actions/download-artifact` e ricontrolla l'impronta.
  2. Crea una **bozza** con `gh release create v<versione> --draft --prerelease --target <commit>`, il titolo "Beta N (<versione>)" e una nota con l'impronta e il collegamento a [docs/beta.md](beta.md).
  3. Carica i due file nella bozza.

  Non fa checkout e non esegue codice del progetto.
- **Perché due job:** durante la costruzione girano npm, cargo e gli script di compilazione delle dipendenze. In quel job il token non può scrivere sul repository. Il token che crea le release esiste solo nel secondo job, dove gira solo `gh`.
- **Niente cache:** né `Swatinem/rust-cache` né la cache di npm. Una cache scritta da una pull request potrebbe finire nella build che si pubblica.
- **Pubblicazione:** la fai tu sul sito. Controlli la bozza e premi "Publish release": solo allora la release diventa visibile e, con le release immutabili, non si può più cambiare.
- **Se la macchina macOS non arriva:** si rilancia il flusso. La bozza si crea solo alla fine, quindi un tentativo a metà non lascia niente di pubblicato.

### 1.5 Verifica per chi prova

Sta nella seconda parte della pagina della beta, "Per chi vuole verificare il file" (§1.8): l'installazione non la richiede.

- **Impronta:** con `shasum -a 256 ~/Downloads/Blind-Protection-0.1.0.dmg`, da confrontare con `SHA256SUMS.txt`. Protegge da un file rovinato nello scaricamento.
- **Attestazione:** facoltativa, per chi ha `gh`.
  - `gh attestation verify Blind-Protection-0.1.0.dmg --repo blindprotection/blindprotection` dice che il file è stato costruito dal flusso di rilascio del repository, e da quale commit.
  - Con le release immutabili, anche `gh release verify-asset v0.1.0 Blind-Protection-0.1.0.dmg`.

### 1.6 Primo avvio

1. **Installazione:** si apre il `.dmg` e si trascina l'app in Applicazioni.
2. **Primo tentativo:** si apre l'app. macOS dice che non può verificarla: si sceglie "Fine", non "Sposta nel Cestino".
3. **Sblocco una tantum:** in Impostazioni di Sistema → Privacy e sicurezza si sceglie "Apri comunque". Il pulsante resta per circa un'ora; poi si conferma con la password del Mac.
4. **Avvio:** si riapre l'app e si sceglie "Apri".

Si ripete a ogni nuova versione. Le istruzioni non propongono mai `xattr`, `spctl` né "Consenti app scaricate da: ovunque". I testi esatti delle finestre di macOS si copiano dalla prova sul macOS 27 (§1.10).

**Cartelle protette** (revisione 3, dalla prova del 0.1.0 su macOS 27.2.1). Quando l'app apre una cassaforte nella cartella Documenti, macOS chiede il permesso per tutta la cartella; si sceglie "Consenti". La pagina della beta spiega che l'app apre solo la cassaforte, e che chi preferisce non dare il permesso può salvarla fuori da Documenti, Scrivania e Download.

### 1.7 Aggiornamenti

- **Nessun aggiornamento automatico:** l'app non si collega mai a internet.
- **Versione nuova:** la si scarica, la si verifica e si sostituisce l'app in Applicazioni. La cassaforte e la configurazione restano dove sono.
- **Come si viene a sapere:** su GitHub con "Watch → Custom → Releases", oppure con un tuo messaggio a chi prova.

### 1.8 La pagina della beta

È un nuovo file, `docs/beta.md`, in italiano. Lo collegano una nuova sezione breve del README, "Provare la beta", e la nota di ogni release. Ha due livelli (revisione 1).

**Prima parte, per tutti.** Pochi passi semplici, senza nessun comando del Terminale, in quest'ordine:

1. **Per chi è:** **per ora serve un Mac**, con macOS 15 o successivo, Apple Silicon o Intel. Windows arriverà più avanti.
2. **Avvertenza,** con la stessa frase del README e della nota di ogni release (revisione 2): è una versione di prova. «Puoi provarla con dati veri, ma non come unica copia, e non ancora per i dati più importanti (per esempio le credenziali della banca o dell'email principale) finché il progetto non avrà avuto una verifica di sicurezza esterna.» Se dimentichi la password, nessuno può recuperarli.
3. **Installare:**
   - si scarica il `.dmg` dalla pagina della release;
   - lo si apre e si trascina l'app in Applicazioni;
   - si fa il primo avvio (§1.6).
4. **Copia di sicurezza:** finché non c'è il punto 3 della beta, si chiude l'app e si copia la cartella `.bpvault` dal Finder, per esempio su una chiavetta.
5. **Aggiornare** (§1.7).
6. **Segnalare un problema:**
   - con il modello "Problema nella beta" (§1.9);
   - **se non hai un account GitHub, segnala il problema a chi ti ha invitato alla beta;**
   - **in tutti e due i casi non scrivere mai password, contenuti della cassaforte o dati personali.** Le issue sono pubbliche. Si descrive che cosa si è fatto e che cosa è successo; se serve un esempio, lo si inventa;
   - nelle catture dello schermo la finestra dell'app non compare, e non va aggirato, per esempio fotografando lo schermo;
   - le vulnerabilità si segnalano in privato, come dice [SECURITY.md](../SECURITY.md), non nelle issue.
7. **Uscire dalla beta:**
   - si cancella l'app;
   - si cancella la cartella `~/Library/Application Support/io.github.blindprotection`, che si raggiunge dal Finder con Vai → Vai alla cartella;
   - la cartella `.bpvault` è tua: la tieni o la cancelli.
8. **Che cosa l'app non fa:** non si collega a internet e non raccoglie statistiche.

**Seconda parte, "Per chi vuole verificare il file".** Facoltativa, con i comandi del Terminale del §1.5:

- l'impronta con `shasum -a 256`, da confrontare con `SHA256SUMS.txt`;
- l'attestazione con `gh attestation verify`, e la release con `gh release verify-asset`;
- per ciascuno, che cosa dimostra e che cosa no (§1.12).

Nella stessa pull request, la sezione "Versioni supportate" di SECURITY.md dice che è supportata l'ultima versione della beta.

### 1.9 Modello per le segnalazioni

- **`.github/ISSUE_TEMPLATE/beta.yml`:** un modulo con questi campi:
  - versione dell'app: si legge in "Informazioni" nell'app (§2.8), oppure nel Finder con clic destro sull'app → "Ottieni informazioni";
  - versione di macOS;
  - tipo di Mac (Apple Silicon o Intel);
  - che cosa hai fatto, che cosa ti aspettavi, che cosa è successo;
  - una casella obbligatoria: "Non ho scritto password, contenuti della cassaforte o altri dati personali."
- **`.github/ISSUE_TEMPLATE/config.yml`:**
  - issue vuote disattivate, così ogni segnalazione passa dalla casella;
  - un collegamento "Vulnerabilità di sicurezza" alla segnalazione privata.

### 1.10 Prova prima di invitare

La fai tu, sul tuo Mac con macOS 27, prima di pubblicare la bozza:

1. **Flusso:** lo avvii dalla pagina Actions e controlli la bozza.
2. **Scaricamento:** scarichi il `.dmg` dalla bozza con Safari. Con `xattr -p com.apple.quarantine` controlli che abbia la quarantena, come lo avrà chi prova.
3. **Verifiche:** controlli l'impronta e l'attestazione.
4. **Installazione e primo avvio** come nel §1.6, annotando i testi esatti delle finestre di macOS.
5. **Uso:** crei una cassaforte di prova, aggiungi una voce, blocchi, sblocchi e chiudi.
6. **Configurazione:** controlli la cartella `io.github.blindprotection`.

Poi pubblichi la release e i testi esatti entrano in `docs/beta.md`.

### 1.11 Dipendenze nuove

Solo azioni di GitHub, nel flusso di rilascio e non nell'app:

- `actions/attest`;
- `actions/upload-artifact`;
- `actions/download-artifact`.

Sono fissate per commit come le altre, e Dependabot le aggiorna già. In più, sulla macchina della CI si installa il bersaglio Rust `aarch64-apple-darwin`. Nessuna crate e nessun pacchetto npm nuovo.

**Approvate il 18 dicembre 2026:**

| Dipendenza | Versione | Commit |
| --- | --- | --- |
| `actions/attest` | 4.2.2 | `1e69f48acb82d1966a394da916b4c1698aa569d6` |
| `actions/upload-artifact` | 7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |
| `actions/download-artifact` | 8.0.2 | `9000827ccba6bdab643e8b6fd33ac0654aef8333` |
| bersaglio Rust `aarch64-apple-darwin` | quello della toolchain | — |

Si usa `actions/attest` e non `actions/attest-build-provenance`: dalla versione 4 la seconda è solo un involucro della prima, e il suo README indica la prima per i progetti nuovi.

### 1.12 Limiti

- **Nessuna notarizzazione:** Apple non ha controllato l'app, quindi chi prova deve fidarsi del progetto.
- **L'impronta sta nella stessa pagina del file:** protegge da uno scaricamento rovinato, non da chi controllasse l'account del progetto su GitHub.
- **L'attestazione** lega il file al flusso di rilascio del repository e a un commit. Chi controllasse l'account potrebbe però cambiare anche il flusso.
- **La build non è riproducibile:** nessuno può ricostruire lo stesso `.dmg` byte per byte, e la beta non lo promette.
- **"Apri comunque" abitua a superare un avviso di macOS.** Le istruzioni dicono di farlo solo per questa app, scaricata da questa pagina.

---

## 2. Modifica di una voce

### 2.1 Che cosa c'è già

- **Nel guscio:** il comando `entry_update`, con i campi cambiati e i campi da svuotare.
  - Le regole del contenuto valgono solo per i campi che cambiano.
  - Un campo segreto lasciato vuoto resta com'è.
  - I test del guscio coprono i segreti lasciati vuoti, lo svuotamento e l'errore su un campo obbligatorio svuotato.
- **Nell'interfaccia:** "Correggi", che corregge un campo segnalato alla volta.

Nessun cambiamento a bp-core né al guscio, anche con la voce "Informazioni" (§2.8). Se durante il lavoro ne servisse uno, mi fermo e lo propongo.

### 2.2 Dove

- **"Modifica":** un pulsante nel dettaglio, accanto a "Chiudi". "Elimina" resta in fondo.
- **"Correggi":** resta, come scorciatoia per i campi segnalati.
- **Il modulo** prende il posto del dettaglio nella stessa colonna; sugli schermi stretti, come il dettaglio, quello dell'elenco.

### 2.3 Il modulo

- **Componente condiviso:** il modulo di Aggiungi voce diventa un componente comune, `ModuloVoce`, usato sia da Aggiungi voce sia da Modifica. I campi seguono lo stesso ordine e passano da `CampoVoce` e `CampoSegreto`.
- **Titolo:** "Modifica: «titolo»", che riceve il fuoco all'apertura. Il tipo della voce è scritto ma non si cambia.
- **Campi di elenco e di dettaglio:** già compilati con i valori attuali.
  - Le date sono nel formato AAAA-MM-GG del campo data.
  - Le scelte stanno nel menu; un valore fuori elenco compare come scelta in più, come già fa `CampoVoce`.
- **Campi segreti:** sempre vuoti, con sotto "Compilato: lascia vuoto per non cambiarlo." oppure "Non compilato.".
  - Un campo segreto compilato e non obbligatorio ha anche la casella "Svuota «etichetta»"; spuntata, il campo si disattiva.
  - I campi segreti obbligatori, cioè la password e l'IBAN, non hanno la casella.
- **Voce da verificare:** sotto ogni campo segnalato c'è il problema, come nel dettaglio. Il campo si può lasciare com'è.

### 2.4 Salvataggio

- **Che cosa si manda:** solo i campi cambiati.
  - Un campo di elenco o di dettaglio si manda se il valore è diverso da quello che il campo mostrava all'apertura del modulo (revisione 4, §2.5).
  - Un campo segreto si manda se è scritto.
  - I campi di elenco o di dettaglio svuotati e i campi segreti con "Svuota" vanno tra i campi da svuotare.
- **Nessun cambiamento:** nessuna chiamata. Il modulo si chiude e un messaggio di stato dice "Nessuna modifica da salvare.".
- **Riuscito:**
  - il dettaglio si ricarica, il fuoco va al suo titolo e un messaggio di stato dice "Modifiche salvate.";
  - l'elenco si aggiorna, anche nell'ordine se è cambiato il titolo;
  - gli avvisi di salvataggio sono quelli di sempre.
- **Errori sui campi (`Invalid`):**
  - come in Aggiungi voce: l'errore va sotto il campo, il riepilogo ha `role="alert"` e il fuoco va sul primo errore;
  - i campi segreti si svuotano comunque e vanno riscritti;
  - le caselle "Svuota" restano come sono.
- **Altri errori:** come nel resto della cassaforte. Con `Locked` si torna allo sblocco; con `NotFound` il modulo si chiude.

### 2.5 Uscire senza salvare

- **Senza modifiche:** "Annulla" ed Esc chiudono subito.
- **Con modifiche:** compare una conferma in linea, "Annullare le modifiche? Quello che hai scritto si perde.", con "Annulla le modifiche" e "Continua a modificare". Il fuoco va su "Continua a modificare"; Esc sulla conferma torna al modulo.
- **Stessa conferma** se, con modifiche in corso, si sceglie un'altra voce nell'elenco o si preme "Aggiungi".
- **Come si capisce se ci sono modifiche:**
  - i campi di elenco e di dettaglio si confrontano con il valore che il campo mostrava all'apertura del modulo, non con quello salvato (revisione 4). Di solito sono uguali. Non lo sono per un valore che il campo non sa mostrare: per esempio una data non valida in una voce da verificare, che il campo data mostra vuota. Così quel valore si può lasciare com'è, come dice il §2.3, senza che il salvataggio lo svuoti;
  - per i campi segreti si guarda solo se sono vuoti, senza tenere il valore;
  - si guardano anche le caselle "Svuota".
- **Blocco** (a mano, per inattività, al risveglio, alla chiusura della finestra):
  - il modulo sparisce e i campi si svuotano, come oggi;
  - se il modulo aveva modifiche, la schermata di sblocco aggiunge "La modifica in corso non è stata salvata.";
  - mentre si scrive l'app non si blocca, perché ogni tasto premuto conta già come attività.

### 2.6 Accessibilità

Come in Aggiungi voce (§6.5 del design della fase 1):

- etichette collegate, con "(obbligatorio)" nel testo;
- note, problemi ed errori collegati con `aria-describedby`;
- la casella con l'etichetta "Svuota «Note»";
- il fuoco gestito all'apertura, dopo il salvataggio e sulla conferma;
- Esc;
- messaggi di stato con `aria-live`;
- uso possibile con lo zoom al 200 %.

### 2.7 Verifica

- **Automatica:** la build dell'interfaccia e il controllo del §5.4 nella CI.
- **Nell'anteprima del browser** con il guscio finto, che resta solo locale e fuori dal repository e impara `entry_update`.
- **A mano sull'app vera:**
  - cambiare il titolo, e l'elenco si riordina;
  - cambiare un campo di dettaglio;
  - lasciare vuota la password, e "Mostra" dà quella di prima;
  - scrivere una password nuova;
  - svuotare le note;
  - svuotare un campo obbligatorio dà un errore;
  - un IBAN sbagliato dà un errore e il campo si svuota;
  - in una voce da verificare, cambiare un altro campo e salvare;
  - "Annulla" ed Esc, con e senza modifiche;
  - cambiare voce con modifiche in corso;
  - il blocco durante una modifica;
  - "Informazioni" mostra la stessa versione del Finder, anche a cassaforte bloccata;
  - un giro fatto solo con la tastiera e una prova con VoiceOver.

### 2.8 Informazioni (revisione 1)

Arriva nella stessa pull request della modifica.

- **Dove:** un pulsante "Informazioni" in fondo a ogni schermata: Crea cassaforte, Sblocca e la cassaforte aperta. Così si legge la versione anche senza aprire la cassaforte.
- **Che cosa mostra,** in un riquadro in linea:
  - "Blind Protection, versione 0.1.0";
  - "Non si collega a internet.";
  - l'indirizzo del codice, `github.com/blindprotection/blindprotection`, come testo e non come collegamento, perché l'app non apre pagine web.
- **Da dove viene la versione:** da `ui/package.json`, scritta nell'interfaccia al momento della costruzione con il `define` di Vite.
  - Nessuna chiamata al guscio, nessuna rete, nessun comando né permesso nuovo.
  - Il flusso di rilascio controlla già che coincida con la versione di Cargo e di Tauri (§1.3), quindi è la stessa che mostra il Finder.
- **Accessibilità:** il riquadro ha un titolo che riceve il fuoco all'apertura; "Chiudi" ed Esc lo chiudono e il fuoco torna al pulsante.

---

## 3. Decisioni

Le prime dieci sono approvate il 18 dicembre 2026; le ultime tre sono le aggiunte della revisione 1.

1. **Requisito:** macOS 15 o successivo (§1.1).
2. **Release immutabili** attive nel repository (§1.3).
3. **Numeri di versione senza suffissi;** il tag lo crea il flusso di rilascio in una bozza, e la pubblicazione la fai tu (§1.3, §1.4).
4. **Due job con token separati,** e quindi le due azioni degli artifact oltre ad `actions/attest` (§1.4, §1.11). Senza di esse servirebbe un solo job con `contents: write` per tutta la costruzione.
5. **Niente cache nel flusso di rilascio** (§1.4).
6. **La pagina `docs/beta.md`,** collegata dal README, con i contenuti del §1.8.
7. **Il modello di segnalazione** con la casella obbligatoria, e le issue vuote disattivate (§1.9).
8. **"Modifica" accanto a "Chiudi";** "Correggi" resta (§2.2).
9. **`ModuloVoce` condiviso** da Aggiungi voce e Modifica (§2.3).
10. **La conferma anche cambiando voce o premendo "Aggiungi",** e l'avviso nella schermata di sblocco (§2.5).
11. **La pagina della beta in due livelli:** prima l'installazione per tutti, senza comandi del Terminale; poi "Per chi vuole verificare il file" (§1.8).
12. **Senza account GitHub** si segnala a chi ha invitato alla beta, con la stessa regola sui dati (§1.8).
13. **"Informazioni" nell'app,** con la versione e senza rete, nella pull request del punto 2 (§2.8).

---

## 4. Backup cifrato e ripristino (revisione 5)

### 4.1 Che cosa c'è già

- **Le versioni precedenti:** `vault.bak1`–`vault.bak3`, nella cartella della cassaforte (formato v1, §8). Proteggono da un salvataggio andato male, non da un disco rotto o da un Mac perso.
- **Per il ripristino:** "Apri una cassaforte esistente" e "Apri un'altra cassaforte" aprono qualsiasi cartella `.bpvault`. L'avviso di versione precedente ha già "Ho rimesso io una copia" (fase 1, §3.5).
- **Per scegliere dove:** la finestra di sistema di `tauri-plugin-dialog`, già usata per creare e per aprire. Nessuna dipendenza nuova.

Nell'interfaccia le due cose hanno nomi diversi: la **copia di sicurezza** è quella che si salva con il comando nuovo; le **versioni precedenti** sono i file `vault.bakN`.

### 4.2 Che cosa vede chi usa l'app

- **Dove:** un pulsante "Salva una copia" nella barra, tra "Aggiungi" e "Blocca".
  - Con una modifica in corso compare prima la conferma del §2.5, come per "Aggiungi".
- **La finestra di sistema** propone il nome «nome della cassaforte» AAAA-MM-GG, per esempio "Blind Protection 2026-12-18". L'app aggiunge `.bpvault`.
  - La data la scrive l'interfaccia, dall'orologio del computer, perché il Rust non sa il fuso orario senza una dipendenza nuova. Il guscio usa il nome solo come proposta nella finestra e toglie le barre `/`.
  - La finestra non parte da una cartella fissa: macOS propone l'ultima usata.
- **Mentre salva:** un messaggio di stato, "Sto salvando la copia…".
- **Riuscita:** un riquadro con `role="status"`: "Copia salvata: «Blind Protection 2026-12-18». Si apre con la password attuale. Tienila su un disco esterno o su una chiavetta: una copia su questo Mac non lo protegge se si rompe."
- **Riuscita ma non confermata** (§4.3, passo 9): "La copia è scritta, ma il disco non ha confermato la scrittura. Prima di staccarlo, espellilo dal Finder."
- **Riuscita su un disco senza permessi Unix** (§4.9), per esempio una chiavetta exFAT o FAT32. Al risultato si aggiunge un avviso: "Su questo disco i permessi dei file non si applicano: chi usa questo Mac con un altro account può vedere e cancellare i file della copia, che restano cifrati."
- **Errori:**
  - **il nome esiste già:** "Esiste già qualcosa con questo nome: scegli un altro nome." L'app non sovrascrive mai, nemmeno se nella finestra si è scelto "Sostituisci";
  - **la copia andrebbe dentro la cassaforte:** "La copia non può stare dentro la cassaforte: scegli un'altra cartella.";
  - **gli altri,** per esempio disco pieno o file cambiato da un altro programma: come nel resto della cassaforte.

### 4.3 La funzione nuova in bp-core: `UnlockedVault::save_copy`

```rust
/// Salva una copia della cassaforte in `dest`, che non deve esistere: `vault` e gli allegati
/// dell'indice, così come sono su disco. La copia si apre con la stessa password.
pub fn save_copy(&mut self, dest: &Path) -> Result<CopyReport, VaultError>

pub struct CopyReport {
    pub outcome: SaveOutcome,
    /// Falso se il disco non ha applicato i permessi 0700 e 0600 (§4.9).
    pub permissions_applied: bool,
}
```

**Si copiano i file cifrati così come sono,** senza ricifrare: la copia ha la stessa chiave dati, la stessa password e la stessa generazione. Nessuna primitiva nuova; per controllare la copia si usano le funzioni di lettura che ci sono già.

1. **Stato:** `ReopenRequired` dopo un esito sconosciuto. Con modifiche non ancora scritte, errore nuovo `UnsavedChanges`: la copia deve essere la versione su disco. Il guscio prima prova a salvarle (§4.4).
2. **Destinazione:**
   - se esiste già, anche come cartella vuota o come collegamento simbolico, `AlreadyExists`;
   - se la cartella che la contiene non esiste, `Io`;
   - se, risolti i collegamenti, la cartella che la contiene sta dentro la cassaforte, errore nuovo `CopyInsideVault`.
3. **Il file `vault` è ancora il nostro:** come prima di un salvataggio, altrimenti `ModifiedOnDisk` (formato v1, §8).
4. **Cartella temporanea:**
   - si crea `.bpv-copia-<16 cifre esadecimali casuali>` accanto alla destinazione, con dentro `allegati/`, tutte e due 0700;
   - come per la creazione (formato v1, §2), il nome temporaneo non contiene quello della copia.
5. **`vault`:**
   - si legge con gli stessi controlli dell'apertura (§2 del formato: solo file regolari, niente collegamenti);
   - si controlla in memoria con la chiave dati della cassaforte aperta: deve aprirsi, con lo stesso identificativo, la stessa generazione e lo stesso nonce del contenuto;
   - si scrive nella cartella temporanea (`create_new`, 0600) e si fa `fsync`;
   - si rilegge e si confronta byte per byte con quello controllato.

   Così un file cambiato tra il passo 3 e la lettura, o una scrittura rovinata su una chiavetta, fermano la copia.
6. **Allegati:**
   - si copiano solo quelli dell'indice, con gli stessi controlli, permessi 0600 e le date costanti dei file nuovi (formato v1, §7.2);
   - ognuno si rilegge e si confronta byte per byte;
   - un allegato dell'indice che manca dà `AttachmentMissing`, e la copia non si fa.

   Non vanno nella copia: le versioni precedenti (decisione del 17 dicembre), gli allegati rimossi in attesa di eliminazione, gli orfani e `.lock`. Gli allegati rimossi sono citati solo dalle versioni precedenti; quando la copia si salverà, bp-core cercherà di eliminarli e troverà che non ci sono, cosa che già tollera.
7. **Sincronizzazione:** `fsync` di `allegati/` e della cartella temporanea.
8. **Al suo posto:** un solo `rename` della cartella temporanea sulla destinazione.
9. **`fsync` della cartella che contiene la copia:** se non riesce, `SavedNotSynced`. La copia c'è, ma uno spegnimento improvviso o una chiavetta staccata subito potrebbero farla sparire.
10. **Permessi:**
    - i permessi si chiedono solo creando cartelle e file, come fa già bp-core (0700 e 0600, con il modo di `mkdir` e `open`), mai con un `chmod` a parte;
    - alla fine si rileggono quelli della copia: se non sono quelli chiesti, `permissions_applied` è falso;
    - non è mai un errore (§4.9).

**Errori e interruzioni:**

- con un errore nei passi 4–8 si toglie la cartella temporanea, che ha creato la funzione stessa;
- un'interruzione del programma la può lasciare: è nascosta, contiene una copia incompleta e si può cancellare. Come per la creazione, non si cancella in automatico;
- tra il controllo del passo 2 e il `rename` un altro programma potrebbe creare la destinazione:
  - una cartella piena o un file fanno fallire il `rename`;
  - una cartella vuota verrebbe sostituita, come per la creazione, senza perdere dati;
- la cassaforte aperta non cambia: niente salvataggio, niente rotazione delle versioni precedenti, niente generazione nuova.

**Test** (regola 6):

- la copia si apre con la stessa password, con le stesse voci, gli stessi allegati e la stessa generazione;
- con una password sbagliata non si apre;
- nella copia non ci sono le versioni precedenti, `.lock`, gli allegati rimossi né gli orfani;
- **destinazione:** un file, una cartella piena, una cartella vuota e un collegamento simbolico danno `AlreadyExists`, e nulla cambia; una cartella che non esiste dà `Io`;
- **dentro la cassaforte:** nella cartella stessa, in `allegati/` e attraverso un collegamento simbolico, sempre `CopyInsideVault`;
- **file di partenza:** `vault` modificato da un altro programma, troncato o con un byte cambiato fermano la copia, senza lasciare cartelle;
- **interruzioni simulate,** con punti di guasto nuovi in `faults.rs` (scrittura, rilettura, `fsync`, `rename`, `fsync` della cartella che la contiene): al posto della destinazione non c'è nulla, oppure una copia completa che si apre;
- un allegato mancante dà `AttachmentMissing`, e un allegato cambiato dopo la lettura ferma la copia;
- con modifiche non scritte, `UnsavedChanges`;
- dopo la copia la cassaforte aperta salva e ruota le versioni precedenti come prima;
- la copia di una copia si apre;
- i file "._" nella cassaforte, accanto a `vault` e agli allegati, anche senza il loro file: non vanno nella copia, non contano come allegati né come orfani e non fermano la verifica (§4.9);
- `permissions_applied` vero su un disco normale; su exFAT e FAT32 lo copre la prova del §4.9.

### 4.4 Il guscio

- **Comando nuovo** `vault_save_copy(suggestedName)`, con il suo permesso nel file delle capacità e i test dei permessi.
- **Passi:**
  1. apre la finestra di sistema;
  2. aggiunge `.bpvault` se manca, come per la creazione;
  3. se la sessione ha modifiche non salvate, le salva;
  4. chiama `save_copy`.

  La finestra si apre fuori dal blocco della sessione, come per "Scegli dove salvarla". `None` se si annulla.
- **Risposta:** il nome della copia, senza il percorso, se il salvataggio è confermato e se i permessi sono applicati.
- **Errori:** i codici di sempre, più `AlreadyExists`, `CopyInsideVault` e `UnsavedChanges`. Con la cassaforte bloccata nel frattempo, `Locked`.
- **Test del guscio:**
  - modifiche non salvate prima della copia;
  - estensione aggiunta;
  - il nome proposto senza barre;
  - `Locked` dopo un blocco.

### 4.5 Ripristino

Nessun comando nuovo, come deciso il 17 dicembre. La pagina della beta spiega i passi:

1. **Copiare dal Finder** la copia dalla chiavetta al Mac, per esempio in Documenti. Così la chiavetta resta una copia di sicurezza: aperta lì, la copia cambierebbe.
2. **Aprirla:** "Apri un'altra cassaforte", oppure "Apri una cassaforte esistente" se l'app non ne conosce nessuna.
3. **Sullo stesso Mac** la copia è di solito più vecchia dell'ultima versione aperta: compare l'avviso di versione precedente, e si sceglie "Ho rimesso io una copia".

**La copia e l'originale hanno lo stesso identificativo.** Se si modificano tutte e due, l'avviso di versione precedente non le distingue. La pagina della beta dice di usarne una sola, e di tenere l'altra come copia.

### 4.6 Pagina della beta

- **"Fare una copia di sicurezza":**
  - con "Salva una copia", dopo la 0.1.0;
  - per la 0.1.0 resta il metodo del Finder, con l'app chiusa.
- **"Ripristinare una copia":** i passi del §4.5.
- **Il permesso di macOS:** la prima volta che l'app scrive su una chiavetta, o riapre una cassaforte che sta lì, macOS potrebbe chiedere l'accesso ai volumi rimovibili, come per Documenti (§1.6). Il testo esatto si copia dalla prova.
- **Le chiavette exFAT e FAT32** (§4.9): la copia funziona, ma senza permessi. I file "._" che macOS crea lì sono normali e non vanno cancellati a mano dalla cassaforte.

### 4.7 Verifica

- **Automatica:** i test del §4.3 e del §4.4, clippy, la build dell'interfaccia e il controllo degli usi vietati (design della fase 1, §5.4).
- **Nell'anteprima del browser,** con il guscio finto: i messaggi, gli errori e la conferma con una modifica in corso.
- **A mano sull'app vera:**
  - una copia in Documenti;
  - una copia su una chiavetta formattata exFAT, poi espulsa, con l'avviso sui permessi;
  - la prova del §4.9 con le immagini disco exFAT e FAT32, `cargo test -p bp-core -- --ignored prova_a_mano_exfat_fat32`;
  - se l'app vera fa comparire file "._" sulla chiavetta (§4.9);
  - la copia che si apre su un altro Mac, oppure dopo aver tolto la configurazione dell'app;
  - il ripristino sullo stesso Mac, con l'avviso di versione precedente;
  - un nome già esistente;
  - una destinazione dentro la cassaforte;
  - il permesso di macOS per la chiavetta.

### 4.8 Limiti

- **Nessun backup automatico** nella beta: la copia si fa a mano.
- **La copia è della password di quel momento:** dopo un cambio di password si apre ancora con quella vecchia (§5.5).
- **Una copia vecchia si riconosce** solo dall'avviso di versione precedente, e solo sul Mac che ha visto la versione più nuova.
- **La copia mostra** quanti allegati ci sono e la loro dimensione approssimativa, come la cassaforte (formato v1, §7.6).

### 4.9 Chiavette exFAT e FAT32 (aggiunta dell'approvazione)

Le chiavette sono quasi tutte exFAT o FAT32, che non hanno i permessi Unix. Provato il 18 dicembre 2026 su macOS 27.2.1, con due immagini disco da 64 MB create con `hdiutil`, una per tipo, montate senza mostrarle nel Finder.

**Che cosa fa il sistema.** Su questo macOS i due file system sono gestiti da FSKit e montati con `noowners` e `noatime`. exFAT e FAT32 si comportano allo stesso modo:

- **Permessi:** `mkdir` con 0700 e `open` con 0600 riescono, ma ogni cartella e ogni file risulta `rwx------`. Anche `chmod` esce senza errore e non cambia nulla. Con `noowners` chiunque usi il Mac si vede come proprietario, quindi i permessi non proteggono da un altro account.
- **Date:** la data costante del 1° gennaio 2000 degli allegati (formato v1, §7.2) si imposta. Con `noatime` le letture non aggiornano la data di accesso.
- **Collegamenti simbolici:** si possono creare, quindi i controlli che non li seguono servono anche qui.
- **File "._":** un attributo esteso su un file crea accanto un file `._<nome>` da 4096 byte. Il sistema lo rinomina e lo cancella insieme al file, ma un altro sistema, per esempio Windows, può lasciarlo orfano.

**Che cosa fa bp-core oggi,** con una prova temporanea sulle due immagini:

- **Funziona tutto:** creazione, quattro salvataggi con la rotazione delle versioni precedenti, aggiunta e rimozione di un allegato, il blocco su `.lock` contro una seconda apertura, la riapertura e il cambio della password. L'esito è sempre `Saved`, quindi anche l'`fsync` delle cartelle riesce.
- **Permessi:** bp-core non li imposta con un `chmod` a parte, quindi il sistema che li ignora non causa errori.
- **File "._":** accanto a `vault`, alle versioni precedenti, ad `allegati/` e a ogni allegato, più due "._" senza il loro file (`._<id>.bpatt` e `._<id>.tmp`). bp-core li ignora già:
  - `allegati/` si legge accettando solo i nomi `<32 cifre esadecimali>.bpatt` e `.tmp`;
  - gli orfani restano 0, l'allegato si rilegge, e il `.tmp` con "._" non si cancella, perché non è di bp-core.

**Che cosa si decide:**

1. **I permessi non sono mai un errore,** né per la copia né per la creazione. Si chiedono solo creando cartelle e file, mai con un `chmod` a parte. Se in futuro servisse un `chmod`, il suo errore si ignora e conta come permessi non applicati.
2. **Si rileggono,** e il risultato lo dice:
   - nella copia, con `permissions_applied` (§4.3, passo 10) e l'avviso del §4.2;
   - nella creazione, con un metodo nuovo `UnlockedVault::permissions_applied()`, che rilegge i permessi della cartella e di `vault`; il guscio lo chiama dopo `create`, e la schermata della cassaforte appena creata mostra lo stesso avviso.

   Su Windows i permessi Unix non ci sono, e il metodo restituisce vero.
3. **I file "._" non sono della cassaforte:** bp-core li ignora per regola esplicita e con un test, non solo perché il nome non ha la forma giusta.
   - Non sono allegati, orfani né temporanei; non vanno nella copia; non si cancellano;
   - la verifica della copia rilegge solo `vault` e gli allegati dell'indice;
   - se la cartella temporanea della copia va tolta dopo un errore, si tolgono anche i "._" che il sistema ci ha creato.
4. **La prova con le immagini disco** è un test di bp-core solo per macOS, ignorato di norma, `prova_a_mano_exfat_fat32`, e sta tra le prove a mano (§4.7). Si lancia con `cargo test -p bp-core -- --ignored prova_a_mano_exfat_fat32`.
   - **Le immagini:** crea un'immagine exFAT e una FAT32 da 64 MB in una cartella temporanea, con `hdiutil create`. Le monta con `hdiutil attach -nobrowse`, alla fine le smonta e le cancella, anche se il test fallisce.
   - **Su ciascuna:**
     - la creazione, con `permissions_applied()` falso;
     - salvataggi, un allegato e "._" creati con `xattr`, anche senza il loro file;
     - `save_copy` su un'altra cartella dell'immagine, con `permissions_applied` falso;
     - la copia che si apre con la stessa password, con gli stessi allegati e senza i "._" della cassaforte; quelli che il sistema crea per i file nuovi della copia ci sono, ognuno accanto al suo file (revisione 6);
     - una copia che si ferma a metà: la cartella temporanea sparisce del tutto, con i suoi "._" (revisione 6);
     - gli orfani a 0 nella cassaforte e nella copia;
     - il cambio della password e l'eliminazione delle versioni precedenti (§5.3), aggiunti con la pull request del punto 4.

   Il test lancia solo `hdiutil` e `xattr`, nessuna rete; bp-core non li usa fuori dai test.
5. **Da verificare con l'app vera:** se l'app scaricata, che macOS segue con l'attributo `com.apple.provenance`, fa comparire file "._" accanto a ogni file che scrive sulla chiavetta. La prova temporanea non lo poteva mostrare, perché il programma di test non arriva da un download.

   **Trovato con la pull request del punto 3 (revisione 6).** macOS mette `com.apple.provenance` anche sui file creati dai programmi che un'app scaricata lancia, e la prova con le immagini disco era tra questi. Così ogni file e ogni cartella che bp-core crea su exFAT e FAT32 ha accanto il suo "._", anche nella copia: per esempio `._vault` e `._allegati`. Con l'app scaricata da GitHub succederà quasi certamente lo stesso; la prova a mano lo conferma.
   - **Non cambia nulla in bp-core:** i "._" si ignorano già. Il sistema li rinomina e li cancella insieme al loro file, e `remove_dir_all` toglie anche quelli della cartella temporanea di una copia fallita.
   - **Cambia la prova:** nella copia accetta i "._", purché ognuno stia accanto al suo file, e controlla che una copia fallita non lasci nulla.

---

## 5. Cambio della password principale (revisione 5)

### 5.1 Che cosa c'è già

- **In bp-core:** `change_password` (formato v1, §5). Controlla la password attuale, crea una nuova chiave dati e un nuovo slot, ricifra il contenuto e salva. Gli allegati non si toccano, perché le loro chiavi stanno nell'indice, cifrato con la chiave nuova. I test verificano che la vecchia password non apra più il file `vault`.
- **Le regole della password:** `check_password_rules`, le stesse della creazione.
- **Il punto delicato** (formato v1, §7.5): le versioni precedenti e ogni copia di sicurezza fatta prima si aprono ancora con la vecchia password. Con la vecchia password e una di queste copie si leggono anche le chiavi degli allegati, che non cambiano.

### 5.2 Che cosa vede chi usa l'app

- **Dove:** un pulsante "Cambia password" nella barra, tra "Salva una copia" e "Blocca", perché una schermata delle impostazioni non c'è. Con una modifica in corso compare prima la conferma del §2.5.
- **La schermata** prende il posto dell'elenco, come "Aggiungi voce": "Cambia la password principale", con il fuoco sul titolo.
- **I campi:** "Password attuale", "Nuova password" e "Ripeti la nuova password", tutti con `CampoSegreto`.
  - Sotto la nuova, lo stesso aiuto della creazione: "Almeno 12 caratteri…".
  - Sopra il pulsante, l'avviso della creazione: "Se dimentichi la password, i dati sono persi: nessuno, nemmeno noi, può recuperarli." Senza la casella "Ho capito", che si è già spuntata alla creazione.
- **I pulsanti:** "Cambia la password" e "Annulla". "Annulla" ed Esc chiudono subito, senza conferma, e svuotano i campi.
- **Mentre lavora:** "Sto cambiando la password…". Argon2 gira due volte, per la password attuale e per la nuova: circa due secondi.
- **Gli errori** stanno sotto il campo giusto, con il riepilogo come in "Aggiungi voce":
  - le due nuove diverse: "Le due password non coincidono: scrivile di nuovo.";
  - le regole: gli stessi messaggi della creazione;
  - la nuova uguale all'attuale: "La nuova password è uguale a quella attuale.";
  - la password attuale sbagliata: "La password attuale non è giusta.".

  Dopo qualsiasi errore i tre campi si svuotano, come tutti i segreti.
- **Riuscito:** la schermata mostra "Password cambiata: d'ora in poi la cassaforte si apre con la nuova password.", con il fuoco su questo testo. Sotto ci sono due riquadri.
  1. **Solo se ce ne sono,** le versioni precedenti: "Nella cartella della cassaforte restano 3 versioni precedenti che si aprono ancora con la vecchia password. Se qualcuno potrebbe conoscerla, eliminale. Servono solo a tornare indietro dopo un salvataggio non riuscito, e i prossimi salvataggi le ricreano con la nuova password."
     - I pulsanti sono "Elimina le versioni precedenti" e "Tienile".
     - Eliminate, il riquadro dice "Versioni precedenti eliminate: 3.".
     - Se non si eliminano, escono da sole dopo tre salvataggi con modifiche.
  2. **Sempre,** le copie fuori dall'app: "Le copie di sicurezza salvate prima di oggi si aprono ancora con la vecchia password: se qualcuno potrebbe conoscerla, eliminale e salvane una nuova. Anche Time Machine e le istantanee del disco possono conservare versioni vecchie, e l'app non può toglierle."

  Poi "Fatto" torna all'elenco.
- **Esito incerto** (`ReopenRequired`, quando non si sa quale password valga): la cassaforte si chiude. La schermata di sblocco dice "Non so se il cambio della password è stato salvato: prova la nuova password e, se non va, quella vecchia."
- **Riuscito ma non confermato su disco:** l'avviso di sempre (`saveWarning`). In questo caso le versioni precedenti non si possono ancora eliminare (§5.3): il riquadro lo dice e lascia il pulsante, per riprovare.

### 5.3 Le funzioni nuove in bp-core

```rust
/// Quante versioni precedenti non si aprono con la password attuale.
pub fn old_password_backups(&self) -> Result<usize, VaultError>
/// Le elimina e restituisce quante ne ha eliminate.
pub fn remove_old_password_backups(&mut self) -> Result<usize, VaultError>
```

- **Quali file:** `vault.bak1`, `vault.bak2`, `vault.bak3` e, se c'è, `vault.bak1.tmp`.
  - Si legge solo l'intestazione, con i controlli dell'apertura.
  - Una versione è "con la vecchia password" se il suo slot password non è identico, byte per byte, a quello attuale. È un confronto di byte, senza Argon2 e senza la password.
  - Dopo il cambio, le versioni salvate prima hanno un altro slot, quelle salvate dopo lo stesso.
  - Un file con l'intestazione illeggibile conta come vecchio: non si può controllare, e potrebbe contenere il vecchio slot.
- **Quando si può:** solo con l'ultimo salvataggio confermato su disco. Prima si ritenta la conferma come fa `save` senza modifiche. Se il disco non conferma, errore nuovo `NotConfirmed`, e non si elimina nulla. Con un salvataggio non confermato, uno spegnimento potrebbe riportare il file `vault` a prima del cambio, e le versioni precedenti servirebbero.
- **Come:** `remove_file` per ciascuna, poi `fsync` della cartella. Un collegamento simbolico al posto di una versione si toglie senza seguirlo.
- **Che cosa non cambia:**
  - il file `vault`;
  - la generazione;
  - le versioni con lo slot attuale;
  - gli allegati rimossi in attesa, che restano fino al terzo salvataggio come sempre (formato v1, §7.4). Le loro chiavi erano solo nelle versioni eliminate, quindi nessuno li può più aprire.
- **La rotazione** riprende normalmente: il salvataggio successivo crea `vault.bak1` con la nuova password.
- **Test:**
  - **subito dopo un cambio:** 3 versioni vecchie; eliminate, la cassaforte si apre con la nuova password e il salvataggio successivo crea `vault.bak1`, che si apre con la nuova;
  - **dopo un cambio e un salvataggio:** 2 versioni vecchie, e `vault.bak1` resta;
  - **senza cambio:** 0;
  - una versione troncata o con l'intestazione rovinata conta come vecchia e si elimina;
  - con un salvataggio non confermato, `NotConfirmed` e nulla eliminato;
  - un collegamento simbolico al posto di una versione si toglie, e il file a cui punta resta;
  - un errore simulato a metà eliminazione: le versioni rimaste restano valide, e la funzione si può ripetere;
  - `ReopenRequired` dopo un esito sconosciuto.

### 5.4 Il guscio

- **`vault_change_password(current, new, confirmation)`:**
  1. le due nuove devono coincidere: `PasswordMismatch`, prima di Argon2;
  2. le regole: gli stessi codici della creazione;
  3. la nuova diversa dall'attuale, confrontate dopo la normalizzazione di `Password`: codice nuovo `SamePassword`;
  4. `change_password` con gli stessi parametri di Argon2 della creazione. La password attuale sbagliata dà `WrongPassword`, un codice nuovo diverso da quello dello sblocco, perché qui il file è già aperto e quindi non è manomesso;
  5. il risultato come gli altri salvataggi, con l'avviso se non è confermato.

  Le password sono `SecretInput` e si azzerano come allo sblocco. Risponde con il resoconto del salvataggio e con `oldBackups`, il numero del §5.3.
- **`vault_remove_old_backups()`:** risponde con il numero di versioni eliminate, oppure `NotConfirmed`.
- **Permessi:** i due comandi nel file delle capacità, con i test dei permessi.
- **Blocco:** il cambio tiene il blocco della sessione, quindi il blocco per inattività aspetta che finisca. Se arriva subito dopo, vale già la nuova password.
- **Test del guscio:**
  - i quattro errori, nell'ordine del §5.4;
  - la cassaforte si riapre con la nuova password e non con la vecchia;
  - `oldBackups` subito dopo il cambio;
  - l'eliminazione;
  - le modifiche non salvate prima del cambio finiscono nel salvataggio del cambio.

### 5.5 Pagina della beta

- **Una sezione "Cambiare la password":** dove si trova, che cosa vuol dire eliminare le versioni precedenti, e che le copie di sicurezza vecchie e Time Machine restano con la vecchia password.
- **"Fare una copia di sicurezza"** ricorda di salvarne una nuova dopo un cambio di password.

### 5.6 Verifica

- **Automatica:** i test del §5.3 e del §5.4, clippy, la build dell'interfaccia e il controllo degli usi vietati (design della fase 1, §5.4).
- **Nell'anteprima del browser,** con il guscio finto: i messaggi, gli errori, il fuoco e i riquadri dopo il cambio.
- **A mano sull'app vera:**
  - il cambio, poi il blocco e lo sblocco con la nuova password;
  - la vecchia password rifiutata;
  - le versioni precedenti eliminate e poi ricreate da un salvataggio;
  - "Tienile";
  - una copia di sicurezza fatta prima, che si apre con la vecchia password;
  - la password attuale sbagliata;
  - le due nuove diverse;
  - un giro solo da tastiera e una prova con VoiceOver.

### 5.7 Limiti

- **Le copie fuori dall'app** restano con la vecchia password: copie di sicurezza, Time Machine, istantanee del disco, servizi di sincronizzazione. L'app lo dice, ma non le può togliere.
- **Chi aveva già la vecchia password e una copia** può leggere quello che c'era in quella copia, compresi gli allegati. Il cambio protegge da quel momento in poi.
- **Eliminare un file** con `remove_file` non lo cancella fisicamente dal disco. Con FileVault il disco è cifrato; senza, un'analisi del disco potrebbe ritrovare i byte, che restano comunque cifrati con la vecchia password.

---

## 6. Decisioni dei punti 3 e 4 (revisione 5)

Già approvate il 17 dicembre 2026:

- un comando per salvare una copia coerente, con gli allegati e la data nel nome, dove si sceglie;
- nella copia solo la versione attuale, e nella beta nessun backup automatico;
- il ripristino con "Apri una cassaforte esistente" e "Ho rimesso io una copia";
- "Cambia password" accanto a "Blocca";
- la domanda, sempre, se eliminare le versioni precedenti, consigliando di farlo se qualcuno potrebbe conoscere la vecchia password;
- il limite di Time Machine scritto.

Approvate il 18 dicembre 2026 con la revisione 5:

1. **La copia è dei file cifrati così come sono,** controllata con la chiave della cassaforte aperta e riletta byte per byte prima del `rename` (§4.3).
2. **Mai sovrascrivere:** un nome che esiste dà errore, anche dopo "Sostituisci" nella finestra di sistema (§4.2, §4.3).
3. **Il nome proposto con la data dell'interfaccia,** per non aggiungere una dipendenza per il fuso orario (§4.2).
4. **"Salva una copia" e "Cambia password" nella barra,** tra "Aggiungi" e "Blocca", con la conferma del §2.5 se c'è una modifica in corso (§4.2, §5.2).
5. **Due nomi diversi:** "copia di sicurezza" per quelle salvate con il comando, "versioni precedenti" per `vault.bakN` (§4.1).
6. **Il ripristino consiglia di copiare dal Finder** la copia sul Mac prima di aprirla, così la chiavetta resta una copia (§4.5).
7. **Si eliminano solo le versioni con un altro slot,** e solo dopo un salvataggio confermato. La domanda arriva subito dopo il cambio e non torna, perché quelle versioni escono comunque dopo tre salvataggi (§5.2, §5.3).
8. **La nuova password uguale all'attuale si rifiuta** (§5.4).
9. **Nessuna casella "Ho capito"** nel cambio, ma lo stesso avviso della creazione (§5.2).
10. **"Annulla" senza conferma** nel cambio della password (§5.2).
11. **Codici nuovi:** `CopyInsideVault`, `UnsavedChanges` e `NotConfirmed` in bp-core; `SamePassword` e `WrongPassword` nel guscio (§4.3, §5.3, §5.4).
12. **Due pull request:** prima il punto 3, poi il punto 4, ciascuna con bp-core, guscio, interfaccia e pagina della beta.

Aggiunta dell'approvazione:

13. **Chiavette exFAT e FAT32** (§4.9): i permessi non sono mai un errore, il risultato avvisa se non si applicano, i file "._" non sono mai della cassaforte, e c'è la prova con le immagini disco tra le prove a mano.

Nessuna dipendenza nuova e nessuna primitiva crittografica nuova.

---

## Appendice A. Storia delle revisioni

| Revisione | Data | Cambiamenti |
| --- | --- | --- |
| 0 | 17/12/2026 | Proposta dei punti 1 (distribuzione sul Mac) e 2 (modifica di una voce). Approvata il 18/12/2026 con le dieci decisioni del §3 e le dipendenze del §1.11. |
| 1 | 18/12/2026 | Aggiunte dell'approvazione: pagina della beta in due livelli, segnalazioni a chi ha invitato per chi non ha un account GitHub (§1.8), voce "Informazioni" con la versione (§2.8). |
| 2 | 18/12/2026 | Avvertenza della beta: la stessa frase nel README, nella pagina della beta e nella nota di ogni release, al posto di "Non usarlo per dati reali" (§1.8). |
| 3 | 18/12/2026 | Dalla prova del rilascio 0.1.0 su macOS 27.2.1: i testi delle finestre di macOS nella pagina della beta e il permesso per la cartella Documenti (§1.2, §1.6). |
| 4 | 18/12/2026 | Modifica di una voce: i campi di elenco e di dettaglio si confrontano con il valore mostrato all'apertura del modulo, così un valore che il campo non sa mostrare resta com'è (§2.4, §2.5). |
| 5 | 18/12/2026 | Punti 3 (backup cifrato e ripristino, §4) e 4 (cambio della password principale, §5), approvati con le dodici decisioni del §6. Aggiunta dell'approvazione: le chiavette exFAT e FAT32, provate con immagini disco, con i permessi che non sono mai un errore e i file "._" ignorati (§4.9, decisione 13). |
| 6 | 18/12/2026 | Correzione trovata con la pull request del punto 3, in attesa di approvazione: con `com.apple.provenance` ogni file creato su exFAT e FAT32 ha il suo "._", anche nella copia. La prova del §4.9 li accetta accanto al loro file e controlla una copia fallita a metà. |
