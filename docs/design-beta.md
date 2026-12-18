# Design: la beta per Mac

Stato: **APPROVATO** (revisione 4, 18 dicembre 2026). La revisione 0, proposta il 17 dicembre, è approvata con le dieci decisioni del §3 e con le dipendenze del §1.11. La revisione 1 aggiunge le tre richieste fatte con l'approvazione: la pagina della beta in due livelli, le segnalazioni senza account GitHub (§1.8) e la voce "Informazioni" (§2.8).

Copre i punti 1 e 2 della beta; i punti 3 e 4 arriveranno come revisioni di questo documento.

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

## Appendice A. Storia delle revisioni

| Revisione | Data | Cambiamenti |
| --- | --- | --- |
| 0 | 17/12/2026 | Proposta dei punti 1 (distribuzione sul Mac) e 2 (modifica di una voce). Approvata il 18/12/2026 con le dieci decisioni del §3 e le dipendenze del §1.11. |
| 1 | 18/12/2026 | Aggiunte dell'approvazione: pagina della beta in due livelli, segnalazioni a chi ha invitato per chi non ha un account GitHub (§1.8), voce "Informazioni" con la versione (§2.8). |
| 2 | 18/12/2026 | Avvertenza della beta: la stessa frase nel README, nella pagina della beta e nella nota di ogni release, al posto di "Non usarlo per dati reali" (§1.8). |
| 3 | 18/12/2026 | Dalla prova del rilascio 0.1.0 su macOS 27.2.1: i testi delle finestre di macOS nella pagina della beta e il permesso per la cartella Documenti (§1.2, §1.6). |
| 4 | 18/12/2026 | Modifica di una voce: i campi di elenco e di dettaglio si confrontano con il valore mostrato all'apertura del modulo, così un valore che il campo non sa mostrare resta com'è (§2.4, §2.5). |
