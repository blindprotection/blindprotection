# Provare la beta di Blind Protection

Blind Protection tiene password, documenti, polizze, IBAN e contatti di emergenza in una cassaforte cifrata sul tuo Mac. Questa pagina spiega come provarla. La prima parte è per tutti e non usa il Terminale; la seconda, ["Per chi vuole verificare il file"](#per-chi-vuole-verificare-il-file), è facoltativa.

## Prima di cominciare

- **Per ora serve un Mac** con macOS 15 o successivo, con processore Apple (M1 e successivi) o Intel. La versione di macOS si legge nel menu Apple → Informazioni su questo Mac. La versione per Windows arriverà più avanti.
- **È una versione di prova e può avere errori.** Puoi provarla con dati veri, ma non come unica copia, e non ancora per i dati più importanti (per esempio le credenziali della banca o dell'email principale) finché il progetto non avrà avuto una verifica di sicurezza esterna.
- **La password non si recupera.** Se la dimentichi, nessuno, nemmeno chi sviluppa l'app, può aprire la cassaforte.

## Installare

1. Apri la [pagina delle versioni](https://github.com/blindprotection/blindprotection/releases) e scegli la beta più recente.
2. Sotto "Assets" scarica il file `Blind-Protection-` seguito dalla versione, che finisce in `.dmg`.
3. Apri il file scaricato e trascina Blind Protection nella cartella Applicazioni.
4. Poi puoi espellere il disco "Blind Protection" che si è aperto e cancellare il file scaricato.

## Aprirla la prima volta

L'app non è registrata presso Apple, perché il programma per gli sviluppatori è a pagamento. Per questo, la prima volta macOS la blocca. Si sblocca una volta sola per ogni versione:

1. Apri Blind Protection dalla cartella Applicazioni. macOS avvisa: «Apple non è in grado di verificare che Blind Protection non contenga malware che potrebbero danneggiare il Mac o compromettere la tua privacy.» Scegli **Fine**, non "Sposta nel Cestino".
2. Apri **Impostazioni di Sistema → Privacy e sicurezza** e scorri fino alla sezione **Sicurezza**.
3. Accanto al messaggio su Blind Protection scegli **Apri comunque**. Il pulsante resta per circa un'ora dopo il primo tentativo: se non lo trovi, rifai il passo 1.
4. Se te lo chiede, conferma con la password del Mac.
5. Riapri Blind Protection e, alla domanda, scegli **Apri**.

Fallo solo per questa app, scaricata da questa pagina. Non seguire guide che consigliano comandi del Terminale o di permettere l'apertura di qualsiasi app: spengono una protezione del Mac per tutte le app.

## Il permesso per la cartella Documenti

L'app propone di salvare la cassaforte nella cartella Documenti. Quando apre una cassaforte salvata lì, macOS chiede: «“Blind Protection” vorrebbe accedere ai file nella cartella Documenti.» Scegli **Consenti**.

- **Il permesso vale per tutta la cartella Documenti,** perché macOS lo chiede per cartella.
- **L'app apre solo la cassaforte,** non gli altri file della cartella.
- **Se preferisci non dare il permesso,** salva la cassaforte in una cartella fuori da Documenti, Scrivania e Download, per esempio una cartella nuova dentro la tua cartella Inizio, quella con il tuo nome. Per spostare una cassaforte che hai già: chiudi l'app, sposta la cartella `.bpvault` nel Finder, poi riaprila con "Apri un'altra cassaforte".
- **Il permesso si toglie** in Impostazioni di Sistema → Privacy e sicurezza → File e cartelle.

## Fare una copia di sicurezza

Una copia di sicurezza ti protegge se il Mac si rompe o lo perdi: tienila fuori dal Mac, per esempio su una chiavetta o su un disco esterno.

**Dopo la 0.1.0,** con la cassaforte aperta:

1. Scegli **Salva una copia**, in alto accanto ad "Aggiungi".
2. Nella finestra scegli dove salvarla. Il nome proposto è quello della cassaforte con la data di oggi, per esempio "Blind Protection 2026-12-18", e puoi cambiarlo. L'app non sovrascrive mai niente: se il nome esiste già, scegline un altro.
3. Quando l'app scrive "Copia salvata", la copia è pronta. Prima di staccare la chiavetta, espellila dal Finder.

La copia è cifrata come l'originale e si apre con la password di adesso. Contiene le voci e gli allegati di quel momento, non le versioni precedenti che l'app tiene dentro la cassaforte.

**Con la 0.1.0,** che non ha il pulsante:

1. Chiudi Blind Protection, dal menu Blind Protection → Esci oppure con Cmd+Q.
2. Nel Finder trova la cassaforte. È una cartella che finisce in `.bpvault`; se non hai cambiato il posto proposto, è "Blind Protection.bpvault" nella cartella Documenti.
3. Copiala dove vuoi, per esempio su una chiavetta.

### Sulle chiavette

- **La prima volta che l'app salva su una chiavetta,** macOS potrebbe chiedere il permesso di accedere ai file di un volume rimovibile. Scegli **Consenti**: come per Documenti, l'app usa solo la copia.
- **Le chiavette sono quasi tutte exFAT o FAT32,** due formati che non hanno i permessi dei file. La copia funziona lo stesso, e l'app lo segnala: chi usa il Mac con un altro account può vedere e cancellare i file della copia, che restano cifrati.
- **Accanto ai file della copia compaiono file che iniziano con "._".** Li crea macOS su questi dischi: sono normali, e non vanno cancellati a mano.

## Ripristinare una copia

1. Con il Finder copia la copia dalla chiavetta al Mac, per esempio nella cartella Documenti. Così sulla chiavetta resta una copia di sicurezza: aperta lì, cambierebbe a ogni modifica.
2. Nell'app scegli "Apri un'altra cassaforte", oppure "Apri una cassaforte esistente" se l'app non ne conosce nessuna, e scegli la cartella che hai copiato.
3. Sullo stesso Mac la copia è di solito più vecchia dell'ultima versione aperta, e l'app lo segnala. Se l'hai rimessa tu, scegli **Ho rimesso io una copia**.

**La copia e l'originale sono la stessa cassaforte.** Usane una sola e tieni l'altra come copia: se le modifichi tutte e due, l'app non può sapere quale delle due è la più recente.

## Aggiornare

Quando esce una beta nuova, scaricala e installala come la prima volta, sostituendo l'app nella cartella Applicazioni. Poi rifai i passi di "Aprirla la prima volta". La cassaforte resta dov'è: non serve fare altro.

L'app non si aggiorna da sola, perché non si collega a internet. Della beta nuova ti avvisa chi ti ha invitato; con un account GitHub puoi anche seguire il repository, con Watch → Custom → Releases.

## Segnalare un problema

- **Con un account GitHub:** apri una [segnalazione](https://github.com/blindprotection/blindprotection/issues/new/choose) e scegli "Problema nella beta".
- **Se non hai un account GitHub, segnala il problema a chi ti ha invitato alla beta.**

**In tutti e due i casi non scrivere mai password, contenuti della cassaforte o dati personali.** Le segnalazioni su GitHub sono pubbliche. Descrivi che cosa hai fatto e che cosa è successo; se serve un esempio, inventalo.

- **La versione dell'app** è nel nome del file scaricato. Si legge anche nel Finder, con un clic destro su Blind Protection nella cartella Applicazioni → Ottieni informazioni. Dopo la 0.1.0 è anche nell'app, con il pulsante **Informazioni** in fondo a ogni schermata, anche a cassaforte bloccata.
- **Nelle catture dello schermo la finestra dell'app non compare.** È voluto, per proteggere i dati: non aggirarlo, per esempio fotografando lo schermo.
- **Una vulnerabilità di sicurezza** si segnala in privato, come spiegato in [SECURITY.md](../SECURITY.md), non in una segnalazione pubblica.

## Lasciare la beta

1. Chiudi Blind Protection e trascina l'app dalla cartella Applicazioni al Cestino.
2. Nel Finder scegli Vai → Vai alla cartella, scrivi `~/Library/Application Support` e trascina nel Cestino la cartella `io.github.blindprotection`. Contiene solo la configurazione dell'app, come la posizione della cassaforte, e nessun dato della cassaforte.
3. Allo stesso modo, se ci sono, togli le cartelle `io.github.blindprotection` in `~/Library/Caches` e in `~/Library/WebKit`.
4. La cassaforte, la cartella `.bpvault`, è tua: tienila o cancellala.

## Che cosa l'app non fa

- **Non si collega a internet:** niente account, niente server, niente sincronizzazione.
- **Non raccoglie statistiche né segnalazioni automatiche:** dei problemi si sa solo quello che racconti tu.

---

## Per chi vuole verificare il file

Questa parte è facoltativa e usa il Terminale. Serve a controllare che il file scaricato sia proprio quello costruito dal progetto. Negli esempi la versione è 0.1.0: sostituiscila con quella che hai scaricato.

### L'impronta

```bash
shasum -a 256 ~/Downloads/Blind-Protection-0.1.0.dmg
```

Il risultato deve essere uguale all'impronta scritta nella release e nel file `SHA256SUMS.txt`.

- **Che cosa dimostra:** il file non si è rovinato durante lo scaricamento.
- **Che cosa non dimostra:** chi l'ha fatto, perché l'impronta sta nella stessa pagina del file.

### L'attestazione di provenienza

Con la [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify ~/Downloads/Blind-Protection-0.1.0.dmg --repo blindprotection/blindprotection
```

- **Che cosa dimostra:** il file è stato costruito dal flusso di rilascio del repository, sulle macchine di GitHub, e il comando dice da quale commit.
- **Che cosa non dimostra:** che il codice sia sicuro. Non protegge neppure da chi controllasse l'account del progetto, che potrebbe cambiare anche il flusso.

### La release

```bash
gh release verify v0.1.0 --repo blindprotection/blindprotection
gh release verify-asset v0.1.0 ~/Downloads/Blind-Protection-0.1.0.dmg --repo blindprotection/blindprotection
```

Le release del progetto sono immutabili: dopo la pubblicazione i file e il tag non si possono più cambiare. Il primo comando controlla l'attestazione che GitHub crea per la release; il secondo controlla che il file sia uno dei suoi.

### Che cosa manca

- **Nessuna notarizzazione:** Apple non ha controllato l'app, quindi chi la prova deve fidarsi del progetto.
- **La build non è riproducibile:** nessuno può ricostruire lo stesso file byte per byte, e la beta non lo promette.
