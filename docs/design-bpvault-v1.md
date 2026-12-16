# Design: formato `.bpvault` v1 e API di `bp-core`

Stato: **APPROVATO** (revisione 2, 11 dicembre 2026). Specifica di riferimento per l'implementazione. Le decisioni prese sono raccolte nel §11, la storia delle revisioni nell'appendice A.

**Regola del progetto:** qualunque modifica al formato su disco richiede un nuovo numero di versione e una migrazione testata.

---

## 1. Chiavi

```text
                          ┌─ slot 0, password:  password ─NFC─► Argon2id ─► KEK ─► XChaCha20-Poly1305(DEK)
DEK (32 byte casuali) ────┤
 = chiave dati            └─ slot 2, recupero (fase 4): sealed box verso la chiave pubblica di recupero
 │
 ├─► XChaCha20-Poly1305 ─► indice + record (file principale)
 └─► nell'indice, cifrate con la DEK: una chiave casuale per ogni allegato ─► XChaCha20-Poly1305 ─► file allegato
```

- **DEK** (chiave dati): cifra il file principale. Cambia a ogni `change_password`. In memoria sta in un tipo `ZeroizeOnDrop`.
- **KEK** (chiave di sblocco): ricavata dalla password con Argon2id v0x13, 32 byte. Esiste solo il tempo necessario ad aprire lo slot, poi viene azzerata.
- **Chiave di allegato**: 32 byte casuali per ogni allegato, conservati solo nell'indice cifrato (§7.3).

## 2. La cassaforte su disco

La cassaforte è una **cartella**. È la conseguenza della scelta sugli allegati (§7).

```text
Famiglia.bpvault/            permessi 0700 (Unix)
├── vault                    intestazione + contenuto cifrato (indice allegati e record)
├── vault.bak1 … vault.bak3  le ultime 3 versioni di "vault"
├── allegati/
│   └── 9f3c…e1.bpatt        un file per allegato, nome casuale (16 byte in esadecimale)
└── .lock                    tenuto bloccato (File::lock) finché la cassaforte è aperta
```

Durante un salvataggio compaiono per poco anche `vault.tmp`, `vault.bak1.tmp` (§8) e `allegati/<id>.tmp` (§7.4). Se un'interruzione li lascia sul disco, il salvataggio o l'apertura successivi li riconoscono e li tolgono.

**Creazione atomica.** `create` costruisce la cassaforte in una cartella nascosta accanto a quella finale, `.bpv-creazione-<16 cifre esadecimali casuali>`. Il nome temporaneo non contiene quello della cassaforte, così un nome lungo fino al massimo del file system (255 byte) resta valido. Nella cartella temporanea vanno: la cartella stessa (0700), `allegati/`, `vault` scritto e sincronizzato, e infine l'`fsync` della cartella. Poi un solo `rename` la mette al suo posto, seguito da `fsync` della cartella che la contiene, e solo allora si prende il blocco su `.lock` (su Windows una cartella con file aperti non si può rinominare). Un'interruzione lascia quindi la cassaforte completa oppure nessuna cassaforte, mai una cartella a metà che non si apre e non si può ricreare. Se l'interruzione arriva prima del `rename`, resta la cartella nascosta: contiene una cassaforte vuota, con la password scelta, e si può cancellare. Se l'`fsync` della cartella che la contiene non riesce, `create` restituisce `SavedNotSynced` (§8): la cassaforte esiste, ma uno spegnimento improvviso potrebbe farla sparire. Se dopo il `rename` non riesce il blocco su `.lock` (`AlreadyOpen`, perché un'altra istanza l'ha aperta in quell'istante, oppure `Io`), `create` restituisce l'errore ma la cassaforte esiste già, completa: si apre con `unlock`.

**Solo file regolari.** `vault`, `.lock` e i `.bpatt` devono essere file regolari, e `allegati/` una cartella vera. Una FIFO bloccherebbe l'apertura per sempre; un collegamento simbolico porterebbe a leggere o a bloccare un file fuori dalla cassaforte. I controlli sono due:

1. prima di aprire, `symlink_metadata`, che non segue i collegamenti;
2. poi l'apertura stessa, su Unix con `O_NONBLOCK` e `O_NOFOLLOW`, seguita da `fstat` sul file aperto.

Il primo controllo da solo lascia una finestra: tra il controllo e l'apertura un altro programma può mettere una FIFO al posto del file. Con `O_NONBLOCK` l'apertura di una FIFO ritorna subito invece di aspettare l'altro capo (in scrittura, senza lettori, fallisce con `ENXIO`); con `O_NOFOLLOW` un collegamento simbolico dà errore (`ELOOP`) invece di essere seguito; `fstat` rifiuta tutto ciò che non è un file regolare. Solo dopo `fstat` si toglie `O_NONBLOCK`. La libreria standard non offre `fcntl`, e `libc::fcntl` richiederebbe codice `unsafe`, che bp-core non ammette: si usa `UnixStream::set_nonblocking(false)`, che è sicuro e funziona su qualsiasi descrittore, anche di un file regolare (Linux, quindi Android, macOS e iOS). Un test verifica che il flag sia davvero tolto. Le cartelle da sincronizzare si aprono con `O_DIRECTORY`, così una FIFO al loro posto dà errore subito. Da libc, già presente nell'albero delle dipendenze alla stessa versione, si usano solo queste costanti. Su Windows le FIFO non stanno nelle cartelle: basta il controllo sul file aperto. Errori: `NotAVault` per `vault`, `.lock` e `allegati/`, `AttachmentCorrupted` per un `.bpatt`.

Copiare la cartella significa fare una copia completa. Su macOS si può registrare `.bpvault` come "pacchetto", così il Finder la mostra come un unico file: è un dettaglio della fase 1.

## 3. Intestazione del file `vault` con la tabella degli slot

Tutti i numeri sono little-endian. L'intestazione ha dimensione fissa.

| Offset | Byte | Campo | Note |
| ---: | ---: | --- | --- |
| 0 | 8 | magic | `"BPVAULT\0"` |
| 8 | 2 | versione | `1` |
| 10 | 2 | flag | `0`; qualunque altro valore viene rifiutato |
| 12 | 16 | vault_id | casuale, fissato alla creazione e mai cambiato; lega gli allegati alla cassaforte |
| 28 | 128 | slot 0 | deve essere di tipo **password** |
| 156 | 128 | slot 1 | vuoto o di recupero |
| 284 | 128 | slot 2 | vuoto o di recupero |
| 412 | 128 | slot 3 | vuoto o di recupero |
| 540 | 24 | nonce_contenuto | casuale, nuovo a ogni `save` |
| 564 | 8 | lunghezza del contenuto cifrato | deve coincidere con la dimensione del file − 572 |
| 572 | n | contenuto cifrato | §6 |

**Dimensione: 572 byte**, cioè 12 di parte fissa, 16 di vault_id, 512 di slot e 32 tra nonce e lunghezza. Su un file che con il padding pesa almeno 4 KiB è trascurabile.

**Perché 4 slot.** Uno per la password, uno per il recupero Shamir, due liberi: per esempio un secondo gruppo di persone fidate, oppure la chiave di un dispositivo per la sincronizzazione della fase 5. Per averne di più servirà la v2.

**Perché 128 byte per slot.** È la misura più piccola, arrotondata, che contiene entrambi i tipi previsti (100 e 112 byte) con un po' di margine. Uno slot di dimensione fissa rende semplice e sicuro il parsing.

## 4. Gli slot

Ogni slot comincia con 4 byte: `tipo` (u8) più 3 byte riservati, che devono valere 0. I byte non usati dal tipo valgono 0.

| Tipo | Nome | Disponibile | Contenuto |
| ---: | --- | --- | --- |
| 0 | vuoto | ora | tutti i 128 byte a zero |
| 1 | password | ora | Argon2id + XChaCha20-Poly1305 |
| 2 | recupero | fase 4 | chiave pubblica + sealed box |
| altri | — | — | file rifiutato (`InvalidHeader`) |

### Slot password (tipo 1)

| Offset nello slot | Byte | Campo |
| ---: | ---: | --- |
| 0 | 4 | tipo = 1, riservati = 0 |
| 4 | 4 | m_cost in KiB, accettato tra 19 456 e 262 144 |
| 8 | 4 | t_cost, accettato tra 2 e 10 |
| 12 | 4 | p_cost, accettato tra 1 e 4 |
| 16 | 16 | salt |
| 32 | 24 | nonce |
| 56 | 48 | DEK cifrata (32 byte) + tag (16 byte) |
| 104 | 24 | zeri |

**Massimo di m_cost: 256 MiB.** Ogni cassaforte v1 deve potersi aprire anche su un telefono con poca memoria libera. Il limite vale da subito perché restringerlo dopo renderebbe illeggibili cassaforti già create; alzarlo in una versione futura, invece, non rompe nulla. Se un dispositivo non ha la memoria per Argon2, l'errore è `OutOfMemory`, distinto da `WeakParams`: la memoria si riserva con `try_reserve_exact`, che fallisce senza interrompere il programma. Questo però succede solo se il sistema rifiuta la richiesta. Su Linux (quindi anche Android), con l'overcommit, e su iOS, con jetsam, il sistema di solito concede la memoria e poi **termina il processo** mentre Argon2 la riempie: l'app si chiude senza un errore da mostrare. Il massimo di 256 MiB serve anche a rendere improbabile questo caso.

Dati associati (AAD) della DEK cifrata: i byte `0..28` dell'intestazione (magic, versione, flag, vault_id), poi l'indice dello slot (1 byte), poi i byte `0..56` dello slot. In v1 c'è **esattamente uno** slot password, sempre lo slot 0: così all'apertura Argon2 gira una volta sola.

### Slot di recupero (tipo 2), riservato per la fase 4

**Il punto chiave.** Hai chiesto che `change_password` ricifri la nuova DEK in tutti gli slot attivi. Per lo slot di recupero questo è possibile **solo se la chiave di recupero è asimmetrica**. Con una chiave di recupero simmetrica servirebbe la chiave stessa per ricifrare, e ci sono solo due modi per averla:

- **chiederla alle persone fidate a ogni cambio di password**, cosa impraticabile;
- **conservarla dentro la cassaforte.** In questo caso chi ha una vecchia copia del file e la vecchia password ricava la chiave di recupero, e con quella apre anche tutte le versioni future: verrebbe annullato il senso della nuova DEK a ogni `change_password`.

Con una coppia di chiavi X25519 il problema sparisce:

- nello slot c'è la **chiave pubblica**, che non è segreta, e la DEK sigillata per lei;
- la **chiave privata** di 32 byte è quella che si divide con Shamir e non viene mai salvata sul dispositivo;
- `change_password` sigilla la nuova DEK verso la chiave pubblica, senza bisogno della chiave privata e senza coinvolgere nessuno.

| Offset nello slot | Byte | Campo |
| ---: | ---: | --- |
| 0 | 4 | tipo = 2, riservati = 0 |
| 4 | 32 | chiave pubblica X25519 di recupero |
| 36 | 32 | `enc`: chiave pubblica effimera di HPKE |
| 68 | 48 | DEK cifrata (32) + tag (16) |
| 116 | 12 | zeri |

**Schema preferito: HPKE (RFC 9180)**, modalità base, suite DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + ChaCha20Poly1305. Le crate e la loro approvazione si decidono nella fase 4.

- `info` = `"blind-protection/bpvault/v1/recovery"` ‖ vault_id ‖ indice dello slot (1 byte). Il sigillo è così legato a quella cassaforte e a quello slot: non si può copiare in un'altra cassaforte né spostare in un altro slot.
- `aad` = i byte `0..36` dello slot (tipo, riservati, chiave pubblica).
- In più il contenuto usa come AAD tutta l'intestazione (§6), quindi anche lo slot di recupero è autenticato due volte.

Il "sealed box" di libsodium resta l'alternativa, con la stessa dimensione (80 byte), ma non permette né `info` né `aad`.

**Compatibilità.** Una versione dell'app precedente alla fase 4 che trova uno slot di tipo 2:

- apre la cassaforte e salva normalmente, lasciando lo slot intatto;
- **rifiuta `change_password`** con `UnsupportedSlot`, perché non saprebbe aggiornare lo slot e lascerebbe le persone fidate con un recupero non più valido.

## 5. `change_password`

1. Se esiste uno slot di un tipo che questa versione non sa aggiornare, si ferma con `UnsupportedSlot` prima di qualsiasi calcolo.
2. Verifica la password attuale: esegue di nuovo Argon2 e apre lo slot 0. Se fallisce, nulla cambia.
3. Genera una nuova DEK, un nuovo salt e un nuovo nonce per lo slot 0, e ricava la nuova KEK dalla nuova password.
4. Ricifra la nuova DEK in **ogni slot attivo**: lo slot 0 con la nuova KEK, gli slot di recupero (fase 4) con un nuovo sigillo verso la loro chiave pubblica.
5. Ricifra il contenuto del file principale con la nuova DEK e lo salva in modo atomico (§8).
6. **I file degli allegati non vengono toccati.** Le loro chiavi stanno nell'indice, che ora è cifrato con la nuova DEK (§7.3).

## 6. Contenuto cifrato del file `vault`

XChaCha20-Poly1305 con chiave = DEK, nonce = `nonce_contenuto` e AAD = **tutti i 572 byte dell'intestazione**.

Testo in chiaro (little-endian):

```text
u64   L = numero di byte significativi che seguono questo campo (padding escluso)
u16   versione del contenuto = 1
u64   generazione: contatore dei salvataggi, +1 a ogni save
u32   N allegati,  N × { id: 16 byte, chiave: 32 byte, dimensione in chiaro: u64 }   (56 byte l'uno)
u32   M rimossi,   M × { id: 16 byte, generazione di rimozione: u64 }               (24 byte l'uno)
u64   R, poi R byte di record: opachi per bp-core, il loro formato lo definisce la fase 1
zeri  fino al multiplo di 4 KiB successivo
```

La dimensione del testo in chiaro è quindi `8 + L` arrotondato al multiplo di 4096 successivo, con un minimo di 4096. All'apertura si verifica che la lunghezza sia un multiplo di 4096, che i campi occupino esattamente `L` byte e che il padding sia fatto solo di zeri.

Il parsing è scritto a mano, senza `serde`, con un controllo dei limiti su ogni campo. Qualsiasi incoerenza produce `Corrupted`. La dimensione massima del file `vault` è 64 MiB, ed è molto più del necessario, visto che i documenti stanno altrove.

## 7. Allegati

### 7.1 Le due strade a confronto

Esempio: 40 PDF da 2 MB ciascuno, cioè 80 MB di documenti. I tempi sono ordini di grandezza (cifratura circa 1 GB/s su desktop e 300 MB/s su un telefono medio; scrittura con fsync tra 100 e 300 MB/s).

| | **A. Tutto nel file unico** | **B. Allegati in file separati** (scelta) |
| --- | --- | --- |
| Salvataggio dopo la modifica di una password | ricifra e riscrive 80 MB, più 80 MB per la copia: **da 0,5 a 2 s su un telefono** | riscrive pochi KB: **pochi millisecondi** |
| Aggiunta di un PDF | riscrive tutto | scrive solo il nuovo file, una volta sola |
| Apertura | decifra 80 MB e li tiene tutti in RAM | decifra solo l'indice; ogni documento viene decifrato quando lo apri e azzerato quando lo chiudi |
| Malware sul dispositivo | tutti i documenti in chiaro in memoria finché la cassaforte è aperta | in memoria solo il documento aperto: è la riduzione del danno prevista dal modello delle minacce |
| Spazio su disco con 3 copie | 4 × 80 MB = **320 MB** | 80 MB + 4 × pochi KB |
| Salvataggio atomico | banale: un solo `rename` | in due fasi più una pulizia dei file eliminati (§7.4) |
| Copia manuale | un file | una cartella |
| Cosa vede chi ha il disco | solo la dimensione totale (arrotondata) | numero di allegati, dimensione approssimativa di ciascuno, data di aggiunta (§7.6) |
| Sincronizzazione (fase 5) | ogni modifica trasferisce tutto | si trasferiscono solo i file nuovi |
| Limite pratico | tutto deve stare in RAM; oltre qualche centinaio di MB serve la v2 | 64 MiB per singolo allegato, nessun limite al totale |

**Scelta: B.** Con la A il costo di ogni salvataggio cresce con ogni documento aggiunto. Questo rende impraticabile il salvataggio automatico sul telefono e pesa sulla memoria flash. Il prezzo della B è il §7.6: si vede quanti documenti ci sono e quanto pesano, in modo approssimativo, ma non cosa contengono. Lo diremo nell'app.

### 7.2 Formato di un file allegato (`allegati/<id>.bpatt`)

| Offset | Byte | Campo |
| ---: | ---: | --- |
| 0 | 8 | magic `"BPATTACH"` |
| 8 | 2 | versione = 1 |
| 10 | 2 | flag = 0 |
| 12 | 16 | vault_id |
| 28 | 16 | id dell'allegato (coincide con il nome del file) |
| 44 | 24 | nonce |
| 68 | 8 | lunghezza del contenuto cifrato |
| 76 | n | XChaCha20-Poly1305(chiave dell'allegato, nonce, AAD = byte `0..76`) di: `u64 lunghezza reale` + dati + padding |

- **Una sola cifratura per file, senza blocchi.** Con al massimo 64 MiB per allegato, il documento sta in memoria; per mostrarlo serve comunque intero, perché il PDF non deve mai finire in chiaro su disco. Se un giorno serviranno file più grandi, la cifratura a blocchi (STREAM) arriverà come `.bpatt` v2, senza cambiare il file `vault`.
- Dopo la scrittura, le date di **modifica e di accesso** del file vengono impostate a un valore costante, 1° gennaio 2000 00:00:00 UTC, con `File::set_times` della libreria standard. Così non dicono quando il documento è stato aggiunto (§7.6).
- I file sono **scritti una volta sola**: non vengono mai modificati. Modificare un documento vuol dire aggiungerne uno nuovo e rimuovere il vecchio. Così una chiave e un nonce non cifrano mai due contenuti diversi, e non esistono "versioni vecchie" di un allegato da rimettere al loro posto.
- Scambiare due file, metterne uno di un'altra cassaforte o rinominarlo fa fallire la verifica, perché cambiano chiave e AAD (vault_id e id).

### 7.3 Chiavi degli allegati: casuali nell'indice, non derivate dalla DEK

Ogni allegato ha **una chiave casuale, salvata nell'indice** (che è cifrato con la DEK). L'alternativa, chiavi derivate dalla DEK, è stata scartata per tre motivi:

1. **Rotazione della DEK.** Con chiavi derivate, ogni `change_password` (che ora cambia la DEK) dovrebbe ricifrare tutti gli allegati: lento, e non atomico su N file. Con chiavi casuali si ricifra solo l'indice, cioè pochi KB.
2. **Nessuna nuova dipendenza crittografica.** Derivare chiavi in modo corretto richiede una KDF come HKDF, cioè `hkdf` più `sha2`. Le chiavi casuali richiedono solo `getrandom`.
3. **Stesso livello di protezione per il futuro.** Chi ha una vecchia copia di `vault` e la vecchia password ricava le chiavi degli allegati di allora, cioè di documenti che poteva già leggere. Non ricava quelle degli allegati aggiunti dopo il cambio di password, che stanno solo nel nuovo indice.

Il costo è di 56 byte per allegato nell'indice. Il rischio è che, se `vault` e tutte le sue 3 copie andassero persi, gli allegati non sarebbero più leggibili. Con chiavi derivate però si perderebbero comunque nomi e collegamenti, che stanno nei record.

Se in futuro vorrai una "rotazione completa", che ricifra anche gli allegati, potrà essere un'azione esplicita e più lenta, separata da `change_password`.

### 7.4 Salvataggio atomico con gli allegati

- **Aggiunta** (`add_attachment`): si scrive `allegati/<id>.tmp`, si impostano le date costanti, poi `fsync`, `rename` in `<id>.bpatt` e `fsync` della cartella. Poi si salva `vault` con l'indice aggiornato (§8). L'operazione è definitiva quando la funzione ritorna.
- **Rimozione** (`remove_attachment`): l'allegato esce dall'indice e finisce tra i "rimossi", con la generazione `R` del salvataggio che lo rimuove; poi si salva `vault`. **Il file resta su disco finché una copia `vault.bakN` lo cita.** Viene eliminato dal **3° salvataggio dopo quello della rimozione**, cioè dal primo salvataggio con generazione `≥ R + 3`: a quel punto `bak3` è proprio la versione `R`, che non lo cita più, e la versione `R − 1`, l'ultima che lo citava, è appena uscita dalle copie. Esempio: rimosso al salvataggio con generazione 3, il file c'è ancora dopo i salvataggi 4 e 5 e sparisce con il 6. Un `save` senza modifiche non scrive (§8) e quindi non conta. L'eliminazione avviene solo se il salvataggio è confermato su disco (§8, passo 8); altrimenti si rimanda al salvataggio successivo.
- **Interruzione a metà** (crash o batteria scarica):

| Momento dell'interruzione | Cosa resta | Cosa succede all'apertura successiva |
| --- | --- | --- |
| durante la scrittura del `.tmp` | un `.tmp` | viene eliminato: non è mai stato un allegato |
| dopo il `rename`, prima del salvataggio di `vault` | un `.bpatt` che nessuno cita (orfano) | **non viene eliminato in automatico**; l'app lo segnala e chiede (fase 1) |
| durante il salvataggio di `vault` | il `vault` vecchio è intatto (§8) | come sopra |

Un orfano può nascere anche ripristinando a mano una copia vecchia. Per questo non lo cancelliamo mai da soli: potrebbe essere un documento vero.

### 7.5 Copie di sicurezza

- Le 3 copie riguardano solo il file `vault`, che è piccolo. Gli allegati non vengono duplicati, perché nessuno li modifica.
- Grazie alla regola dei 3 salvataggi (§7.4), ogni copia `vault.bakN` trova ancora tutti i suoi allegati.
- Una copia fatta dall'utente consiste nel copiare l'intera cartella. Se la copia parte mentre l'app salva, nel caso peggiore manca un allegato aggiunto in quel momento: l'app lo segnala come mancante (`AttachmentMissing`), senza perdere il resto.
- Dopo `change_password` le copie `vault.bakN` restano apribili con la vecchia password. L'app dovrà dirlo e offrire di eliminarle.

### 7.6 Cosa resta visibile dall'esterno

| Informazione | A. File unico | B. File separati |
| --- | --- | --- |
| Contenuto, nomi dei documenti, tipi | nascosti | nascosti (i nomi dei file sono casuali) |
| Numero di documenti | nascosto | **visibile** |
| Dimensione di ogni documento | nascosta | **approssimativa**, con il padding Padmé (sotto) |
| Quando è stato aggiunto un documento | nascosto | date di modifica e di accesso costanti, ma su ogni file system resta visibile almeno una data che lo rivela (vedi sotto) |
| Dimensione totale | visibile, arrotondata | visibile, arrotondata |
| Presenza di uno slot di recupero | visibile (tipo dello slot) | visibile (tipo dello slot) |

**Date dei file.** Le date di modifica e di accesso dei `.bpatt` sono costanti (§7.2). Le altre dipendono dal file system:

- **APFS** (macOS, iOS): quando la data di modifica viene portata prima della data di creazione, il sistema porta indietro anche questa, quindi anche la data di creazione diventa il 1° gennaio 2000 (verificato). Resta visibile solo la `ctime`, la data dell'ultimo cambio dell'inode, che nessuna app può impostare.
- **NTFS** (Windows): la data di creazione resta quella vera, perché bp-core non la imposta. Si potrebbe impostare, ma è fuori dalla v1.
- **ext4, btrfs, f2fs** (Linux, Android): la data di creazione (birth time) e la `ctime` restano quelle vere; nessuna delle due si può impostare.

Chi ha accesso al disco vede quindi sempre quando è stato aggiunto ciascun allegato: su APFS dalla `ctime`, altrove anche dalla data di creazione.

**Data di accesso su Linux e Android.** Dopo la scrittura la data di accesso è costante, ma ogni lettura la può aggiornare. Con l'opzione `relatime`, predefinita su Linux, il sistema la aggiorna alla prima lettura dopo una modifica e poi al massimo una volta al giorno. Chi ha accesso al disco può quindi capire **quando un documento è stato aperto** l'ultima volta, almeno al giorno. Su Android dipende da come il produttore monta la partizione dei dati: spesso con `noatime`, che non aggiorna mai la data di accesso, ma non è garantito. Su macOS (APFS) e su Windows la data di accesso di norma non si aggiorna in lettura. Aprire i file con `O_NOATIME` eviterebbe l'aggiornamento su Linux, ma richiede codice specifico per piattaforma (e funziona solo se il processo è proprietario del file): lo valuteremo con l'app Android.

**Padding degli allegati: Padmé.** Arrotondare a 4 KiB non basta per i documenti. Un PDF standard (per esempio le condizioni di polizza di una certa compagnia) ha una dimensione esatta riconoscibile, e con precisione di 4 KiB si potrebbe indovinare di quale documento si tratta. Padmé è un arrotondamento pubblicato (Nikitin et al., PURBs, 2019) che spreca al massimo circa il 12 % e lascia trapelare pochissimo della dimensione reale. È solo aritmetica sulla lunghezza, non una primitiva crittografica.

Padmé si applica a `n + 8`, cioè ai dati più il campo `u64 lunghezza reale` che li precede (§7.2), e il risultato ha un **minimo di 4096 byte**: lunghezza del testo in chiaro = `max(Padmé(n + 8), 4096)`. Per `L ≥ 2`, con `E = ⌊log2 L⌋` e `S = ⌊log2 E⌋ + 1`, `Padmé(L)` arrotonda `L` per eccesso al multiplo di `2^(E − S)`. Esempi: 0 byte di dati → 4096; 4088 → 4096; 4089 → 4352. All'apertura si accetta solo una lunghezza che questa formula può produrre, e il padding deve essere fatto solo di zeri: altrimenti `AttachmentCorrupted`.

## 8. Salvataggio atomico del file `vault`

1. Se è rimasto un `vault.bak1.tmp` da un salvataggio precedente: se è una copia del `vault` attuale (o è incompleto), quel salvataggio è fallito prima del `rename` e il file si toglie; se contiene un'altra versione, il `rename` era avvenuto e la rotazione si è fermata a metà, quindi la si completa (passo 6).
2. Si scrive `vault.tmp` (`create_new`, permessi 0600 su Unix), poi `fsync`.
3. Si copia `vault` in `vault.bak1.tmp` (`create_new`, 0600), poi `fsync`.
4. `fsync` della cartella.
5. `rename(vault.tmp → vault)`, che è atomico.
6. Rotazione delle copie, con soli `rename`: `bak2 → bak3`, `bak1 → bak2`, `bak1.tmp → bak1`. Le copie scalano solo fino al primo posto libero; `bak3` esce solo se tutti e tre i posti sono occupati. Ogni `rename` libera il posto per il successivo, quindi dopo un'interruzione la rotazione riprende da dove si era fermata.
7. `fsync` della cartella.
8. Si eliminano i file degli allegati rimossi da almeno 3 salvataggi (§7.4), **solo se i passi 5–7 sono riusciti tutti**: solo allora si sa che nessuna `vault.bakN` li cita più.

Nei passi 2–4 le copie non si toccano. Il passo 1 può spostarle, ma solo per completare la rotazione di un salvataggio **precedente** il cui `rename` era già riuscito, e senza toglierne nessuna. Quindi **un salvataggio fallito non perde nessuna copia**, e nessuna copia resta mai troncata, perché si scrive sempre su un file temporaneo e poi si rinomina.

**Solo se c'è qualcosa da salvare.** `UnlockedVault` tiene due indicatori:

- **modifiche da scrivere**: lo accende `set_records` e lo spegne ogni `rename` riuscito, anche se poi l'`fsync` o la rotazione non riescono;
- **salvataggio non confermato**: lo accende un salvataggio che finisce con `SavedNotSynced`, lo spegne un salvataggio confermato.

`save` senza modifiche non scrive e non ruota mai le copie: con il salvataggio automatico dell'interfaccia, le tre copie restano tre versioni diverse invece di diventare tre copie dello stesso contenuto. Se l'ultimo salvataggio è confermato restituisce subito `Ok(Saved)`. Altrimenti controlla che `vault` sia ancora il suo (`ModifiedOnDisk`) e ritenta **solo l'`fsync` della cartella**: se riesce restituisce `Ok(Saved)` ed elimina i file rimossi che ne hanno diritto (§7.4), se non riesce restituisce di nuovo `Ok(SavedNotSynced)`. Se la rotazione delle copie era rimasta a metà (`vault.bak1.tmp` c'è ancora), non la completa: restituisce `SavedNotSynced`, e la completa il primo salvataggio con modifiche (passo 1). Così, su un file system dove l'`fsync` delle cartelle non riesce mai, le copie restano versioni diverse e nessun file viene eliminato senza conferma. `add_attachment`, `remove_attachment` e `change_password` salvano sempre.

**Esiti.** `save`, `change_password`, `add_attachment` e `remove_attachment` restituiscono `SaveOutcome`:

| Che cosa è successo | Esito | Stato in memoria |
| --- | --- | --- |
| tutto riuscito | `Ok(Saved)` | aggiornato |
| errore nei passi 1–4, o `rename` fallito e `vault` riletto uguale a prima | errore (`Io`, …); `vault` è quello di prima e nessuna copia è persa (il passo 1 può averne completato la rotazione precedente) | invariato; `add_attachment` toglie il file appena scritto |
| `rename` riuscito, poi errore nella rotazione o nell'`fsync`; oppure `rename` con errore ma `vault` riletto già nuovo | `Ok(SavedNotSynced)`: la modifica è attiva (con `change_password` vale già la nuova password), l'interfaccia mostra un avviso; il salvataggio successivo completa le copie | aggiornato; nessun file di allegato eliminato |
| `rename` con errore e `vault` che non si rilegge | errore `ReopenRequired` | invariato; nessun file cancellato; ogni ulteriore modifica dà `ReopenRequired` finché la cassaforte non viene chiusa e riaperta |

**Conflitti.** Il file `.lock` resta bloccato finché la cassaforte è aperta, quindi due istanze dell'app non possono aprirla insieme. Prima di sovrascrivere, `save` rilegge anche `nonce_contenuto` dal disco: se un programma esterno (per esempio un servizio di sincronizzazione) ha cambiato il file, restituisce `ModifiedOnDisk` invece di sovrascriverlo. `add_attachment` fa il controllo due volte: prima di scrivere l'allegato e di nuovo subito prima di salvare `vault`, perché scrivere fino a 64 MiB richiede tempo; se il file è cambiato nel frattempo, toglie l'allegato appena scritto.

## 9. API pubblica

```rust
/// Password principale. Debug stampa "Password(***)", niente Display. Azzerata al drop.
/// La normalizzazione NFC avviene dentro bp-core.
pub struct Password(/* Zeroizing<String> */);

/// Byte sensibili (record, allegati). Debug non mostra il contenuto. Azzerati al drop.
pub struct SecretBytes(/* Zeroizing<Vec<u8>> */);
impl SecretBytes { pub fn new(v: Vec<u8>) -> Self; pub fn expose(&self) -> &[u8]; }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams { pub m_cost_kib: u32, pub t_cost: u32, pub p_cost: u32 }  // Default: 64 MiB, 3, 1

/// Identificativo di un allegato: 16 byte casuali. Non è un segreto (è il nome del file).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AttachmentId([u8; 16]);

pub struct AttachmentInfo { pub id: AttachmentId, pub size: u64 }

/// Cassaforte aperta. Nessun Clone; Debug non mostra dati. Tiene il .lock finché esiste.
pub struct UnlockedVault { /* … */ }

/// Crea la cassaforte in modo atomico (§2). Errore AlreadyExists se `dir` esiste già: non
/// sovrascrive mai. SavedNotSynced se l'fsync della cartella che la contiene non riesce.
pub fn create(dir: &Path, password: &Password, params: KdfParams)
    -> Result<(UnlockedVault, SaveOutcome), VaultError>;
pub fn unlock(dir: &Path, password: &Password) -> Result<UnlockedVault, VaultError>;

impl UnlockedVault {
    pub fn records(&self) -> &SecretBytes;
    pub fn set_records(&mut self, data: SecretBytes);
    /// Salva il file `vault` (record + indice). Non riesegue Argon2. Senza modifiche
    /// non scrive nulla. Esiti: §8.
    pub fn save(&mut self) -> Result<SaveOutcome, VaultError>;

    pub fn attachments(&self) -> Vec<AttachmentInfo>;
    /// Scrive il file cifrato e salva `vault`: alla fine l'aggiunta è definitiva.
    /// Salva anche eventuali modifiche ai record ancora in sospeso.
    pub fn add_attachment(&mut self, data: SecretBytes)
        -> Result<(AttachmentId, SaveOutcome), VaultError>;
    pub fn read_attachment(&self, id: AttachmentId) -> Result<SecretBytes, VaultError>;
    /// Toglie l'allegato dall'indice e salva. Il file sparisce al 3° salvataggio
    /// successivo (§7.4).
    pub fn remove_attachment(&mut self, id: AttachmentId) -> Result<SaveOutcome, VaultError>;
    /// Numero di file `.bpatt` in allegati/ che l'indice non cita (§7.4): né tra gli
    /// allegati né tra i rimossi in attesa di eliminazione, che non sono orfani.
    /// Si eliminano solo con conferma dell'utente (API della fase 1). Dopo un esito
    /// sconosciuto restituisce ReopenRequired: un file orfano per la memoria potrebbe
    /// essere citato dal `vault` su disco.
    pub fn orphan_count(&self) -> Result<usize, VaultError>;

    /// Con `Ok` vale la nuova password, con un errore la vecchia; con `ReopenRequired`
    /// non si sa: l'interfaccia chiede di riaprire e di provare entrambe.
    pub fn change_password(&mut self, current: &Password, new: &Password,
                           params: KdfParams) -> Result<SaveOutcome, VaultError>;

    /// Chiude: consuma il valore, azzera DEK, chiavi degli allegati e record, rilascia il .lock.
    pub fn lock(self);
}

/// Esito di un salvataggio riuscito (§8).
#[must_use]
pub enum SaveOutcome {
    Saved,          // salvato e confermato su disco, copie comprese
    SavedNotSynced, // salvato, ma fsync o rotazione delle copie non riusciti: avviso nell'interfaccia
}

#[non_exhaustive]
#[derive(Debug)]
pub enum VaultError {
    Io(std::io::ErrorKind),     // solo il tipo: niente percorsi né contenuti
    AlreadyExists,
    NotAVault,
    UnsupportedVersion(u16),
    InvalidHeader,              // flag, slot, limiti, lunghezza del file: tutto ciò che si
                                // controlla prima di verificare la password
    WrongPasswordOrTampered,    // tag dello slot non valido: indistinguibili per costruzione
    Corrupted,                  // DEK giusta ma contenuto non valido: tag, campi, lunghezze,
                                // padding non fatto di zeri (§6)
    ModifiedOnDisk,
    AlreadyOpen,                // .lock tenuto da un'altra istanza
    WeakParams,                 // parametri di Argon2id fuori dai limiti (§4)
    OutOfMemory,                // memoria insufficiente per Argon2id su questo dispositivo
    UnsupportedSlot,            // change_password con uno slot che questa versione non sa aggiornare
    AttachmentNotFound,         // id assente dall'indice
    AttachmentMissing,          // nell'indice ma il file non c'è
    AttachmentCorrupted,        // intestazione, tag, lunghezza non Padmé o padding ≠ 0
    ReopenRequired,             // esito di un salvataggio sconosciuto: chiudere e riaprire (§8)
    TooLarge,                   // allegato > 64 MiB o vault > 64 MiB
    Rng,
}
// Display in italiano, senza dati sensibili; Error implementato a mano.
```

Il guscio Tauri terrà `UnlockedVault` in uno stato protetto da `Mutex`. All'interfaccia arrivano solo i dati da mostrare, mai le chiavi.

Solo per il fuzzing, bp-core espone le funzioni di parsing dietro la feature `fuzzing` (§10.1). L'app non la attiva mai.

### 9.1 Azzeramento della memoria

| Dato | Dove sta | Come viene azzerato |
| --- | --- | --- |
| Password ricevuta | `Password(Zeroizing<String>)` | al drop |
| Password normalizzata NFC | `Zeroizing<String>`, con capacità riservata in anticipo (3 × la lunghezza + 16), così non viene mai riallocata e non lascia copie in memoria liberata | al drop, subito dopo Argon2 |
| KEK, DEK, chiavi degli allegati | `Box<Zeroizing<[u8; 32]>>`, creato a zero e riempito sul posto (generazione, decifratura, lettura dell'indice). Il `Box` fa sì che spostamenti e riallocazioni (per esempio del vettore dell'indice) copino solo il puntatore, mai la chiave | al drop |
| Memoria di lavoro di Argon2 (64 MiB) | allocata da bp-core in un `Zeroizing<Vec<argon2::Block>>` e passata a `hash_password_into_with_memory`. La crate da sola la libererebbe senza azzerarla, e dal suo ultimo blocco si ricava la KEK | al drop, subito dopo Argon2 |
| Stato interno del cifrario | interno a `XChaCha20Poly1305` | feature `zeroize` di `chacha20poly1305` (azzera la chiave al drop) |
| Testo in chiaro decifrato | il testo cifrato si copia in un `Zeroizing<Vec<u8>>` di capacità esatta e si decifra lì (*in place*, tag separato) | al drop |
| Testo in chiaro da cifrare | si serializza in un `Zeroizing<Vec<u8>>` di capacità calcolata in anticipo, si cifra *in place* e poi si copia il solo testo cifrato | al drop |
| Record e allegati aperti | `SecretBytes(Zeroizing<Vec<u8>>)` | al drop |

**Verifica.** Il test `memory_tests::nessun_segreto_resta_nella_memoria_liberata` usa un allocatore spia, attivo solo nei test, che copia ogni blocco del heap nel momento in cui viene liberato. Che cosa misura:

- **Segreti cercati**: le due password, i record, i dati dei sei allegati, le due DEK (prima e dopo `change_password`), le due KEK e le sei chiavi degli allegati. Diciannove in tutto, di ciascuno i primi 32 byte.
- **Quando**: la ricerca avviene alla fine, in tutti i blocchi liberati dall'inizio del test. Conta quindi anche ciò che è stato liberato prima che il test conoscesse il segreto, come la DEK e la KEK durante `create` o la chiave di un allegato durante `add_attachment`.
- **Copie della struttura**: la cassaforte aperta passa per il heap quattro volte, dopo `create`, dopo le aggiunte, dopo `change_password` e dopo `unlock`. Il blocco del `Box`, liberato subito, contiene la struttura byte per byte, quindi una chiave tenuta per valore invece che in un `Box` suo verrebbe trovata (con la DEK per valore il test trova 7 segreti).
- **Memoria di Argon2**: ogni blocco della sua dimensione (72 KiB con i parametri del test) deve essere tutto a zero quando viene liberato.
- **Operazioni coperte**: creazione, aggiunta di sei allegati (con riallocazione dell'indice), lettura, rimozione, salvataggio, `change_password`, `lock` e riapertura.
- **Controlli dello spia**: prima della prova, verifica di trovare un segreto liberato prima di essere registrato, un segreto per valore in una struttura passata per il heap e un blocco "di Argon2" non azzerato.

Che cosa **non** misura:

- lo stack e i registri, dove restano per esempio lo stato di Poly1305 (§12) e i buffer temporanei interni di argon2;
- la memoria ancora allocata alla fine del test;
- un frammento di un segreto più corto di 32 byte, o una sua copia trasformata;
- le copie fatte dal sistema operativo (swap, ibernazione).

È l'unico codice `unsafe` di bp-core insieme a due funzioni dei test (`mkfifo` e `fcntl`, §10), e non entra mai nell'app: la libreria resta `forbid(unsafe_code)`.

Limiti, da dire apertamente:

- Rust non garantisce che il compilatore non lasci copie temporanee in registri o sullo stack.
- La crate `unicode-normalization` usa un piccolo buffer interno durante la normalizzazione, che non viene azzerato.
- Il sistema operativo può scrivere la memoria su disco (swap, ibernazione). Bloccare la memoria con `mlock` richiederebbe codice `unsafe` o nuove dipendenze ed è fuori dalla v1.
- La password passa prima dall'interfaccia web (§12).

## 10. Test e fuzzing (regola 6)

**File `vault`**

- Andata e ritorno con record vuoti, piccoli e al limite dei 4 KiB.
- Password sbagliata → `WrongPasswordOrTampered`. Password con "è" scritta in forma composta e in forma scomposta → stessa cassaforte (NFC).
- **Ogni byte** dei 572 dell'intestazione alterato, uno alla volta → errore, mai un'apertura riuscita.
- Contenuto cifrato alterato (primo byte, ultimo, tag, a campione) → `Corrupted`.
- File troncato a ogni lunghezza tra 0 e 572 e a campione oltre → `NotAVault` sotto gli 8 byte, poi `InvalidHeader`, con la password giusta e con quella sbagliata. Byte aggiunti in coda → `InvalidHeader`.
- Versione 2, flag ≠ 0, m_cost oltre 256 MiB → errore immediato, senza eseguire Argon2.
- Memoria per Argon2 non disponibile (errore simulato) → `OutOfMemory`, in apertura e in `change_password`.
- Slot: slot 0 non di tipo password, slot vuoto con byte ≠ 0, tipo sconosciuto, byte riservati ≠ 0 → `InvalidHeader`. Anche per lo slot di recupero (tipo 2): ciascuno dei byte riservati 1–3 e degli zeri finali ≠ 0 → `InvalidHeader`.
- Slot di tipo 2 presente (costruito nel test): l'apertura e `save` funzionano e lo slot resta identico byte per byte; `change_password` restituisce `UnsupportedSlot` e lascia tutto invariato.
- `change_password`: la vecchia password non apre più; la DEK è cambiata (la vecchia `bak1` non si apre con la nuova password); gli allegati si leggono ancora e i loro file non sono cambiati.
- Due `save` consecutivi producono nonce diversi e la generazione aumenta.
- Atomicità: con un `.tmp` rimasto o un errore simulato, il `vault` originale resta apribile. Dopo 4 salvataggi esistono esattamente 3 copie.
- Crash simulato a metà della scrittura di `vault.tmp` e a metà della copia in `vault.bak1.tmp`, con 0, 1, 300, 571, 572, 573, 2572 e 4096 byte arrivati su disco: `vault` e copie restano intatti, la riapertura dà la versione precedente, il salvataggio successivo toglie i temporanei e non perde nessuna copia. Il crash è un'interruzione (`resume_unwind`) senza nessun codice di pulizia.
- `AlreadyOpen` con due aperture insieme; `ModifiedOnDisk` se il file cambia tra apertura e salvataggio, e in `add_attachment` se cambia mentre si scrive l'allegato (il file scritto viene tolto).
- `save` senza modifiche non cambia nessun file; dopo un `SavedNotSynced` ritenta solo l'`fsync`. Con l'`fsync` della cartella che fallisce sempre: dieci `save` a vuoto non cambiano nessun file, il file rimosso resta finché l'`fsync` non torna a funzionare, poi il `save` a vuoto conferma ed elimina. Una rotazione rimasta a metà la completa solo il salvataggio con modifiche.
- `create` con nomi di 228, 240 e 255 byte e con la barra finale funziona; con `nome/.` dà errore e non lascia nulla.
- `orphan_count` dopo un esito sconosciuto → `ReopenRequired`.
- `create` interrotto da un errore simulato non lascia nulla, né la cassaforte né la cartella temporanea, e un nuovo tentativo riesce. `fsync` della cartella madre fallito → `SavedNotSynced`, cassaforte apribile.
- `vault`, `.lock` e `.bpatt` sostituiti da un collegamento simbolico, una cartella o una FIFO → errore immediato, senza seguire il collegamento e senza bloccarsi; `allegati/` sostituita da un collegamento → errore, nessun file scritto altrove. Le FIFO si provano in un binario di test separato (`tests/file_speciali.rs`), perché lì si creano lanciando `mkfifo`.
- FIFO o collegamento simbolico messi **esattamente tra il controllo e l'apertura** di `vault`, `.lock` e di un `.bpatt`, con un aggancio attivo solo nei test e `libc::mkfifo` (niente processi figli): errore immediato, nessun blocco. Senza `O_NONBLOCK` e `O_NOFOLLOW` lo stesso test resta bloccato e fallisce. Un altro test verifica che dopo l'apertura `O_NONBLOCK` sia tolto (`fcntl(F_GETFL)`, solo nei test).

**Allegati**

- Andata e ritorno a 0 byte, 1 byte, ai confini di Padmé e a 64 MiB; 64 MiB + 1 → `TooLarge`.
- File allegato alterato o troncato → `AttachmentCorrupted`. Due allegati scambiati di nome → errore. File di un'altra cassaforte (vault_id diverso) → errore. File mancante → `AttachmentMissing`.
- La rimozione lascia il file finché una copia lo cita e lo elimina al 3° salvataggio successivo; ogni `bakN` aperta trova tutti i suoi allegati. `orphan_count` non conta i rimossi in attesa. `remove_attachment` con il file cambiato da un altro programma → `ModifiedOnDisk`, e l'allegato resta nell'indice.
- Crash simulato tra `rename` e salvataggio di `vault`: l'orfano resta, `orphan_count` = 1, nessuna cancellazione automatica.

**Vettori di test fissi**: una cassaforte v1 completa (con un allegato), salvata nel repository, per accorgersi di qualunque cambiamento involontario del formato.

Nei test Argon2 usa parametri bassi, possibili solo con `#[cfg(test)]`. Per le cartelle temporanee niente `tempfile`: un nome casuale preso da `getrandom`.

### 10.1 Fuzzing (fa parte del Gate A)

- **Crate `fuzz/`**, fuori dal workspace di produzione: compare in `exclude` nel `Cargo.toml` principale e ha un `[workspace]` e un `Cargo.lock` propri. L'unica dipendenza è `libfuzzer-sys`, approvata solo per lo sviluppo, che non entra mai nell'app.
- Si usa con `cargo +nightly fuzz run <target>`, perché cargo-fuzz richiede la toolchain nightly.
- bp-core espone il parsing al fuzzer solo con la feature `fuzzing`, che l'app non attiva mai.

| Target | Cosa riceve | Cosa controlla |
| --- | --- | --- |
| `header` | byte arbitrari come intestazione di `vault` | nessun panic; se il parsing riesce, riserializzare dà esattamente gli stessi 572 byte |
| `payload` | byte arbitrari come testo in chiaro del contenuto | nessun panic; se il parsing riesce, riserializzare dà esattamente gli stessi byte |
| `bpatt` (passo B) | byte arbitrari come file allegato | nessun panic; stessa verifica di andata e ritorno sull'intestazione |

Tutti i target girano con `-rss_limit_mb=512`, così anche un'allocazione eccessiva conta come errore, con la quarantena di AddressSanitizer ridotta a 64 MiB (`ASAN_OPTIONS=quarantine_size_mb=64`: con i 256 MiB predefiniti la memoria trattenuta da ASan supera da sola il limite), e con un `-max_len` esplicito: 8 192 byte per `header`, 65 536 per `payload`, 139 264 per `bpatt`. Senza, libFuzzer userebbe la lunghezza del seme più grande e non proverebbe mai contenuti più lunghi. Per `bpatt` il valore copre il confine di Padmé a 131 072 byte: fino a lì il passo è 2048, da lì 4096, e la prima lunghezza oltre il confine, 135 168 byte, sta nel limite anche con i 76 byte dell'intestazione. Il corpus iniziale si genera dai file validi dei test.

**Criterio per il Gate A:** in locale, ogni target gira **almeno un'ora senza errori**. In CI ogni push esegue 60 secondi per target, come controllo veloce.

**Dipendenze di produzione**: `chacha20poly1305`, `argon2`, `getrandom`, `zeroize`, `unicode-normalization`, tutte approvate. Nella fase 4 servirà una dipendenza per X25519 (§4), da approvare allora.

## 11. Decisioni approvate

Revisione 1:

1. `change_password` genera sempre una **nuova chiave dati**.
2. La password viene **normalizzata in Unicode (NFC)** prima di Argon2. Dipendenza approvata: `unicode-normalization`.
3. Il contenuto del file `vault` ha un **padding a blocchi di 4 KiB**.

Revisione 2:

4. **Tabella degli slot**: 4 slot da 128 byte, slot 0 sempre password, intestazione di 572 byte.
5. **Recupero asimmetrico nella fase 4** (X25519 con sealed box o HPKE): è l'unico modo perché `change_password` aggiorni lo slot di recupero senza la chiave privata. Ora si approva solo il layout; la dipendenza si decide nella fase 4.
6. **Allegati in file separati** (strada B), con la cassaforte che diventa una cartella.
7. **Chiavi degli allegati casuali nell'indice** invece che derivate dalla DEK (§7.3).
8. **Padding Padmé per gli allegati** (al massimo circa il 12 % in più).
9. **Allegati scritti una volta sola**: `add_attachment` e `remove_attachment` salvano subito; gli orfani non si cancellano mai in automatico.

## 12. Limiti noti della v1 (da dire apertamente)

- **Rollback.** Chi ha accesso al disco può rimettere al suo posto una versione precedente e valida di `vault`. Nella fase 1 l'app potrà ricordare, fuori dalla cassaforte, l'ultima generazione vista per ogni vault_id, e avvisare se torna indietro.
- **Strada B.** Numero, dimensione approssimativa e data degli allegati sono visibili (§7.6).
- **La password passa dall'interfaccia web.** Prima di arrivare al nucleo Rust la password esiste in JavaScript, dove le stringhe sono immutabili: non si possono azzerare e restano in memoria finché il garbage collector non le libera, a volte anche dopo. Anche il passaggio a Tauri (IPC) ne fa copie che non vengono azzerate. **Regola per la fase 1:**
  - il campo password si svuota subito dopo l'invio;
  - la password non entra mai nello stato di React (`useState`, context, store). Si legge dal campo con un `ref` al momento dell'invio e si passa direttamente al comando Tauri.
- **Copie dopo `change_password`.** Le copie `bakN` restano apribili con la vecchia password finché non vengono eliminate (§7.5).
- **Fase 4.** Rimuovere uno slot di recupero non toglie a chi ha la chiave privata l'accesso alle copie vecchie del file.
- **Metadati del file system.** Il nome della cartella e le date dei file restano visibili; su Linux e Android anche quando un allegato è stato aperto (§7.6).
- **La chiave monouso di Poly1305 non viene azzerata.** XChaCha20-Poly1305 ricava da ogni coppia (chiave, nonce) una chiave monouso per il tag, fatta di due metà: `r` e `s`. La prende dal primo blocco del flusso ChaCha20. `chacha20poly1305` 0.11.0 azzera la copia temporanea di questa chiave, ma non lo stato di `Poly1305` che la contiene: la sua feature `zeroize` non attiva quella di `poly1305` 0.9.1. Lo stato vive sullo stack e lì resta finché altre chiamate non lo sovrascrivono.
  - **Che cosa è stato misurato** (revisione 2, scansione dello stack dopo una cifratura):
    - in una build release su arm64 resta sullo stack solo `s`, in due copie; `r` non è mai stato trovato;
    - attivando anche la feature `zeroize` di `poly1305`, `s` resta comunque, perché le copie nascono quando il compilatore sposta lo stato, non al suo `Drop`. Quella feature quindi **non** elimina il residuo, e il `Cargo.toml` resta com'è.
  - **Rischio reale.** Chi riesce a leggere quella memoria (dump di un crash, swap, accesso al processo) non ottiene la DEK né la chiave di un allegato, e non può decifrare nulla: ChaCha20 non lascia risalire alla chiave dal flusso. Con `r` e `s` insieme, invece, potrebbe calcolare un tag valido per una versione **modificata di quel solo file, con lo stesso nonce**: cambiare alla cieca bit del testo cifrato e anche i dati associati, cioè l'intestazione, senza che l'apertura se ne accorga. Con il solo `s`, che è ciò che resta nella build misurata, non può. Quale metà resti dipende però da come il compilatore dispone lo stato, che può cambiare con un'altra versione o un'altra piattaforma: il rischio va considerato presente.
  - **Perché è piccolo.** Gli servirebbero anche l'accesso in scrittura al disco e la conoscenza della posizione dei dati da cambiare. Chi legge la memoria mentre la cassaforte è aperta trova comunque la DEK, che è molto peggio; e chi scrive sul disco può già rimettere una versione vecchia e valida (rollback, sopra).

---

## Appendice A. Storia delle revisioni

| Revisione | Data | Modifiche |
| --- | --- | --- |
| 1 | 11/12/2026 | Prima proposta: un solo slot senza struttura, intestazione di 144 byte, file unico. |
| 2 | 11/12/2026 | Tabella di 4 slot e vault_id (intestazione da 144 a 572 byte, +428); allegati in file separati; la cassaforte diventa una cartella. Approvata. |
| 2.1 | 11/12/2026 | Senza cambiare il formato: fuzzing (§10.1), azzeramento della memoria (§9.1), HPKE come schema preferito per la fase 4, date costanti dei `.bpatt`, password in JavaScript tra i limiti (§12). |
| 2.2 | 11/12/2026 | Correzioni dopo la revisione indipendente. Memoria di Argon2 e chiavi in `Box` azzerati (§9.1); esiti dei salvataggi e copie mai perse (§8); creazione atomica e solo file regolari (§2); massimo di m_cost a 256 MiB (§4, unica modifica che restringe il formato); `OutOfMemory`; `save` senza modifiche non scrive; data di accesso su Linux e Android (§7.6). |
| 2.3 | 12/12/2026 | Correzioni dopo la seconda verifica, senza cambiare il formato. `save` senza modifiche ritenta solo l'`fsync` (§8); apertura con `O_NONBLOCK` e `O_NOFOLLOW` (§2); nome temporaneo fisso in `create`; `orphan_count` con `ReopenRequired`; crash simulati e test spia rafforzato (§9.1, §10); date su APFS (§7.6), Poly1305 misurato (§12), `-max_len` di `bpatt` a 139 264. |
