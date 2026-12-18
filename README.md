# Blind Protection

[![CI](https://github.com/blindprotection/blindprotection/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/blindprotection/blindprotection/actions/workflows/ci.yml)

> [!WARNING]
> **Stato del progetto: in sviluppo, non ancora verificato da un audit esterno.** Puoi provarla con dati veri, ma non come unica copia, e non ancora per i dati più importanti (per esempio le credenziali della banca o dell'email principale) finché il progetto non avrà avuto una verifica di sicurezza esterna.
>
> Oggi esistono il nucleo crittografico (`bp-core`) e l'app per Mac, in beta ([come provarla](docs/beta.md)). Mancano ancora gli allegati, la copia di sicurezza dall'app e il cambio della password.

Blind Protection è un'app open source che protegge i dati personali senza poterli vedere. Password, documenti, polizze, IBAN e contatti di emergenza si cifrano sul dispositivo di chi li usa, e nessuno, nemmeno chi sviluppa l'app, può leggerli.

*English summary at the end of this page.*

## Principi

- **Zero conoscenza.** I dati si cifrano e si decifrano solo sul dispositivo. Non esiste un server che li riceva.
- **Offline.** Le funzioni essenziali funzionano senza internet. Il nucleo non ha accesso alla rete, e la CI controlla a ogni modifica che non dipenda da librerie di rete.
- **Crittografia standard.** Nessuna primitiva crittografica scritta in casa: solo algoritmi standard e librerie mantenute. Il nostro codice si limita a collegarle nel modo giusto.
- **Codice aperto.** Chiunque può leggere e verificare il codice, con licenza GPL-3.0.
- **Niente tracciamento.** Niente pubblicità, analytics o telemetria; nessun dato venduto, neppure in forma anonima.

## Come funziona

La logica sensibile sta in un nucleo Rust, `bp-core`, che non conosce né la rete né l'interfaccia. L'interfaccia, in React e TypeScript dentro un'app Tauri 2, mostra i dati ma non li cifra.

- **Chiavi.** La password principale, normalizzata in Unicode (NFC), passa per **Argon2id** (64 MiB di memoria e 3 passaggi, di default) e diventa la chiave di sblocco. Questa apre una chiave dati casuale, che cifra il contenuto. Ogni allegato ha una sua chiave casuale, conservata nell'indice cifrato. Cambiare password genera una nuova chiave dati.
- **Cifratura.** **XChaCha20-Poly1305**, una cifratura autenticata: oltre a nascondere i dati, rileva qualsiasi modifica, anche all'intestazione del file.
- **Formato `.bpvault`.** La cassaforte è una cartella. Il file `vault` contiene un'intestazione autenticata e il contenuto cifrato, arrotondato a blocchi di 4 KiB. Accanto ci sono le ultime 3 versioni precedenti e gli allegati, uno per file, con un arrotondamento della dimensione (Padmé) che rende difficile riconoscerli dal peso. I salvataggi sono atomici: un'interruzione lascia sempre un file valido, il vecchio o il nuovo.
- **Memoria.** Chiavi, password e dati in chiaro stanno in tipi che si azzerano quando non servono più (`zeroize`). I numeri casuali vengono dal sistema operativo (`getrandom`).
- **Regole del codice.** La libreria `bp-core` non contiene codice `unsafe` e non usa `unwrap()` o `expect()` in produzione. Password, chiavi e contenuti non finiscono mai in log o messaggi di errore.

La specifica completa, con le scelte motivate, è in [docs/design-bpvault-v1.md](docs/design-bpvault-v1.md) (in italiano).

## Da cosa protegge

- **Dispositivo perso o rubato, o copia della cassaforte.** Senza la password il contenuto non si legge. Argon2id rende lento e costoso ogni tentativo di indovinarla, ma quanto regge dipende dalla password scelta.
- **Modifiche al file.** Un file modificato o troncato viene rifiutato, invece di essere letto in modo sbagliato, e un allegato non si può spostare da una cassaforte a un'altra. Fa eccezione il ritorno a una versione precedente (sotto).
- **Richieste di consegnare i dati.** Non c'è un server e non teniamo dati: non c'è nulla da consegnare.
- **Programmi malevoli sul dispositivo:** solo una riduzione del danno. I documenti si decifrano uno alla volta, quando li apri, e `bp-core` non li scrive mai in chiaro su disco.

## Da cosa NON protegge

Questi limiti sono descritti in dettaglio nel [§12 del design](docs/design-bpvault-v1.md#12-limiti-noti-della-v1-da-dire-apertamente).

- **Un dispositivo compromesso mentre la cassaforte è aperta.** Chi controlla il dispositivo, o riesce a leggere la memoria del processo, può trovare la chiave dati e i dati aperti.
- **Chi conosce o indovina la password principale**, o la ottiene da chi la usa.
- **Password dimenticata.** Oggi non esiste un modo per recuperare i dati senza la password.
- **Ritorno a una versione precedente.** Chi può scrivere sul disco può rimettere al suo posto una versione vecchia, ma valida, della cassaforte.
- **Copie vecchie dopo un cambio di password.** Le 3 versioni precedenti restano apribili con la vecchia password finché non vengono sostituite.
- **Metadati visibili.** Chi ha accesso al disco vede il nome della cartella, la dimensione totale, il numero di allegati, la loro dimensione approssimativa e quando sono stati aggiunti; su Linux, e su alcuni dispositivi Android, anche quando un allegato è stato aperto l'ultima volta, almeno al giorno.
- **La password passa dall'interfaccia web.** Prima di arrivare al nucleo Rust la password esiste in JavaScript, dove non si può azzerare, e il passaggio a Tauri ne fa altre copie.
- **Copie in memoria fuori dal nostro controllo.** Il compilatore può lasciare copie temporanee sullo stack o nei registri, per esempio una parte della chiave monouso di Poly1305. Il sistema operativo può scrivere la memoria su disco (swap, ibernazione).

## Provare la beta

Per ora la beta è solo per Mac, con macOS 15 o successivo. Come installarla, aprirla la prima volta e segnalare un problema è spiegato in [docs/beta.md](docs/beta.md). Le versioni si scaricano dalla pagina [Releases](https://github.com/blindprotection/blindprotection/releases).

## Compilare ed eseguire i test

Servono Rust stabile (la versione è fissata in `rust-toolchain.toml`), Node.js LTS con npm e i [prerequisiti di Tauri 2](https://v2.tauri.app/start/prerequisites/) per il proprio sistema. Su Linux sono gli stessi pacchetti installati dalla CI in [.github/workflows/ci.yml](.github/workflows/ci.yml).

```bash
git clone https://github.com/blindprotection/blindprotection.git
cd blindprotection
npm ci
```

Test e controlli, gli stessi della CI:

```bash
cargo test -p bp-core
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all --check
```

Dipendenze vulnerabili e licenze, con `cargo install cargo-audit cargo-deny`:

```bash
cargo audit
cargo deny check
```

L'app in modalità sviluppo (per ora mostra solo una pagina iniziale):

```bash
npm run tauri dev
```

### Fuzzing

Il parsing dei file della cassaforte ha tre target di fuzzing, in un workspace separato. Servono la toolchain nightly e `cargo-fuzz`:

```bash
rustup toolchain install nightly --profile minimal
cargo install --locked cargo-fuzz
./fuzz/gate-a.sh 60
```

Senza argomento lo script fa girare ogni target per un'ora. Dettagli in [fuzz/README.md](fuzz/README.md); il risultato dell'ultima prova completa, oltre 2,8 miliardi di esecuzioni senza errori, è in [docs/gate-a.md](docs/gate-a.md).

## Struttura

| Cartella | Contenuto |
| --- | --- |
| `crates/bp-core` | nucleo Rust: cifratura, chiavi, formato `.bpvault`; nessuna rete, nessuna dipendenza da Tauri |
| `src-tauri` | guscio Tauri 2, che espone all'interfaccia solo i comandi necessari |
| `ui` | interfaccia in React, TypeScript e Vite, in italiano |
| `fuzz` | target di fuzzing e semi |
| `docs` | specifiche, risultati delle verifiche e la pagina della beta |

## Segnalare una vulnerabilità

Non aprire una issue pubblica: usa la segnalazione privata di GitHub, come spiegato in [SECURITY.md](SECURITY.md).

## Licenza

[GPL-3.0-or-later](LICENSE). Chi modifica e ridistribuisce il codice deve pubblicare a sua volta le modifiche con la stessa licenza.

## Come è sviluppato

Il progetto è sviluppato con l'aiuto di Claude, l'assistente AI di Anthropic: per questo i commit riportano `Co-Authored-By: Claude`. Le decisioni di design le prende chi mantiene il progetto, e ogni modifica passa da test, fuzzing e controlli automatici.

---

## English summary

> **Status: under development, not yet audited by an external party.** You can try it with real data, but not as your only copy, and not yet for your most important data (for example your bank or main email credentials) until the project has had an external security review.

Blind Protection is an open-source app that protects personal data (passwords, documents, insurance policies, bank details, emergency contacts) without being able to see it: everything is encrypted on the user's device. A beta of the Mac app (macOS 15 or later) is available: see [docs/beta.md](docs/beta.md), in Italian. Attachments, backups from the app and password change are not there yet.

- **Principles:** zero knowledge (no server receives the data), offline by default (the core has no network access, checked in CI), standard cryptography only (no home-made primitives), open source (GPL-3.0), no tracking.
- **Design:** the master password, normalised to Unicode NFC, goes through Argon2id (64 MiB, 3 passes by default) to derive a key-encryption key. That key unwraps a random data key, which encrypts the content with XChaCha20-Poly1305. Each attachment has its own random key, stored in the encrypted index. A `.bpvault` is a directory containing an authenticated header plus encrypted content padded to 4 KiB, the last 3 versions, and attachments in separate files padded with Padmé. Saves are atomic. Keys and plaintext are zeroized after use; the core library contains no `unsafe` code.
- **Known limits:** no protection against a compromised device while the vault is open, against anyone who knows the password, or against a rollback to an older valid version by someone who can write to the disk. Attachment count, approximate sizes and dates are visible. The password passes through JavaScript in the web UI, where it cannot be zeroized. A forgotten password means lost data.
- **Verification:** unit and tamper tests (`cargo test -p bp-core`), clippy, `cargo audit` and `cargo deny` run on every change. Three fuzz targets ran for one hour each (about 2.85 billion executions, zero crashes, see `docs/gate-a.md`).
- **Documentation:** the specification [docs/design-bpvault-v1.md](docs/design-bpvault-v1.md) and the other documents are written in Italian.
- **Security reports:** use GitHub private vulnerability reporting ([SECURITY.md](SECURITY.md)), not public issues.
- **AI assistance:** the project is developed with the help of Claude, Anthropic's AI assistant, credited as `Co-Authored-By: Claude` in the commits. Design decisions are made by the maintainer.
