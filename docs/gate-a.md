# Gate A: fuzzing del nucleo

Risultato del fuzzing richiesto dal Gate A (design §10.1, piano §Fase 1): ogni target deve girare **almeno un'ora senza errori**.

**Esito: superato.** Tre target, un'ora ciascuno, zero crash, zero errori di memoria, zero timeout.

Il fuzzing è girato su questo codice prima che la storia dei commit fosse riscritta per la pubblicazione: gli hash dei commit sono cambiati, il codice no. Le cartelle indicate sotto hanno gli stessi hash git di allora.

## Che cosa è stato testato

| | |
|---|---|
| Data | 12 dicembre 2026, dalle 11:50 alle 14:51 circa |
| Commit | `0c573d1dadc7430f692a60e730db5027da7e3180` (*Documentazione allineata e fuzzing pronto per il Gate A (revisione 2)*) |
| Codice testato (hash git) | `crates/` `863114e031cacc62894f8b83ae5d977e592d1c94`, `fuzz/` `acf8e77d9d816e9c9092981b79ba2a31dbe6a51d` |
| Comando | `./fuzz/gate-a.sh` |
| Macchina | Apple M3, macOS 27.2.1, arm64 |
| Strumenti | rustc 1.102.0-nightly (e25a27c33 2026-12-10), cargo-fuzz 0.13.2, libfuzzer-sys 0.4.13, AddressSanitizer |
| Opzioni comuni | `-rss_limit_mb=512`, `-max_total_time=3600`, `ASAN_OPTIONS=quarantine_size_mb=64` |

## Risultati per target

| Target | `-max_len` | Durata | Esecuzioni | Esecuzioni al secondo | Copertura (inizio → fine) | Corpus finale | Memoria alla fine | Crash |
|---|---:|---:|---:|---:|---|---|---:|---:|
| `header` | 8 192 | 3 601 s | 1 506 959 419 | 418 483 | 244 → 244 | 72 input, 37 KB | 150 MB | 0 |
| `payload` | 65 536 | 3 601 s | 508 680 287 | 141 260 | 350 → 352 | 87 input, 584 KB | 181 MB | 0 |
| `bpatt` | 139 264 | 3 601 s | 837 361 123 | 232 535 | 110 → 114 | 42 input, 160 KB | 153 MB | 0 |
| **Totale** | | **3 h** | **2 853 000 829** | | | | | **0** |

- La **copertura** è il numero di punti del codice raggiunti (`cov` di libFuzzer). Per `header` non è cresciuta durante l'ora: il corpus di partenza raggiungeva già tutto ciò che il target può esplorare. `payload` e `bpatt` hanno trovato pochi percorsi nuovi.
- La **memoria** è quella del processo all'ultima riga del log, ben sotto il limite di 512 MB.
- I valori di `-max_len` e la quarantena di AddressSanitizer sono spiegati in `fuzz/README.md` e nel design §10.1. Per `bpatt` il limite copre il confine di Padmé a 131 072 byte.

## Che cosa non è conservato

Log, corpus e cartella `artifacts/` restano sulla macchina dove gira il fuzzing e non entrano nel repository (`.gitignore`): questo file ne è il resoconto. Per ripetere la prova sullo stesso commit:

```bash
git checkout 0c573d1
./fuzz/gate-a.sh
```

Il risultato non sarà identico, perché ogni esecuzione parte da un seme casuale diverso e da un corpus diverso.
