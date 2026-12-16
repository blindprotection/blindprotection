# Gate A: fuzzing del nucleo

Risultato del fuzzing richiesto dal Gate A (design §10.1): ogni target deve girare **almeno un'ora senza errori**.

**Esito: superato.** Quattro target, un'ora ciascuno, zero crash, zero errori di memoria, zero timeout.

- `header`, `payload` e `bpatt` sono i target del formato della cassaforte. Hanno girato il 12 dicembre 2026, prima che la storia dei commit fosse riscritta per la pubblicazione: gli hash dei commit sono cambiati, il codice no. Le cartelle indicate sotto hanno gli stessi hash git di allora.
- `records` è il target dei record delle voci, aggiunto nel passo A della fase 1 (`docs/design-fase-1.md`, §1.4 e §1.6). Ha girato il 16 dicembre 2026, sul codice della lettura severa sulla struttura e tollerante sul contenuto (revisione 3), prima del merge del passo A.

## Che cosa è stato testato

| | `header`, `payload`, `bpatt` | `records` |
|---|---|---|
| Data | 12 dicembre 2026, dalle 11:50 alle 14:51 circa | 16 dicembre 2026, dalle 13:53 alle 14:53 circa |
| Commit | `0c573d1dadc7430f692a60e730db5027da7e3180` (*Documentazione allineata e fuzzing pronto per il Gate A (revisione 2)*) | `a8a167c0fd4607b14060e78ff76dcc670b85de37` (*bp-core: record severi sulla struttura, tolleranti sul contenuto*) |
| Codice testato (hash git) | `crates/` `863114e031cacc62894f8b83ae5d977e592d1c94`, `fuzz/` `acf8e77d9d816e9c9092981b79ba2a31dbe6a51d` | `crates/` `46ee83c8c25832c1964533a26193e684a8f8de3b`, `fuzz/` `e010be5f55c2a414f1a896f8a8be5f764cdf6518` |
| Comando | `./fuzz/gate-a.sh` | il comando per un singolo target di `fuzz/README.md`, con `records` |
| Corpus di partenza | i semi di `fuzz/seeds/` | i semi di `fuzz/seeds/records/` e gli input trovati in prove più brevi dello stesso target (1 597 file) |
| Macchina | Apple M3, macOS 27.2.1, arm64 | uguale |
| Strumenti | rustc 1.102.0-nightly (e25a27c33 2026-12-10), cargo-fuzz 0.13.2, libfuzzer-sys 0.4.13, AddressSanitizer | uguali |
| Opzioni comuni | `-rss_limit_mb=512`, `-max_total_time=3600`, `ASAN_OPTIONS=quarantine_size_mb=64` | uguali |

## Risultati per target

| Target | `-max_len` | Durata | Esecuzioni | Esecuzioni al secondo | Copertura (inizio → fine) | Corpus finale | Memoria alla fine | Crash |
|---|---:|---:|---:|---:|---|---|---:|---:|
| `header` | 8 192 | 3 601 s | 1 506 959 419 | 418 483 | 244 → 244 | 72 input, 37 KB | 150 MB | 0 |
| `payload` | 65 536 | 3 601 s | 508 680 287 | 141 260 | 350 → 352 | 87 input, 584 KB | 181 MB | 0 |
| `bpatt` | 139 264 | 3 601 s | 837 361 123 | 232 535 | 110 → 114 | 42 input, 160 KB | 153 MB | 0 |
| `records` | 65 536 | 3 601 s | 71 007 813 | 19 718 | 1 245 → 1 280 | 645 input, 354 KB | 164 MB | 0 |
| **Totale** | | **4 h** | **2 924 008 642** | | | | | **0** |

- La **copertura** è il numero di punti del codice raggiunti (`cov` di libFuzzer). Per `header` non è cresciuta durante l'ora: il corpus di partenza raggiungeva già tutto ciò che il target può esplorare. `payload` e `bpatt` hanno trovato pochi percorsi nuovi. `records`, che parte da un corpus già ampio, ne ha trovati 35.
- `records` fa meno esecuzioni al secondo perché per ogni input valido rilegge, riscrive, modifica ogni voce e la riprova con `add` (le tre proprietà in `fuzz/README.md`).
- La **memoria** è quella del processo all'ultima riga del log, ben sotto il limite di 512 MB.
- **Input lenti di `records`:** libFuzzer ha segnalato due input lenti, di 12 e 37 secondi, e li ha salvati in `fuzz/artifacts/records/`. Rieseguiti da soli con lo stesso binario impiegano 2 e 3 ms. Negli stessi minuti tutte le esecuzioni sono rallentate, da circa 25 000 a meno di 6 000 al secondo: il rallentamento era della macchina, non del codice. Nessun input ha raggiunto il timeout di libFuzzer (1 200 secondi).
- I valori di `-max_len` e la quarantena di AddressSanitizer sono spiegati in `fuzz/README.md` e nel design §10.1. Per `bpatt` il limite copre il confine di Padmé a 131 072 byte.

## Che cosa non è conservato

Log, corpus e cartella `artifacts/` restano sulla macchina dove gira il fuzzing e non entrano nel repository (`.gitignore`): questo file ne è il resoconto. Per ripetere la prova sugli stessi commit:

```bash
git checkout 0c573d1
./fuzz/gate-a.sh
```

```bash
git checkout a8a167c
cd fuzz
ASAN_OPTIONS=quarantine_size_mb=64 cargo +nightly fuzz run records corpus/records -- -rss_limit_mb=512 -max_len=65536 -max_total_time=3600
```

Il risultato non sarà identico, perché ogni esecuzione parte da un seme casuale diverso e da un corpus diverso.
