# Fuzzing di bp-core

Workspace separato da quello dell'app (design §10.1). Serve la toolchain nightly:

```bash
rustup toolchain install nightly --profile minimal
cargo install --locked cargo-fuzz
```

## Target

| Target | Cosa riceve | Oracolo | `-max_len` |
| --- | --- | --- | ---: |
| `header` | intestazione del file `vault` (572 byte) | nessun panic; se valida, riserializzazione identica | 8 192 |
| `payload` | contenuto decifrato del file `vault` | nessun panic; se valido, riserializzazione identica | 65 536 |
| `bpatt` | intestazione `.bpatt` (76 byte) + testo in chiaro decifrato | nessun panic; se validi, riserializzazione identica di entrambi | 139 264 |
| `records` | record delle voci (`docs/design-fase-1.md`, §1.4 e §1.6) | nessun panic; se la struttura è valida, riscrittura identica, anche dopo una modifica senza campi di ogni voce, e voci da verificare esattamente quelle che `add` non accetterebbe così come sono | 65 536 |

Lo script imposta anche `ASAN_OPTIONS=quarantine_size_mb=64`. cargo-fuzz compila con AddressSanitizer, che di default tiene in quarantena 256 MiB di memoria liberata: con `-rss_limit_mb=512`, `payload` si fermava per *out-of-memory* dopo meno di un milione di esecuzioni, senza nessuna perdita vera (senza quarantena la memoria resta sui 41 MB per milioni di esecuzioni). Con 64 MiB il limite torna a misurare la memoria che il codice usa davvero.

`-max_len` è sempre esplicito: senza, libFuzzer prende la lunghezza del seme più grande (8 KiB per `payload`, 9 KiB per `bpatt`) e non prova mai input più lunghi. I valori coprono un indice con oltre mille allegati, per `records` più voci o una con le note al massimo (40 000 byte) e, per `bpatt`, il confine di Padmé a 131 072 byte. Il passo di Padmé è 2048 per i testi in chiaro tra 32 768 e 131 071 byte e diventa 4096 da 131 072. La prima lunghezza oltre il confine è 135 168 byte, che con i 76 byte dell'intestazione fa 135 244: per questo il limite è 139 264, cioè 136 KiB.

## Gate A: un'ora per target

```bash
./fuzz/gate-a.sh
```

Lo script copia i semi di `seeds/` in `corpus/`, poi esegue `header`, `payload`, `bpatt` e `records` uno dopo l'altro, un'ora ciascuno (`-rss_limit_mb=512` e il `-max_len` della tabella). Si ferma al primo errore. I log restano in `fuzz/logs/`, gli input che fanno fallire in `fuzz/artifacts/<target>/`. Con un numero si cambia la durata per target, in secondi: `./fuzz/gate-a.sh 600`.

Un singolo target:

```bash
cd fuzz
ASAN_OPTIONS=quarantine_size_mb=64 cargo +nightly fuzz run bpatt corpus/bpatt -- -rss_limit_mb=512 -max_len=139264 -max_total_time=3600
```

**Gate A:** ogni target deve girare almeno un'ora senza errori.
