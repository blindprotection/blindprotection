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
| `bpatt` | intestazione `.bpatt` (76 byte) + testo in chiaro decifrato | nessun panic; se validi, riserializzazione identica di entrambi | 135 168 |

`-max_len` è sempre esplicito: senza, libFuzzer prende la lunghezza del seme più grande (8 KiB per `payload`, 9 KiB per `bpatt`) e non prova mai input più lunghi. I valori coprono un indice con oltre mille allegati e un `.bpatt` oltre i 65 536 byte, dove il passo di Padmé cambia.

## Gate A: un'ora per target

```bash
./fuzz/gate-a.sh
```

Lo script copia i semi di `seeds/` in `corpus/`, poi esegue `header`, `payload` e `bpatt` uno dopo l'altro, un'ora ciascuno (`-rss_limit_mb=512` e il `-max_len` della tabella). Si ferma al primo errore. I log restano in `fuzz/logs/`, gli input che fanno fallire in `fuzz/artifacts/<target>/`. Con un numero si cambia la durata per target, in secondi: `./fuzz/gate-a.sh 600`.

Un singolo target:

```bash
cd fuzz
cargo +nightly fuzz run bpatt corpus/bpatt -- -rss_limit_mb=512 -max_len=135168 -max_total_time=3600
```

**Gate A:** ogni target deve girare almeno un'ora senza errori.
