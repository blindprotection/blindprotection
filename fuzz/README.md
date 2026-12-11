# Fuzzing di bp-core

Workspace separato da quello dell'app (design §10.1). Serve la toolchain nightly:

```bash
rustup toolchain install nightly --profile minimal
cargo install --locked cargo-fuzz
```

## Target

| Target | Cosa riceve | Oracolo |
| --- | --- | --- |
| `header` | intestazione del file `vault` (572 byte) | nessun panic; se valida, riserializzazione identica |
| `payload` | contenuto decifrato del file `vault` | nessun panic; se valido, riserializzazione identica |
| `bpatt` | intestazione `.bpatt` (76 byte) + testo in chiaro decifrato | nessun panic; se validi, riserializzazione identica di entrambi |

## Gate A: un'ora per target

```bash
./fuzz/gate-a.sh
```

Lo script copia i semi di `seeds/` in `corpus/`, poi esegue `header`, `payload` e `bpatt` uno dopo l'altro, un'ora ciascuno (`-rss_limit_mb=512`). Si ferma al primo errore. I log restano in `fuzz/logs/`, gli input che fanno fallire in `fuzz/artifacts/<target>/`. Con un numero si cambia la durata per target, in secondi: `./fuzz/gate-a.sh 600`.

Un singolo target:

```bash
cd fuzz
cargo +nightly fuzz run bpatt -- -rss_limit_mb=512 -max_total_time=3600
```

**Gate A:** ogni target deve girare almeno un'ora senza errori.
