#!/usr/bin/env bash
# Gate A (design §10.1): ogni target gira un'ora, uno dopo l'altro. `records` viene dalla
# fase 1 (docs/design-fase-1.md, §7).
# Si ferma al primo crash; i log restano in fuzz/logs/, gli input che fanno fallire in fuzz/artifacts/.
# Uso: ./fuzz/gate-a.sh            (un'ora per target)
#      ./fuzz/gate-a.sh 600        (secondi per target, per una prova breve)
set -euo pipefail
cd "$(dirname "$0")"
SECONDI="${1:-3600}"
mkdir -p logs
# Lunghezza massima degli input, esplicita: senza, libFuzzer usa quella del seme più grande
# e non prova mai contenuti più lunghi. (case e non array associativi: bash 3 di macOS.)
max_len() {
    case "$1" in
        header) echo 8192 ;;     # intestazione di 572 byte + coda; il seme è di 4684
        payload) echo 65536 ;;   # 16 blocchi da 4 KiB, oltre mille voci nell'indice
        bpatt) echo 139264 ;;    # 76 + testo in chiaro oltre 131 072 byte, dove Padmé passa da 2048 a 4096
        records) echo 65536 ;;   # più voci, o una con note di 10 000 caratteri da 4 byte (40 000 byte)
    esac
}
# cargo-fuzz usa AddressSanitizer, che tiene in quarantena 256 MiB di memoria liberata: con
# -rss_limit_mb=512 payload si fermerebbe per "out-of-memory" senza nessuna perdita vera
# (senza quarantena resta sui 41 MB). 64 MiB lasciano il limite a misurare la memoria usata.
export ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}quarantine_size_mb=64"
for target in header payload bpatt records; do
    mkdir -p "corpus/$target"
    cp -n "seeds/$target/"* "corpus/$target/" 2>/dev/null || true
    MAX_LEN="$(max_len "$target")"
    echo "$(date '+%H:%M') $target: $SECONDI s, max_len $MAX_LEN (log in fuzz/logs/$target.log)"
    cargo +nightly fuzz run "$target" "corpus/$target" -- -rss_limit_mb=512 -max_len="$MAX_LEN" \
        -max_total_time="$SECONDI" \
        > "logs/$target.log" 2>&1 || { echo "$target: ERRORE, vedi fuzz/logs/$target.log"; exit 1; }
    tail -n 1 "logs/$target.log"
done
echo "Gate A: tutti i target completati senza errori."
