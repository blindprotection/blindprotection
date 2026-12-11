#!/usr/bin/env bash
# Gate A (design §10.1): ogni target gira un'ora, uno dopo l'altro.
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
        bpatt) echo 135168 ;;    # 76 + testo in chiaro oltre 65 536 byte, dove Padmé cambia passo
    esac
}
for target in header payload bpatt; do
    mkdir -p "corpus/$target"
    cp -n "seeds/$target/"* "corpus/$target/" 2>/dev/null || true
    MAX_LEN="$(max_len "$target")"
    echo "$(date '+%H:%M') $target: $SECONDI s, max_len $MAX_LEN (log in fuzz/logs/$target.log)"
    cargo +nightly fuzz run "$target" "corpus/$target" -- -rss_limit_mb=512 -max_len="$MAX_LEN" \
        -max_total_time="$SECONDI" \
        > "logs/$target.log" 2>&1 || { echo "$target: ERRORE, vedi fuzz/logs/$target.log"; exit 1; }
    tail -n 1 "logs/$target.log"
done
echo "Gate A: tutti e tre i target completati senza errori."
