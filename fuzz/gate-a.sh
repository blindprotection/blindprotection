#!/usr/bin/env bash
# Gate A (design §10.1): ogni target gira un'ora, uno dopo l'altro.
# Si ferma al primo crash; i log restano in fuzz/logs/, gli input che fanno fallire in fuzz/artifacts/.
# Uso: ./fuzz/gate-a.sh            (un'ora per target)
#      ./fuzz/gate-a.sh 600        (secondi per target, per una prova breve)
set -euo pipefail
cd "$(dirname "$0")"
SECONDI="${1:-3600}"
mkdir -p logs
for target in header payload bpatt; do
    mkdir -p "corpus/$target"
    cp -n "seeds/$target/"* "corpus/$target/" 2>/dev/null || true
    echo "$(date '+%H:%M') $target: $SECONDI s (log in fuzz/logs/$target.log)"
    cargo +nightly fuzz run "$target" -- -rss_limit_mb=512 -max_total_time="$SECONDI" \
        > "logs/$target.log" 2>&1 || { echo "$target: ERRORE, vedi fuzz/logs/$target.log"; exit 1; }
    tail -n 1 "logs/$target.log"
done
echo "Gate A: tutti e tre i target completati senza errori."
