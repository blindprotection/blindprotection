# Fuzzing di bp-core

Workspace separato da quello dell'app (design §10.1). Serve la toolchain nightly:

```bash
rustup toolchain install nightly --profile minimal
cargo install --locked cargo-fuzz
cd fuzz
cargo +nightly fuzz run header -- -rss_limit_mb=512 -max_total_time=3600
cargo +nightly fuzz run payload -- -rss_limit_mb=512 -max_total_time=3600
```

Corpus iniziale: `seeds/` (file validi generati dai test). Copialo in `corpus/<target>/` prima della prima esecuzione:

```bash
mkdir -p corpus/header corpus/payload
cp seeds/header/* corpus/header/
cp seeds/payload/* corpus/payload/
```

**Gate A:** ogni target deve girare almeno un'ora senza errori.
