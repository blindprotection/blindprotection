# Blind Protection

App open source che protegge i dati personali senza poterli vedere.
Tutto è cifrato sul dispositivo. Il piano completo è in docs/piano.md: è privato, resta solo
su questo Mac e non sta nel repository (è nel .gitignore). Non citarlo nei file pubblicati.

## Struttura
- crates/bp-core: nucleo Rust (cifratura, cassaforte, Shamir). Nessuna dipendenza da Tauri, nessuna rete.
- src-tauri: guscio Tauri 2, espone all'interfaccia solo i comandi necessari.
- ui: React + TypeScript + Vite. Lingua dell'interfaccia: italiano.

## Regole di sicurezza (non negoziabili)
1. Mai implementare primitive crittografiche. Solo: chacha20poly1305 (XChaCha20-Poly1305), argon2 (Argon2id), getrandom, zeroize, più crate che approvo io.
2. Nessuna nuova dipendenza senza chiedermelo e spiegarmi perché.
3. Password, chiavi e contenuto della cassaforte mai in log, messaggi di errore o panic.
4. Chiavi e buffer sensibili in tipi con Zeroize / ZeroizeOnDrop.
5. Nessuna chiamata di rete in bp-core. La rete solo nel modulo dedicato, verso domini in lista.
6. Ogni funzione crittografica ha test, inclusi file modificato, troncato e password sbagliata.
7. Niente unwrap() o expect() nel codice di produzione di bp-core.
8. Prima di implementare una funzione nuova, proponi il design e aspetta il mio ok.

## Comandi
- cargo test -p bp-core
- cargo clippy --all-targets -- -D warnings
- cargo audit e cargo deny check
- npm run tauri dev
