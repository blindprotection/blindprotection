// L'elenco dei comandi sta in un file solo, letto anche da `lib.rs`: un permesso per comando,
// `allow-<nome con i trattini>`, e nessun comando senza permesso (design fase 1, §2.6).
include!("src/command_list.rs");

// Uno script di build parla a Cargo con `println!` e segnala un errore solo fallendo.
#[allow(clippy::panic, clippy::print_stdout)]
fn main() {
    println!("cargo:rerun-if-changed=src/command_list.rs");
    let attributes = tauri_build::Attributes::new()
        .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS));
    if let Err(err) = tauri_build::try_build(attributes) {
        panic!("tauri-build: {err:#}");
    }
}
