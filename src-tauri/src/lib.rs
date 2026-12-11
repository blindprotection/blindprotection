//! Guscio Tauri: espone all'interfaccia solo i comandi necessari.
//! Fase 0: nessun comando. I comandi della cassaforte arriveranno con bp-core.

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    if let Err(err) = tauri::Builder::default().run(tauri::generate_context!()) {
        // L'errore di Tauri riguarda l'avvio dell'app e non contiene dati dell'utente.
        eprintln!("Blind Protection non è riuscita ad avviarsi: {err}");
        std::process::exit(1);
    }
}
