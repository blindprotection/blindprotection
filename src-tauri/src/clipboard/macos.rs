//! Appunti di macOS con `objc2-app-kit`, senza `unsafe` (design fase 1, §4).
//!
//! Ogni copia:
//! 1. `prepareForNewContentsWithOptions(CurrentHostOnly)`: gli appunti si svuotano e il
//!    contenuto che segue resta su questo Mac, fuori dagli appunti universali;
//! 2. scrive una stringa vuota come `org.nspasteboard.ConcealedType`, la convenzione dei
//!    gestori di appunti per i contenuti riservati. Va scritta prima del valore: un gestore
//!    che legge tra le due scritture non deve mai trovare il valore senza il contrassegno;
//! 3. scrive il valore come `public.utf8-plain-text`.
//!
//! Il contenuto è ancora il nostro se il `changeCount` degli appunti è quello letto subito
//! dopo la copia: il guscio non tiene copie del valore. Le chiamate si fanno sul thread
//! principale (§4); le funzioni su un `NSPasteboard` qualsiasi servono ai test, che usano un
//! pasteboard con nome unico e non toccano gli appunti dell'utente.

use objc2_app_kit::{NSPasteboard, NSPasteboardContentsOptions};
use objc2_foundation::NSString;

use super::{ClipboardBackend, ClipboardError};

/// Tipo del testo semplice (`NSPasteboardTypeString`). Le costanti di AppKit sono `extern
/// static` e leggerle richiederebbe `unsafe`: i nomi si costruiscono come stringhe.
const TEXT_TYPE: &str = "public.utf8-plain-text";
/// Contrassegno dei contenuti riservati (nspasteboard.org).
const CONCEALED_TYPE: &str = "org.nspasteboard.ConcealedType";

/// Gli appunti generali di macOS.
pub struct MacClipboard {
    /// Il `changeCount` subito dopo l'ultima copia.
    ours: Option<isize>,
}

impl MacClipboard {
    pub fn new() -> Self {
        Self { ours: None }
    }
}

impl ClipboardBackend for MacClipboard {
    fn write(&mut self, value: &str) -> Result<(), ClipboardError> {
        let pasteboard = NSPasteboard::generalPasteboard();
        // La preparazione svuota gli appunti: da qui la copia precedente non c'è più.
        self.ours = None;
        self.ours = Some(write_concealed(&pasteboard, value)?);
        Ok(())
    }

    fn clear_if_ours(&mut self) -> Result<bool, ClipboardError> {
        match self.ours.take() {
            Some(count) => Ok(clear_if_unchanged(
                &NSPasteboard::generalPasteboard(),
                count,
            )),
            None => Ok(false),
        }
    }
}

/// Scrive il valore come contenuto riservato, solo su questo dispositivo. Restituisce il
/// `changeCount` dopo la scrittura. Se una scrittura fallisce, svuota gli appunti.
pub fn write_concealed(pasteboard: &NSPasteboard, value: &str) -> Result<isize, ClipboardError> {
    pasteboard.prepareForNewContentsWithOptions(NSPasteboardContentsOptions::CurrentHostOnly);
    let written = pasteboard
        .setString_forType(&NSString::from_str(""), &NSString::from_str(CONCEALED_TYPE))
        && pasteboard.setString_forType(&NSString::from_str(value), &NSString::from_str(TEXT_TYPE));
    if !written {
        pasteboard.clearContents();
        return Err(ClipboardError::WriteFailed);
    }
    Ok(pasteboard.changeCount())
}

/// Svuota gli appunti se nessuno li ha cambiati dopo la nostra copia.
pub fn clear_if_unchanged(pasteboard: &NSPasteboard, change_count: isize) -> bool {
    if pasteboard.changeCount() != change_count {
        return false;
    }
    pasteboard.clearContents();
    true
}

#[cfg(test)]
mod tests {
    use objc2_app_kit::NSPasteboard;
    use objc2_foundation::NSString;

    use super::*;

    fn types(pasteboard: &NSPasteboard) -> Vec<String> {
        pasteboard
            .types()
            .map(|t| t.to_vec().iter().map(|s| s.to_string()).collect())
            .unwrap_or_default()
    }

    fn text(pasteboard: &NSPasteboard) -> Option<String> {
        pasteboard
            .stringForType(&NSString::from_str(TEXT_TYPE))
            .map(|s| s.to_string())
    }

    #[test]
    fn copia_riservata_e_svuotamento() {
        let pb = NSPasteboard::pasteboardWithUniqueName();
        let count = write_concealed(&pb, "IT60X0542811101000000123456");
        let Ok(count) = count else {
            panic!("la scrittura non è riuscita");
        };
        let t = types(&pb);
        assert!(t.iter().any(|x| x == CONCEALED_TYPE), "{t:?}");
        assert!(t.iter().any(|x| x == TEXT_TYPE), "{t:?}");
        assert_eq!(text(&pb).as_deref(), Some("IT60X0542811101000000123456"));
        assert!(clear_if_unchanged(&pb, count));
        assert_eq!(text(&pb), None);
        assert!(types(&pb).is_empty());
    }

    #[test]
    fn non_svuota_se_l_utente_ha_copiato_altro() {
        let pb = NSPasteboard::pasteboardWithUniqueName();
        let Ok(count) = write_concealed(&pb, "segreto") else {
            panic!("la scrittura non è riuscita");
        };
        // L'utente copia qualcos'altro.
        pb.clearContents();
        assert!(pb.setString_forType(&NSString::from_str("altro"), &NSString::from_str(TEXT_TYPE)));
        assert!(!clear_if_unchanged(&pb, count));
        assert_eq!(text(&pb).as_deref(), Some("altro"));
    }

    #[test]
    fn una_nuova_copia_sostituisce_la_precedente() {
        let pb = NSPasteboard::pasteboardWithUniqueName();
        let first = write_concealed(&pb, "uno");
        let second = write_concealed(&pb, "due");
        let (Ok(first), Ok(second)) = (first, second) else {
            panic!("la scrittura non è riuscita");
        };
        assert_ne!(first, second);
        assert_eq!(text(&pb).as_deref(), Some("due"));
        assert!(!clear_if_unchanged(&pb, first));
        assert!(clear_if_unchanged(&pb, second));
    }

    /// Prova a mano degli appunti universali, con gli appunti veri e lo stesso codice
    /// dell'app: copia un valore di prova, aspetta 30 secondi e svuota.
    /// `cargo test -p blind-protection prova_a_mano -- --ignored --nocapture`
    #[test]
    #[ignore = "scrive negli appunti dell'utente: solo a mano"]
    fn prova_a_mano_appunti_universali() {
        let mut clipboard = super::super::Clipboard::new(Box::new(MacClipboard::new()));
        let Ok(id) = clipboard.copy("Blind Protection, prova degli appunti") else {
            panic!("la copia non è riuscita");
        };
        println!("Copiato \"Blind Protection, prova degli appunti\".");
        println!("Hai 30 secondi: incolla sul Mac (deve riuscire) e sull'iPhone (non deve).");
        std::thread::sleep(super::super::CLEAR_AFTER);
        match clipboard.clear_if_ours(Some(id)) {
            Ok(true) => println!("Appunti svuotati: incollando ora sul Mac non esce nulla."),
            Ok(false) => println!("Nel frattempo hai copiato altro: gli appunti restano così."),
            Err(_) => panic!("lo svuotamento non è riuscito"),
        }
    }
}
