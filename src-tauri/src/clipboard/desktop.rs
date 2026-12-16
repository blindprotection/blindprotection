//! Appunti di Windows e Linux con `arboard` 3.7 (design fase 1, §4).
//!
//! - **Windows:** tutte e tre le esclusioni, cioè i formati
//!   `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0` e
//!   `CanUploadToCloudClipboard = 0`: niente monitoraggio, niente cronologia (Win+V), niente
//!   appunti nel cloud.
//! - **Linux:** il suggerimento `x-kde-passwordManagerHint = secret`, rispettato da KDE. Senza
//!   la feature Wayland, `arboard` usa X11 (in una sessione Wayland, XWayland). Senza X11 la
//!   copia non è disponibile.
//!
//! `arboard` applica le esclusioni dopo aver scritto il testo: se una non riesce, il guscio
//! svuota subito gli appunti. Il contenuto è ancora il nostro se è uguale alla copia che il
//! guscio tiene in un buffer azzerato al drop.

use arboard::Clipboard as Arboard;
use zeroize::Zeroizing;

use super::{ClipboardBackend, ClipboardError};

pub struct DesktopClipboard {
    /// Creato alla prima copia e tenuto finché l'app resta aperta: su Linux è il processo
    /// dell'app a servire il contenuto degli appunti.
    inner: Option<Arboard>,
    /// L'ultima copia, per riconoscerla.
    ours: Option<Zeroizing<String>>,
}

impl DesktopClipboard {
    pub fn new() -> Self {
        Self {
            inner: None,
            ours: None,
        }
    }

    fn clipboard(&mut self) -> Result<&mut Arboard, ClipboardError> {
        if self.inner.is_none() {
            self.inner = Some(Arboard::new().map_err(|_| ClipboardError::Unavailable)?);
        }
        self.inner.as_mut().ok_or(ClipboardError::Unavailable)
    }
}

impl ClipboardBackend for DesktopClipboard {
    fn write(&mut self, value: &str) -> Result<(), ClipboardError> {
        let clipboard = self.clipboard()?;
        let set = clipboard.set();
        #[cfg(target_os = "windows")]
        let set = {
            use arboard::SetExtWindows;
            set.exclude_from_monitoring()
                .exclude_from_history()
                .exclude_from_cloud()
        };
        #[cfg(target_os = "linux")]
        let set = {
            use arboard::SetExtLinux;
            set.exclude_from_history()
        };
        if set.text(value).is_err() {
            // Il testo può essere già negli appunti senza esclusioni: si toglie.
            let _ = clipboard.clear();
            self.ours = None;
            return Err(ClipboardError::WriteFailed);
        }
        let mut copy = Zeroizing::new(String::with_capacity(value.len()));
        copy.push_str(value);
        self.ours = Some(copy);
        Ok(())
    }

    fn clear_if_ours(&mut self) -> Result<bool, ClipboardError> {
        let Some(ours) = self.ours.take() else {
            return Ok(false);
        };
        let clipboard = self.clipboard()?;
        let current = match clipboard.get_text() {
            Ok(text) => Zeroizing::new(text),
            // Vuoti, o con un contenuto che non è testo: non è il nostro.
            Err(_) => return Ok(false),
        };
        if *current != *ours {
            return Ok(false);
        }
        clipboard.clear().map_err(|_| ClipboardError::WriteFailed)?;
        Ok(true)
    }
}
