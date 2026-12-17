//! Appunti svuotati dopo la copia (design fase 1, §4).
//!
//! Il valore lo copia il guscio, quindi il JavaScript non lo vede mai. Ogni copia è marcata
//! come riservata, e su macOS resta su questo Mac. Dopo 30 secondi, al blocco e all'uscita
//! il guscio svuota gli appunti, ma solo se contengono ancora la sua ultima copia: se
//! l'utente nel frattempo ha copiato altro, non lo cancella.
//!
//! Il valore passato al sistema (una `NSString` su macOS, i buffer di `arboard` altrove) non
//! si può azzerare: è un limite dichiarato (§10).

#[cfg(any(test, not(target_os = "macos")))]
use std::sync::Mutex;
use std::time::Duration;

use zeroize::Zeroizing;

#[cfg(any(target_os = "windows", target_os = "linux"))]
mod desktop;
#[cfg(target_os = "macos")]
pub mod macos;

/// Dopo quanto il guscio svuota gli appunti.
pub const CLEAR_AFTER: Duration = Duration::from_secs(30);

/// Perché la copia non è riuscita. Mai dettagli del sistema o del valore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClipboardError {
    /// Gli appunti del sistema non sono disponibili (per esempio Linux senza X11 né XWayland).
    Unavailable,
    /// Il sistema ha rifiutato la scrittura.
    WriteFailed,
}

impl ClipboardError {
    /// Codice per l'interfaccia.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Unavailable => "ClipboardUnavailable",
            Self::WriteFailed => "ClipboardFailed",
        }
    }
}

/// Gli appunti di una piattaforma.
pub trait ClipboardBackend: Send {
    /// Scrive il valore come contenuto riservato e ricorda come riconoscerlo.
    fn write(&mut self, value: &str) -> Result<(), ClipboardError>;
    /// Svuota gli appunti se contengono ancora l'ultima scrittura. Vero se li ha svuotati.
    fn clear_if_ours(&mut self) -> Result<bool, ClipboardError>;
}

/// Gli appunti del sistema su cui gira l'app.
pub fn system_backend() -> Box<dyn ClipboardBackend> {
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacClipboard::new())
    }
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    {
        Box::new(desktop::DesktopClipboard::new())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Box::new(NoClipboard)
    }
}

/// Piattaforme senza appunti supportati: la copia non è disponibile.
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
struct NoClipboard;

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
impl ClipboardBackend for NoClipboard {
    fn write(&mut self, _value: &str) -> Result<(), ClipboardError> {
        Err(ClipboardError::Unavailable)
    }
    fn clear_if_ours(&mut self) -> Result<bool, ClipboardError> {
        Ok(false)
    }
}

/// Le copie fatte dal guscio, numerate: ogni copia ha la sua scadenza, e una copia vecchia che
/// scade non svuota gli appunti se nel frattempo ce n'è una più recente.
pub struct Clipboard {
    backend: Box<dyn ClipboardBackend>,
    next_id: u64,
    last: Option<u64>,
}

impl Clipboard {
    pub fn new(backend: Box<dyn ClipboardBackend>) -> Self {
        Self {
            backend,
            next_id: 0,
            last: None,
        }
    }

    /// Copia il valore. Restituisce il numero della copia. Se la scrittura fallisce, resta
    /// valida la copia precedente: il backend sa se è ancora negli appunti.
    pub fn copy(&mut self, value: &str) -> Result<u64, ClipboardError> {
        self.backend.write(value)?;
        self.next_id = self.next_id.wrapping_add(1);
        self.last = Some(self.next_id);
        Ok(self.next_id)
    }

    /// Svuota gli appunti se contengono ancora l'ultima copia. Con `only`, solo se l'ultima
    /// copia è quella indicata. Vero se li ha svuotati.
    pub fn clear_if_ours(&mut self, only: Option<u64>) -> Result<bool, ClipboardError> {
        let Some(last) = self.last else {
            return Ok(false);
        };
        if only.is_some_and(|id| id != last) {
            return Ok(false);
        }
        let cleared = self.backend.clear_if_ours()?;
        self.last = None;
        Ok(cleared)
    }
}

/// Come il guscio raggiunge gli appunti: su macOS passando dal thread principale (§4).
pub trait ClipboardAccess: Send + Sync {
    fn copy(&self, value: Zeroizing<String>) -> Result<u64, ClipboardError>;
    fn clear_if_ours(&self, only: Option<u64>) -> Result<bool, ClipboardError>;
}

/// Accesso diretto, dal thread che chiama: Windows, Linux e test.
#[cfg(any(test, not(target_os = "macos")))]
pub struct DirectClipboard(Mutex<Clipboard>);

#[cfg(any(test, not(target_os = "macos")))]
impl DirectClipboard {
    pub fn new(backend: Box<dyn ClipboardBackend>) -> Self {
        Self(Mutex::new(Clipboard::new(backend)))
    }
}

#[cfg(any(test, not(target_os = "macos")))]
impl ClipboardAccess for DirectClipboard {
    fn copy(&self, value: Zeroizing<String>) -> Result<u64, ClipboardError> {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .copy(&value)
    }

    fn clear_if_ours(&self, only: Option<u64>) -> Result<bool, ClipboardError> {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear_if_ours(only)
    }
}

#[cfg(test)]
pub mod fake {
    use std::sync::{Arc, Mutex};

    use super::{ClipboardBackend, ClipboardError};

    /// Che cosa c'è negli appunti finti. I test lo leggono e simulano l'utente che copia altro.
    #[derive(Default)]
    pub struct FakeState {
        pub content: Option<String>,
        pub writes: usize,
        pub clears: usize,
        pub fail: bool,
    }

    /// Appunti finti, con lo stato condiviso con il test.
    pub struct FakeBackend {
        pub state: Arc<Mutex<FakeState>>,
        ours: Option<String>,
    }

    impl FakeBackend {
        pub fn new() -> (Self, Arc<Mutex<FakeState>>) {
            let state = Arc::new(Mutex::new(FakeState::default()));
            (
                Self {
                    state: state.clone(),
                    ours: None,
                },
                state,
            )
        }
    }

    impl ClipboardBackend for FakeBackend {
        fn write(&mut self, value: &str) -> Result<(), ClipboardError> {
            let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if s.fail {
                return Err(ClipboardError::Unavailable);
            }
            s.content = Some(value.to_owned());
            s.writes += 1;
            self.ours = Some(value.to_owned());
            Ok(())
        }

        fn clear_if_ours(&mut self) -> Result<bool, ClipboardError> {
            let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let ours = self.ours.take();
            if ours.is_some() && s.content == ours {
                s.content = None;
                s.clears += 1;
                return Ok(true);
            }
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::FakeBackend;
    use super::*;

    #[test]
    fn svuota_solo_l_ultima_copia() {
        let (backend, state) = FakeBackend::new();
        let mut c = Clipboard::new(Box::new(backend));
        let first = c.copy("uno");
        let second = c.copy("uno");
        assert!(matches!((first, second), (Ok(1), Ok(2))));
        // Scade la prima copia: ce n'è una più recente, con la sua scadenza.
        assert_eq!(c.clear_if_ours(Some(1)), Ok(false));
        assert_eq!(
            state.lock().ok().and_then(|s| s.content.clone()).as_deref(),
            Some("uno")
        );
        assert_eq!(c.clear_if_ours(Some(2)), Ok(true));
        assert!(state.lock().ok().is_some_and(|s| s.content.is_none()));
        // Niente da svuotare.
        assert_eq!(c.clear_if_ours(None), Ok(false));
    }

    #[test]
    fn non_svuota_cio_che_l_utente_ha_copiato_dopo() {
        let (backend, state) = FakeBackend::new();
        let mut c = Clipboard::new(Box::new(backend));
        assert_eq!(c.copy("segreto"), Ok(1));
        if let Ok(mut s) = state.lock() {
            s.content = Some("copiato dall'utente".to_owned());
        }
        assert_eq!(c.clear_if_ours(None), Ok(false));
        assert_eq!(
            state.lock().ok().and_then(|s| s.content.clone()).as_deref(),
            Some("copiato dall'utente")
        );
    }

    #[test]
    fn dopo_una_copia_fallita_si_svuota_ancora_la_precedente() {
        let (backend, state) = FakeBackend::new();
        let mut c = Clipboard::new(Box::new(backend));
        assert_eq!(c.copy("uno"), Ok(1));
        if let Ok(mut s) = state.lock() {
            s.fail = true;
        }
        assert_eq!(c.copy("due"), Err(ClipboardError::Unavailable));
        assert_eq!(c.clear_if_ours(Some(1)), Ok(true));
        assert!(state.lock().ok().is_some_and(|s| s.content.is_none()));
    }
}
