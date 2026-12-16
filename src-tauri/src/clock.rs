//! Orologi del blocco automatico (design fase 1, §3.1–3.2).
//!
//! Il guscio legge sempre insieme l'orologio monotono (`Instant`) e quello di sistema
//! (`SystemTime`): il confronto tra i due rivela la sospensione del computer. L'orologio è
//! iniettabile, così i test provano il blocco senza aspettare minuti veri.

use std::time::{Instant, SystemTime};

/// I due orologi letti nello stesso momento.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    /// Orologio monotono: non torna mai indietro. Su macOS e Linux non conta il tempo di
    /// sospensione.
    pub mono: Instant,
    /// Orologio di sistema: conta la sospensione, ma può essere spostato.
    pub wall: SystemTime,
}

/// Fonte dell'ora per il guscio.
pub trait Clock: Send + Sync {
    /// I due orologi adesso.
    fn now(&self) -> Now;
}

/// Gli orologi veri del sistema.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Now {
        Now {
            mono: Instant::now(),
            wall: SystemTime::now(),
        }
    }
}

#[cfg(test)]
pub mod fake {
    use std::sync::Mutex;
    use std::time::Duration;

    use super::{Clock, Instant, Now, SystemTime};

    /// Orologio dei test: fermo finché il test non lo fa avanzare.
    pub struct FakeClock(Mutex<Now>);

    impl FakeClock {
        pub fn new() -> Self {
            Self(Mutex::new(Now {
                mono: Instant::now(),
                wall: SystemTime::now(),
            }))
        }

        /// Avanzano entrambi gli orologi, come nel funzionamento normale.
        pub fn advance(&self, step: Duration) {
            self.advance_split(step, step);
        }

        /// Avanzano di quantità diverse: per esempio una sospensione su macOS fa avanzare
        /// solo l'orologio di sistema.
        pub fn advance_split(&self, mono: Duration, wall: Duration) {
            let mut now = self.0.lock().unwrap_or_else(|p| p.into_inner());
            now.mono += mono;
            now.wall += wall;
        }

        /// L'orologio di sistema torna indietro, come dopo una correzione manuale.
        pub fn wall_back(&self, step: Duration) {
            let mut now = self.0.lock().unwrap_or_else(|p| p.into_inner());
            now.wall -= step;
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> Now {
            *self.0.lock().unwrap_or_else(|p| p.into_inner())
        }
    }
}
