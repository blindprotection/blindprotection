//! Quando bloccare la cassaforte (design fase 1, §3.1–3.2). Solo logica, senza thread né
//! Tauri: decide il guscio, mai l'interfaccia.

use std::time::Duration;

use serde::Serialize;

use crate::clock::Now;

/// Ogni quanto il guscio controlla se bloccare.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// Se tra due controlli l'orologio di sistema avanza di almeno tanto più di quello monotono,
/// il computer è stato sospeso (design §3.1).
pub const WAKE_THRESHOLD: Duration = Duration::from_secs(30);
/// Tempo di blocco predefinito, in minuti.
pub const DEFAULT_LOCK_MINUTES: u32 = 5;
/// Tempi di blocco possibili, in minuti: niente "mai".
pub const LOCK_MINUTES_CHOICES: [u32; 4] = [1, 5, 15, 30];

/// Perché la cassaforte si è bloccata, come lo riceve l'interfaccia (`vault-locked`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum LockReason {
    /// Pulsante o scorciatoia.
    Manual,
    /// Nessuna attività per il tempo di blocco.
    Inactivity,
    /// Risveglio dalla sospensione del computer.
    Wake,
    /// Chiusura della finestra o uscita dall'app.
    WindowClosed,
    /// Errore interno: la sessione non è più affidabile.
    Error,
}

/// Il timer di una sessione aperta.
pub struct LockTimer {
    timeout: Duration,
    last_activity: Now,
    last_check: Now,
}

impl LockTimer {
    /// Un timer che parte adesso.
    pub fn new(now: Now, timeout: Duration) -> Self {
        Self {
            timeout,
            last_activity: now,
            last_check: now,
        }
    }

    /// Un'attività reale dell'utente: il tempo riparte da zero.
    pub fn activity(&mut self, now: Now) {
        self.last_activity = now;
    }

    /// Se è ora del controllo periodico.
    pub fn check_due(&self, now: Now) -> bool {
        now.mono.saturating_duration_since(self.last_check.mono) >= CHECK_INTERVAL
    }

    /// Controlla se bloccare. Si può chiamare in qualsiasi momento: il guscio lo fa ogni
    /// `CHECK_INTERVAL` e prima di ogni comando sulla cassaforte.
    pub fn check(&mut self, now: Now) -> Option<LockReason> {
        let mono_step = now.mono.saturating_duration_since(self.last_check.mono);
        let wall_step = now.wall.duration_since(self.last_check.wall);
        self.last_check = now;

        let idle_mono = now.mono.saturating_duration_since(self.last_activity.mono);
        match wall_step {
            Ok(wall_step) => {
                if wall_step >= mono_step.saturating_add(WAKE_THRESHOLD) {
                    return Some(LockReason::Wake);
                }
            }
            Err(_) => {
                // L'orologio di sistema è tornato indietro: non blocca. Si riparte dai valori
                // attuali, tenendo il tempo di inattività misurato dall'orologio monotono.
                self.last_activity.wall = now.wall.checked_sub(idle_mono).unwrap_or(now.wall);
            }
        }

        let idle_wall = now
            .wall
            .duration_since(self.last_activity.wall)
            .unwrap_or(Duration::ZERO);
        if idle_mono >= self.timeout || idle_wall >= self.timeout {
            return Some(LockReason::Inactivity);
        }
        None
    }
}

/// Il tempo di blocco per un valore di minuti letto dalla configurazione: uno dei valori
/// ammessi, altrimenti quello predefinito.
pub fn lock_timeout(minutes: u32) -> Duration {
    let minutes = if LOCK_MINUTES_CHOICES.contains(&minutes) {
        minutes
    } else {
        DEFAULT_LOCK_MINUTES
    };
    Duration::from_secs(u64::from(minutes) * 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::Clock;
    use crate::clock::fake::FakeClock;

    const FIVE_MIN: Duration = Duration::from_secs(300);

    fn timer(clock: &FakeClock) -> LockTimer {
        LockTimer::new(clock.now(), FIVE_MIN)
    }

    /// Fa avanzare l'orologio a passi di 5 secondi, controllando a ogni passo come il thread
    /// del guscio. Restituisce il primo motivo di blocco.
    fn run_for(clock: &FakeClock, t: &mut LockTimer, total: Duration) -> Option<LockReason> {
        let mut elapsed = Duration::ZERO;
        while elapsed < total {
            clock.advance(CHECK_INTERVAL);
            elapsed += CHECK_INTERVAL;
            if let Some(reason) = t.check(clock.now()) {
                return Some(reason);
            }
        }
        None
    }

    #[test]
    fn si_blocca_dopo_il_tempo_di_inattivita() {
        let clock = FakeClock::new();
        let mut t = timer(&clock);
        assert_eq!(run_for(&clock, &mut t, FIVE_MIN - CHECK_INTERVAL), None);
        assert_eq!(
            run_for(&clock, &mut t, CHECK_INTERVAL),
            Some(LockReason::Inactivity)
        );
    }

    #[test]
    fn un_attivita_fa_ripartire_il_tempo() {
        let clock = FakeClock::new();
        let mut t = timer(&clock);
        assert_eq!(run_for(&clock, &mut t, Duration::from_secs(240)), None);
        t.activity(clock.now());
        assert_eq!(run_for(&clock, &mut t, Duration::from_secs(240)), None);
        assert_eq!(
            run_for(&clock, &mut t, Duration::from_secs(60)),
            Some(LockReason::Inactivity)
        );
    }

    #[test]
    fn la_sospensione_blocca_al_risveglio() {
        // Su macOS e Linux l'orologio monotono non conta la sospensione.
        let clock = FakeClock::new();
        let mut t = timer(&clock);
        clock.advance_split(CHECK_INTERVAL, CHECK_INTERVAL + WAKE_THRESHOLD);
        assert_eq!(t.check(clock.now()), Some(LockReason::Wake));
    }

    #[test]
    fn appena_sotto_la_soglia_non_blocca() {
        let clock = FakeClock::new();
        let mut t = timer(&clock);
        clock.advance_split(
            CHECK_INTERVAL,
            CHECK_INTERVAL + WAKE_THRESHOLD - Duration::from_millis(1),
        );
        assert_eq!(t.check(clock.now()), None);
    }

    #[test]
    fn una_sospensione_contata_dal_monotono_blocca_per_inattivita() {
        // Dove `Instant` conta la sospensione, il controllo del risveglio non scatta, ma basta
        // il timer di inattività.
        let clock = FakeClock::new();
        let mut t = timer(&clock);
        clock.advance(Duration::from_secs(3600));
        assert_eq!(t.check(clock.now()), Some(LockReason::Inactivity));
    }

    #[test]
    fn l_orologio_di_sistema_che_torna_indietro_non_blocca_e_non_azzera() {
        let clock = FakeClock::new();
        let mut t = timer(&clock);
        assert_eq!(run_for(&clock, &mut t, Duration::from_secs(200)), None);
        clock.wall_back(Duration::from_secs(3600));
        assert_eq!(t.check(clock.now()), None);
        // Il tempo di inattività già trascorso resta: mancano 100 secondi.
        assert_eq!(run_for(&clock, &mut t, Duration::from_secs(95)), None);
        assert_eq!(
            run_for(&clock, &mut t, Duration::from_secs(5)),
            Some(LockReason::Inactivity)
        );
    }

    #[test]
    fn il_controllo_e_dovuto_ogni_cinque_secondi() {
        let clock = FakeClock::new();
        let mut t = timer(&clock);
        clock.advance(Duration::from_secs(4));
        assert!(!t.check_due(clock.now()));
        clock.advance(Duration::from_secs(1));
        assert!(t.check_due(clock.now()));
        assert_eq!(t.check(clock.now()), None);
        assert!(!t.check_due(clock.now()));
    }

    #[test]
    fn tempi_di_blocco_ammessi() {
        assert_eq!(lock_timeout(1), Duration::from_secs(60));
        assert_eq!(lock_timeout(30), Duration::from_secs(1800));
        // Valori non ammessi, compreso "mai": il predefinito.
        for minutes in [0, 2, 60, u32::MAX] {
            assert_eq!(lock_timeout(minutes), FIVE_MIN);
        }
    }
}
