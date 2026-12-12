//! Errori simulati per i test (design §10): ogni punto di guasto è una chiamata a [`fault`],
//! che nel codice di produzione non fa nulla.

use std::fs::File;
#[cfg(test)]
use std::io::Read;
use std::io::{self, Write};

/// Punti in cui i test simulano un errore (design §10). Nel codice di produzione
/// [`fault`] non fa nulla.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub(crate) enum Fault {
    /// Scrittura di `vault.tmp`.
    TmpWrite = 1,
    /// Copia di `vault` in `vault.bak1.tmp`.
    BackupCopy = 1 << 1,
    /// Sincronizzazione della cartella prima del `rename`.
    DirSyncBeforeRename = 1 << 2,
    /// `rename` fallito: il file non si è spostato.
    RenameFails = 1 << 3,
    /// `rename` riuscito, ma segnalato come errore.
    RenameFailsAfterMove = 1 << 4,
    /// Rotazione: `vault.bak2` → `vault.bak3`.
    RotateBak3 = 1 << 5,
    /// Rotazione: `vault.bak1` → `vault.bak2`.
    RotateBak2 = 1 << 6,
    /// Rotazione: `vault.bak1.tmp` → `vault.bak1`.
    RotateBak1 = 1 << 7,
    /// Sincronizzazione della cartella dopo il `rename`.
    DirSyncAfterRename = 1 << 8,
    /// Rilettura di `vault` per capire se il `rename` è avvenuto.
    ReadBack = 1 << 9,
    /// `fsync` della cartella che contiene una cassaforte appena creata.
    ParentDirSync = 1 << 10,
    /// Allocazione della memoria di lavoro di Argon2.
    ArgonMemory = 1 << 11,
}

#[cfg(test)]
thread_local! {
    static FAULTS: std::cell::Cell<u16> = const { std::cell::Cell::new(0) };
    static ALWAYS: std::cell::Cell<u16> = const { std::cell::Cell::new(0) };
    static CRASH: std::cell::Cell<Option<(Fault, u64)>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
thread_local! {
    static RACE: std::cell::Cell<Option<fn(&std::path::Path)>> = const { std::cell::Cell::new(None) };
}

/// Fa eseguire `hook` alla prossima apertura di un file che deve essere regolare, tra il
/// controllo con `symlink_metadata` e l'apertura: così un test riproduce in modo
/// deterministico un altro programma che sostituisce il file in quell'istante.
#[cfg(test)]
pub(crate) fn in_the_race_window(hook: fn(&std::path::Path)) {
    RACE.with(|c| c.set(Some(hook)));
}

/// Punto tra il controllo di un percorso e la sua apertura. Nel codice di produzione non
/// fa nulla.
pub(crate) fn race_window(path: &std::path::Path) {
    #[cfg(test)]
    if let Some(hook) = RACE.with(std::cell::Cell::take) {
        hook(path);
    }
    #[cfg(not(test))]
    let _ = path;
}

#[cfg(test)]
fn bits(faults: &[Fault]) -> u16 {
    faults.iter().fold(0u16, |acc, f| acc | *f as u16)
}

/// Programma gli errori simulati per il thread corrente: ognuno scatta una volta sola.
#[cfg(test)]
pub(crate) fn inject_faults(faults: &[Fault]) {
    FAULTS.with(|c| c.set(bits(faults)));
}

/// Errori che scattano sempre, finché non si chiama di nuovo con una lista vuota: per
/// esempio un file system su cui l'`fsync` delle cartelle non riesce mai.
#[cfg(test)]
pub(crate) fn fail_always(faults: &[Fault]) {
    ALWAYS.with(|c| c.set(bits(faults)));
}

/// Interruzione simulata: la prossima scrittura nel punto `point` scrive solo i primi
/// `written` byte, li porta su disco e poi si interrompe come un crash. Nessun codice di
/// pulizia viene eseguito: il test riceve [`SimulatedCrash`] da `catch_unwind`.
#[cfg(test)]
pub(crate) fn inject_crash(point: Fault, written: u64) {
    CRASH.with(|c| c.set(Some((point, written))));
}

/// Valore con cui si interrompe un crash simulato.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct SimulatedCrash;

#[cfg(test)]
fn crash_at(point: Fault) -> Option<u64> {
    CRASH.with(|c| match c.get() {
        Some((p, written)) if p == point => {
            c.set(None);
            Some(written)
        }
        _ => None,
    })
}

#[cfg(test)]
fn crash(file: &File) -> ! {
    let _ = file.sync_all();
    // `resume_unwind` non stampa nulla, a differenza di `panic!`.
    std::panic::resume_unwind(Box::new(SimulatedCrash))
}

/// Errore simulato, solo nei test.
pub(crate) fn fault(point: Fault) -> io::Result<()> {
    #[cfg(test)]
    {
        let bit = point as u16;
        let hit = FAULTS.with(|c| {
            let bits = c.get();
            c.set(bits & !bit);
            bits & bit != 0
        }) || ALWAYS.with(|c| c.get() & bit != 0);
        if hit {
            return Err(io::Error::other("errore simulato"));
        }
    }
    #[cfg(not(test))]
    let _ = point;
    Ok(())
}

/// `file.write_all(bytes)`. Nei test può diventare una scrittura parziale seguita da un
/// crash (vedi [`inject_crash`]).
pub(crate) fn write_all(point: Fault, file: &mut File, bytes: &[u8]) -> io::Result<()> {
    #[cfg(test)]
    if let Some(written) = crash_at(point) {
        let n = usize::try_from(written)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        file.write_all(bytes.get(..n).unwrap_or(bytes))?;
        crash(file);
    }
    #[cfg(not(test))]
    let _ = point;
    file.write_all(bytes)
}

/// `io::copy(source, dest)`. Nei test può diventare una copia parziale seguita da un
/// crash (vedi [`inject_crash`]).
pub(crate) fn copy(point: Fault, source: &mut File, dest: &mut File) -> io::Result<u64> {
    #[cfg(test)]
    if let Some(written) = crash_at(point) {
        io::copy(&mut source.take(written), dest)?;
        crash(dest);
    }
    #[cfg(not(test))]
    let _ = point;
    io::copy(source, dest)
}
