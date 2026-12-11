//! Errori simulati per i test (design §10): ogni punto di guasto è una chiamata a [`fault`],
//! che nel codice di produzione non fa nulla.

use std::io;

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
}

/// Programma gli errori simulati per il thread corrente: ognuno scatta una volta sola.
#[cfg(test)]
pub(crate) fn inject_faults(faults: &[Fault]) {
    let bits = faults.iter().fold(0u16, |acc, f| acc | *f as u16);
    FAULTS.with(|c| c.set(bits));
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
        });
        if hit {
            return Err(io::Error::other("errore simulato"));
        }
    }
    #[cfg(not(test))]
    let _ = point;
    Ok(())
}
