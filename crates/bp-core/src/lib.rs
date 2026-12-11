//! Nucleo di Blind Protection.
//!
//! Qui vivono cifratura, chiavi e cassaforte. Regole (vedi CLAUDE.md):
//! - nessuna primitiva crittografica fatta in casa;
//! - nessun accesso alla rete;
//! - nessun segreto in log, errori o panic;
//! - niente `unwrap()` / `expect()` nel codice di produzione.
//!
//! Fase 0: crate vuota. L'API della cassaforte arriva dopo l'approvazione del design.

#![forbid(unsafe_code)]

/// Versione del formato `.bpvault` supportata da questa build.
pub const VAULT_FORMAT_VERSION: u16 = 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versione_formato_e_uno() {
        assert_eq!(VAULT_FORMAT_VERSION, 1);
    }
}
