//! Punti di ingresso per il fuzzer (`fuzz/`). Compilati solo con la feature `fuzzing`,
//! che l'app non attiva mai (design §10.1).

use crate::format::Header;
use crate::payload::Payload;

/// Se `data` è un'intestazione valida, restituisce la sua riserializzazione:
/// il fuzzer verifica che coincida con i primi 572 byte di `data`.
#[must_use]
pub fn header(data: &[u8]) -> Option<Vec<u8>> {
    Header::parse(data).ok().map(|h| h.to_bytes().to_vec())
}

/// Se `data` è un contenuto valido, restituisce la sua riserializzazione:
/// il fuzzer verifica che coincida con `data`.
#[must_use]
pub fn payload(data: &[u8]) -> Option<Vec<u8>> {
    let p = Payload::parse(data).ok()?;
    p.serialize(p.generation).ok().map(|b| b.to_vec())
}

/// Lunghezza dell'intestazione, per il fuzzer.
pub const HEADER_LEN: usize = crate::format::HEADER_LEN;
