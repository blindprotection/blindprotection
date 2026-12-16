//! Punti di ingresso per il fuzzer (`fuzz/`). Compilati solo con la feature `fuzzing`,
//! che l'app non attiva mai (design §10.1).

use crate::attachments::{self, AttachmentHeader};
use crate::entries::Entries;
use crate::format::Header;
use crate::payload::Payload;
use crate::secret::SecretBytes;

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

/// Se `data` inizia con un'intestazione `.bpatt` valida, restituisce la sua
/// riserializzazione: il fuzzer verifica che coincida con i primi 76 byte di `data`.
#[must_use]
pub fn bpatt_header(data: &[u8]) -> Option<Vec<u8>> {
    AttachmentHeader::parse(data)
        .ok()
        .map(|h| h.to_bytes().to_vec())
}

/// Se `data` è un testo in chiaro di allegato valido (lunghezza, dati, padding Padmé),
/// restituisce la sua riserializzazione: il fuzzer verifica che coincida con `data`.
#[must_use]
pub fn bpatt_body(data: &[u8]) -> Option<Vec<u8>> {
    let len = attachments::parse_body(data).ok()?;
    let content = data.get(8..8 + len)?;
    attachments::encode_body(content).ok().map(|b| b.to_vec())
}

/// Se `data` sono record di voci validi (design fase 1, §1.4), restituisce la loro
/// riscrittura: il fuzzer verifica che coincida con `data`.
#[must_use]
pub fn records(data: &[u8]) -> Option<Vec<u8>> {
    let entries = Entries::from_records(&SecretBytes::new(data.to_vec())).ok()?;
    entries.to_records().ok().map(|r| r.expose().to_vec())
}

/// Lunghezza dell'intestazione del file `vault`, per il fuzzer.
pub const HEADER_LEN: usize = crate::format::HEADER_LEN;

/// Lunghezza dell'intestazione di un `.bpatt`, per il fuzzer.
pub const BPATT_HEADER_LEN: usize = attachments::HEADER_LEN;
