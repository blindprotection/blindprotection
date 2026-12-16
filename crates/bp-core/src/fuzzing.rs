//! Punti di ingresso per il fuzzer (`fuzz/`). Compilati solo con la feature `fuzzing`,
//! che l'app non attiva mai (design §10.1).

use zeroize::Zeroizing;

use crate::attachments::{self, AttachmentHeader};
use crate::entries::{Entries, Entry, FieldValues};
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

/// Esito del target `records` su record con struttura valida.
pub struct RecordsCheck {
    /// La riscrittura dei record letti: deve coincidere con l'input.
    pub rewritten: Vec<u8>,
    /// La riscrittura dopo una modifica senza campi di ogni voce, con la sua stessa data di
    /// modifica: deve coincidere con l'input, perché una modifica non controlla né tocca i
    /// campi che non indica, anche in una voce da verificare.
    pub rewritten_after_updates: Vec<u8>,
    /// Le modifiche senza campi non riuscite: devono essere zero.
    pub failed_updates: usize,
    /// Le voci in cui [`Entry::needs_review`] non coincide con i controlli di
    /// [`Entries::add`]: devono essere zero.
    pub review_mismatches: usize,
}

/// Se `data` sono record di voci con struttura valida (design fase 1, §1.6), li legge e
/// raccoglie ciò che il fuzzer verifica: riscrittura identica, anche dopo modifiche senza
/// campi, e voci da verificare esattamente quelle che [`Entries::add`] non accetterebbe
/// così come sono.
#[must_use]
pub fn records(data: &[u8]) -> Option<RecordsCheck> {
    let mut entries = Entries::from_records(&SecretBytes::new(data.to_vec())).ok()?;
    let rewritten = entries.to_records().ok()?.expose().to_vec();
    let review_mismatches = entries
        .iter()
        .filter(|e| e.needs_review() == accepted_by_add(e))
        .count();
    let dates: Vec<_> = entries.iter().map(|e| (e.id(), e.modified())).collect();
    let failed_updates = dates
        .into_iter()
        .filter(|&(id, modified)| entries.update_at(id, Vec::new(), modified).is_err())
        .count();
    let rewritten_after_updates = entries.to_records().ok()?.expose().to_vec();
    Some(RecordsCheck {
        rewritten,
        rewritten_after_updates,
        failed_updates,
        review_mismatches,
    })
}

/// Se i campi della voce, aggiunti come voce nuova, sono accettati e restano identici.
fn accepted_by_add(entry: &Entry) -> bool {
    let values: FieldValues = entry
        .filled()
        .map(|k| {
            (
                k,
                Zeroizing::new(entry.field(k).unwrap_or_default().to_owned()),
            )
        })
        .collect();
    let mut fresh = Entries::new();
    let Ok(id) = fresh.add_at(entry.kind(), values, 0) else {
        return false;
    };
    fresh.get(id).is_some_and(|added| {
        added.filled().eq(entry.filled())
            && entry.filled().all(|k| added.field(k) == entry.field(k))
    })
}

/// Lunghezza dell'intestazione del file `vault`, per il fuzzer.
pub const HEADER_LEN: usize = crate::format::HEADER_LEN;

/// Lunghezza dell'intestazione di un `.bpatt`, per il fuzzer.
pub const BPATT_HEADER_LEN: usize = attachments::HEADER_LEN;
