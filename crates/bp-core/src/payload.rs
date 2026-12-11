//! Testo in chiaro del file `vault` (design §6).
//!
//! ```text
//! u64   L = byte significativi che seguono (padding escluso)
//! u16   versione del contenuto = 1
//! u64   generazione
//! u32   N allegati,  N × { id: 16, chiave: 32, dimensione: u64 }
//! u32   M rimossi,   M × { id: 16, generazione di rimozione: u64 }
//! u64   R, poi R byte di record
//! zeri  fino al multiplo di 4096 successivo (minimo 4096)
//! ```
//!
//! Esiste una sola forma valida per ogni contenuto: il parsing rifiuta padding non nullo,
//! blocchi di troppo, campi che non occupano esattamente `L` byte e id duplicati.

use std::collections::HashSet;

use zeroize::Zeroizing;

use crate::crypto::{self, KEY_LEN, SecretKey, TAG_LEN};
use crate::error::VaultError;
use crate::format::{BLOCK_LEN, HEADER_LEN, MAX_VAULT_FILE_LEN};
use crate::secret::SecretBytes;

const PAYLOAD_VERSION: u16 = 1;
const ATTACHMENT_ENTRY_LEN: usize = 16 + KEY_LEN + 8;
const TOMBSTONE_LEN: usize = 16 + 8;
/// Dimensione massima del testo in chiaro: il file intero non supera 64 MiB.
const MAX_PLAINTEXT_LEN: usize =
    (MAX_VAULT_FILE_LEN - HEADER_LEN - TAG_LEN) / BLOCK_LEN * BLOCK_LEN;

/// Voce dell'indice degli allegati.
pub(crate) struct AttachmentEntry {
    pub(crate) id: [u8; 16],
    pub(crate) key: SecretKey,
    pub(crate) size: u64,
}

/// Allegato rimosso, il cui file resta su disco per altri 3 salvataggi.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Tombstone {
    pub(crate) id: [u8; 16],
    pub(crate) removed_at: u64,
}

/// Contenuto decifrato del file `vault`.
pub(crate) struct Payload {
    pub(crate) generation: u64,
    pub(crate) attachments: Vec<AttachmentEntry>,
    pub(crate) tombstones: Vec<Tombstone>,
    pub(crate) records: SecretBytes,
}

/// Lettore con controllo dei limiti: ogni lettura oltre la fine è `Corrupted`.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], VaultError> {
        let end = self.pos.checked_add(n).ok_or(VaultError::Corrupted)?;
        let out = self.bytes.get(self.pos..end).ok_or(VaultError::Corrupted)?;
        self.pos = end;
        Ok(out)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], VaultError> {
        <[u8; N]>::try_from(self.take(N)?).map_err(|_| VaultError::Corrupted)
    }

    fn u16(&mut self) -> Result<u16, VaultError> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, VaultError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, VaultError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn len_u64(&mut self) -> Result<usize, VaultError> {
        usize::try_from(self.u64()?).map_err(|_| VaultError::Corrupted)
    }
}

fn padded_len(meaningful: usize) -> Option<usize> {
    let total = meaningful.checked_add(8)?;
    let blocks = total.div_ceil(BLOCK_LEN).max(1);
    blocks.checked_mul(BLOCK_LEN)
}

impl Payload {
    pub(crate) fn new_empty() -> Self {
        Self {
            generation: 0,
            attachments: Vec::new(),
            tombstones: Vec::new(),
            records: SecretBytes::new(Vec::new()),
        }
    }

    /// Byte significativi dopo il campo L.
    fn meaningful_len(&self) -> Option<usize> {
        let a = self.attachments.len().checked_mul(ATTACHMENT_ENTRY_LEN)?;
        let t = self.tombstones.len().checked_mul(TOMBSTONE_LEN)?;
        (2usize + 8 + 4 + 4 + 8)
            .checked_add(a)?
            .checked_add(t)?
            .checked_add(self.records.expose().len())
    }

    /// Serializza in un buffer azzerabile di capacità esatta (nessuna riallocazione),
    /// usando `generation` al posto di quella corrente.
    pub(crate) fn serialize(&self, generation: u64) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let meaningful = self.meaningful_len().ok_or(VaultError::TooLarge)?;
        let total = padded_len(meaningful).ok_or(VaultError::TooLarge)?;
        if total > MAX_PLAINTEXT_LEN {
            return Err(VaultError::TooLarge);
        }
        let attachments =
            u32::try_from(self.attachments.len()).map_err(|_| VaultError::TooLarge)?;
        let tombstones = u32::try_from(self.tombstones.len()).map_err(|_| VaultError::TooLarge)?;

        let mut out = Zeroizing::new(Vec::with_capacity(total));
        out.extend_from_slice(&(meaningful as u64).to_le_bytes());
        out.extend_from_slice(&PAYLOAD_VERSION.to_le_bytes());
        out.extend_from_slice(&generation.to_le_bytes());
        out.extend_from_slice(&attachments.to_le_bytes());
        for a in &self.attachments {
            out.extend_from_slice(&a.id);
            out.extend_from_slice(&a.key[..]);
            out.extend_from_slice(&a.size.to_le_bytes());
        }
        out.extend_from_slice(&tombstones.to_le_bytes());
        for t in &self.tombstones {
            out.extend_from_slice(&t.id);
            out.extend_from_slice(&t.removed_at.to_le_bytes());
        }
        let records = self.records.expose();
        out.extend_from_slice(&(records.len() as u64).to_le_bytes());
        out.extend_from_slice(records);
        out.resize(total, 0);
        Ok(out)
    }

    /// Legge il testo in chiaro decifrato. Ogni incoerenza è `Corrupted`.
    pub(crate) fn parse(plain: &[u8]) -> Result<Self, VaultError> {
        let corrupted = VaultError::Corrupted;
        if plain.len() < BLOCK_LEN || !plain.len().is_multiple_of(BLOCK_LEN) {
            return Err(corrupted);
        }
        let mut r = Reader {
            bytes: plain,
            pos: 0,
        };
        let meaningful = r.len_u64()?;
        // Forma canonica: nessun blocco di padding in più del necessario.
        if padded_len(meaningful) != Some(plain.len()) {
            return Err(corrupted);
        }
        let end = 8 + meaningful; // non trabocca: padded_len lo ha già verificato
        let mut r = Reader {
            bytes: plain.get(..end).ok_or(corrupted)?,
            pos: 8,
        };

        if r.u16()? != PAYLOAD_VERSION {
            return Err(corrupted);
        }
        let generation = r.u64()?;

        let mut ids = HashSet::new();
        let n = r.u32()? as usize;
        // Prima di allocare, verifica che le voci ci stiano davvero.
        if n.checked_mul(ATTACHMENT_ENTRY_LEN).ok_or(corrupted)? > end - r.pos {
            return Err(corrupted);
        }
        let mut attachments = Vec::with_capacity(n);
        for _ in 0..n {
            let id: [u8; 16] = r.array()?;
            // Decodificata direttamente nel suo box: nessuna copia sullo stack.
            let mut key = crypto::zeroed_key();
            key.copy_from_slice(r.take(KEY_LEN)?);
            let size = r.u64()?;
            if !ids.insert(id) {
                return Err(corrupted);
            }
            attachments.push(AttachmentEntry { id, key, size });
        }

        let m = r.u32()? as usize;
        if m.checked_mul(TOMBSTONE_LEN).ok_or(corrupted)? > end - r.pos {
            return Err(corrupted);
        }
        let mut tombstones = Vec::with_capacity(m);
        for _ in 0..m {
            let id: [u8; 16] = r.array()?;
            let removed_at = r.u64()?;
            // Un id non può essere insieme presente e rimosso, né rimosso due volte.
            if !ids.insert(id) {
                return Err(corrupted);
            }
            tombstones.push(Tombstone { id, removed_at });
        }

        let records_len = r.len_u64()?;
        let records = SecretBytes::from_zeroizing(Zeroizing::new(r.take(records_len)?.to_vec()));
        if r.pos != end {
            return Err(corrupted);
        }
        let padding = plain.get(end..).ok_or(corrupted)?;
        if padding.iter().any(|b| *b != 0) {
            return Err(corrupted);
        }

        Ok(Self {
            generation,
            attachments,
            tombstones,
            records,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn con_dati() -> Payload {
        Payload {
            generation: 7,
            attachments: vec![
                AttachmentEntry {
                    id: [1; 16],
                    key: Box::new(Zeroizing::new([0xA1; 32])),
                    size: 1234,
                },
                AttachmentEntry {
                    id: [2; 16],
                    key: Box::new(Zeroizing::new([0xA2; 32])),
                    size: 0,
                },
            ],
            tombstones: vec![Tombstone {
                id: [3; 16],
                removed_at: 5,
            }],
            records: SecretBytes::new(b"record della fase 1".to_vec()),
        }
    }

    fn uguali(a: &Payload, b: &Payload) -> bool {
        a.generation == b.generation
            && a.tombstones == b.tombstones
            && a.records.expose() == b.records.expose()
            && a.attachments.len() == b.attachments.len()
            && a.attachments
                .iter()
                .zip(&b.attachments)
                .all(|(x, y)| x.id == y.id && *x.key == *y.key && x.size == y.size)
    }

    #[test]
    fn andata_e_ritorno() {
        for p in [Payload::new_empty(), con_dati()] {
            let bytes = p.serialize(p.generation).unwrap();
            assert_eq!(bytes.len() % BLOCK_LEN, 0);
            let q = Payload::parse(&bytes).unwrap();
            assert!(uguali(&p, &q));
            assert_eq!(*q.serialize(q.generation).unwrap(), *bytes);
        }
    }

    #[test]
    fn il_buffer_non_viene_riallocato() {
        let p = con_dati();
        let bytes = p.serialize(1).unwrap();
        assert_eq!(bytes.len(), bytes.capacity());
    }

    #[test]
    fn padding_ai_confini_dei_blocchi() {
        // 8 (L) + 26 (campi fissi) = 34 byte senza record.
        let fisso = 34;
        for (record, blocchi) in [
            (0, 1),
            (BLOCK_LEN - fisso, 1),
            (BLOCK_LEN - fisso + 1, 2),
            (3 * BLOCK_LEN, 4),
        ] {
            let mut p = Payload::new_empty();
            p.records = SecretBytes::new(vec![0xEE; record]);
            let bytes = p.serialize(0).unwrap();
            assert_eq!(bytes.len(), blocchi * BLOCK_LEN, "record {record}");
            assert_eq!(
                Payload::parse(&bytes).unwrap().records.expose().len(),
                record
            );
        }
    }

    #[test]
    fn troppo_grande() {
        let mut p = Payload::new_empty();
        p.records = SecretBytes::new(vec![0; MAX_PLAINTEXT_LEN]);
        assert_eq!(p.serialize(0).err(), Some(VaultError::TooLarge));
    }

    fn rotto(mut f: impl FnMut(&mut Vec<u8>)) -> Result<Payload, VaultError> {
        let mut b = con_dati().serialize(7).unwrap().to_vec();
        f(&mut b);
        Payload::parse(&b)
    }

    #[test]
    fn forme_non_canoniche_rifiutate() {
        let c = Some(VaultError::Corrupted);
        assert_eq!(rotto(Vec::clear).err(), c);
        assert_eq!(rotto(|b| b.truncate(4095)).err(), c);
        // un blocco di padding in più
        assert_eq!(rotto(|b| b.extend_from_slice(&[0; BLOCK_LEN])).err(), c);
        // padding non nullo
        assert_eq!(rotto(|b| *b.last_mut().unwrap() = 1).err(), c);
        // versione del contenuto diversa
        assert_eq!(rotto(|b| b[8] = 2).err(), c);
        // L troppo grande o troppo piccolo
        assert_eq!(
            rotto(|b| b[..8].copy_from_slice(&5000u64.to_le_bytes())).err(),
            c
        );
        assert_eq!(
            rotto(|b| b[..8].copy_from_slice(&u64::MAX.to_le_bytes())).err(),
            c
        );
        assert_eq!(
            rotto(|b| {
                let l = u64::from_le_bytes(b[..8].try_into().unwrap());
                b[..8].copy_from_slice(&(l - 1).to_le_bytes());
            })
            .err(),
            c
        );
        // N enorme
        assert_eq!(
            rotto(|b| b[18..22].copy_from_slice(&u32::MAX.to_le_bytes())).err(),
            c
        );
    }

    #[test]
    fn id_duplicati_rifiutati() {
        let mut p = con_dati();
        p.attachments[1].id = p.attachments[0].id;
        assert_eq!(
            Payload::parse(&p.serialize(0).unwrap()).err(),
            Some(VaultError::Corrupted)
        );

        let mut p = con_dati();
        p.tombstones[0].id = p.attachments[0].id;
        assert_eq!(
            Payload::parse(&p.serialize(0).unwrap()).err(),
            Some(VaultError::Corrupted)
        );
    }
}
