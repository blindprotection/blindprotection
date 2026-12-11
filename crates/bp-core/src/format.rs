//! Intestazione del file `vault` e tabella degli slot (design §3, §4).
//!
//! Tutti i controlli strutturali avvengono qui, prima di eseguire Argon2.

use crate::crypto::{KEY_LEN, NONCE_LEN, TAG_LEN};
use crate::error::VaultError;
use crate::kdf::KdfParams;

pub(crate) const MAGIC: [u8; 8] = *b"BPVAULT\0";
pub(crate) const FORMAT_VERSION: u16 = 1;

pub(crate) const PREFIX_LEN: usize = 28; // magic + versione + flag + vault_id
pub(crate) const SLOT_LEN: usize = 128;
pub(crate) const SLOT_COUNT: usize = 4;
const SLOTS_OFFSET: usize = PREFIX_LEN;
pub(crate) const CONTENT_NONCE_OFFSET: usize = SLOTS_OFFSET + SLOT_COUNT * SLOT_LEN; // 540
const CONTENT_LEN_OFFSET: usize = CONTENT_NONCE_OFFSET + NONCE_LEN; // 564
pub(crate) const HEADER_LEN: usize = CONTENT_LEN_OFFSET + 8; // 572

/// Dimensione massima del file `vault` (design §6).
pub(crate) const MAX_VAULT_FILE_LEN: usize = 64 * 1024 * 1024;
/// Blocco del padding del contenuto (design §6).
pub(crate) const BLOCK_LEN: usize = 4096;

const SLOT_EMPTY: u8 = 0;
const SLOT_PASSWORD: u8 = 1;
const SLOT_RECOVERY: u8 = 2;

/// Byte dello slot password coperti dai dati associati (tutto ciò che precede la DEK cifrata).
pub(crate) const PASSWORD_SLOT_AAD_LEN: usize = 56;
const WRAPPED_DEK_LEN: usize = KEY_LEN + TAG_LEN; // 48
const PASSWORD_SLOT_USED: usize = PASSWORD_SLOT_AAD_LEN + WRAPPED_DEK_LEN; // 104
const RECOVERY_SLOT_USED: usize = 116;

/// Slot password (tipo 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PasswordSlot {
    pub(crate) params: KdfParams,
    pub(crate) salt: [u8; 16],
    pub(crate) nonce: [u8; NONCE_LEN],
    pub(crate) wrapped_dek: [u8; WRAPPED_DEK_LEN],
}

/// Uno slot della tabella.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Slot {
    Empty,
    Password(PasswordSlot),
    /// Slot di recupero (fase 4): conservato byte per byte, senza interpretarlo.
    Recovery(Box<[u8; SLOT_LEN]>),
}

/// Intestazione di 572 byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) vault_id: [u8; 16],
    pub(crate) slots: [Slot; SLOT_COUNT],
    pub(crate) content_nonce: [u8; NONCE_LEN],
    pub(crate) content_len: u64,
}

/// Legge `N` byte all'offset dato; errore se mancano.
fn take<const N: usize>(
    bytes: &[u8],
    offset: usize,
    err: VaultError,
) -> Result<[u8; N], VaultError> {
    let end = offset.checked_add(N).ok_or(err)?;
    let slice = bytes.get(offset..end).ok_or(err)?;
    <[u8; N]>::try_from(slice).map_err(|_| err)
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, VaultError> {
    Ok(u32::from_le_bytes(take(
        bytes,
        offset,
        VaultError::InvalidHeader,
    )?))
}

fn all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| *b == 0)
}

impl PasswordSlot {
    /// Byte dello slot (128), con il tipo e gli zeri finali.
    fn to_bytes(&self) -> [u8; SLOT_LEN] {
        let mut out = [0u8; SLOT_LEN];
        out[0] = SLOT_PASSWORD;
        out[4..8].copy_from_slice(&self.params.m_cost_kib.to_le_bytes());
        out[8..12].copy_from_slice(&self.params.t_cost.to_le_bytes());
        out[12..16].copy_from_slice(&self.params.p_cost.to_le_bytes());
        out[16..32].copy_from_slice(&self.salt);
        out[32..56].copy_from_slice(&self.nonce);
        out[56..PASSWORD_SLOT_USED].copy_from_slice(&self.wrapped_dek);
        out
    }

    fn parse(slot: &[u8]) -> Result<Self, VaultError> {
        let err = VaultError::InvalidHeader;
        let reserved = slot.get(1..4).ok_or(err)?;
        let tail = slot.get(PASSWORD_SLOT_USED..SLOT_LEN).ok_or(err)?;
        if !all_zero(reserved) || !all_zero(tail) {
            return Err(err);
        }
        let params = KdfParams {
            m_cost_kib: u32_at(slot, 4)?,
            t_cost: u32_at(slot, 8)?,
            p_cost: u32_at(slot, 12)?,
        };
        if !params.is_within_bounds() {
            return Err(err);
        }
        Ok(Self {
            params,
            salt: take(slot, 16, err)?,
            nonce: take(slot, 32, err)?,
            wrapped_dek: take(slot, 56, err)?,
        })
    }
}

/// Dati associati della DEK cifrata nello slot password:
/// byte `0..28` dell'intestazione ‖ indice dello slot ‖ byte `0..56` dello slot.
pub(crate) fn password_slot_aad(
    vault_id: &[u8; 16],
    index: u8,
    slot: &PasswordSlot,
) -> [u8; PREFIX_LEN + 1 + PASSWORD_SLOT_AAD_LEN] {
    let mut aad = [0u8; PREFIX_LEN + 1 + PASSWORD_SLOT_AAD_LEN];
    aad[..PREFIX_LEN].copy_from_slice(&prefix(vault_id));
    aad[PREFIX_LEN] = index;
    aad[PREFIX_LEN + 1..].copy_from_slice(&slot.to_bytes()[..PASSWORD_SLOT_AAD_LEN]);
    aad
}

fn prefix(vault_id: &[u8; 16]) -> [u8; PREFIX_LEN] {
    let mut out = [0u8; PREFIX_LEN];
    out[..8].copy_from_slice(&MAGIC);
    out[8..10].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    // flag (10..12) = 0
    out[12..28].copy_from_slice(vault_id);
    out
}

impl Slot {
    fn to_bytes(&self) -> [u8; SLOT_LEN] {
        match self {
            Self::Empty => [0u8; SLOT_LEN],
            Self::Password(p) => p.to_bytes(),
            Self::Recovery(raw) => **raw,
        }
    }

    fn parse(slot: &[u8], index: usize) -> Result<Self, VaultError> {
        let err = VaultError::InvalidHeader;
        let kind = *slot.first().ok_or(err)?;
        match (index, kind) {
            // Esattamente uno slot password, sempre lo slot 0.
            (0, SLOT_PASSWORD) => Ok(Self::Password(PasswordSlot::parse(slot)?)),
            (0, _) => Err(err),
            (_, SLOT_EMPTY) if all_zero(slot) => Ok(Self::Empty),
            (_, SLOT_RECOVERY) => {
                let reserved = slot.get(1..4).ok_or(err)?;
                let tail = slot.get(RECOVERY_SLOT_USED..SLOT_LEN).ok_or(err)?;
                if !all_zero(reserved) || !all_zero(tail) {
                    return Err(err);
                }
                Ok(Self::Recovery(Box::new(take(slot, 0, err)?)))
            }
            _ => Err(err),
        }
    }
}

impl Header {
    /// Serializza i 572 byte dell'intestazione.
    pub(crate) fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[..PREFIX_LEN].copy_from_slice(&prefix(&self.vault_id));
        for (i, slot) in self.slots.iter().enumerate() {
            let start = SLOTS_OFFSET + i * SLOT_LEN;
            out[start..start + SLOT_LEN].copy_from_slice(&slot.to_bytes());
        }
        out[CONTENT_NONCE_OFFSET..CONTENT_LEN_OFFSET].copy_from_slice(&self.content_nonce);
        out[CONTENT_LEN_OFFSET..HEADER_LEN].copy_from_slice(&self.content_len.to_le_bytes());
        out
    }

    /// Legge e valida l'intestazione all'inizio di `bytes` (il resto viene ignorato).
    ///
    /// Ordine dei controlli: magic, versione, lunghezza, flag, slot, lunghezza del contenuto.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, VaultError> {
        let magic: [u8; 8] = take(bytes, 0, VaultError::NotAVault)?;
        if magic != MAGIC {
            return Err(VaultError::NotAVault);
        }
        let version = u16::from_le_bytes(take(bytes, 8, VaultError::InvalidHeader)?);
        if version != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion(version));
        }
        let err = VaultError::InvalidHeader;
        let header = bytes.get(..HEADER_LEN).ok_or(err)?;
        let flags = u16::from_le_bytes(take(header, 10, err)?);
        if flags != 0 {
            return Err(err);
        }
        let vault_id: [u8; 16] = take(header, 12, err)?;

        let mut slots = [Slot::Empty, Slot::Empty, Slot::Empty, Slot::Empty];
        for (i, slot) in slots.iter_mut().enumerate() {
            let start = SLOTS_OFFSET + i * SLOT_LEN;
            let raw = header.get(start..start + SLOT_LEN).ok_or(err)?;
            *slot = Slot::parse(raw, i)?;
        }

        let content_nonce: [u8; NONCE_LEN] = take(header, CONTENT_NONCE_OFFSET, err)?;
        let content_len = u64::from_le_bytes(take(header, CONTENT_LEN_OFFSET, err)?);
        if !content_len_is_valid(content_len) {
            return Err(err);
        }

        Ok(Self {
            vault_id,
            slots,
            content_nonce,
            content_len,
        })
    }

    /// Lo slot password (sempre lo slot 0 in v1).
    pub(crate) fn password_slot(&self) -> Result<&PasswordSlot, VaultError> {
        match &self.slots[0] {
            Slot::Password(p) => Ok(p),
            _ => Err(VaultError::InvalidHeader),
        }
    }
}

/// Il contenuto cifrato è `k × 4096 + 16` byte, con k ≥ 1, e il file non supera 64 MiB.
fn content_len_is_valid(len: u64) -> bool {
    let block = BLOCK_LEN as u64;
    let tag = TAG_LEN as u64;
    let max = (MAX_VAULT_FILE_LEN - HEADER_LEN) as u64;
    len >= block + tag && len <= max && (len - tag).is_multiple_of(block)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn esempio() -> Header {
        Header {
            vault_id: [0x11; 16],
            slots: [
                Slot::Password(PasswordSlot {
                    params: KdfParams {
                        m_cost_kib: 65_536,
                        t_cost: 3,
                        p_cost: 1,
                    },
                    salt: [0x22; 16],
                    nonce: [0x33; 24],
                    wrapped_dek: [0x44; 48],
                }),
                Slot::Empty,
                Slot::Empty,
                Slot::Empty,
            ],
            content_nonce: [0x55; 24],
            content_len: 4096 + 16,
        }
    }

    #[test]
    fn costanti_del_layout() {
        assert_eq!(CONTENT_NONCE_OFFSET, 540);
        assert_eq!(CONTENT_LEN_OFFSET, 564);
        assert_eq!(HEADER_LEN, 572);
        assert_eq!(PASSWORD_SLOT_USED, 104);
    }

    #[test]
    fn layout_byte_per_byte() {
        let b = esempio().to_bytes();
        assert_eq!(&b[0..8], b"BPVAULT\0");
        assert_eq!(&b[8..10], &[1, 0]);
        assert_eq!(&b[10..12], &[0, 0]);
        assert_eq!(&b[12..28], &[0x11; 16]);
        // slot 0
        assert_eq!(&b[28..32], &[1, 0, 0, 0]);
        assert_eq!(&b[32..36], &65_536u32.to_le_bytes());
        assert_eq!(&b[36..40], &3u32.to_le_bytes());
        assert_eq!(&b[40..44], &1u32.to_le_bytes());
        assert_eq!(&b[44..60], &[0x22; 16]);
        assert_eq!(&b[60..84], &[0x33; 24]);
        assert_eq!(&b[84..132], &[0x44; 48]);
        assert_eq!(&b[132..156], &[0; 24]);
        // slot 1-3 vuoti
        assert!(b[156..540].iter().all(|x| *x == 0));
        assert_eq!(&b[540..564], &[0x55; 24]);
        assert_eq!(&b[564..572], &4112u64.to_le_bytes());
    }

    #[test]
    fn andata_e_ritorno() {
        let h = esempio();
        let b = h.to_bytes();
        assert_eq!(Header::parse(&b).unwrap(), h);
        let mut con_coda = b.to_vec();
        con_coda.extend_from_slice(&[9; 100]);
        assert_eq!(Header::parse(&con_coda).unwrap(), h);
    }

    #[test]
    fn slot_di_recupero_conservato_byte_per_byte() {
        let mut raw = [0u8; SLOT_LEN];
        raw[0] = SLOT_RECOVERY;
        for (i, b) in raw[4..RECOVERY_SLOT_USED].iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut h = esempio();
        h.slots[2] = Slot::Recovery(Box::new(raw));
        let b = h.to_bytes();
        let p = Header::parse(&b).unwrap();
        assert_eq!(p, h);
        assert_eq!(p.to_bytes(), b);
    }

    #[test]
    fn slot_di_recupero_byte_riservati_e_zeri_finali() {
        // Un byte alla volta, in ogni posizione in cui deve valere 0: i riservati 1..4 e
        // gli zeri finali 116..128. Anche in ogni slot (1, 2, 3) che può ospitarlo.
        let mut raw = [0u8; SLOT_LEN];
        raw[0] = SLOT_RECOVERY;
        raw[4..RECOVERY_SLOT_USED].fill(0xAB);
        for indice in 1..4 {
            let mut h = esempio();
            h.slots[indice] = Slot::Recovery(Box::new(raw));
            let valido = h.to_bytes();
            assert_eq!(Header::parse(&valido), Ok(h.clone()));
            let inizio = SLOTS_OFFSET + indice * SLOT_LEN;
            let posizioni = (1..4).chain(RECOVERY_SLOT_USED..SLOT_LEN);
            for pos in posizioni {
                for valore in [0x01, 0x80, 0xFF] {
                    let mut b = valido;
                    b[inizio + pos] = valore;
                    assert_eq!(
                        Header::parse(&b),
                        Err(VaultError::InvalidHeader),
                        "slot {indice}, byte {pos} = {valore:#x}"
                    );
                }
            }
            // I byte usati (4..116) possono valere qualsiasi cosa.
            let mut b = valido;
            b[inizio + 4] = 0;
            b[inizio + RECOVERY_SLOT_USED - 1] = 0xFF;
            assert!(Header::parse(&b).is_ok());
        }
    }

    fn con_byte(offset: usize, valore: u8) -> Vec<u8> {
        let mut b = esempio().to_bytes().to_vec();
        b[offset] = valore;
        b
    }

    #[test]
    fn errori_strutturali() {
        assert_eq!(Header::parse(&[]), Err(VaultError::NotAVault));
        assert_eq!(Header::parse(b"BPVAULT"), Err(VaultError::NotAVault));
        assert_eq!(
            Header::parse(&con_byte(0, b'X')),
            Err(VaultError::NotAVault)
        );
        assert_eq!(
            Header::parse(&con_byte(8, 2)),
            Err(VaultError::UnsupportedVersion(2))
        );
        assert_eq!(
            Header::parse(&con_byte(10, 1)),
            Err(VaultError::InvalidHeader)
        );
        let b = esempio().to_bytes();
        for len in 9..HEADER_LEN {
            assert!(Header::parse(&b[..len]).is_err(), "lunghezza {len}");
        }
    }

    #[test]
    fn regole_degli_slot() {
        let inv = Err(VaultError::InvalidHeader);
        // slot 0 non password
        assert_eq!(Header::parse(&con_byte(28, 0)), inv);
        assert_eq!(Header::parse(&con_byte(28, 2)), inv);
        // byte riservati e zeri finali dello slot password
        assert_eq!(Header::parse(&con_byte(29, 1)), inv);
        assert_eq!(Header::parse(&con_byte(28 + 104, 1)), inv);
        assert_eq!(Header::parse(&con_byte(28 + 127, 1)), inv);
        // slot vuoto con byte diversi da zero
        assert_eq!(Header::parse(&con_byte(156 + 50, 1)), inv);
        // secondo slot password
        let mut h = esempio();
        h.slots[1] = h.slots[0].clone();
        assert_eq!(Header::parse(&h.to_bytes()), inv);
        // tipo sconosciuto
        assert_eq!(Header::parse(&con_byte(156, 3)), inv);
        // slot di recupero con zeri finali sporchi
        let mut raw = [0u8; SLOT_LEN];
        raw[0] = SLOT_RECOVERY;
        raw[120] = 1;
        let mut h = esempio();
        h.slots[3] = Slot::Recovery(Box::new(raw));
        assert_eq!(Header::parse(&h.to_bytes()), inv);
    }

    #[test]
    fn limiti_di_argon2_controllati_prima_di_derivare() {
        let mut h = esempio();
        if let Slot::Password(p) = &mut h.slots[0] {
            p.params.m_cost_kib = u32::MAX;
        }
        assert_eq!(Header::parse(&h.to_bytes()), Err(VaultError::InvalidHeader));
    }

    #[test]
    fn lunghezza_del_contenuto() {
        for (len, ok) in [
            (0u64, false),
            (16, false),
            (4096, false),
            (4096 + 16, true),
            (4096 + 17, false),
            (2 * 4096 + 16, true),
            (u64::MAX, false),
            ((MAX_VAULT_FILE_LEN - HEADER_LEN) as u64 + 4096, false),
        ] {
            let mut h = esempio();
            h.content_len = len;
            assert_eq!(Header::parse(&h.to_bytes()).is_ok(), ok, "len {len}");
        }
    }

    #[test]
    fn aad_dello_slot_password() {
        let h = esempio();
        let p = h.password_slot().unwrap();
        let aad = password_slot_aad(&h.vault_id, 0, p);
        let b = h.to_bytes();
        assert_eq!(&aad[..28], &b[..28]);
        assert_eq!(aad[28], 0);
        assert_eq!(&aad[29..], &b[28..28 + 56]);
        assert_ne!(aad, password_slot_aad(&h.vault_id, 1, p));
    }
}
