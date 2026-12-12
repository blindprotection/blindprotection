//! Derivazione della chiave di sblocco (KEK) dalla password con Argon2id (design §1, §4).

use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::Zeroizing;

use crate::crypto::{self, KEY_LEN, SecretKey};
use crate::error::VaultError;
use crate::faults::{self, Fault};
use crate::secret::Password;

/// Parametri di Argon2id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Memoria in KiB.
    pub m_cost_kib: u32,
    /// Numero di passaggi.
    pub t_cost: u32,
    /// Parallelismo.
    pub p_cost: u32,
}

impl Default for KdfParams {
    /// 64 MiB, 3 passaggi, parallelismo 1.
    fn default() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

// Limiti accettati (design §4). Nei test i minimi sono più bassi, solo per la velocità:
// il codice di produzione non può creare né aprire cassaforti con parametri così deboli.
pub(crate) const MIN_M_COST_KIB: u32 = if cfg!(test) { 8 } else { 19_456 };
/// 256 MiB: ogni cassaforte v1 deve potersi aprire anche su un telefono. Il limite si può
/// alzare in una versione futura, mai abbassare: renderebbe illeggibili cassaforti esistenti.
pub(crate) const MAX_M_COST_KIB: u32 = 262_144;
pub(crate) const MIN_T_COST: u32 = if cfg!(test) { 1 } else { 2 };
pub(crate) const MAX_T_COST: u32 = 10;
pub(crate) const MIN_P_COST: u32 = 1;
pub(crate) const MAX_P_COST: u32 = 4;

impl KdfParams {
    /// Vero se i parametri rientrano nei limiti del formato v1.
    pub(crate) fn is_within_bounds(&self) -> bool {
        (MIN_M_COST_KIB..=MAX_M_COST_KIB).contains(&self.m_cost_kib)
            && (MIN_T_COST..=MAX_T_COST).contains(&self.t_cost)
            && (MIN_P_COST..=MAX_P_COST).contains(&self.p_cost)
            // Argon2 richiede almeno 8 KiB per ogni corsia.
            && self.m_cost_kib >= self.p_cost.saturating_mul(8)
    }
}

/// Ricava la KEK di 32 byte.
///
/// La password normalizzata e la KEK stanno in buffer azzerati al drop. La memoria di lavoro
/// di Argon2 la allochiamo noi, in un `Zeroizing<Vec<Block>>`: la crate la libererebbe senza
/// azzerarla, e dall'ultimo blocco si ricava la KEK.
pub(crate) fn derive_kek(
    password: &Password,
    salt: &[u8; 16],
    params: KdfParams,
) -> Result<SecretKey, VaultError> {
    if !params.is_within_bounds() {
        return Err(VaultError::WeakParams);
    }
    let argon_params = Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(KEY_LEN),
    )
    .map_err(|_| VaultError::WeakParams)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    // Allocazione che può fallire senza interrompere il programma: su un dispositivo con
    // poca memoria si restituisce `OutOfMemory`, non `WeakParams`.
    let blocks = argon.params().block_count();
    let mut memory: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    faults::fault(Fault::ArgonMemory).map_err(|_| VaultError::OutOfMemory)?;
    memory
        .try_reserve_exact(blocks)
        .map_err(|_| VaultError::OutOfMemory)?;
    memory.resize(blocks, Block::new());

    let normalized = password.normalized();
    let mut kek = crypto::zeroed_key();
    argon
        .hash_password_into_with_memory(normalized.as_bytes(), salt, &mut kek[..], &mut memory[..])
        // Con la memoria già allocata, argon2 0.6.0 può restituire solo errori sugli
        // ingressi (parametri, salt, lunghezza della chiave): mai `OutOfMemory`.
        .map_err(|_| VaultError::WeakParams)?;
    Ok(kek)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST: KdfParams = KdfParams {
        m_cost_kib: 8,
        t_cost: 1,
        p_cost: 1,
    };

    #[test]
    fn stessa_password_e_salt_danno_la_stessa_kek() {
        let salt = [7u8; 16];
        let a = derive_kek(&Password::new("una password".into()), &salt, TEST).unwrap();
        let b = derive_kek(&Password::new("una password".into()), &salt, TEST).unwrap();
        assert_eq!(**a, **b);
    }

    #[test]
    fn salt_o_password_diversi_danno_kek_diverse() {
        let p = Password::new("una password".into());
        let a = derive_kek(&p, &[1u8; 16], TEST).unwrap();
        let b = derive_kek(&p, &[2u8; 16], TEST).unwrap();
        let c = derive_kek(&Password::new("un'altra".into()), &[1u8; 16], TEST).unwrap();
        assert_ne!(**a, **b);
        assert_ne!(**a, **c);
    }

    #[test]
    fn parametri_fuori_limiti_rifiutati() {
        let p = Password::new("x".into());
        let fuori = [
            KdfParams {
                m_cost_kib: MAX_M_COST_KIB + 1,
                ..TEST
            },
            KdfParams {
                m_cost_kib: MIN_M_COST_KIB - 1,
                ..TEST
            },
            KdfParams { t_cost: 0, ..TEST },
            KdfParams {
                t_cost: MAX_T_COST + 1,
                ..TEST
            },
            KdfParams { p_cost: 0, ..TEST },
            KdfParams {
                p_cost: MAX_P_COST + 1,
                ..TEST
            },
            KdfParams {
                m_cost_kib: 8,
                t_cost: 1,
                p_cost: 2,
            },
        ];
        for params in fuori {
            assert!(!params.is_within_bounds(), "{params:?}");
            assert_eq!(
                derive_kek(&p, &[0; 16], params),
                Err(VaultError::WeakParams)
            );
        }
    }

    #[test]
    fn massimo_256_mib() {
        assert_eq!(MAX_M_COST_KIB, 256 * 1024);
        let ok = KdfParams {
            m_cost_kib: MAX_M_COST_KIB,
            ..TEST
        };
        assert!(ok.is_within_bounds());
    }

    #[test]
    fn memoria_insufficiente_non_e_weak_params() {
        crate::faults::inject_faults(&[Fault::ArgonMemory]);
        assert_eq!(
            derive_kek(&Password::new("x".into()), &[0; 16], TEST),
            Err(VaultError::OutOfMemory)
        );
    }

    #[test]
    fn i_parametri_predefiniti_sono_nei_limiti_di_produzione() {
        let d = KdfParams::default();
        assert!(d.m_cost_kib >= 19_456 && d.m_cost_kib <= MAX_M_COST_KIB);
        assert!(d.t_cost >= 2 && d.t_cost <= MAX_T_COST);
        assert!(d.p_cost >= MIN_P_COST && d.p_cost <= MAX_P_COST);
    }
}
