//! Collegamento con XChaCha20-Poly1305 e con il generatore casuale del sistema.
//! Nessuna primitiva implementata qui: solo chiamate alle crate approvate.

use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{KeyInit, Tag, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::error::VaultError;

pub(crate) const KEY_LEN: usize = 32;
pub(crate) const NONCE_LEN: usize = 24;
pub(crate) const TAG_LEN: usize = 16;

/// Chiave di 32 byte (KEK, DEK, chiavi degli allegati) in un box azzerato al drop.
///
/// Il `Box` è essenziale: spostare la chiave (dentro un `Vec` che si rialloca, in un `Option`,
/// in una struttura restituita) copia solo il puntatore, mai i 32 byte. Si crea sempre con
/// [`zeroed_key`] e si riempie sul posto, così la chiave non passa mai dallo stack.
pub(crate) type SecretKey = Box<Zeroizing<[u8; KEY_LEN]>>;

/// Chiave a zero, già nel suo box: va riempita sul posto.
pub(crate) fn zeroed_key() -> SecretKey {
    Box::new(Zeroizing::new([0u8; KEY_LEN]))
}

/// Errore di autenticazione: il chiamante decide che cosa significa.
#[derive(Debug)]
pub(crate) struct AuthFailed;

/// Byte casuali dal sistema operativo.
pub(crate) fn random_array<const N: usize>() -> Result<[u8; N], VaultError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| VaultError::Rng)?;
    Ok(out)
}

/// Nuova chiave casuale, generata direttamente nel buffer azzerabile.
pub(crate) fn random_key() -> Result<SecretKey, VaultError> {
    let mut key = zeroed_key();
    getrandom::fill(&mut key[..]).map_err(|_| VaultError::Rng)?;
    Ok(key)
}

fn cipher(key: &[u8; KEY_LEN]) -> XChaCha20Poly1305 {
    // Conversione per riferimento: nessuna copia della chiave sul nostro lato.
    // Il cifrario azzera il proprio stato al drop (feature `zeroize`).
    XChaCha20Poly1305::new(key.into())
}

/// Cifra `buffer` sul posto e restituisce il tag.
pub(crate) fn seal_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; TAG_LEN], VaultError> {
    let nonce: &XNonce = nonce.into();
    let tag = cipher(key)
        .encrypt_inout_detached(nonce, aad, buffer.into())
        .map_err(|_| VaultError::TooLarge)?;
    Ok(tag.into())
}

/// Verifica il tag e decifra `buffer` sul posto. In caso di errore il contenuto
/// di `buffer` non va usato.
pub(crate) fn open_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), AuthFailed> {
    let nonce: &XNonce = nonce.into();
    let tag: &Tag = tag.into();
    cipher(key)
        .decrypt_inout_detached(nonce, aad, buffer.into(), tag)
        .map_err(|_| AuthFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn andata_e_ritorno() {
        let key = random_key().unwrap();
        let nonce = random_array::<NONCE_LEN>().unwrap();
        let mut buf = b"polizza casa".to_vec();
        let tag = seal_in_place(&key, &nonce, b"aad", &mut buf).unwrap();
        assert_ne!(buf, b"polizza casa");
        open_in_place(&key, &nonce, b"aad", &mut buf, &tag).unwrap();
        assert_eq!(buf, b"polizza casa");
    }

    #[test]
    fn qualsiasi_modifica_e_rilevata() {
        let key = random_key().unwrap();
        let nonce = random_array::<NONCE_LEN>().unwrap();
        let mut ct = b"polizza casa".to_vec();
        let tag = seal_in_place(&key, &nonce, b"aad", &mut ct).unwrap();

        let mut b = ct.clone();
        b[0] ^= 1;
        assert!(open_in_place(&key, &nonce, b"aad", &mut b, &tag).is_err());

        let mut b = ct.clone();
        assert!(open_in_place(&key, &nonce, b"aaD", &mut b, &tag).is_err());

        let mut t = tag;
        t[15] ^= 0x80;
        let mut b = ct.clone();
        assert!(open_in_place(&key, &nonce, b"aad", &mut b, &t).is_err());

        let mut n = nonce;
        n[23] ^= 1;
        let mut b = ct.clone();
        assert!(open_in_place(&key, &n, b"aad", &mut b, &tag).is_err());

        let altra = random_key().unwrap();
        let mut b = ct.clone();
        assert!(open_in_place(&altra, &nonce, b"aad", &mut b, &tag).is_err());

        let mut b = ct[..ct.len() - 1].to_vec();
        assert!(open_in_place(&key, &nonce, b"aad", &mut b, &tag).is_err());
    }

    #[test]
    fn i_valori_casuali_non_si_ripetono() {
        let a = random_array::<NONCE_LEN>().unwrap();
        let b = random_array::<NONCE_LEN>().unwrap();
        assert_ne!(a, b);
        assert_ne!(*random_key().unwrap(), *random_key().unwrap());
    }
}
