//! Tipi per dati sensibili: azzerati al drop, mai stampati.

use std::fmt;

use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// Password principale. Azzerata al drop; `Debug` non la mostra e non esiste `Display`.
pub struct Password(Zeroizing<String>);

impl Password {
    /// Prende possesso della stringa: da qui in poi viene azzerata al drop.
    #[must_use]
    pub fn new(password: String) -> Self {
        Self(Zeroizing::new(password))
    }

    /// Restituisce la password normalizzata in NFC (design §9.1).
    ///
    /// La capacità è riservata in anticipo (la NFC espande al massimo di 3 volte in UTF-8),
    /// così la stringa non viene mai riallocata e non lascia copie nella memoria liberata.
    pub(crate) fn normalized(&self) -> Zeroizing<String> {
        let source: &str = &self.0;
        let capacity = source.len().saturating_mul(3).saturating_add(16);
        let mut out = Zeroizing::new(String::with_capacity(capacity));
        for c in source.nfc() {
            out.push(c);
        }
        out
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password(***)")
    }
}

/// Byte sensibili (record della cassaforte, allegati). Azzerati al drop; `Debug` non li mostra.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Prende possesso del vettore: da qui in poi viene azzerato al drop.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Accesso in sola lettura ai byte.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn from_zeroizing(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(***)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_non_mostra_i_segreti() {
        let p = Password::new("segretissima".to_owned());
        let s = SecretBytes::new(b"IBAN IT00".to_vec());
        assert_eq!(format!("{p:?}"), "Password(***)");
        assert_eq!(format!("{s:?}"), "SecretBytes(***)");
    }

    #[test]
    fn nfc_rende_uguali_le_forme_composta_e_scomposta() {
        let composta = Password::new("caff\u{e8}".to_owned());
        let scomposta = Password::new("caffe\u{300}".to_owned());
        assert_eq!(*composta.normalized(), *scomposta.normalized());
        assert_eq!(composta.normalized().as_str(), "caff\u{e8}");
    }

    #[test]
    fn nfc_non_rialloca() {
        // Caratteri che in NFC si espandono (U+0958 → U+0915 U+093C, 3 → 6 byte).
        let p = Password::new("\u{958}".repeat(50));
        let n = p.normalized();
        assert!(n.len() <= n.capacity());
        assert_eq!(n.capacity(), "\u{958}".repeat(50).len() * 3 + 16);
    }
}
