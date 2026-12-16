//! Regole sulla password principale (`docs/design-fase-1.md`, §5.2).
//!
//! Conta la lunghezza, non la composizione (NIST SP 800-63B): da 12 a 1 000 caratteri dopo
//! la normalizzazione NFC, e non tra le password più comuni. L'elenco sta in
//! `data/password-comuni.txt`: 1 000 password di almeno 12 caratteri, in minuscolo e in
//! ordine, estratte da SecLists (licenza MIT); fonte, licenze ed estrazione sono in
//! `data/README.md`.

use std::fmt;
use std::sync::OnceLock;

use zeroize::Zeroizing;

use crate::secret::Password;

/// Lunghezza minima della password principale, in caratteri dopo la normalizzazione NFC.
pub const MIN_PASSWORD_CHARS: usize = 12;
/// Lunghezza massima della password principale, in caratteri dopo la normalizzazione NFC.
pub const MAX_PASSWORD_CHARS: usize = 1_000;

/// Una password per riga, in minuscolo, in ordine di byte, senza ripetizioni.
const COMMON_PASSWORDS: &str = include_str!("../data/password-comuni.txt");

/// Perché una password principale non è accettata. Non contiene mai la password.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordRuleError {
    /// Meno di 12 caratteri.
    TooShort,
    /// Più di 1 000 caratteri.
    TooLong,
    /// È tra le password più comuni.
    Common,
}

impl fmt::Display for PasswordRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(
                f,
                "la password deve avere almeno {MIN_PASSWORD_CHARS} caratteri"
            ),
            Self::TooLong => write!(
                f,
                "la password può avere al massimo {MAX_PASSWORD_CHARS} caratteri"
            ),
            Self::Common => f.write_str(
                "questa password è tra le più usate: scegline un'altra, per esempio una frase \
                 di quattro o cinque parole",
            ),
        }
    }
}

impl std::error::Error for PasswordRuleError {}

/// Controlla una nuova password principale, prima di creare la cassaforte o di cambiarla.
///
/// # Errors
/// `TooShort`, `TooLong` o `Common`, in quest'ordine.
pub fn check_password_rules(password: &Password) -> Result<(), PasswordRuleError> {
    let normalized = password.normalized();
    let chars = normalized.chars().count();
    if chars < MIN_PASSWORD_CHARS {
        return Err(PasswordRuleError::TooShort);
    }
    if chars > MAX_PASSWORD_CHARS {
        return Err(PasswordRuleError::TooLong);
    }
    if is_common(&normalized) {
        return Err(PasswordRuleError::Common);
    }
    Ok(())
}

/// Se la password, già normalizzata in NFC, portata in minuscolo è nell'elenco.
fn is_common(normalized: &str) -> bool {
    // Una lettera minuscola occupa al massimo una volta e mezza i byte della maiuscola
    // (U+0130 → "i\u{307}": da 2 a 3 byte): con il triplo la stringa non si rialloca mai e
    // non lascia copie della password nella memoria liberata.
    let capacity = normalized.len().saturating_mul(3).saturating_add(16);
    let mut lower = Zeroizing::new(String::with_capacity(capacity));
    for c in normalized.chars().flat_map(char::to_lowercase) {
        lower.push(c);
    }
    common_passwords().binary_search(&lower.as_str()).is_ok()
}

/// L'elenco come vettore ordinato, costruito una volta sola: la ricerca è binaria.
fn common_passwords() -> &'static [&'static str] {
    static LIST: OnceLock<Vec<&'static str>> = OnceLock::new();
    LIST.get_or_init(|| COMMON_PASSWORDS.lines().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(s: &str) -> Result<(), PasswordRuleError> {
        check_password_rules(&Password::new(s.to_owned()))
    }

    #[test]
    fn elenco_ben_formato() {
        let list = common_passwords();
        assert_eq!(list.len(), 1_000);
        assert!(COMMON_PASSWORDS.ends_with('\n'));
        assert!(!COMMON_PASSWORDS.contains('\r'));
        // In ordine stretto: ordinato e senza ripetizioni, quindi la ricerca binaria funziona.
        assert!(list.windows(2).all(|w| w[0] < w[1]));
        for p in list {
            assert!(p.len() >= MIN_PASSWORD_CHARS, "riga troppo corta");
            assert!(
                p.bytes().all(|b| (0x20..=0x7e).contains(&b)),
                "riga non ASCII"
            );
            assert_eq!(*p, p.to_lowercase(), "riga non in minuscolo");
        }
    }

    #[test]
    fn ogni_password_dell_elenco_e_rifiutata() {
        for p in common_passwords() {
            assert_eq!(check(p), Err(PasswordRuleError::Common));
            assert_eq!(check(&p.to_uppercase()), Err(PasswordRuleError::Common));
        }
    }

    #[test]
    fn maiuscole_e_forme_unicode_non_aggirano_l_elenco() {
        assert!(common_passwords().contains(&"qwerty123456"));
        assert_eq!(check("QWERTY123456"), Err(PasswordRuleError::Common));
        assert_eq!(check("QwErTy123456"), Err(PasswordRuleError::Common));
        // Il segno di grado Kelvin (U+212A) diventa "K" con la NFC, poi "k".
        assert!(common_passwords().contains(&"skateboarding"));
        assert_eq!(
            check("s\u{212a}ateboarding"),
            Err(PasswordRuleError::Common)
        );
        // Una variante non presente passa.
        assert_eq!(check("qwerty1234567x"), Ok(()));
    }

    #[test]
    fn lunghezza_contata_in_caratteri_dopo_la_nfc() {
        assert_eq!(check(""), Err(PasswordRuleError::TooShort));
        assert_eq!(check("undici-cara"), Err(PasswordRuleError::TooShort));
        assert_eq!(check("dodici-carat"), Ok(()));
        // 12 caratteri, 24 byte: conta i caratteri.
        assert_eq!(check(&"è".repeat(12)), Ok(()));
        assert_eq!(check(&"è".repeat(11)), Err(PasswordRuleError::TooShort));
        // "e" + accento combinante: 2 caratteri prima della NFC, 1 dopo.
        assert_eq!(
            check(&"e\u{300}".repeat(11)),
            Err(PasswordRuleError::TooShort)
        );
        assert_eq!(check(&"a".repeat(1_000)), Ok(()));
        assert_eq!(check(&"a".repeat(1_001)), Err(PasswordRuleError::TooLong));
    }

    #[test]
    fn una_frase_lunga_e_accettata() {
        assert_eq!(check("cavallo batteria graffetta corretta"), Ok(()));
    }

    #[test]
    fn i_messaggi_non_contengono_la_password() {
        for e in [
            PasswordRuleError::TooShort,
            PasswordRuleError::TooLong,
            PasswordRuleError::Common,
        ] {
            let msg = e.to_string();
            assert!(!msg.contains("qwerty"));
            assert!(!msg.is_empty());
        }
    }
}
