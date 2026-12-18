//! Errori dei comandi verso l'interfaccia (design fase 1, §2.7).
//!
//! All'interfaccia arriva solo un codice, più chiave e problema dei campi non accettati: mai
//! valori, password, percorsi o dettagli del sistema. I messaggi in italiano stanno
//! nell'interfaccia, in una tabella per codice.

use bp_core::{EntryError, FieldProblem, PasswordRuleError, VaultError};
use serde::Serialize;

/// Un campo non accettato, o da verificare: chiave e problema, mai il valore.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FieldIssue {
    /// Codice della chiave del campo (`FieldKey::code`).
    pub key: u16,
    /// Codice del problema, per esempio `InvalidIban`.
    pub problem: &'static str,
}

/// Errore di un comando.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandError {
    /// Codice dell'errore, per esempio `WrongPasswordOrTampered` o `Locked`.
    pub code: &'static str,
    /// Per `Invalid`: i campi non accettati, in ordine di chiave.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<FieldIssue>,
    /// La modifica è nella cassaforte aperta ma non è stata salvata su disco: il guscio
    /// riprova al prossimo salvataggio e al blocco (design §3.3).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub unsaved: bool,
}

impl CommandError {
    /// Un errore con solo il codice.
    pub const fn code(code: &'static str) -> Self {
        Self {
            code,
            fields: Vec::new(),
            unsaved: false,
        }
    }

    /// Nessuna cassaforte aperta: l'interfaccia torna alla schermata di sblocco.
    pub const fn locked() -> Self {
        Self::code("Locked")
    }

    /// Errore interno del guscio, senza dettagli.
    pub const fn internal() -> Self {
        Self::code("Internal")
    }

    /// Lo stesso errore, con la modifica rimasta da salvare.
    pub fn with_unsaved(mut self) -> Self {
        self.unsaved = true;
        self
    }
}

/// Codice di un errore di bp-core.
pub const fn vault_error_code(err: VaultError) -> &'static str {
    match err {
        VaultError::Io(_) => "Io",
        VaultError::AlreadyExists => "AlreadyExists",
        VaultError::NotAVault => "NotAVault",
        VaultError::UnsupportedVersion(_) => "UnsupportedVersion",
        VaultError::InvalidHeader => "InvalidHeader",
        VaultError::WrongPasswordOrTampered => "WrongPasswordOrTampered",
        VaultError::Corrupted => "Corrupted",
        VaultError::ModifiedOnDisk => "ModifiedOnDisk",
        VaultError::AlreadyOpen => "AlreadyOpen",
        VaultError::WeakParams => "WeakParams",
        VaultError::OutOfMemory => "OutOfMemory",
        VaultError::UnsupportedSlot => "UnsupportedSlot",
        VaultError::AttachmentNotFound => "AttachmentNotFound",
        VaultError::AttachmentMissing => "AttachmentMissing",
        VaultError::AttachmentCorrupted => "AttachmentCorrupted",
        VaultError::ReopenRequired => "ReopenRequired",
        VaultError::TooLarge => "TooLarge",
        VaultError::Rng => "Rng",
        VaultError::UnsavedChanges => "UnsavedChanges",
        VaultError::CopyInsideVault => "CopyInsideVault",
        _ => "Unknown",
    }
}

/// Codice di un problema di un campo.
pub const fn problem_code(problem: FieldProblem) -> &'static str {
    match problem {
        FieldProblem::NotAllowed => "NotAllowed",
        FieldProblem::Repeated => "Repeated",
        FieldProblem::Required => "Required",
        FieldProblem::TooLong => "TooLong",
        FieldProblem::InvalidCharacter => "InvalidCharacter",
        FieldProblem::InvalidDate => "InvalidDate",
        FieldProblem::InvalidIban => "InvalidIban",
        FieldProblem::InvalidBic => "InvalidBic",
        FieldProblem::InvalidChoice => "InvalidChoice",
        FieldProblem::NotNormalized => "NotNormalized",
        _ => "Invalid",
    }
}

impl From<VaultError> for CommandError {
    fn from(err: VaultError) -> Self {
        Self::code(vault_error_code(err))
    }
}

impl From<EntryError> for CommandError {
    fn from(err: EntryError) -> Self {
        match err {
            EntryError::Invalid(problems) => Self {
                code: "Invalid",
                fields: problems
                    .into_iter()
                    .map(|(key, problem)| FieldIssue {
                        key: key.code(),
                        problem: problem_code(problem),
                    })
                    .collect(),
                unsaved: false,
            },
            EntryError::NotFound => Self::code("NotFound"),
            EntryError::TooManyEntries => Self::code("TooManyEntries"),
            EntryError::Rng => Self::code("Rng"),
            _ => Self::code("Unknown"),
        }
    }
}

impl From<PasswordRuleError> for CommandError {
    fn from(err: PasswordRuleError) -> Self {
        match err {
            PasswordRuleError::TooShort => Self::code("PasswordTooShort"),
            PasswordRuleError::TooLong => Self::code("PasswordTooLong"),
            PasswordRuleError::Common => Self::code("PasswordCommon"),
            _ => Self::code("PasswordRejected"),
        }
    }
}

#[cfg(test)]
mod tests {
    use bp_core::FieldKey;

    use super::*;

    #[test]
    fn gli_errori_si_serializzano_solo_con_codici() {
        let err = CommandError::from(VaultError::Io(std::io::ErrorKind::PermissionDenied));
        assert_eq!(
            serde_json::to_string(&err).ok().as_deref(),
            Some(r#"{"code":"Io"}"#)
        );
        let err = CommandError::from(EntryError::Invalid(vec![
            (FieldKey::Title, FieldProblem::Required),
            (FieldKey::Iban, FieldProblem::InvalidIban),
        ]));
        assert_eq!(
            serde_json::to_string(&err).ok().as_deref(),
            Some(
                r#"{"code":"Invalid","fields":[{"key":1,"problem":"Required"},{"key":42,"problem":"InvalidIban"}]}"#
            )
        );
        let err = CommandError::from(VaultError::ModifiedOnDisk).with_unsaved();
        assert_eq!(
            serde_json::to_string(&err).ok().as_deref(),
            Some(r#"{"code":"ModifiedOnDisk","unsaved":true}"#)
        );
    }

    #[test]
    fn errori_della_password_principale() {
        assert_eq!(
            CommandError::from(PasswordRuleError::TooShort).code,
            "PasswordTooShort"
        );
        assert_eq!(
            CommandError::from(PasswordRuleError::TooLong).code,
            "PasswordTooLong"
        );
        assert_eq!(
            CommandError::from(PasswordRuleError::Common).code,
            "PasswordCommon"
        );
    }

    #[test]
    fn codici_distinti_per_gli_errori_che_l_interfaccia_tratta_a_parte() {
        assert_eq!(
            vault_error_code(VaultError::WrongPasswordOrTampered),
            "WrongPasswordOrTampered"
        );
        assert_eq!(
            vault_error_code(VaultError::ReopenRequired),
            "ReopenRequired"
        );
        assert_eq!(
            vault_error_code(VaultError::ModifiedOnDisk),
            "ModifiedOnDisk"
        );
        assert_eq!(vault_error_code(VaultError::AlreadyOpen), "AlreadyOpen");
        assert_eq!(
            vault_error_code(VaultError::UnsupportedVersion(9)),
            "UnsupportedVersion"
        );
    }
}
