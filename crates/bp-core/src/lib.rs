//! Nucleo di Blind Protection: la cassaforte cifrata `.bpvault` v1.
//!
//! Specifica: `docs/design-bpvault-v1.md`. Regole (CLAUDE.md):
//! - nessuna primitiva crittografica fatta in casa: XChaCha20-Poly1305 e Argon2id
//!   delle crate RustCrypto, numeri casuali dal sistema operativo;
//! - nessun accesso alla rete;
//! - nessun segreto in log, errori o panic;
//! - niente `unwrap()` / `expect()` nel codice di produzione.

#![forbid(unsafe_code)]

mod attachments;
mod crypto;
mod error;
mod format;
mod kdf;
mod payload;
mod secret;
mod storage;
mod vault;

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;

#[cfg(test)]
mod tests;

pub use error::VaultError;
pub use kdf::KdfParams;
pub use secret::{Password, SecretBytes};
pub use vault::{AttachmentId, AttachmentInfo, UnlockedVault, create, unlock};

/// Versione del formato `.bpvault` scritta da questa build.
pub const VAULT_FORMAT_VERSION: u16 = format::FORMAT_VERSION;
