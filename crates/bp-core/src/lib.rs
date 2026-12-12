//! Nucleo di Blind Protection: la cassaforte cifrata `.bpvault` v1.
//!
//! Specifica: `docs/design-bpvault-v1.md`. Regole (CLAUDE.md):
//! - nessuna primitiva crittografica fatta in casa: XChaCha20-Poly1305 e Argon2id
//!   delle crate RustCrypto, numeri casuali dal sistema operativo;
//! - nessun accesso alla rete;
//! - nessun segreto in log, errori o panic;
//! - niente `unwrap()` / `expect()` nel codice di produzione.

// Nessun `unsafe` nella libreria. Solo la build dei test lo consente, e solo in tre punti
// marcati `allow(unsafe_code)`: l'allocatore spia (memory_tests.rs), che verifica
// l'azzeramento della memoria, `libc::mkfifo` (tests.rs) e `libc::fcntl` (test di storage.rs).
#![cfg_attr(not(test), forbid(unsafe_code))]
#![cfg_attr(test, deny(unsafe_code))]

mod attachments;
mod crypto;
mod error;
mod faults;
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
mod memory_tests;
#[cfg(test)]
mod tests;

pub use error::VaultError;
pub use kdf::KdfParams;
pub use secret::{Password, SecretBytes};
pub use vault::{AttachmentId, AttachmentInfo, SaveOutcome, UnlockedVault, create, unlock};

/// Versione del formato `.bpvault` scritta da questa build.
pub const VAULT_FORMAT_VERSION: u16 = format::FORMAT_VERSION;
