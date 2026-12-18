//! Errori della cassaforte. Nessuna variante contiene percorsi, password, chiavi o contenuti.

use std::fmt;
use std::io;

/// Errore restituito dalle operazioni sulla cassaforte.
///
/// I messaggi (`Display`) sono in italiano e non contengono mai dati sensibili.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultError {
    /// Errore del file system. Si conserva solo il tipo, non il percorso.
    Io(io::ErrorKind),
    /// Esiste già una cassaforte nella posizione indicata.
    AlreadyExists,
    /// Il file non è una cassaforte di Blind Protection.
    NotAVault,
    /// Versione del formato non supportata da questa build.
    UnsupportedVersion(u16),
    /// Intestazione non valida (flag, slot, limiti, lunghezze).
    InvalidHeader,
    /// Password errata oppure slot manomesso: indistinguibili per costruzione.
    WrongPasswordOrTampered,
    /// Chiave dati corretta ma contenuto non autentico, troncato o incoerente.
    Corrupted,
    /// Il file su disco è cambiato dopo l'apertura.
    ModifiedOnDisk,
    /// La cassaforte è già aperta da un'altra istanza.
    AlreadyOpen,
    /// Parametri di Argon2id fuori dai limiti ammessi.
    WeakParams,
    /// Memoria insufficiente per Argon2id con i parametri della cassaforte.
    OutOfMemory,
    /// C'è uno slot che questa versione non sa aggiornare.
    UnsupportedSlot,
    /// Nessun allegato con questo id nell'indice.
    AttachmentNotFound,
    /// L'allegato è nell'indice ma il suo file non c'è.
    AttachmentMissing,
    /// Il file dell'allegato è danneggiato, troncato o non appartiene a questa cassaforte.
    AttachmentCorrupted,
    /// Non si sa se l'ultimo salvataggio è avvenuto: il file non si rilegge. La cassaforte
    /// non accetta altre modifiche finché non viene chiusa e riaperta.
    ReopenRequired,
    /// Dati oltre la dimensione massima consentita.
    TooLarge,
    /// Il generatore casuale del sistema operativo non ha risposto.
    Rng,
    /// Ci sono modifiche non ancora scritte: la copia deve essere la versione su disco.
    UnsavedChanges,
    /// La copia andrebbe dentro la cartella della cassaforte.
    CopyInsideVault,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(kind) => write!(f, "errore di lettura o scrittura dei file ({kind})"),
            Self::AlreadyExists => f.write_str("esiste già una cassaforte in questa posizione"),
            Self::NotAVault => f.write_str("il file non è una cassaforte di Blind Protection"),
            Self::UnsupportedVersion(v) => write!(
                f,
                "la cassaforte usa la versione {v} del formato, che questa versione dell'app non conosce"
            ),
            Self::InvalidHeader => f.write_str("l'intestazione della cassaforte non è valida"),
            Self::WrongPasswordOrTampered => {
                f.write_str("password errata, oppure la cassaforte è stata modificata")
            }
            Self::Corrupted => f.write_str("la cassaforte è danneggiata o è stata modificata"),
            Self::ModifiedOnDisk => f.write_str(
                "la cassaforte è stata modificata da un altro programma dopo l'apertura",
            ),
            Self::AlreadyOpen => f.write_str("la cassaforte è già aperta in un'altra finestra"),
            Self::WeakParams => {
                f.write_str("i parametri di protezione della password sono troppo deboli")
            }
            Self::OutOfMemory => f.write_str(
                "memoria insufficiente su questo dispositivo per verificare la password",
            ),
            Self::UnsupportedSlot => f.write_str(
                "questa versione dell'app non sa aggiornare tutti gli accessi della cassaforte",
            ),
            Self::AttachmentNotFound => f.write_str("l'allegato non esiste in questa cassaforte"),
            Self::AttachmentMissing => f.write_str("il file dell'allegato non si trova"),
            Self::AttachmentCorrupted => {
                f.write_str("il file dell'allegato è danneggiato o è stato modificato")
            }
            Self::ReopenRequired => f.write_str(
                "non è stato possibile verificare il salvataggio: chiudi e riapri la cassaforte \
                 (se stavi cambiando la password, prova sia la vecchia sia la nuova)",
            ),
            Self::TooLarge => f.write_str("i dati sono troppo grandi per la cassaforte"),
            Self::Rng => f.write_str("il generatore di numeri casuali del sistema non ha risposto"),
            Self::UnsavedChanges => {
                f.write_str("ci sono modifiche non ancora salvate: salvale prima di fare una copia")
            }
            Self::CopyInsideVault => f.write_str("la copia non può stare dentro la cassaforte"),
        }
    }
}

impl std::error::Error for VaultError {}

impl From<io::Error> for VaultError {
    fn from(err: io::Error) -> Self {
        Self::Io(err.kind())
    }
}
