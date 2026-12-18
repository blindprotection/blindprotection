//! Che cosa attraversa il confine tra il guscio e l'interfaccia (design fase 1, §2.5).
//!
//! In ingresso, i valori scritti dall'utente passano subito in buffer azzerati al drop. In
//! uscita, i valori stanno in buffer azzerati fino alla serializzazione: il JSON che ne esce
//! non si può azzerare, ed è un limite dichiarato (§10). Le righe dell'elenco portano solo i
//! campi di classe elenco, il dettaglio solo quelli di classe dettaglio: i segreti escono
//! uno alla volta, solo con `field_reveal`.

use bp_core::{Entry, EntryId, FieldClass, Password, SaveOutcome};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::errors::{CommandError, FieldIssue, problem_code};

/// Un valore scritto dall'utente: da qui in poi viene azzerato al drop.
pub struct SecretInput(Zeroizing<String>);

impl SecretInput {
    /// Il valore, che resta in un buffer azzerato al drop.
    pub fn into_inner(self) -> Zeroizing<String> {
        self.0
    }

    /// Il valore come password principale, senza copie.
    pub fn into_password(mut self) -> Password {
        Password::new(std::mem::take(&mut *self.0))
    }

    #[cfg(test)]
    pub fn new(value: &str) -> Self {
        Self(Zeroizing::new(value.to_owned()))
    }
}

impl<'de> Deserialize<'de> for SecretInput {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|s| Self(Zeroizing::new(s)))
    }
}

/// Un valore che esce verso l'interfaccia: azzerato al drop, dopo la serializzazione.
pub struct Text(Zeroizing<String>);

impl Text {
    /// Copia il valore in un buffer azzerato al drop, di capacità esatta.
    pub fn new(value: &str) -> Self {
        let mut s = Zeroizing::new(String::with_capacity(value.len()));
        s.push_str(value);
        Self(s)
    }

    #[cfg(test)]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for Text {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

/// Un campo di una voce in ingresso: chiave e valore.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldInput {
    /// Codice della chiave (`FieldKey::code`).
    pub key: u16,
    /// Il valore; vuoto vale "campo non compilato".
    pub value: SecretInput,
}

/// Stato dell'app all'avvio.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppStatus {
    /// `none` (nessuna cassaforte nota), `locked` o `unlocked`.
    pub state: &'static str,
    /// Il nome della cassaforte nota, mai il percorso.
    pub vault_name: Option<String>,
}

/// Esito di un salvataggio.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveReport {
    /// Salvato e confermato su disco. Se falso, l'interfaccia mostra l'avviso finché un
    /// salvataggio successivo non viene confermato.
    pub confirmed: bool,
    /// Anche la configurazione dell'app è stata scritta (§3.4).
    pub config_saved: bool,
}

impl SaveReport {
    pub fn new(outcome: SaveOutcome, config_saved: bool) -> Self {
        Self {
            confirmed: outcome == SaveOutcome::Saved,
            config_saved,
        }
    }
}

/// Avvisi all'apertura della cassaforte.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Warning {
    /// La cassaforte è più vecchia dell'ultima versione aperta su questo dispositivo (§3.5).
    #[serde(rename_all = "camelCase")]
    OlderVersion {
        file_generation: u64,
        remembered_generation: u64,
    },
    /// Voci con valori che questa versione non accetta più così come sono (§1.6).
    EntriesToReview { count: usize },
    /// Riferimenti ad allegati che non esistono più, tolti all'apertura (§1.4).
    MissingAttachments { count: usize },
    /// Il salvataggio fatto all'apertura non è confermato su disco.
    SaveNotConfirmed,
    /// Il salvataggio fatto all'apertura non è riuscito: la modifica resta da salvare.
    SaveFailed { code: &'static str },
    /// La configurazione dell'app non è stata scritta (§3.4).
    ConfigNotSaved,
    /// Il disco non ha applicato i permessi privati alla cassaforte appena creata, per esempio
    /// una chiavetta exFAT o FAT32 (design della beta, §4.9).
    PermissionsNotApplied,
}

/// Esito di `vault_unlock`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlockResult {
    pub vault_name: String,
    pub entries: Vec<EntryRow>,
    pub warnings: Vec<Warning>,
}

/// Esito di `vault_create`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateResult {
    pub vault_name: String,
    pub save: SaveReport,
    /// Solo `PermissionsNotApplied`, se il disco non ha applicato i permessi privati.
    pub warnings: Vec<Warning>,
}

/// Esito di `vault_save_copy` (design della beta, §4.4). Il nome, mai il percorso.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CopyResult {
    /// Il nome della copia, senza `.bpvault`.
    pub copy_name: String,
    /// La cartella che contiene la copia ha confermato la scrittura.
    pub confirmed: bool,
    /// Il disco ha applicato i permessi privati: falso per esempio su exFAT e FAT32 (§4.9).
    pub permissions_applied: bool,
    /// Il salvataggio delle modifiche in sospeso fatto prima della copia, se c'erano.
    pub save: Option<SaveReport>,
}

/// Esito di `vault_choose_location` e `vault_open_other`.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChosenVault {
    pub vault_name: String,
    pub config_saved: bool,
}

/// Esito di `entry_add` e `entry_update`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryResult {
    pub entry: EntryRow,
    pub save: SaveReport,
}

/// Una riga dell'elenco: solo campi di classe elenco (§1.3).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryRow {
    /// L'id in esadecimale.
    pub id: String,
    /// Codice del tipo (`EntryKind::code`).
    pub kind: u8,
    /// Il titolo; manca solo in una voce da verificare.
    pub title: Option<Text>,
    /// Il campo di classe elenco del tipo.
    pub subtitle: Option<Text>,
    /// Data di modifica, in secondi Unix.
    pub modified: u64,
    /// La voce ha valori da verificare (§1.6).
    pub needs_review: bool,
}

impl EntryRow {
    pub fn new(entry: &Entry) -> Self {
        let kind = entry.kind();
        Self {
            id: id_to_hex(entry.id()),
            kind: kind.code(),
            title: entry.field(bp_core::FieldKey::Title).map(Text::new),
            subtitle: entry.field(kind.subtitle()).map(Text::new),
            modified: entry.modified(),
            needs_review: entry.needs_review(),
        }
    }
}

/// Un campo nel dettaglio di una voce.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DetailField {
    pub key: u16,
    /// `list`, `detail` o `secret`.
    pub class: &'static str,
    pub filled: bool,
    /// Il valore, solo per le classi elenco e dettaglio. Per i segreti mai.
    pub value: Option<Text>,
}

/// Il dettaglio di una voce (`entry_get`).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryDetail {
    pub id: String,
    pub kind: u8,
    pub created: u64,
    pub modified: u64,
    /// Tutti i campi del tipo, nell'ordine del design.
    pub fields: Vec<DetailField>,
    /// I campi da verificare: chiave e problema, mai il valore, anche per i segreti.
    pub problems: Vec<FieldIssue>,
    /// Quanti allegati cita la voce.
    pub attachments: usize,
}

impl EntryDetail {
    pub fn new(entry: &Entry) -> Self {
        let kind = entry.kind();
        let fields = kind
            .fields()
            .iter()
            .map(|&key| {
                let value = entry.field(key);
                let class = key.class();
                DetailField {
                    key: key.code(),
                    class: class_name(class),
                    filled: value.is_some(),
                    value: match class {
                        FieldClass::Secret => None,
                        FieldClass::List | FieldClass::Detail => value.map(Text::new),
                    },
                }
            })
            .collect();
        Self {
            id: id_to_hex(entry.id()),
            kind: kind.code(),
            created: entry.created(),
            modified: entry.modified(),
            fields,
            problems: entry
                .problems()
                .into_iter()
                .map(|(key, problem)| FieldIssue {
                    key: key.code(),
                    problem: problem_code(problem),
                })
                .collect(),
            attachments: entry.attachments().len(),
        }
    }
}

const fn class_name(class: FieldClass) -> &'static str {
    match class {
        FieldClass::List => "list",
        FieldClass::Detail => "detail",
        FieldClass::Secret => "secret",
    }
}

/// Payload dell'evento `vault-locked` (§2.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultLocked {
    pub reason: crate::autolock::LockReason,
    /// Esito del salvataggio tentato prima del blocco (§3.3).
    pub save: LockSave,
}

/// Esito del salvataggio fatto al blocco.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "result", rename_all = "camelCase")]
pub enum LockSave {
    /// Non c'era nulla da salvare.
    Clean,
    /// Salvato; `confirmed` falso se il sistema non l'ha confermato su disco.
    Saved { confirmed: bool },
    /// Il salvataggio non è riuscito: le modifiche non salvate sono perse.
    Failed { code: &'static str },
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// L'id di una voce in esadecimale minuscolo (32 caratteri).
pub fn id_to_hex(id: EntryId) -> String {
    bytes_to_hex(&id.to_bytes())
}

/// 16 byte in esadecimale minuscolo.
pub fn bytes_to_hex(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// L'id di una voce da 32 cifre esadecimali.
pub fn id_from_hex(hex: &str) -> Result<EntryId, CommandError> {
    let invalid = || CommandError::code("InvalidId");
    let digits = hex.as_bytes();
    if digits.len() != 32 {
        return Err(invalid());
    }
    let value = |c: u8| char::from(c).to_digit(16).ok_or_else(invalid);
    let mut out = [0u8; 16];
    for (byte, [hi, lo]) in out.iter_mut().zip(digits.as_chunks::<2>().0) {
        *byte = u8::try_from(value(*hi)? * 16 + value(*lo)?).map_err(|_| invalid())?;
    }
    Ok(EntryId::from_bytes(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_in_esadecimale_andata_e_ritorno() {
        let id = EntryId::from_bytes([
            0x00, 0x01, 0x7f, 0x80, 0xff, 0x10, 0xab, 0xcd, 0xef, 0x12, 0x34, 0x56, 0x78, 0x9a,
            0xbc, 0xde,
        ]);
        let hex = id_to_hex(id);
        assert_eq!(hex, "00017f80ff10abcdef123456789abcde");
        assert_eq!(id_from_hex(&hex), Ok(id));
        assert_eq!(id_from_hex(&hex.to_uppercase()), Ok(id));
    }

    #[test]
    fn id_non_validi() {
        for bad in [
            "",
            "00",
            "00017f80ff10abcdef123456789abcd",
            "00017f80ff10abcdef123456789abcdef0",
            "00017f80ff10abcdef123456789abcdg",
            "+0017f80ff10abcdef123456789abcde",
            "00017f80ff10abcdef123456789abcdè",
        ] {
            assert_eq!(
                id_from_hex(bad).map_err(|e| e.code),
                Err("InvalidId"),
                "{bad}"
            );
        }
    }

    #[test]
    fn i_valori_in_uscita_si_serializzano_come_testo() {
        let row = serde_json::to_string(&Text::new("caffè \"forte\"")).ok();
        assert_eq!(row.as_deref(), Some(r#""caffè \"forte\"""#));
    }

    #[test]
    fn gli_avvisi_hanno_il_tipo_e_i_campi_in_camel_case() {
        let w = Warning::OlderVersion {
            file_generation: 3,
            remembered_generation: 7,
        };
        assert_eq!(
            serde_json::to_string(&w).ok().as_deref(),
            Some(r#"{"kind":"olderVersion","fileGeneration":3,"rememberedGeneration":7}"#)
        );
        assert_eq!(
            serde_json::to_string(&Warning::EntriesToReview { count: 2 })
                .ok()
                .as_deref(),
            Some(r#"{"kind":"entriesToReview","count":2}"#)
        );
    }

    #[test]
    fn i_campi_in_ingresso_rifiutano_chiavi_sconosciute() {
        let ok: Result<FieldInput, _> = serde_json::from_str(r#"{"key":1,"value":"Banca"}"#);
        assert!(ok.is_ok_and(|f| f.key == 1 && f.value.into_inner().as_str() == "Banca"));
        let extra: Result<FieldInput, _> =
            serde_json::from_str(r#"{"key":1,"value":"x","altro":true}"#);
        assert!(extra.is_err());
    }
}
