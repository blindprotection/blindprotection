//! Voci della cassaforte e formato dei record (`docs/design-fase-1.md`, §1).
//!
//! I record sono i byte che il contenuto del file `vault` tiene per la fase 1 (design v1,
//! §6). Il loro formato è questo:
//!
//! ```text
//! 8 byte   magic "BPRECORD"
//! u16      versione = 1
//! u32      V voci (da 1 a 10 000), poi V volte:
//!   16 byte  id
//!   u8       tipo (1 Password, 2 Documento, 3 Polizza, 4 Conto bancario, 5 Contatto)
//!   u64      creata, u64 modificata (secondi Unix)
//!   u16      C campi, poi C volte: u16 chiave, u32 lunghezza, valore UTF-8
//!   u16      A allegati (al massimo 1 000), poi A volte: 16 byte id
//! ```
//!
//! La lettura è severa sulla struttura e tollerante sul contenuto (design fase 1, §1.6):
//! - **struttura**, controllata in lettura: zero voci sono zero byte; voci in ordine
//!   crescente di id, campi in ordine crescente di chiave, allegati in ordine crescente di
//!   id, senza ripetizioni; tipi conosciuti e chiavi ammesse per il tipo; lunghezze coerenti
//!   con i byte; valori non vuoti in UTF-8 valido; al massimo 10 000 voci e 1 000 allegati
//!   per voce. Tutto il resto è `Corrupted`;
//! - **contenuto**, controllato solo quando si aggiunge o si modifica una voce: campi
//!   obbligatori, lunghezze in caratteri, caratteri di controllo, date, IBAN, BIC, valori a
//!   scelta e forma normalizzata (NFC per le classi elenco e dettaglio, IBAN e BIC senza
//!   spazi e in maiuscolo; i campi segreti esattamente come scritti). Un valore salvato che
//!   non rispetta queste regole si legge così com'è, e la voce è da verificare
//!   ([`Entry::problems`]): una versione con regole o tabelle Unicode diverse non rifiuta
//!   mai una cassaforte integra.
//!
//! Rileggere e riscrivere dà sempre gli stessi byte, anche con voci da verificare. Il target
//! di fuzzing `records` lo verifica, insieme alla coerenza tra [`Entry::needs_review`] e i
//! controlli di [`Entries::add`].
//!
//! I valori stanno in `Zeroizing<String>` di capacità esatta, e la scrittura usa un buffer
//! `Zeroizing` di dimensione calcolata in anticipo (design v1, §9.1): nessuna riallocazione
//! lascia copie dei valori nella memoria liberata.

use std::collections::HashSet;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use unicode_normalization::{UnicodeNormalization, is_nfc};
use zeroize::Zeroizing;

use crate::crypto;
use crate::error::VaultError;
use crate::format::MAX_VAULT_FILE_LEN;
use crate::secret::SecretBytes;
use crate::vault::{AttachmentId, AttachmentInfo};

const MAGIC: &[u8; 8] = b"BPRECORD";
const RECORDS_VERSION: u16 = 1;
/// Magic, versione e numero di voci.
const RECORDS_HEADER_LEN: usize = 8 + 2 + 4;
/// Id, tipo, due date, numero di campi e numero di allegati.
const ENTRY_FIXED_LEN: usize = 16 + 1 + 8 + 8 + 2 + 2;
/// Numero massimo di voci in una cassaforte.
pub(crate) const MAX_ENTRIES: usize = 10_000;
/// Numero massimo di allegati citati da una voce.
pub(crate) const MAX_ATTACHMENTS_PER_ENTRY: usize = 1_000;
/// I record non superano mai il limite del file `vault` che li contiene.
const MAX_RECORDS_LEN: usize = MAX_VAULT_FILE_LEN;

/// Valori ammessi per il tipo di documento.
const DOCUMENT_TYPES: &[&str] = &[
    "carta_identita",
    "passaporto",
    "patente",
    "tessera_sanitaria",
    "codice_fiscale",
    "permesso_soggiorno",
    "altro",
];

/// Valori ammessi per il tipo di polizza.
const POLICY_TYPES: &[&str] = &["auto", "casa", "vita", "salute", "viaggio", "altro"];

/// Tipo di una voce. Non cambia dopo la creazione.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EntryKind {
    /// Accesso a un sito o a un servizio.
    Password,
    /// Documento d'identità o di famiglia.
    Document,
    /// Polizza assicurativa.
    Policy,
    /// Conto bancario.
    BankAccount,
    /// Contatto di emergenza.
    EmergencyContact,
}

impl EntryKind {
    /// I cinque tipi, nell'ordine dei loro codici.
    pub const ALL: [Self; 5] = [
        Self::Password,
        Self::Document,
        Self::Policy,
        Self::BankAccount,
        Self::EmergencyContact,
    ];

    /// Codice del tipo nel formato dei record.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Password => 1,
            Self::Document => 2,
            Self::Policy => 3,
            Self::BankAccount => 4,
            Self::EmergencyContact => 5,
        }
    }

    /// Il tipo con questo codice, se esiste.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Password),
            2 => Some(Self::Document),
            3 => Some(Self::Policy),
            4 => Some(Self::BankAccount),
            5 => Some(Self::EmergencyContact),
            _ => None,
        }
    }

    /// I campi ammessi per questo tipo, in ordine crescente di chiave.
    #[must_use]
    pub fn fields(self) -> &'static [FieldKey] {
        use FieldKey as F;
        match self {
            Self::Password => &[F::Title, F::Notes, F::Username, F::Website, F::Password],
            Self::Document => &[
                F::Title,
                F::Notes,
                F::DocumentType,
                F::DocumentHolder,
                F::DocumentNumber,
                F::IssuedBy,
                F::IssueDate,
                F::ExpiryDate,
            ],
            Self::Policy => &[
                F::Title,
                F::Notes,
                F::Insurer,
                F::PolicyType,
                F::PolicyNumber,
                F::Insured,
                F::RenewalDate,
                F::ClaimsPhone,
            ],
            Self::BankAccount => &[
                F::Title,
                F::Notes,
                F::Bank,
                F::AccountHolder,
                F::Iban,
                F::Bic,
            ],
            Self::EmergencyContact => &[
                F::Title,
                F::Notes,
                F::Relationship,
                F::Phone,
                F::Email,
                F::Address,
            ],
        }
    }

    /// Il campo che fa da sottotitolo nell'elenco: l'unico di classe elenco oltre al titolo
    /// (design fase 1, §1.3).
    #[must_use]
    pub const fn subtitle(self) -> FieldKey {
        match self {
            Self::Password => FieldKey::Username,
            Self::Document => FieldKey::DocumentType,
            Self::Policy => FieldKey::Insurer,
            Self::BankAccount => FieldKey::Bank,
            Self::EmergencyContact => FieldKey::Relationship,
        }
    }
}

/// Chiave di un campo. Il valore numerico è il codice scritto nel formato dei record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum FieldKey {
    /// Titolo, in tutte le voci; per un contatto è il nome della persona.
    Title = 1,
    /// Note libere, in tutte le voci.
    Notes = 2,
    /// Password: nome utente o email.
    Username = 10,
    /// Password: sito o servizio.
    Website = 11,
    /// Password: la password.
    Password = 12,
    /// Documento: tipo di documento.
    DocumentType = 20,
    /// Documento: intestatario.
    DocumentHolder = 21,
    /// Documento: numero.
    DocumentNumber = 22,
    /// Documento: rilasciato da.
    IssuedBy = 23,
    /// Documento: data di rilascio.
    IssueDate = 24,
    /// Documento: scadenza.
    ExpiryDate = 25,
    /// Polizza: compagnia.
    Insurer = 30,
    /// Polizza: tipo di polizza.
    PolicyType = 31,
    /// Polizza: numero di polizza.
    PolicyNumber = 32,
    /// Polizza: contraente o assicurato.
    Insured = 33,
    /// Polizza: scadenza o rinnovo.
    RenewalDate = 34,
    /// Polizza: numero per i sinistri.
    ClaimsPhone = 35,
    /// Conto bancario: banca.
    Bank = 40,
    /// Conto bancario: intestatario.
    AccountHolder = 41,
    /// Conto bancario: IBAN.
    Iban = 42,
    /// Conto bancario: BIC/SWIFT.
    Bic = 43,
    /// Contatto di emergenza: relazione.
    Relationship = 50,
    /// Contatto di emergenza: telefono.
    Phone = 51,
    /// Contatto di emergenza: email.
    Email = 52,
    /// Contatto di emergenza: indirizzo.
    Address = 53,
}

/// Quando un campo attraversa il confine verso l'interfaccia (design fase 1, §1.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldClass {
    /// Arriva con l'elenco delle voci.
    List,
    /// Arriva quando si apre la voce.
    Detail,
    /// Arriva solo con "Mostra", un campo alla volta.
    Secret,
}

/// Controllo applicato al valore di un campo.
enum Rule {
    Text { max_chars: usize, multiline: bool },
    Date,
    Choice(&'static [&'static str]),
    Iban,
    Bic,
}

const fn text(max_chars: usize) -> Rule {
    Rule::Text {
        max_chars,
        multiline: false,
    }
}

impl FieldKey {
    /// Tutte le chiavi, in ordine crescente di codice.
    pub const ALL: [Self; 25] = [
        Self::Title,
        Self::Notes,
        Self::Username,
        Self::Website,
        Self::Password,
        Self::DocumentType,
        Self::DocumentHolder,
        Self::DocumentNumber,
        Self::IssuedBy,
        Self::IssueDate,
        Self::ExpiryDate,
        Self::Insurer,
        Self::PolicyType,
        Self::PolicyNumber,
        Self::Insured,
        Self::RenewalDate,
        Self::ClaimsPhone,
        Self::Bank,
        Self::AccountHolder,
        Self::Iban,
        Self::Bic,
        Self::Relationship,
        Self::Phone,
        Self::Email,
        Self::Address,
    ];

    /// Codice della chiave nel formato dei record.
    #[must_use]
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// La chiave con questo codice, se esiste.
    #[must_use]
    pub fn from_code(code: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.code() == code)
    }

    /// Classe del campo (design fase 1, §1.2–1.3).
    #[must_use]
    pub const fn class(self) -> FieldClass {
        match self {
            Self::Title
            | Self::Username
            | Self::DocumentType
            | Self::Insurer
            | Self::Bank
            | Self::Relationship => FieldClass::List,
            Self::Notes
            | Self::Password
            | Self::DocumentNumber
            | Self::PolicyNumber
            | Self::Iban => FieldClass::Secret,
            Self::Website
            | Self::DocumentHolder
            | Self::IssuedBy
            | Self::IssueDate
            | Self::ExpiryDate
            | Self::PolicyType
            | Self::Insured
            | Self::RenewalDate
            | Self::ClaimsPhone
            | Self::AccountHolder
            | Self::Bic
            | Self::Phone
            | Self::Email
            | Self::Address => FieldClass::Detail,
        }
    }

    /// Se il campo deve essere compilato. Ogni chiave appartiene a un solo tipo, salvo
    /// titolo e note, comuni a tutti.
    #[must_use]
    pub const fn is_required(self) -> bool {
        matches!(
            self,
            Self::Title | Self::Password | Self::DocumentType | Self::Iban
        )
    }

    /// Lunghezza massima del valore, in caratteri, dopo la normalizzazione.
    #[must_use]
    pub fn max_chars(self) -> usize {
        match self.rule() {
            Rule::Text { max_chars, .. } => max_chars,
            Rule::Date => 10,
            Rule::Choice(choices) => choices.iter().map(|c| c.len()).max().unwrap_or(0),
            Rule::Iban => 34,
            Rule::Bic => 11,
        }
    }

    /// I valori ammessi, per i campi a scelta; vuoto per gli altri.
    #[must_use]
    pub fn choices(self) -> &'static [&'static str] {
        match self.rule() {
            Rule::Choice(choices) => choices,
            _ => &[],
        }
    }

    fn rule(self) -> Rule {
        match self {
            Self::Title => text(200),
            Self::Notes => Rule::Text {
                max_chars: 10_000,
                multiline: true,
            },
            Self::Username | Self::Website => text(500),
            Self::Password => text(1_000),
            Self::DocumentType => Rule::Choice(DOCUMENT_TYPES),
            Self::DocumentHolder | Self::IssuedBy => text(200),
            Self::DocumentNumber | Self::PolicyNumber | Self::Relationship => text(100),
            Self::IssueDate | Self::ExpiryDate | Self::RenewalDate => Rule::Date,
            Self::Insurer | Self::Insured | Self::Bank | Self::AccountHolder | Self::Email => {
                text(200)
            }
            Self::PolicyType => Rule::Choice(POLICY_TYPES),
            Self::ClaimsPhone | Self::Phone => text(50),
            Self::Iban => Rule::Iban,
            Self::Bic => Rule::Bic,
            Self::Address => text(500),
        }
    }

    /// Nome del campo in italiano, per i messaggi di errore.
    const fn label(self) -> &'static str {
        match self {
            Self::Title => "titolo",
            Self::Notes => "note",
            Self::Username => "nome utente o email",
            Self::Website => "sito o servizio",
            Self::Password => "password",
            Self::DocumentType => "tipo di documento",
            Self::DocumentHolder | Self::AccountHolder => "intestatario",
            Self::DocumentNumber => "numero",
            Self::IssuedBy => "rilasciato da",
            Self::IssueDate => "data di rilascio",
            Self::ExpiryDate => "scadenza",
            Self::Insurer => "compagnia",
            Self::PolicyType => "tipo di polizza",
            Self::PolicyNumber => "numero di polizza",
            Self::Insured => "contraente o assicurato",
            Self::RenewalDate => "scadenza o rinnovo",
            Self::ClaimsPhone => "numero per i sinistri",
            Self::Bank => "banca",
            Self::Iban => "IBAN",
            Self::Bic => "BIC/SWIFT",
            Self::Relationship => "relazione",
            Self::Phone => "telefono",
            Self::Email => "email",
            Self::Address => "indirizzo",
        }
    }

    /// Controlla un valore già normalizzato e non vuoto.
    fn check(self, value: &str) -> Result<(), FieldProblem> {
        if value.is_empty() || (self.is_required() && value.trim().is_empty()) {
            return Err(FieldProblem::Required);
        }
        match self.rule() {
            Rule::Text {
                max_chars,
                multiline,
            } => {
                for (count, c) in value.chars().enumerate() {
                    if count >= max_chars {
                        return Err(FieldProblem::TooLong);
                    }
                    if c.is_control() && !(multiline && c == '\n') {
                        return Err(FieldProblem::InvalidCharacter);
                    }
                }
                Ok(())
            }
            Rule::Date if is_valid_date(value) => Ok(()),
            Rule::Date => Err(FieldProblem::InvalidDate),
            Rule::Choice(choices) if choices.contains(&value) => Ok(()),
            Rule::Choice(_) => Err(FieldProblem::InvalidChoice),
            Rule::Iban if is_valid_iban(value) => Ok(()),
            Rule::Iban => Err(FieldProblem::InvalidIban),
            Rule::Bic if is_valid_bic(value) => Ok(()),
            Rule::Bic => Err(FieldProblem::InvalidBic),
        }
    }

    /// Controlla un valore letto dai record (design fase 1, §1.6): le regole di `check`, più
    /// la forma in cui `normalize` salva un valore nuovo. Per IBAN e BIC la forma la controlla
    /// già `check`, che ammette solo maiuscole e cifre.
    fn check_stored(self, value: &str) -> Result<(), FieldProblem> {
        self.check(value)?;
        if self.uses_nfc() && !is_nfc(value) {
            return Err(FieldProblem::NotNormalized);
        }
        Ok(())
    }

    /// Se il valore si salva in NFC (design fase 1, §1.6): sì per le classi elenco e
    /// dettaglio, così la stessa lettera scritta in forma composta o scomposta è lo stesso
    /// testo; no per i campi segreti, che restano byte per byte come scritti, perché una
    /// password di un sito va copiata esattamente.
    const fn uses_nfc(self) -> bool {
        !matches!(self.class(), FieldClass::Secret)
    }

    /// Porta il valore nella forma in cui si salva: NFC per le classi elenco e dettaglio;
    /// per IBAN e BIC, in più, niente spazi e maiuscolo. Ogni nuova stringa ha già la
    /// capacità finale: nessuna riallocazione.
    fn normalize(self, value: Zeroizing<String>) -> Zeroizing<String> {
        let value = if self.uses_nfc() {
            to_nfc(value)
        } else {
            value
        };
        if !matches!(self.rule(), Rule::Iban | Rule::Bic) {
            return value;
        }
        let mut out = Zeroizing::new(String::with_capacity(value.len()));
        for c in value.chars().filter(|c| *c != ' ') {
            out.push(c.to_ascii_uppercase());
        }
        out
    }
}

/// Il valore in NFC. Se lo è già, resta com'è, senza allocare.
fn to_nfc(value: Zeroizing<String>) -> Zeroizing<String> {
    if is_nfc(&value) {
        return value;
    }
    // La NFC allunga un testo UTF-8 al massimo di 3 volte (come in `Password::normalized`).
    let capacity = value.len().saturating_mul(3).saturating_add(16);
    let mut out = Zeroizing::new(String::with_capacity(capacity));
    for c in value.nfc() {
        out.push(c);
    }
    out
}

/// Data `AAAA-MM-GG` esistente nel calendario gregoriano, dall'anno 1 al 9999.
fn is_valid_date(value: &str) -> bool {
    let Ok([y1, y2, y3, y4, b'-', m1, m2, b'-', d1, d2]) = <[u8; 10]>::try_from(value.as_bytes())
    else {
        return false;
    };
    let digits = [y1, y2, y3, y4, m1, m2, d1, d2];
    if !digits.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let number = |ds: &[u8]| {
        ds.iter()
            .fold(0u32, |acc, d| acc * 10 + u32::from(*d) - u32::from(b'0'))
    };
    let year = number(&[y1, y2, y3, y4]);
    let month = number(&[m1, m2]);
    let day = number(&[d1, d2]);
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    year >= 1 && (1..=days).contains(&day)
}

/// IBAN già normalizzato: da 15 a 34 caratteri, lettere maiuscole e cifre, due lettere di
/// paese, due cifre di controllo e resto modulo 97 uguale a 1 (ISO 13616). La lunghezza
/// propria di ogni paese non si controlla.
fn is_valid_iban(value: &str) -> bool {
    let bytes = value.as_bytes();
    if !(15..=34).contains(&bytes.len())
        || !bytes
            .iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return false;
    }
    let Some((head, tail)) = bytes.split_first_chunk::<4>() else {
        return false;
    };
    let [c1, c2, k1, k2] = *head;
    if !(c1.is_ascii_uppercase()
        && c2.is_ascii_uppercase()
        && k1.is_ascii_digit()
        && k2.is_ascii_digit())
    {
        return false;
    }
    // I primi quattro caratteri vanno in fondo; ogni lettera vale da 10 (A) a 35 (Z).
    let remainder = tail.iter().chain(head.iter()).fold(0u32, |acc, &c| {
        if c.is_ascii_digit() {
            (acc * 10 + u32::from(c - b'0')) % 97
        } else {
            (acc * 100 + u32::from(c - b'A') + 10) % 97
        }
    });
    remainder == 1
}

/// BIC già normalizzato: 8 o 11 lettere maiuscole e cifre.
fn is_valid_bic(value: &str) -> bool {
    matches!(value.len(), 8 | 11)
        && value
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

/// Perché il valore di un campo non è accettato, in una richiesta, o è da verificare, in una
/// voce letta dai record ([`Entry::problems`]). Non contiene mai il valore.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldProblem {
    /// Il campo non esiste per questo tipo di voce.
    NotAllowed,
    /// Il campo compare più di una volta nella stessa richiesta.
    Repeated,
    /// Il campo è obbligatorio ed è vuoto, o manca.
    Required,
    /// Il valore supera la lunghezza massima.
    TooLong,
    /// Il valore contiene un carattere di controllo (l'a capo è ammesso solo nelle note).
    InvalidCharacter,
    /// Non è una data `AAAA-MM-GG` esistente.
    InvalidDate,
    /// L'IBAN non è valido.
    InvalidIban,
    /// Il BIC non è valido.
    InvalidBic,
    /// Il valore non è tra quelli ammessi.
    InvalidChoice,
    /// Il valore salvato non è nella forma normalizzata (NFC). Solo in [`Entry::problems`]:
    /// i valori nuovi li normalizza bp-core.
    NotNormalized,
}

impl fmt::Display for FieldProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotAllowed => "non previsto per questo tipo di voce",
            Self::Repeated => "indicato più di una volta",
            Self::Required => "obbligatorio",
            Self::TooLong => "troppo lungo",
            Self::InvalidCharacter => "contiene un carattere non ammesso",
            Self::InvalidDate => "non è una data valida (AAAA-MM-GG)",
            Self::InvalidIban => "non è un IBAN valido",
            Self::InvalidBic => "non è un BIC valido (8 o 11 lettere e cifre)",
            Self::InvalidChoice => "non è tra i valori ammessi",
            Self::NotNormalized => "non è in forma Unicode normalizzata (NFC)",
        })
    }
}

/// Errore delle operazioni sulle voci. Non contiene mai valori dei campi.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryError {
    /// Uno o più campi non sono accettati: uno per chiave, in ordine di codice.
    Invalid(Vec<(FieldKey, FieldProblem)>),
    /// Nessuna voce con questo id.
    NotFound,
    /// La cassaforte ha già il numero massimo di voci (10 000).
    TooManyEntries,
    /// Il generatore casuale del sistema operativo non ha risposto.
    Rng,
}

impl fmt::Display for EntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(problems) => {
                f.write_str("dati non validi: ")?;
                for (i, (key, problem)) in problems.iter().enumerate() {
                    if i > 0 {
                        f.write_str("; ")?;
                    }
                    write!(f, "{} {problem}", key.label())?;
                }
                Ok(())
            }
            Self::NotFound => f.write_str("la voce non esiste in questa cassaforte"),
            Self::TooManyEntries => {
                write!(
                    f,
                    "la cassaforte ha già il numero massimo di voci ({MAX_ENTRIES})"
                )
            }
            Self::Rng => f.write_str("il generatore di numeri casuali del sistema non ha risposto"),
        }
    }
}

impl std::error::Error for EntryError {}

/// Identificativo di una voce: 16 byte casuali, generati da bp-core.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EntryId([u8; 16]);

impl EntryId {
    /// L'id con questi byte, per esempio letto dall'interfaccia.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// I 16 byte dell'id.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 16] {
        self.0
    }
}

/// Valori dei campi per [`Entries::add`] e [`Entries::update`]: coppie chiave e valore.
pub type FieldValues = Vec<(FieldKey, Zeroizing<String>)>;

/// Una voce della cassaforte. `Debug` mostra solo l'id.
pub struct Entry {
    id: EntryId,
    kind: EntryKind,
    created: u64,
    modified: u64,
    /// In ordine crescente di chiave, senza valori vuoti.
    fields: Vec<(FieldKey, Zeroizing<String>)>,
    /// In ordine crescente di id.
    attachments: Vec<AttachmentId>,
}

impl Entry {
    /// Id della voce.
    #[must_use]
    pub const fn id(&self) -> EntryId {
        self.id
    }

    /// Tipo della voce.
    #[must_use]
    pub const fn kind(&self) -> EntryKind {
        self.kind
    }

    /// Data di creazione, in secondi Unix.
    #[must_use]
    pub const fn created(&self) -> u64 {
        self.created
    }

    /// Data dell'ultima modifica, in secondi Unix.
    #[must_use]
    pub const fn modified(&self) -> u64 {
        self.modified
    }

    /// Il valore di un campo, se compilato. Chi lo legge decide se può attraversare il
    /// confine verso l'interfaccia, secondo la sua [`FieldClass`].
    #[must_use]
    pub fn field(&self, key: FieldKey) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Le chiavi dei campi compilati, in ordine di codice.
    pub fn filled(&self) -> impl Iterator<Item = FieldKey> + '_ {
        self.fields.iter().map(|(k, _)| *k)
    }

    /// Gli allegati citati dalla voce, in ordine di id.
    #[must_use]
    pub fn attachments(&self) -> &[AttachmentId] {
        &self.attachments
    }

    /// Le regole del contenuto che i valori salvati non rispettano, una per chiave, in ordine
    /// di codice (design fase 1, §1.6). Non contiene mai i valori.
    ///
    /// Una voce aggiunta con [`Entries::add`] non ne ha. Una letta dai record può averne, per
    /// esempio se l'ha scritta una versione con regole diverse. [`Entries::update`] controlla
    /// solo i campi che cambia: una voce da verificare resta tale finché non si correggono i
    /// campi segnalati.
    #[must_use]
    pub fn problems(&self) -> Vec<(FieldKey, FieldProblem)> {
        self.problem_iter().collect()
    }

    /// Se la voce è da verificare, cioè se [`Entry::problems`] non è vuoto. L'interfaccia lo
    /// segnala nell'elenco e nel dettaglio.
    #[must_use]
    pub fn needs_review(&self) -> bool {
        self.problem_iter().next().is_some()
    }

    fn problem_iter(&self) -> impl Iterator<Item = (FieldKey, FieldProblem)> + '_ {
        // I campi salvati sono tutti tra quelli del tipo, controllato in lettura.
        self.kind
            .fields()
            .iter()
            .filter_map(|&key| match self.field(key) {
                Some(value) => key.check_stored(value).err().map(|p| (key, p)),
                None => key.is_required().then_some((key, FieldProblem::Required)),
            })
    }

    /// Legge una voce controllando solo la struttura (design fase 1, §1.6). Le regole del
    /// contenuto le riporta [`Entry::problems`].
    fn parse(r: &mut Reader<'_>) -> Result<Self, VaultError> {
        let id = EntryId(r.array()?);
        let kind = EntryKind::from_code(r.u8()?).ok_or(VaultError::Corrupted)?;
        let created = r.u64()?;
        let modified = r.u64()?;

        let allowed = kind.fields();
        let count = usize::from(r.u16()?);
        if count > allowed.len() {
            return Err(VaultError::Corrupted);
        }
        let mut fields = Vec::with_capacity(allowed.len());
        let mut previous = 0u16;
        for _ in 0..count {
            let code = r.u16()?;
            if code <= previous {
                return Err(VaultError::Corrupted);
            }
            previous = code;
            let key = FieldKey::from_code(code)
                .filter(|k| allowed.contains(k))
                .ok_or(VaultError::Corrupted)?;
            // Nessun limite oltre i byte presenti: `take` rifiuta una lunghezza che va oltre
            // la fine prima di allocare, e i limiti in caratteri sono regole del contenuto.
            let len = usize::try_from(r.u32()?).map_err(|_| VaultError::Corrupted)?;
            if len == 0 {
                return Err(VaultError::Corrupted);
            }
            let text = std::str::from_utf8(r.take(len)?).map_err(|_| VaultError::Corrupted)?;
            let mut value = Zeroizing::new(String::with_capacity(len));
            value.push_str(text);
            fields.push((key, value));
        }

        let count = usize::from(r.u16()?);
        if count > MAX_ATTACHMENTS_PER_ENTRY {
            return Err(VaultError::Corrupted);
        }
        let mut attachments: Vec<AttachmentId> = Vec::with_capacity(count);
        for _ in 0..count {
            let attachment = AttachmentId::from_bytes(r.array()?);
            if attachments
                .last()
                .is_some_and(|p| p.to_bytes() >= attachment.to_bytes())
            {
                return Err(VaultError::Corrupted);
            }
            attachments.push(attachment);
        }

        Ok(Self {
            id,
            kind,
            created,
            modified,
            fields,
            attachments,
        })
    }

    fn encoded_len(&self) -> Option<usize> {
        let mut len = ENTRY_FIXED_LEN;
        for (_, value) in &self.fields {
            len = len.checked_add(2 + 4)?.checked_add(value.len())?;
        }
        len.checked_add(self.attachments.len().checked_mul(16)?)
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<(), VaultError> {
        out.extend_from_slice(&self.id.0);
        out.push(self.kind.code());
        out.extend_from_slice(&self.created.to_le_bytes());
        out.extend_from_slice(&self.modified.to_le_bytes());
        let count = u16::try_from(self.fields.len()).map_err(|_| VaultError::TooLarge)?;
        out.extend_from_slice(&count.to_le_bytes());
        for (key, value) in &self.fields {
            let len = u32::try_from(value.len()).map_err(|_| VaultError::TooLarge)?;
            out.extend_from_slice(&key.code().to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(value.as_bytes());
        }
        let count = u16::try_from(self.attachments.len()).map_err(|_| VaultError::TooLarge)?;
        out.extend_from_slice(&count.to_le_bytes());
        for attachment in &self.attachments {
            out.extend_from_slice(&attachment.to_bytes());
        }
        Ok(())
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// Un cambiamento già controllato: `None` toglie il campo.
type Change = (FieldKey, Option<Zeroizing<String>>);

/// Controlla e normalizza i valori di una richiesta, per una voce nuova di tipo `kind` o per
/// una modifica. Un valore vuoto toglie il campo. Restituisce tutti i problemi insieme, uno
/// per chiave, così l'interfaccia li mostra tutti in una volta.
fn prepare(
    kind: EntryKind,
    values: FieldValues,
    new_entry: bool,
) -> Result<Vec<Change>, EntryError> {
    let allowed = kind.fields();
    let mut problems: Vec<(FieldKey, FieldProblem)> = Vec::new();
    let mut seen: Vec<FieldKey> = Vec::with_capacity(values.len());
    let mut changes: Vec<Change> = Vec::with_capacity(values.len());
    for (key, value) in values {
        if !allowed.contains(&key) {
            problems.push((key, FieldProblem::NotAllowed));
            continue;
        }
        if seen.contains(&key) {
            problems.push((key, FieldProblem::Repeated));
            continue;
        }
        seen.push(key);
        let value = key.normalize(value);
        if value.is_empty() {
            changes.push((key, None));
            continue;
        }
        match key.check(&value) {
            Ok(()) => changes.push((key, Some(value))),
            Err(problem) => problems.push((key, problem)),
        }
    }
    // Campi obbligatori: in una voce nuova tutti; in una modifica solo quelli che cambiano,
    // così una voce da verificare si corregge un campo alla volta (design fase 1, §1.6).
    for &key in allowed.iter().filter(|k| k.is_required()) {
        let filled = match changes.iter().find(|(k, _)| *k == key) {
            Some((_, value)) => value.is_some(),
            None => !new_entry,
        };
        if !filled && !problems.iter().any(|(k, _)| *k == key) {
            problems.push((key, FieldProblem::Required));
        }
    }
    if problems.is_empty() {
        return Ok(changes);
    }
    problems.sort_by_key(|(k, _)| k.code());
    problems.dedup_by_key(|(k, _)| *k);
    Err(EntryError::Invalid(problems))
}

/// Applica cambiamenti già controllati. `fields` ha già la capacità di tutti i campi del
/// tipo, quindi gli inserimenti non lo riallocano.
fn apply(fields: &mut Vec<(FieldKey, Zeroizing<String>)>, changes: Vec<Change>) {
    for (key, value) in changes {
        match (
            fields.binary_search_by_key(&key.code(), |(k, _)| k.code()),
            value,
        ) {
            (Ok(i), Some(value)) => {
                if let Some(slot) = fields.get_mut(i) {
                    slot.1 = value;
                }
            }
            (Ok(i), None) => {
                fields.remove(i);
            }
            (Err(i), Some(value)) => fields.insert(i, (key, value)),
            (Err(_), None) => {}
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Le voci di una cassaforte, in ordine crescente di id. `Debug` mostra solo quante sono.
#[derive(Default)]
pub struct Entries {
    list: Vec<Entry>,
}

impl Entries {
    /// Nessuna voce.
    #[must_use]
    pub const fn new() -> Self {
        Self { list: Vec::new() }
    }

    /// Legge i record di una cassaforte ([`crate::UnlockedVault::records`]). I valori che non
    /// rispettano le regole del contenuto si leggono così come sono, e le loro voci sono da
    /// verificare ([`Entry::needs_review`]).
    ///
    /// # Errors
    /// `Corrupted` se la struttura dei record non è valida (design fase 1, §1.6);
    /// `UnsupportedVersion` se la versione dei record non è conosciuta da questa build.
    pub fn from_records(records: &SecretBytes) -> Result<Self, VaultError> {
        let bytes = records.expose();
        if bytes.is_empty() {
            return Ok(Self::new());
        }
        let mut r = Reader { bytes, pos: 0 };
        if r.take(MAGIC.len())? != MAGIC {
            return Err(VaultError::Corrupted);
        }
        let version = r.u16()?;
        if version != RECORDS_VERSION {
            return Err(VaultError::UnsupportedVersion(version));
        }
        let count = usize::try_from(r.u32()?).map_err(|_| VaultError::Corrupted)?;
        if count == 0 || count > MAX_ENTRIES {
            return Err(VaultError::Corrupted);
        }
        // Capacità limitata da ciò che i byte possono davvero contenere: un numero di voci
        // gonfiato non fa allocare memoria inutile.
        let mut list: Vec<Entry> = Vec::with_capacity(count.min(r.remaining() / ENTRY_FIXED_LEN));
        for _ in 0..count {
            let entry = Entry::parse(&mut r)?;
            if list.last().is_some_and(|p| p.id >= entry.id) {
                return Err(VaultError::Corrupted);
            }
            list.push(entry);
        }
        if r.remaining() != 0 {
            return Err(VaultError::Corrupted);
        }
        Ok(Self { list })
    }

    /// Scrive i record, da passare a [`crate::UnlockedVault::set_records`].
    ///
    /// # Errors
    /// `TooLarge` se i record supererebbero il limite di 64 MiB del file `vault`.
    pub fn to_records(&self) -> Result<SecretBytes, VaultError> {
        if self.list.is_empty() {
            return Ok(SecretBytes::new(Vec::new()));
        }
        let len = self
            .list
            .iter()
            .try_fold(RECORDS_HEADER_LEN, |acc, e| {
                acc.checked_add(e.encoded_len()?)
            })
            .filter(|len| *len <= MAX_RECORDS_LEN)
            .ok_or(VaultError::TooLarge)?;
        let count = u32::try_from(self.list.len()).map_err(|_| VaultError::TooLarge)?;
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&RECORDS_VERSION.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for entry in &self.list {
            entry.write(&mut out)?;
        }
        Ok(SecretBytes::from_zeroizing(out))
    }

    /// Numero di voci.
    #[must_use]
    pub fn len(&self) -> usize {
        self.list.len()
    }

    /// Se non ci sono voci.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// Le voci, in ordine di id.
    pub fn iter(&self) -> impl Iterator<Item = &Entry> {
        self.list.iter()
    }

    /// La voce con questo id.
    #[must_use]
    pub fn get(&self, id: EntryId) -> Option<&Entry> {
        self.position(id).ok().and_then(|i| self.list.get(i))
    }

    /// Aggiunge una voce. Valori vuoti valgono "campo non compilato".
    ///
    /// # Errors
    /// `Invalid` con tutti i campi non accettati, `TooManyEntries`, `Rng`.
    pub fn add(&mut self, kind: EntryKind, values: FieldValues) -> Result<EntryId, EntryError> {
        self.add_at(kind, values, unix_now())
    }

    /// Cambia i campi indicati di una voce: un valore vuoto toglie il campo, i campi non
    /// indicati restano come sono, anche in una voce da verificare. Le regole del contenuto
    /// valgono per i campi indicati; se uno non è accettato, la voce non cambia.
    ///
    /// # Errors
    /// `NotFound`, oppure `Invalid` con tutti i campi non accettati.
    pub fn update(&mut self, id: EntryId, values: FieldValues) -> Result<(), EntryError> {
        self.update_at(id, values, unix_now())
    }

    /// Toglie una voce e la restituisce: chi chiama può così rimuovere i suoi allegati.
    ///
    /// # Errors
    /// `NotFound`.
    pub fn remove(&mut self, id: EntryId) -> Result<Entry, EntryError> {
        let i = self.position(id).map_err(|_| EntryError::NotFound)?;
        Ok(self.list.remove(i))
    }

    /// Toglie i riferimenti ad allegati che l'indice della cassaforte non contiene
    /// (design fase 1, §1.4). Restituisce quanti ne ha tolti, da segnalare all'utente.
    pub fn remove_missing_attachments(&mut self, index: &[AttachmentInfo]) -> usize {
        let known: HashSet<AttachmentId> = index.iter().map(|a| a.id).collect();
        let mut removed = 0;
        for entry in &mut self.list {
            let before = entry.attachments.len();
            entry.attachments.retain(|a| known.contains(a));
            removed += before - entry.attachments.len();
        }
        removed
    }

    pub(crate) fn add_at(
        &mut self,
        kind: EntryKind,
        values: FieldValues,
        now: u64,
    ) -> Result<EntryId, EntryError> {
        if self.list.len() >= MAX_ENTRIES {
            return Err(EntryError::TooManyEntries);
        }
        let mut fields = Vec::with_capacity(kind.fields().len());
        let changes = prepare(kind, values, true)?;
        apply(&mut fields, changes);
        let (id, i) = self.new_id()?;
        self.list.insert(
            i,
            Entry {
                id,
                kind,
                created: now,
                modified: now,
                fields,
                attachments: Vec::new(),
            },
        );
        Ok(id)
    }

    pub(crate) fn update_at(
        &mut self,
        id: EntryId,
        values: FieldValues,
        now: u64,
    ) -> Result<(), EntryError> {
        let i = self.position(id).map_err(|_| EntryError::NotFound)?;
        let entry = self.list.get_mut(i).ok_or(EntryError::NotFound)?;
        let changes = prepare(entry.kind, values, false)?;
        apply(&mut entry.fields, changes);
        entry.modified = now;
        Ok(())
    }

    /// Un id nuovo e la posizione in cui inserirlo.
    fn new_id(&self) -> Result<(EntryId, usize), EntryError> {
        // Con 16 byte casuali una collisione non capita; il ciclo evita solo di dover
        // dimostrare che non capita.
        for _ in 0..4 {
            let id = EntryId(crypto::random_array().map_err(|_| EntryError::Rng)?);
            if let Err(i) = self.position(id) {
                return Ok((id, i));
            }
        }
        Err(EntryError::Rng)
    }

    fn position(&self, id: EntryId) -> Result<usize, usize> {
        self.list.binary_search_by_key(&id, |e| e.id)
    }
}

impl fmt::Debug for Entries {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entries")
            .field("len", &self.list.len())
            .finish()
    }
}

#[cfg(test)]
impl Entries {
    /// Aggiunge il riferimento a un allegato, in ordine di id: l'API pubblica per farlo
    /// arriverà con gli allegati nell'interfaccia.
    pub(crate) fn link_for_tests(&mut self, id: EntryId, attachment: AttachmentId) {
        if let Ok(i) = self.position(id)
            && let Some(entry) = self.list.get_mut(i)
            && let Err(j) = entry
                .attachments
                .binary_search_by_key(&attachment.to_bytes(), |a| a.to_bytes())
        {
            entry.attachments.insert(j, attachment);
        }
    }
}

/// Lettore con controllo dei limiti: ogni lettura oltre la fine è `Corrupted`. Come quello
/// di `payload.rs`, con in più `u8` e `remaining`.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], VaultError> {
        let end = self.pos.checked_add(n).ok_or(VaultError::Corrupted)?;
        let out = self.bytes.get(self.pos..end).ok_or(VaultError::Corrupted)?;
        self.pos = end;
        Ok(out)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], VaultError> {
        <[u8; N]>::try_from(self.take(N)?).map_err(|_| VaultError::Corrupted)
    }

    fn u8(&mut self) -> Result<u8, VaultError> {
        Ok(u8::from_le_bytes(self.array()?))
    }

    fn u16(&mut self) -> Result<u16, VaultError> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, VaultError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, VaultError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }
}
