//! Test delle voci e del formato dei record (design fase 1, §1; CLAUDE.md, regola 6).

use std::fs;
use std::path::PathBuf;

use zeroize::Zeroizing;

use crate::entries::{MAX_ATTACHMENTS_PER_ENTRY, MAX_ENTRIES};
use crate::vault::AttachmentId;
use crate::{
    AttachmentInfo, Entries, EntryError, EntryId, EntryKind, FieldClass, FieldKey, FieldProblem,
    FieldValues, KdfParams, Password, SaveOutcome, SecretBytes, VaultError, create, crypto, unlock,
};

use EntryKind as K;
use FieldKey as F;

const IBAN: &str = "IT60X0542811101000000123456";

fn values(pairs: &[(FieldKey, &str)]) -> FieldValues {
    pairs
        .iter()
        .map(|(k, v)| (*k, Zeroizing::new((*v).to_owned())))
        .collect()
}

fn parse(bytes: &[u8]) -> Result<Entries, VaultError> {
    Entries::from_records(&SecretBytes::new(bytes.to_vec()))
}

fn records(entries: &Entries) -> Vec<u8> {
    entries.to_records().unwrap().expose().to_vec()
}

fn invalid(problems: &[(FieldKey, FieldProblem)]) -> EntryError {
    EntryError::Invalid(problems.to_vec())
}

/// Una voce per tipo, con tutti i campi compilati.
fn all_kinds() -> Entries {
    let mut e = Entries::new();
    e.add_at(
        K::Password,
        values(&[
            (F::Title, "Posta"),
            (F::Notes, "PIN di recupero 1234\nseconda riga"),
            (F::Username, "mario@example.org"),
            (F::Website, "https://posta.example.org"),
            (F::Password, "una password lunga e segreta"),
        ]),
        1_700_000_000,
    )
    .unwrap();
    e.add_at(
        K::Document,
        values(&[
            (F::Title, "Passaporto di Anna"),
            (F::Notes, "rinnovare a marzo"),
            (F::DocumentType, "passaporto"),
            (F::DocumentHolder, "Anna Rossi"),
            (F::DocumentNumber, "YA1234567"),
            (F::IssuedBy, "Questura di Bologna"),
            (F::IssueDate, "2020-02-29"),
            (F::ExpiryDate, "2030-02-28"),
        ]),
        1_700_000_001,
    )
    .unwrap();
    e.add_at(
        K::Policy,
        values(&[
            (F::Title, "Auto"),
            (F::Notes, "franchigia 500 €"),
            (F::Insurer, "Compagnia Esempio"),
            (F::PolicyType, "auto"),
            (F::PolicyNumber, "POL-998877"),
            (F::Insured, "Mario Rossi"),
            (F::RenewalDate, "2027-01-15"),
            (F::ClaimsPhone, "+39 800 000 000"),
        ]),
        1_700_000_002,
    )
    .unwrap();
    e.add_at(
        K::BankAccount,
        values(&[
            (F::Title, "Conto di casa"),
            (F::Notes, "codice cliente 42"),
            (F::Bank, "Banca Esempio"),
            (F::AccountHolder, "Mario e Anna Rossi"),
            (F::Iban, "it60 x054 2811 1010 0000 0123 456"),
            (F::Bic, "bcitit mm"),
        ]),
        1_700_000_003,
    )
    .unwrap();
    e.add_at(
        K::EmergencyContact,
        values(&[
            (F::Title, "Giulia Bianchi"),
            (F::Notes, "allergica alla penicillina"),
            (F::Relationship, "sorella"),
            (F::Phone, "+39 333 000 0000"),
            (F::Email, "giulia@example.org"),
            (F::Address, "Via Esempio 1, Bologna"),
        ]),
        1_700_000_004,
    )
    .unwrap();
    e
}

// ---------------------------------------------------------------------------------------
// Costruzione dei byte a mano, per i casi che l'API non permette di creare.

struct Raw {
    id: [u8; 16],
    kind: u8,
    created: u64,
    modified: u64,
    fields: Vec<(u16, Vec<u8>)>,
    attachments: Vec<[u8; 16]>,
}

fn raw(id: u8) -> Raw {
    Raw {
        id: [id; 16],
        kind: 1,
        created: 10,
        modified: 20,
        fields: vec![(1, b"Titolo".to_vec()), (12, b"segreta".to_vec())],
        attachments: Vec::new(),
    }
}

fn raw_records(entries: &[Raw]) -> Vec<u8> {
    raw_records_with(1, u32::try_from(entries.len()).unwrap(), entries)
}

fn raw_records_with(version: u16, count: u32, entries: &[Raw]) -> Vec<u8> {
    let mut out = b"BPRECORD".to_vec();
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    for e in entries {
        out.extend_from_slice(&e.id);
        out.push(e.kind);
        out.extend_from_slice(&e.created.to_le_bytes());
        out.extend_from_slice(&e.modified.to_le_bytes());
        out.extend_from_slice(&u16::try_from(e.fields.len()).unwrap().to_le_bytes());
        for (key, value) in &e.fields {
            out.extend_from_slice(&key.to_le_bytes());
            out.extend_from_slice(&u32::try_from(value.len()).unwrap().to_le_bytes());
            out.extend_from_slice(value);
        }
        out.extend_from_slice(&u16::try_from(e.attachments.len()).unwrap().to_le_bytes());
        for a in &e.attachments {
            out.extend_from_slice(a);
        }
    }
    out
}

fn with_field(mut e: Raw, key: u16, value: &[u8]) -> Raw {
    e.fields.retain(|(k, _)| *k != key);
    e.fields.push((key, value.to_vec()));
    e.fields.sort_by_key(|(k, _)| *k);
    e
}

// ---------------------------------------------------------------------------------------
// Formato dei record.

#[test]
fn zero_voci_sono_zero_byte() {
    assert!(Entries::new().to_records().unwrap().expose().is_empty());
    let e = parse(&[]).unwrap();
    assert!(e.is_empty());
    assert_eq!(e.len(), 0);
}

#[test]
fn byte_scritti_a_mano_si_leggono_e_si_riscrivono_uguali() {
    let mut e = raw(7);
    e.attachments = vec![[1; 16], [2; 16]];
    let bytes = raw_records(&[e]);
    let entries = parse(&bytes).unwrap();
    let entry = entries.get(EntryId::from_bytes([7; 16])).unwrap();
    assert_eq!(entry.kind(), K::Password);
    assert_eq!((entry.created(), entry.modified()), (10, 20));
    assert_eq!(entry.field(F::Title), Some("Titolo"));
    assert_eq!(entry.field(F::Password), Some("segreta"));
    assert_eq!(entry.field(F::Notes), None);
    assert_eq!(entry.filled().collect::<Vec<_>>(), [F::Title, F::Password]);
    assert_eq!(
        entry.attachments(),
        [
            AttachmentId::from_bytes([1; 16]),
            AttachmentId::from_bytes([2; 16])
        ]
    );
    assert_eq!(records(&entries), bytes);
}

#[test]
fn andata_e_ritorno_di_tutti_i_tipi() {
    let e = all_kinds();
    let bytes = records(&e);
    let again = parse(&bytes).unwrap();
    assert_eq!(again.len(), 5);
    for (a, b) in e.iter().zip(again.iter()) {
        assert_eq!(a.id(), b.id());
        assert_eq!(a.kind(), b.kind());
        assert_eq!(a.created(), b.created());
        assert_eq!(a.modified(), b.modified());
        assert_eq!(a.attachments(), b.attachments());
        let keys: Vec<_> = a.filled().collect();
        assert_eq!(keys, b.filled().collect::<Vec<_>>());
        assert_eq!(keys, a.kind().fields(), "tutti i campi compilati");
        for k in keys {
            assert_eq!(a.field(k), b.field(k));
        }
    }
    assert_eq!(records(&again), bytes);
}

#[test]
fn le_voci_stanno_in_ordine_di_id() {
    let mut e = Entries::new();
    for i in 0..50 {
        e.add_at(
            K::Password,
            values(&[(F::Title, "t"), (F::Password, "p")]),
            i,
        )
        .unwrap();
    }
    let ids: Vec<_> = e.iter().map(|x| x.id().to_bytes()).collect();
    assert!(ids.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(parse(&records(&e)).unwrap().len(), 50);
}

#[test]
fn record_troncati_sono_corrotti() {
    let bytes = records(&all_kinds());
    for len in 1..bytes.len() {
        assert_eq!(
            parse(&bytes[..len]).err(),
            Some(VaultError::Corrupted),
            "troncati a {len} byte"
        );
    }
}

#[test]
fn byte_in_piu_sono_corrotti() {
    let mut bytes = records(&all_kinds());
    bytes.push(0);
    assert_eq!(parse(&bytes).err(), Some(VaultError::Corrupted));
}

/// Ogni byte cambiato dà un errore di struttura oppure record leggibili, che riscritti
/// tornano identici, anche con voci da verificare: nessun panic.
#[test]
fn record_modificati_sono_rifiutati_o_restano_canonici() {
    let bytes = records(&all_kinds());
    let (mut accepted, mut to_review) = (0, 0);
    for i in 0..bytes.len() {
        for mask in [0x01u8, 0x20, 0x80, 0xFF] {
            let mut changed = bytes.clone();
            changed[i] ^= mask;
            if let Ok(e) = parse(&changed) {
                accepted += 1;
                to_review += e.iter().filter(|x| x.needs_review()).count();
                assert_eq!(records(&e), changed, "byte {i}, maschera {mask:#x}");
            }
        }
    }
    // Cambiare una lettera di un testo o una data lascia record leggibili, a volte con una
    // voce da verificare: il controllo vero sull'integrità lo fa la cifratura autenticata del
    // file `vault`.
    assert!(accepted > to_review && to_review > 0);
}

#[test]
fn magic_e_versione() {
    let mut bytes = raw_records(&[raw(1)]);
    bytes[0] = b'X';
    assert_eq!(parse(&bytes).err(), Some(VaultError::Corrupted));
    for v in [0u16, 2, u16::MAX] {
        let bytes = raw_records_with(v, 1, &[raw(1)]);
        assert_eq!(parse(&bytes).err(), Some(VaultError::UnsupportedVersion(v)));
    }
    // La versione si controlla prima del resto: un formato futuro può essere diverso.
    let mut future = raw_records_with(2, 1, &[]);
    future.extend_from_slice(b"qualunque cosa");
    assert_eq!(
        parse(&future).err(),
        Some(VaultError::UnsupportedVersion(2))
    );
}

#[test]
fn numero_di_voci() {
    // Zero voci si scrivono come zero byte: l'intestazione con V = 0 non è canonica.
    assert_eq!(
        parse(&raw_records_with(1, 0, &[])).err(),
        Some(VaultError::Corrupted)
    );
    // Più voci dichiarate di quelle presenti, o meno.
    let entries = [raw(1), raw(2)];
    assert_eq!(
        parse(&raw_records_with(1, 3, &entries)).err(),
        Some(VaultError::Corrupted)
    );
    assert_eq!(
        parse(&raw_records_with(1, 1, &entries)).err(),
        Some(VaultError::Corrupted)
    );
    // Oltre il massimo, anche con byte a sufficienza solo in apparenza.
    let over = u32::try_from(MAX_ENTRIES + 1).unwrap();
    assert_eq!(
        parse(&raw_records_with(1, over, &[raw(1)])).err(),
        Some(VaultError::Corrupted)
    );
    assert_eq!(
        parse(&raw_records_with(1, u32::MAX, &[raw(1)])).err(),
        Some(VaultError::Corrupted)
    );
}

#[test]
fn id_delle_voci_in_ordine_e_unici() {
    assert!(parse(&raw_records(&[raw(1), raw(2)])).is_ok());
    for entries in [[raw(2), raw(1)], [raw(1), raw(1)]] {
        assert_eq!(
            parse(&raw_records(&entries)).err(),
            Some(VaultError::Corrupted)
        );
    }
}

#[test]
fn tipi_sconosciuti() {
    for kind in [0u8, 6, 255] {
        let mut e = raw(1);
        e.kind = kind;
        assert_eq!(parse(&raw_records(&[e])).err(), Some(VaultError::Corrupted));
    }
}

#[test]
fn chiavi_dei_campi() {
    let corrupted = |e: Raw| parse(&raw_records(&[e])).err() == Some(VaultError::Corrupted);
    // Chiave sconosciuta, chiave di un altro tipo.
    assert!(corrupted(with_field(raw(1), 3, b"x")));
    assert!(corrupted(with_field(raw(1), 999, b"x")));
    assert!(corrupted(with_field(
        raw(1),
        F::Iban.code(),
        IBAN.as_bytes()
    )));
    // Fuori ordine e ripetute.
    let mut e = raw(1);
    e.fields.reverse();
    assert!(corrupted(e));
    let mut e = raw(1);
    e.fields.push((12, b"altra".to_vec()));
    assert!(corrupted(e));
    // Più campi di quelli che il tipo ammette.
    let mut e = raw(1);
    e.fields = (0..6).map(|i| (100 + i, b"x".to_vec())).collect();
    assert!(corrupted(e));
}

/// Legge record con una sola voce, controlla che si riscrivano identici e restituisce i
/// problemi di quella voce.
fn problems_of(e: Raw) -> Vec<(FieldKey, FieldProblem)> {
    let bytes = raw_records(&[e]);
    let entries = parse(&bytes).unwrap();
    assert_eq!(records(&entries), bytes, "riscrittura identica");
    let entry = entries.iter().next().unwrap();
    assert_eq!(entry.needs_review(), !entry.problems().is_empty());
    entry.problems()
}

#[test]
fn campi_obbligatori_mancanti_da_verificare() {
    let mut e = raw(1);
    e.fields.retain(|(k, _)| *k != 1);
    assert_eq!(problems_of(e), [(F::Title, FieldProblem::Required)]);
    let mut e = raw(1);
    e.fields.retain(|(k, _)| *k != 12);
    assert_eq!(problems_of(e), [(F::Password, FieldProblem::Required)]);
    // Anche una voce senza campi ha una struttura valida.
    let mut e = raw(1);
    e.fields.clear();
    assert_eq!(
        problems_of(e),
        [
            (F::Title, FieldProblem::Required),
            (F::Password, FieldProblem::Required)
        ]
    );
    // Un titolo fatto solo di spazi non è un titolo.
    assert_eq!(
        problems_of(with_field(raw(1), 1, b"   ")),
        [(F::Title, FieldProblem::Required)]
    );
}

#[test]
fn valori_vuoti_o_non_utf8_sono_errori_di_struttura() {
    for value in [&b""[..], &[0xC3, 0x28], &[b'a', 0xFF]] {
        let e = with_field(raw(1), 1, value);
        assert_eq!(
            parse(&raw_records(&[e])).err(),
            Some(VaultError::Corrupted),
            "{value:?}"
        );
    }
}

#[test]
fn valori_fuori_regola_da_verificare() {
    use FieldProblem as P;
    let cases: &[(u8, u16, &[u8], FieldProblem)] = &[
        (1, 1, b"a\tb", P::InvalidCharacter),
        (1, 1, b"due\nrighe", P::InvalidCharacter), // a capo fuori dalle note
        (1, 2, b"a\r\nb", P::InvalidCharacter),     // \r anche nelle note
        (2, 20, b"Passaporto", P::InvalidChoice),   // scelta con maiuscola
        (2, 20, b"carta_identita_elettronica", P::InvalidChoice), // scelta di un'altra versione
        (2, 24, b"2023-02-29", P::InvalidDate),     // data inesistente
        (2, 25, b"31/12/2030", P::InvalidDate),     // altro formato
        (4, 42, b"it60x0542811101000000123456", P::InvalidIban), // non normalizzato
        (4, 42, b"IT60 X054 2811 1010 0000 0123 456", P::InvalidIban), // con spazi
        (4, 42, b"IT61X0542811101000000123456", P::InvalidIban), // cifre di controllo
        (4, 43, b"bcititmm", P::InvalidBic),        // BIC in minuscolo
    ];
    for &(kind, code, value, problem) in cases {
        let mut e = raw(1);
        e.kind = kind;
        e.fields = vec![(1, b"Titolo".to_vec())];
        match kind {
            2 => e.fields.push((20, b"passaporto".to_vec())),
            4 => e.fields.push((42, IBAN.as_bytes().to_vec())),
            _ => e.fields.push((12, b"segreta".to_vec())),
        }
        let key = FieldKey::from_code(code).unwrap();
        assert_eq!(
            problems_of(with_field(e, code, value)),
            [(key, problem)],
            "{key:?}, {value:?}"
        );
    }
    // Le note ammettono l'a capo.
    assert!(problems_of(with_field(raw(1), 2, b"due\nrighe")).is_empty());
}

#[test]
fn lunghezze_dei_valori_nei_record() {
    // 200 caratteri da 4 byte: il massimo per il titolo.
    assert!(problems_of(with_field(raw(1), 1, "😀".repeat(200).as_bytes())).is_empty());
    // Oltre il limite in caratteri, anche di molto: si legge, ed è da verificare.
    for over in ["😀".repeat(201), "a".repeat(201), "a".repeat(100_000)] {
        assert_eq!(
            problems_of(with_field(raw(1), 1, over.as_bytes())),
            [(F::Title, FieldProblem::TooLong)]
        );
    }
    // Una lunghezza dichiarata oltre i byte presenti è un errore di struttura, e non fa
    // allocare né leggere oltre la fine.
    let mut bytes = raw_records(&[raw(1)]);
    let at = 14 + 16 + 1 + 8 + 8 + 2 + 2;
    for len in [u32::MAX, 7] {
        bytes[at..at + 4].copy_from_slice(&len.to_le_bytes());
        assert_eq!(parse(&bytes).err(), Some(VaultError::Corrupted), "{len}");
    }
}

#[test]
fn allegati_nei_record() {
    let corrupted = |e: Raw| parse(&raw_records(&[e])).err() == Some(VaultError::Corrupted);
    let mut e = raw(1);
    e.attachments = vec![[2; 16], [1; 16]];
    assert!(corrupted(e));
    let mut e = raw(1);
    e.attachments = vec![[1; 16], [1; 16]];
    assert!(corrupted(e));
    let mut e = raw(1);
    e.attachments = (0..=MAX_ATTACHMENTS_PER_ENTRY)
        .map(|i| {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            id
        })
        .collect();
    assert!(corrupted(e));
}

// ---------------------------------------------------------------------------------------
// Tipi e campi: le tabelle del design (§1.2–1.3).

#[test]
fn tabelle_dei_campi_come_nel_design() {
    for kind in K::ALL {
        let fields = kind.fields();
        assert_eq!(K::from_code(kind.code()), Some(kind));
        assert!(fields.windows(2).all(|w| w[0].code() < w[1].code()));
        assert_eq!(&fields[..2], [F::Title, F::Notes]);
        let list: Vec<_> = fields
            .iter()
            .filter(|f| f.class() == FieldClass::List)
            .collect();
        assert_eq!(list, [&F::Title, &kind.subtitle()], "{kind:?}");
    }
    // Ogni chiave, salvo titolo e note, appartiene a un solo tipo.
    for key in F::ALL {
        let kinds = K::ALL.iter().filter(|k| k.fields().contains(&key)).count();
        let expected = if matches!(key, F::Title | F::Notes) {
            5
        } else {
            1
        };
        assert_eq!(kinds, expected, "{key:?}");
    }
    let secret: Vec<_> = F::ALL
        .into_iter()
        .filter(|k| k.class() == FieldClass::Secret)
        .collect();
    assert_eq!(
        secret,
        [
            F::Notes,
            F::Password,
            F::DocumentNumber,
            F::PolicyNumber,
            F::Iban
        ]
    );
    let required: Vec<_> = F::ALL.into_iter().filter(|k| k.is_required()).collect();
    assert_eq!(required, [F::Title, F::Password, F::DocumentType, F::Iban]);
    let limits: Vec<_> = F::ALL.into_iter().map(|k| (k, k.max_chars())).collect();
    assert_eq!(
        limits,
        [
            (F::Title, 200),
            (F::Notes, 10_000),
            (F::Username, 500),
            (F::Website, 500),
            (F::Password, 1_000),
            (F::DocumentType, 18),
            (F::DocumentHolder, 200),
            (F::DocumentNumber, 100),
            (F::IssuedBy, 200),
            (F::IssueDate, 10),
            (F::ExpiryDate, 10),
            (F::Insurer, 200),
            (F::PolicyType, 7),
            (F::PolicyNumber, 100),
            (F::Insured, 200),
            (F::RenewalDate, 10),
            (F::ClaimsPhone, 50),
            (F::Bank, 200),
            (F::AccountHolder, 200),
            (F::Iban, 34),
            (F::Bic, 11),
            (F::Relationship, 100),
            (F::Phone, 50),
            (F::Email, 200),
            (F::Address, 500),
        ]
    );
    assert_eq!(F::DocumentType.choices().len(), 7);
    assert_eq!(F::PolicyType.choices().len(), 6);
    assert!(F::Title.choices().is_empty());
}

#[test]
fn codici_delle_chiavi_e_dei_tipi() {
    let keys: Vec<_> = (0..=u16::MAX).filter_map(F::from_code).collect();
    assert_eq!(keys, F::ALL);
    assert!(F::ALL.windows(2).all(|w| w[0].code() < w[1].code()));
    let kinds: Vec<_> = (0..=u8::MAX).filter_map(K::from_code).collect();
    assert_eq!(kinds, K::ALL);
}

// ---------------------------------------------------------------------------------------
// Controlli sui valori in arrivo dall'interfaccia.

fn add(kind: EntryKind, pairs: &[(FieldKey, &str)]) -> Result<EntryId, EntryError> {
    Entries::new().add_at(kind, values(pairs), 1)
}

#[test]
fn titolo_e_campi_obbligatori() {
    assert_eq!(
        add(K::Password, &[(F::Password, "p")]),
        Err(invalid(&[(F::Title, FieldProblem::Required)]))
    );
    assert_eq!(
        add(K::Password, &[(F::Title, " \u{a0} "), (F::Password, "p")]),
        Err(invalid(&[(F::Title, FieldProblem::Required)]))
    );
    assert_eq!(
        add(K::Password, &[(F::Title, "t"), (F::Password, "")]),
        Err(invalid(&[(F::Password, FieldProblem::Required)]))
    );
    assert_eq!(
        add(K::Document, &[(F::Title, "t")]),
        Err(invalid(&[(F::DocumentType, FieldProblem::Required)]))
    );
    assert_eq!(
        add(K::BankAccount, &[(F::Title, "t")]),
        Err(invalid(&[(F::Iban, FieldProblem::Required)]))
    );
    // Polizza e contatto chiedono solo il titolo.
    assert!(add(K::Policy, &[(F::Title, "t")]).is_ok());
    assert!(add(K::EmergencyContact, &[(F::Title, "t")]).is_ok());
}

#[test]
fn tutti_i_problemi_insieme_in_ordine_di_chiave() {
    let err = add(
        K::BankAccount,
        &[
            (F::Bic, "BCIT"),
            (F::Password, "di un altro tipo"),
            (F::Title, &"x".repeat(201)),
            (F::Bank, "a\u{7}b"),
            (F::Bank, "di nuovo"),
        ],
    );
    assert_eq!(
        err,
        Err(invalid(&[
            (F::Title, FieldProblem::TooLong),
            (F::Password, FieldProblem::NotAllowed),
            (F::Bank, FieldProblem::InvalidCharacter),
            (F::Iban, FieldProblem::Required),
            (F::Bic, FieldProblem::InvalidBic),
        ]))
    );
    // Una chiave ripetuta, con il primo valore valido.
    assert_eq!(
        add(
            K::Password,
            &[(F::Title, "t"), (F::Password, "p"), (F::Title, "u")]
        ),
        Err(invalid(&[(F::Title, FieldProblem::Repeated)]))
    );
}

#[test]
fn limiti_in_caratteri_non_in_byte() {
    let ok = |s: &str| add(K::Password, &[(F::Title, s), (F::Password, "p")]).is_ok();
    assert!(ok(&"x".repeat(200)));
    assert!(ok(&"è".repeat(200)));
    assert!(ok(&"😀".repeat(200)));
    assert!(!ok(&"x".repeat(201)));
    assert!(!ok(&"😀".repeat(201)));
    let notes = |s: &str| {
        add(
            K::Password,
            &[(F::Title, "t"), (F::Password, "p"), (F::Notes, s)],
        )
    };
    assert!(notes(&"n".repeat(10_000)).is_ok());
    assert_eq!(
        notes(&"n".repeat(10_001)),
        Err(invalid(&[(F::Notes, FieldProblem::TooLong)]))
    );
}

#[test]
fn caratteri_di_controllo() {
    let title = |s: &str| add(K::Password, &[(F::Title, s), (F::Password, "p")]);
    for s in ["a\tb", "a\nb", "a\rb", "a\u{0}b", "a\u{7f}b", "a\u{85}b"] {
        assert_eq!(
            title(s),
            Err(invalid(&[(F::Title, FieldProblem::InvalidCharacter)])),
            "{s:?}"
        );
    }
    // Lettere, accenti, emoji e spazi vanno bene.
    assert!(title("Caffè ☕ con Zoë").is_ok());
    let notes = |s: &str| {
        add(
            K::Password,
            &[(F::Title, "t"), (F::Password, "p"), (F::Notes, s)],
        )
    };
    assert!(notes("prima riga\nseconda riga\n").is_ok());
    assert_eq!(
        notes("a\r\nb"),
        Err(invalid(&[(F::Notes, FieldProblem::InvalidCharacter)]))
    );
    assert_eq!(
        notes("a\tb"),
        Err(invalid(&[(F::Notes, FieldProblem::InvalidCharacter)]))
    );
}

#[test]
fn date() {
    let date = |s: &str| {
        add(
            K::Document,
            &[
                (F::Title, "t"),
                (F::DocumentType, "patente"),
                (F::ExpiryDate, s),
            ],
        )
    };
    for ok in [
        "2024-02-29",
        "2000-02-29",
        "0001-01-01",
        "9999-12-31",
        "2023-04-30",
    ] {
        assert!(date(ok).is_ok(), "{ok}");
    }
    for bad in [
        "2023-02-29",
        "1900-02-29",
        "2023-04-31",
        "2023-13-01",
        "2023-00-10",
        "2023-01-00",
        "0000-01-01",
        "2023-1-01",
        "2023/01/01",
        "20230101",
        "2023-01-01 ",
        "２０２３-01-01",
        "+023-01-01",
    ] {
        assert_eq!(
            date(bad),
            Err(invalid(&[(F::ExpiryDate, FieldProblem::InvalidDate)])),
            "{bad}"
        );
    }
}

#[test]
fn iban_normalizzato_e_controllato() {
    let mut e = Entries::new();
    let id = e
        .add_at(
            K::BankAccount,
            values(&[
                (F::Title, "t"),
                (F::Iban, " it60 x054 2811 1010 0000 0123 456 "),
            ]),
            1,
        )
        .unwrap();
    assert_eq!(e.get(id).unwrap().field(F::Iban), Some(IBAN));
    let iban = |s: &str| add(K::BankAccount, &[(F::Title, "t"), (F::Iban, s)]);
    // 32 caratteri (Saint Lucia) e un IBAN di 15, i più corti.
    assert!(iban("LC55HEMM000100010012001200023015").is_ok());
    assert!(iban("NO9386011117947").is_ok());
    for bad in [
        "IT61X0542811101000000123456",         // cifre di controllo sbagliate
        "IT60X0542811101000000123457",         // un carattere cambiato
        "IT60X054281110100000012345",          // un carattere in meno
        "1T60X0542811101000000123456",         // paese non di lettere
        "ITA0X0542811101000000123456",         // controllo non di cifre
        "NO938601111794",                      // 14 caratteri
        "IT60X0542811101000000123456ABCDEFGH", // 35 caratteri
        "IT60-X054-2811-1010-0000-0123-456",   // trattini
        "IT60X05428111010000001234５6",        // cifra non ASCII
    ] {
        assert_eq!(
            iban(bad),
            Err(invalid(&[(F::Iban, FieldProblem::InvalidIban)])),
            "{bad}"
        );
    }
    // Solo spazi: vuoto dopo la normalizzazione, quindi obbligatorio mancante.
    assert_eq!(
        iban("    "),
        Err(invalid(&[(F::Iban, FieldProblem::Required)]))
    );
}

#[test]
fn bic() {
    let bic = |s: &str| {
        let mut e = Entries::new();
        let id = e.add_at(
            K::BankAccount,
            values(&[(F::Title, "t"), (F::Iban, IBAN), (F::Bic, s)]),
            1,
        )?;
        Ok::<_, EntryError>(e.get(id).unwrap().field(F::Bic).unwrap().to_owned())
    };
    assert_eq!(bic("BCITITMM").unwrap(), "BCITITMM");
    assert_eq!(bic("bcit it mm 500").unwrap(), "BCITITMM500");
    for bad in [
        "BCITITM",
        "BCITITMM5",
        "BCITITMM5000",
        "BCIT-ITMM",
        "BCITITMMÈ",
    ] {
        assert_eq!(
            bic(bad),
            Err(invalid(&[(F::Bic, FieldProblem::InvalidBic)])),
            "{bad}"
        );
    }
}

#[test]
fn campi_a_scelta() {
    for choice in F::DocumentType.choices() {
        assert!(add(K::Document, &[(F::Title, "t"), (F::DocumentType, *choice)]).is_ok());
    }
    for choice in F::PolicyType.choices() {
        assert!(add(K::Policy, &[(F::Title, "t"), (F::PolicyType, *choice)]).is_ok());
    }
    for bad in ["Passaporto", "passaporto ", "carta d'identità", "auto"] {
        assert_eq!(
            add(K::Document, &[(F::Title, "t"), (F::DocumentType, bad)]),
            Err(invalid(&[(F::DocumentType, FieldProblem::InvalidChoice)])),
            "{bad}"
        );
    }
}

#[test]
fn i_valori_non_si_toccano_salvo_iban_e_bic() {
    let mut e = Entries::new();
    let id = e
        .add_at(
            K::Password,
            values(&[
                (F::Title, "  Titolo con spazi  "),
                (F::Password, " spazi anche qui "),
                (F::Username, "Maiuscole@Example.org"),
            ]),
            1,
        )
        .unwrap();
    let entry = e.get(id).unwrap();
    assert_eq!(entry.field(F::Title), Some("  Titolo con spazi  "));
    assert_eq!(entry.field(F::Password), Some(" spazi anche qui "));
    assert_eq!(entry.field(F::Username), Some("Maiuscole@Example.org"));
}

#[test]
fn un_valore_vuoto_vale_campo_non_compilato() {
    let mut e = Entries::new();
    let id = e
        .add_at(
            K::Password,
            values(&[
                (F::Title, "t"),
                (F::Password, "p"),
                (F::Notes, ""),
                (F::Website, ""),
            ]),
            1,
        )
        .unwrap();
    let entry = e.get(id).unwrap();
    assert_eq!(entry.filled().collect::<Vec<_>>(), [F::Title, F::Password]);
    assert_eq!(entry.field(F::Notes), None);
}

// ---------------------------------------------------------------------------------------
// Modifica, rimozione e limiti dell'insieme.

#[test]
fn modifica_dei_soli_campi_indicati() {
    let mut e = all_kinds();
    let id = e.iter().find(|x| x.kind() == K::Password).unwrap().id();
    e.update_at(
        id,
        values(&[(F::Password, "nuova password"), (F::Website, "")]),
        1_800_000_000,
    )
    .unwrap();
    let entry = e.get(id).unwrap();
    assert_eq!(entry.field(F::Password), Some("nuova password"));
    assert_eq!(entry.field(F::Website), None);
    assert_eq!(entry.field(F::Username), Some("mario@example.org"));
    assert_eq!(entry.field(F::Title), Some("Posta"));
    assert_eq!(entry.created(), 1_700_000_000);
    assert_eq!(entry.modified(), 1_800_000_000);
    // Un campo tolto e poi rimesso torna al suo posto, in ordine di chiave.
    e.update_at(id, values(&[(F::Website, "di nuovo")]), 1_800_000_001)
        .unwrap();
    let keys: Vec<_> = e.get(id).unwrap().filled().collect();
    assert_eq!(keys, K::Password.fields());
    assert_eq!(parse(&records(&e)).unwrap().len(), 5);
}

#[test]
fn una_modifica_non_valida_non_cambia_nulla() {
    let mut e = all_kinds();
    let id = e.iter().find(|x| x.kind() == K::BankAccount).unwrap().id();
    let before = records(&e);
    // Un cambio valido e uno no: non si applica nessuno dei due.
    assert_eq!(
        e.update_at(
            id,
            values(&[(F::Bank, "Altra banca"), (F::Iban, "IT00")]),
            2
        ),
        Err(invalid(&[(F::Iban, FieldProblem::InvalidIban)]))
    );
    // Svuotare un campo obbligatorio non si può.
    assert_eq!(
        e.update_at(id, values(&[(F::Iban, "")]), 2),
        Err(invalid(&[(F::Iban, FieldProblem::Required)]))
    );
    assert_eq!(
        e.update_at(id, values(&[(F::Password, "x")]), 2),
        Err(invalid(&[(F::Password, FieldProblem::NotAllowed)]))
    );
    assert_eq!(records(&e), before);
}

#[test]
fn voce_inesistente() {
    let mut e = all_kinds();
    let missing = EntryId::from_bytes([0xEE; 16]);
    assert!(e.get(missing).is_none());
    assert_eq!(
        e.update_at(missing, values(&[(F::Title, "t")]), 2),
        Err(EntryError::NotFound)
    );
    assert_eq!(e.remove(missing).err(), Some(EntryError::NotFound));
}

#[test]
fn rimozione() {
    let mut e = all_kinds();
    let id = e.iter().nth(2).unwrap().id();
    let removed = e.remove(id).unwrap();
    assert_eq!(removed.id(), id);
    assert!(e.get(id).is_none());
    assert_eq!(e.len(), 4);
    assert_eq!(e.remove(id).err(), Some(EntryError::NotFound));
    // Tolte tutte, i record tornano zero byte.
    let ids: Vec<_> = e.iter().map(|x| x.id()).collect();
    for id in ids {
        e.remove(id).unwrap();
    }
    assert!(e.to_records().unwrap().expose().is_empty());
}

#[test]
fn al_massimo_diecimila_voci() {
    let mut e = Entries::new();
    for i in 0..MAX_ENTRIES {
        e.add_at(
            K::Password,
            values(&[(F::Title, "t"), (F::Password, "p")]),
            i as u64,
        )
        .unwrap();
    }
    assert_eq!(
        e.add_at(
            K::Password,
            values(&[(F::Title, "t"), (F::Password, "p")]),
            0
        ),
        Err(EntryError::TooManyEntries)
    );
    let bytes = records(&e);
    let again = parse(&bytes).unwrap();
    assert_eq!(again.len(), MAX_ENTRIES);
    assert_eq!(records(&again), bytes);
}

#[test]
fn record_oltre_il_limite_del_file() {
    // 1 700 voci con 10 000 caratteri da 4 byte nelle note: 68 MB, oltre i 64 MiB.
    let mut e = Entries::new();
    let notes = "😀".repeat(10_000);
    for i in 0..1_700 {
        e.add_at(
            K::Password,
            values(&[(F::Title, "t"), (F::Password, "p"), (F::Notes, &notes)]),
            i,
        )
        .unwrap();
    }
    assert_eq!(e.to_records().err(), Some(VaultError::TooLarge));
}

#[test]
fn riferimenti_ad_allegati_mancanti() {
    let mut e = all_kinds();
    let ids: Vec<_> = e.iter().map(|x| x.id()).collect();
    let a = AttachmentId::from_bytes([0xA0; 16]);
    let b = AttachmentId::from_bytes([0xB0; 16]);
    let c = AttachmentId::from_bytes([0xC0; 16]);
    e.link_for_tests(ids[0], b);
    e.link_for_tests(ids[0], a);
    e.link_for_tests(ids[1], c);
    e.link_for_tests(ids[2], b);
    assert_eq!(e.get(ids[0]).unwrap().attachments(), [a, b]);
    let again = parse(&records(&e)).unwrap();
    assert_eq!(again.get(ids[0]).unwrap().attachments(), [a, b]);

    let index = [AttachmentInfo { id: b, size: 10 }];
    assert_eq!(e.remove_missing_attachments(&index), 2);
    assert_eq!(e.get(ids[0]).unwrap().attachments(), [b]);
    assert!(e.get(ids[1]).unwrap().attachments().is_empty());
    assert_eq!(e.get(ids[2]).unwrap().attachments(), [b]);
    assert_eq!(e.remove_missing_attachments(&index), 0);
}

#[test]
fn debug_e_messaggi_non_mostrano_i_valori() {
    let e = all_kinds();
    let entry = e.iter().find(|x| x.kind() == K::Password).unwrap();
    let debug = format!("{entry:?} {e:?}");
    for secret in ["una password lunga", "Posta", "mario@example.org", "PIN"] {
        assert!(!debug.contains(secret), "{debug}");
    }
    assert!(debug.contains("Entries { len: 5 }"));
    let err = add(
        K::Password,
        &[(F::Title, "valore riservato\t"), (F::Password, "p")],
    )
    .unwrap_err();
    let msg = err.to_string();
    assert_eq!(
        msg,
        "dati non validi: titolo contiene un carattere non ammesso"
    );
    assert!(!format!("{err:?}").contains("riservato"));
}

// ---------------------------------------------------------------------------------------
// Con la cassaforte: le voci passano per `set_records`, `save` e `unlock`.

const PARAMS: KdfParams = KdfParams {
    m_cost_kib: 8,
    t_cost: 1,
    p_cost: 1,
};
const PASSWORD: &str = "una password di prova per le voci";

struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Self {
        let id: String = crypto::random_array::<8>()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let root = std::env::temp_dir().join(format!("bp-core-voci-{id}"));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn voci_salvate_e_riaperte() {
    let tmp = Tmp::new();
    let dir = tmp.0.join("voci.bpvault");
    let (mut v, _) = create(&dir, &Password::new(PASSWORD.to_owned()), PARAMS).unwrap();
    // Una cassaforte nuova non ha voci.
    assert!(Entries::from_records(v.records()).unwrap().is_empty());
    let vault_id = v.vault_id();
    let generation = v.generation();

    let entries = all_kinds();
    v.set_records(entries.to_records().unwrap());
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    assert_eq!(v.generation(), generation + 1);
    v.lock();

    let mut v = unlock(&dir, &Password::new(PASSWORD.to_owned())).unwrap();
    assert_eq!(v.vault_id(), vault_id);
    assert_eq!(v.generation(), generation + 1);
    let mut again = Entries::from_records(v.records()).unwrap();
    assert_eq!(records(&again), records(&entries));

    // Una modifica, salvata e riletta.
    let id = again.iter().next().unwrap().id();
    again
        .update(id, values(&[(F::Title, "titolo cambiato")]))
        .unwrap();
    v.set_records(again.to_records().unwrap());
    assert_eq!(v.save(), Ok(SaveOutcome::Saved));
    v.lock();
    let v = unlock(&dir, &Password::new(PASSWORD.to_owned())).unwrap();
    let last = Entries::from_records(v.records()).unwrap();
    assert_eq!(
        last.get(id).unwrap().field(F::Title),
        Some("titolo cambiato")
    );
    assert_eq!(v.generation(), generation + 2);
    v.lock();

    // Password sbagliata: nessuna voce.
    assert_eq!(
        unlock(
            &dir,
            &Password::new("un'altra password qualsiasi".to_owned())
        )
        .err(),
        Some(VaultError::WrongPasswordOrTampered)
    );
}

#[test]
fn ogni_cassaforte_ha_il_suo_id() {
    let tmp = Tmp::new();
    let pw = Password::new(PASSWORD.to_owned());
    let (a, _) = create(&tmp.0.join("a.bpvault"), &pw, PARAMS).unwrap();
    let (b, _) = create(&tmp.0.join("b.bpvault"), &pw, PARAMS).unwrap();
    assert_ne!(a.vault_id(), b.vault_id());
}

#[test]
fn record_non_di_voci_sono_corrotti() {
    // Byte qualsiasi messi con `set_records` (come nei test del formato v1) non sono voci.
    assert_eq!(parse(b"record di prova").err(), Some(VaultError::Corrupted));
    assert_eq!(parse(b"BPRECOR").err(), Some(VaultError::Corrupted));
}

fn seeds_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/records")
}

#[test]
fn i_semi_del_fuzzing_sono_record_validi() {
    let mut seeds = 0;
    for entry in fs::read_dir(seeds_dir()).unwrap() {
        let path = entry.unwrap().path();
        let bytes = fs::read(&path).unwrap();
        let entries = parse(&bytes).unwrap();
        assert_eq!(records(&entries), bytes);
        // Il seme "da-verificare" ha solo voci da verificare, gli altri nessuna.
        let to_review = path.file_name().is_some_and(|n| n == "da-verificare");
        assert!(entries.iter().all(|e| e.needs_review() == to_review));
        seeds += 1;
    }
    assert_eq!(seeds, 4);
}

// ---------------------------------------------------------------------------------------
// NFC: sì per le classi elenco e dettaglio, no per i campi segreti (design fase 1, §1.6).

/// "Caffè" con la è scomposta (e + accento grave combinante) e composta.
const SCOMPOSTO: &str = "Caffe\u{300} d'orzo";
const COMPOSTO: &str = "Caff\u{e8} d'orzo";

/// I campi di testo libero, cioè senza scelta, data, IBAN o BIC.
fn testo_libero(key: FieldKey) -> bool {
    !matches!(
        key,
        F::DocumentType
            | F::PolicyType
            | F::IssueDate
            | F::ExpiryDate
            | F::RenewalDate
            | F::Iban
            | F::Bic
    )
}

/// Valori validi per i campi obbligatori che non sono di testo libero.
fn obbligatori(kind: EntryKind) -> Vec<(FieldKey, &'static str)> {
    match kind {
        K::Document => vec![(F::DocumentType, "patente")],
        K::BankAccount => vec![(F::Iban, IBAN)],
        _ => Vec::new(),
    }
}

#[test]
fn nfc_nei_campi_elenco_e_dettaglio_non_nei_segreti() {
    assert_ne!(SCOMPOSTO, COMPOSTO);
    let mut verificati = (0, 0);
    for kind in K::ALL {
        let mut pairs = obbligatori(kind);
        for &key in kind.fields().iter().filter(|k| testo_libero(**k)) {
            pairs.push((key, SCOMPOSTO));
        }
        let mut e = Entries::new();
        let id = e.add_at(kind, values(&pairs), 1).unwrap();
        // Anche dopo la scrittura e la rilettura dei record.
        let e = parse(&records(&e)).unwrap();
        let entry = e.get(id).unwrap();
        for &key in kind.fields().iter().filter(|k| testo_libero(**k)) {
            if key.class() == FieldClass::Secret {
                assert_eq!(entry.field(key), Some(SCOMPOSTO), "{key:?} come scritto");
                verificati.1 += 1;
            } else {
                assert_eq!(entry.field(key), Some(COMPOSTO), "{key:?} in NFC");
                verificati.0 += 1;
            }
        }
    }
    // Testo E o D: il titolo nei 5 tipi più 13 campi (2 della password, 2 del documento,
    // 3 della polizza, 2 del conto, 4 del contatto). Segreti: le note nei 5 tipi, la password,
    // il numero di documento e il numero di polizza.
    assert_eq!(verificati, (5 + 13, 5 + 3));
}

#[test]
fn nfc_anche_nelle_modifiche_e_nel_bic() {
    let mut e = Entries::new();
    let id = e
        .add_at(
            K::BankAccount,
            values(&[(F::Title, "t"), (F::Iban, IBAN), (F::Bic, "bcit it mm")]),
            1,
        )
        .unwrap();
    e.update_at(
        id,
        values(&[(F::AccountHolder, SCOMPOSTO), (F::Notes, SCOMPOSTO)]),
        2,
    )
    .unwrap();
    let entry = e.get(id).unwrap();
    assert_eq!(entry.field(F::AccountHolder), Some(COMPOSTO));
    assert_eq!(entry.field(F::Notes), Some(SCOMPOSTO));
    assert_eq!(entry.field(F::Bic), Some("BCITITMM"));
    // Il titolo già in NFC resta identico.
    assert_eq!(entry.field(F::Title), Some("t"));
}

#[test]
fn una_password_scomposta_resta_byte_per_byte() {
    // "é" scomposta e composta sono due password diverse per un sito: nessuna si converte.
    for password in [
        "cafe\u{301}-segreto",
        "caf\u{e9}-segreto",
        "\u{212b}ngstr\u{f6}m",
    ] {
        let mut e = Entries::new();
        let id = e
            .add_at(
                K::Password,
                values(&[(F::Title, "t"), (F::Password, password)]),
                1,
            )
            .unwrap();
        let e = parse(&records(&e)).unwrap();
        assert_eq!(
            e.get(id).unwrap().field(F::Password).map(str::as_bytes),
            Some(password.as_bytes())
        );
    }
}

#[test]
fn limiti_contati_dopo_la_nfc() {
    // 200 "è" scomposte: 400 caratteri scritti, 200 dopo la NFC. Il titolo li accetta.
    let mut e = Entries::new();
    let id = e
        .add_at(
            K::Password,
            values(&[(F::Title, &"e\u{300}".repeat(200)), (F::Password, "p")]),
            1,
        )
        .unwrap();
    assert_eq!(
        e.get(id).unwrap().field(F::Title),
        Some("\u{e8}".repeat(200).as_str())
    );
    // Un campo segreto non si normalizza, quindi conta i caratteri come scritti.
    assert_eq!(
        add(
            K::Password,
            &[(F::Title, "t"), (F::Password, &"e\u{301}".repeat(501))]
        ),
        Err(invalid(&[(F::Password, FieldProblem::TooLong)]))
    );
}

#[test]
fn nfc_nei_record_letti() {
    // Un campo elenco o dettaglio non in NFC si legge così com'è, byte per byte, ed è da
    // verificare: la lettura non normalizza.
    for code in [1u16, 10, 11] {
        let key = FieldKey::from_code(code).unwrap();
        assert_eq!(
            problems_of(with_field(raw(1), code, SCOMPOSTO.as_bytes())),
            [(key, FieldProblem::NotNormalized)]
        );
    }
    // Un campo segreto si salva come scritto: non in NFC è in regola.
    for code in [2u16, 12] {
        assert!(
            problems_of(with_field(raw(1), code, SCOMPOSTO.as_bytes())).is_empty(),
            "chiave {code}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Voci da verificare: le regole del contenuto valgono in aggiunta e in modifica (§1.6).

#[test]
fn le_voci_scritte_da_bp_core_non_sono_da_verificare() {
    let e = all_kinds();
    assert!(
        e.iter()
            .all(|x| !x.needs_review() && x.problems().is_empty())
    );
    assert!(
        parse(&records(&e))
            .unwrap()
            .iter()
            .all(|x| !x.needs_review())
    );
}

#[test]
fn una_voce_da_verificare_si_corregge_un_campo_alla_volta() {
    use FieldProblem as P;
    const IBAN_CON_SPAZI: &str = "IT60 X054 2811 1010 0000 0123 456";
    // Un conto scritto con regole diverse: titolo oltre il limite, intestatario non in NFC,
    // IBAN con spazi.
    let mut e = raw(1);
    e.kind = 4;
    e.fields = vec![
        (1, "t".repeat(300).into_bytes()),
        (41, SCOMPOSTO.as_bytes().to_vec()),
        (42, IBAN_CON_SPAZI.as_bytes().to_vec()),
    ];
    let mut entries = parse(&raw_records(&[e])).unwrap();
    let id = EntryId::from_bytes([1; 16]);
    let all = [
        (F::Title, P::TooLong),
        (F::AccountHolder, P::NotNormalized),
        (F::Iban, P::InvalidIban),
    ];
    assert_eq!(entries.get(id).unwrap().problems(), all);
    // Cambiare un altro campo riesce, e i campi segnalati restano come sono.
    entries
        .update_at(id, values(&[(F::Bank, "Banca")]), 2)
        .unwrap();
    assert_eq!(entries.get(id).unwrap().problems(), all);
    assert_eq!(
        entries.get(id).unwrap().field(F::Iban),
        Some(IBAN_CON_SPAZI)
    );
    // Le regole valgono per i campi indicati.
    assert_eq!(
        entries.update_at(id, values(&[(F::Title, &"t".repeat(201))]), 3),
        Err(invalid(&[(F::Title, P::TooLong)]))
    );
    // Un campo alla volta, la voce torna in regola; i valori nuovi si normalizzano.
    entries
        .update_at(id, values(&[(F::Title, "Conto")]), 3)
        .unwrap();
    assert_eq!(entries.get(id).unwrap().problems(), all[1..]);
    entries
        .update_at(id, values(&[(F::Iban, IBAN_CON_SPAZI)]), 4)
        .unwrap();
    assert_eq!(entries.get(id).unwrap().problems(), all[1..2]);
    entries
        .update_at(id, values(&[(F::AccountHolder, SCOMPOSTO)]), 5)
        .unwrap();
    let entry = entries.get(id).unwrap();
    assert!(!entry.needs_review());
    assert_eq!(entry.field(F::AccountHolder), Some(COMPOSTO));
    assert_eq!(entry.field(F::Iban), Some(IBAN));
}

#[test]
fn un_obbligatorio_mancante_non_blocca_le_modifiche() {
    let mut e = raw(1);
    e.fields.retain(|(k, _)| *k != 12);
    let mut entries = parse(&raw_records(&[e])).unwrap();
    let id = EntryId::from_bytes([1; 16]);
    entries
        .update_at(id, values(&[(F::Username, "mario")]), 2)
        .unwrap();
    assert_eq!(
        entries.get(id).unwrap().problems(),
        [(F::Password, FieldProblem::Required)]
    );
    // Svuotarlo esplicitamente resta un errore, come in ogni modifica.
    assert_eq!(
        entries.update_at(id, values(&[(F::Password, "")]), 3),
        Err(invalid(&[(F::Password, FieldProblem::Required)]))
    );
    entries
        .update_at(id, values(&[(F::Password, "nuova")]), 3)
        .unwrap();
    assert!(!entries.get(id).unwrap().needs_review());
    // Una voce nuova invece li richiede tutti.
    assert_eq!(
        add(K::Password, &[(F::Title, "t")]),
        Err(invalid(&[(F::Password, FieldProblem::Required)]))
    );
}

#[test]
fn una_modifica_senza_campi_non_cambia_i_valori() {
    // Anche con tutti i problemi possibili in una voce: la riscrittura resta identica.
    let bytes = fs::read(seeds_dir().join("da-verificare")).unwrap();
    let mut entries = parse(&bytes).unwrap();
    let dates: Vec<_> = entries.iter().map(|e| (e.id(), e.modified())).collect();
    for (id, modified) in dates {
        entries.update_at(id, Vec::new(), modified).unwrap();
    }
    assert_eq!(records(&entries), bytes);
}
