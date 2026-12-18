//! File degli allegati `allegati/<id>.bpatt` (design §7.2, §7.4, §7.6).
//!
//! ```text
//! 0   8   magic "BPATTACH"
//! 8   2   versione = 1
//! 10  2   flag = 0
//! 12  16  vault_id
//! 28  16  id dell'allegato
//! 44  24  nonce
//! 68  8   lunghezza del contenuto cifrato
//! 76  n   XChaCha20-Poly1305(chiave dell'allegato, nonce, AAD = byte 0..76) di:
//!         u64 lunghezza reale ‖ dati ‖ zeri fino alla dimensione Padmé (minimo 4096)
//! ```

use std::fs::{self, FileTimes};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use zeroize::Zeroizing;

use crate::crypto::{self, KEY_LEN, NONCE_LEN, TAG_LEN};
use crate::error::VaultError;
use crate::secret::SecretBytes;
use crate::storage;

pub(crate) const MAGIC: [u8; 8] = *b"BPATTACH";
pub(crate) const VERSION: u16 = 1;
pub(crate) const HEADER_LEN: usize = 76;
/// Dimensione massima dei dati di un allegato (design §7.2).
pub(crate) const MAX_ATTACHMENT_LEN: usize = 64 * 1024 * 1024;
const MIN_BODY_LEN: usize = 4096;
const EXTENSION: &str = "bpatt";
const TMP_EXTENSION: &str = "tmp";
/// Inizio dei file "._" che macOS crea per gli attributi estesi sui dischi senza quegli
/// attributi, come exFAT e FAT32 (design della beta, §4.9). Non sono mai della cassaforte.
pub(crate) const APPLE_DOUBLE_PREFIX: &str = "._";

/// 1° gennaio 2000 00:00:00 UTC: data di modifica e di accesso di ogni `.bpatt` (§7.2).
pub(crate) fn constant_file_time() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(946_684_800)
}

/// Arrotondamento Padmé (Nikitin et al., "Reducing Metadata Leakage from Encrypted Files
/// and Communication with PURBs", 2019): spreco massimo circa 12 %.
fn padme(len: u64) -> u64 {
    if len < 2 {
        return len;
    }
    let e = 63 - len.leading_zeros(); // ⌊log2 len⌋
    let s = 32 - e.leading_zeros(); // ⌊log2 e⌋ + 1
    let last_bits = e - s;
    let mask = (1u64 << last_bits) - 1;
    (len + mask) & !mask
}

/// Dimensione del testo in chiaro per `data_len` byte di dati.
pub(crate) fn padded_body_len(data_len: usize) -> Option<usize> {
    if data_len > MAX_ATTACHMENT_LEN {
        return None;
    }
    let len = u64::try_from(data_len.checked_add(8)?).ok()?;
    let padded = usize::try_from(padme(len)).ok()?;
    Some(padded.max(MIN_BODY_LEN))
}

fn max_body_len() -> usize {
    padded_body_len(MAX_ATTACHMENT_LEN).unwrap_or(usize::MAX)
}

/// Lunghezze che `padded_body_len` può produrre.
fn is_canonical_body_len(len: usize) -> bool {
    len >= MIN_BODY_LEN
        && len <= max_body_len()
        && (len == MIN_BODY_LEN || padme(len as u64) == len as u64)
}

/// Intestazione di un file allegato.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AttachmentHeader {
    pub(crate) vault_id: [u8; 16],
    pub(crate) id: [u8; 16],
    pub(crate) nonce: [u8; NONCE_LEN],
    pub(crate) content_len: u64,
}

fn take<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], VaultError> {
    let err = VaultError::AttachmentCorrupted;
    let end = offset.checked_add(N).ok_or(err)?;
    <[u8; N]>::try_from(bytes.get(offset..end).ok_or(err)?).map_err(|_| err)
}

impl AttachmentHeader {
    pub(crate) fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[..8].copy_from_slice(&MAGIC);
        out[8..10].copy_from_slice(&VERSION.to_le_bytes());
        // flag (10..12) = 0
        out[12..28].copy_from_slice(&self.vault_id);
        out[28..44].copy_from_slice(&self.id);
        out[44..68].copy_from_slice(&self.nonce);
        out[68..76].copy_from_slice(&self.content_len.to_le_bytes());
        out
    }

    /// Legge e valida i primi 76 byte di `bytes`.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, VaultError> {
        let err = VaultError::AttachmentCorrupted;
        if take::<8>(bytes, 0)? != MAGIC {
            return Err(err);
        }
        let version = u16::from_le_bytes(take(bytes, 8)?);
        if version != VERSION {
            return Err(VaultError::UnsupportedVersion(version));
        }
        if u16::from_le_bytes(take(bytes, 10)?) != 0 {
            return Err(err);
        }
        let header = Self {
            vault_id: take(bytes, 12)?,
            id: take(bytes, 28)?,
            nonce: take(bytes, 44)?,
            content_len: u64::from_le_bytes(take(bytes, 68)?),
        };
        let body_len = usize::try_from(header.content_len)
            .ok()
            .and_then(|l| l.checked_sub(TAG_LEN))
            .ok_or(err)?;
        if !is_canonical_body_len(body_len) {
            return Err(err);
        }
        Ok(header)
    }
}

/// Testo in chiaro di un allegato, in un buffer azzerabile di capacità esatta.
pub(crate) fn encode_body(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let total = padded_body_len(data.len()).ok_or(VaultError::TooLarge)?;
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    out.extend_from_slice(&(data.len() as u64).to_le_bytes());
    out.extend_from_slice(data);
    out.resize(total, 0);
    Ok(out)
}

/// Verifica la forma canonica del testo in chiaro e restituisce la lunghezza dei dati.
pub(crate) fn parse_body(plain: &[u8]) -> Result<usize, VaultError> {
    let err = VaultError::AttachmentCorrupted;
    let len = usize::try_from(u64::from_le_bytes(take(plain, 0)?)).map_err(|_| err)?;
    if padded_body_len(len) != Some(plain.len()) {
        return Err(err);
    }
    let padding = plain.get(8 + len..).ok_or(err)?;
    if padding.iter().any(|b| *b != 0) {
        return Err(err);
    }
    Ok(len)
}

fn hex(id: &[u8; 16]) -> String {
    use std::fmt::Write as _;
    id.iter().fold(String::with_capacity(32), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Id dal nome di un file `<32 cifre esadecimali minuscole>.<estensione>`.
fn id_from_file_name(name: &str, extension: &str) -> Option<[u8; 16]> {
    let stem = name.strip_suffix(extension)?.strip_suffix('.')?;
    if stem.len() != 32
        || !stem
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut id = [0u8; 16];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(stem.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(id)
}

pub(crate) fn dir_of(vault_dir: &Path) -> PathBuf {
    vault_dir.join(storage::ATTACHMENTS_DIR)
}

pub(crate) fn path_of(vault_dir: &Path, id: &[u8; 16]) -> PathBuf {
    dir_of(vault_dir).join(format!("{}.{EXTENSION}", hex(id)))
}

/// `allegati/` deve essere una cartella vera: un collegamento simbolico porterebbe
/// gli allegati altrove. `Ok(false)` se manca.
fn dir_exists(vault_dir: &Path) -> Result<bool, VaultError> {
    match fs::symlink_metadata(dir_of(vault_dir)) {
        Ok(m) if m.file_type().is_dir() => Ok(true),
        Ok(_) => Err(VaultError::NotAVault),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Crea `allegati/` (0700) se manca, per esempio in una cassaforte copiata a mano.
fn ensure_dir(vault_dir: &Path) -> Result<(), VaultError> {
    if dir_exists(vault_dir)? {
        return Ok(());
    }
    // Su Unix con i permessi 0700; su Windows il costruttore non cambia, quindi senza `mut`.
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
    };
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();
    builder.create(dir_of(vault_dir))?;
    Ok(())
}

/// Scrive l'allegato in modo atomico (`.tmp`, date costanti, fsync, `rename`, fsync della cartella).
/// Restituisce il percorso del `.bpatt`. Non sovrascrive mai un file esistente.
pub(crate) fn write(
    vault_dir: &Path,
    vault_id: &[u8; 16],
    id: &[u8; 16],
    key: &[u8; KEY_LEN],
    data: &[u8],
) -> Result<PathBuf, VaultError> {
    let mut body = encode_body(data)?;
    let header = AttachmentHeader {
        vault_id: *vault_id,
        id: *id,
        nonce: crypto::random_array()?,
        content_len: (body.len() + TAG_LEN) as u64,
    };
    let header_bytes = header.to_bytes();
    let tag = crypto::seal_in_place(key, &header.nonce, &header_bytes, &mut body[..])?;

    ensure_dir(vault_dir)?;
    let dir = dir_of(vault_dir);
    let final_path = path_of(vault_dir, id);
    if final_path.exists() {
        return Err(VaultError::Io(io::ErrorKind::AlreadyExists));
    }
    let tmp = dir.join(format!("{}.{TMP_EXTENSION}", hex(id)));
    storage::remove_if_exists(&tmp)?;
    let written = (|| -> io::Result<()> {
        let mut file = storage::create_private(&tmp)?;
        file.write_all(&header_bytes)?;
        file.write_all(&body)?;
        file.write_all(&tag)?;
        let time = constant_file_time();
        file.set_times(FileTimes::new().set_accessed(time).set_modified(time))?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &final_path)?;
        storage::sync_dir(&dir)
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(final_path)
}

/// Legge, verifica e decifra un allegato. `expected_len` viene dall'indice.
pub(crate) fn read(
    vault_dir: &Path,
    vault_id: &[u8; 16],
    id: &[u8; 16],
    key: &[u8; KEY_LEN],
    expected_len: u64,
) -> Result<SecretBytes, VaultError> {
    let corrupted = VaultError::AttachmentCorrupted;
    if !dir_exists(vault_dir)? {
        return Err(VaultError::AttachmentMissing);
    }
    // Solo file regolari: una FIFO bloccherebbe la lettura, un collegamento porterebbe altrove.
    let mut file = match storage::open_regular(&path_of(vault_dir, id), corrupted) {
        Ok(f) => f,
        Err(VaultError::Io(io::ErrorKind::NotFound)) => return Err(VaultError::AttachmentMissing),
        Err(e) => return Err(e),
    };
    let file_len = file.metadata()?.len();
    if file_len > (HEADER_LEN + max_body_len() + TAG_LEN) as u64 {
        return Err(corrupted);
    }

    let mut header_bytes = [0u8; HEADER_LEN];
    file.read_exact(&mut header_bytes)
        .map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof => corrupted,
            kind => VaultError::Io(kind),
        })?;
    let header = AttachmentHeader::parse(&header_bytes)?;
    if header.vault_id != *vault_id || header.id != *id {
        return Err(corrupted);
    }
    if file_len != HEADER_LEN as u64 + header.content_len {
        return Err(corrupted);
    }
    let content_len = usize::try_from(header.content_len).map_err(|_| corrupted)?;
    let body_len = content_len.checked_sub(TAG_LEN).ok_or(corrupted)?;

    // Il contenuto cifrato si legge direttamente nel buffer azzerabile dove verrà decifrato.
    let mut buffer = Zeroizing::new(vec![0u8; content_len]);
    file.read_exact(&mut buffer[..])
        .map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof => corrupted,
            kind => VaultError::Io(kind),
        })?;
    let mut extra = [0u8; 1];
    if file.read(&mut extra)? != 0 {
        return Err(corrupted);
    }

    let (body, tag) = buffer.split_at_mut(body_len);
    let tag: [u8; TAG_LEN] = (&*tag).try_into().map_err(|_| corrupted)?;
    crypto::open_in_place(key, &header.nonce, &header_bytes, body, &tag).map_err(|_| corrupted)?;

    let len = parse_body(body)?;
    if len as u64 != expected_len {
        return Err(corrupted);
    }
    // I dati si spostano all'inizio dello stesso buffer: nessuna copia fuori dalla memoria azzerabile.
    buffer.copy_within(8..8 + len, 0);
    buffer.truncate(len);
    Ok(SecretBytes::from_zeroizing(buffer))
}

/// Legge così com'è, cifrato, il file di un allegato, con gli stessi controlli di [`read`]
/// sul file: regolare, in una cartella `allegati/` vera, entro la dimensione massima. Non lo
/// decifra: lo controlla chi lo usa (la copia, design della beta §4.3).
pub(crate) fn read_raw(vault_dir: &Path, id: &[u8; 16]) -> Result<Vec<u8>, VaultError> {
    let corrupted = VaultError::AttachmentCorrupted;
    if !dir_exists(vault_dir)? {
        return Err(VaultError::AttachmentMissing);
    }
    let max = HEADER_LEN + max_body_len() + TAG_LEN;
    match storage::read_capped(&path_of(vault_dir, id), max, corrupted, corrupted) {
        Err(VaultError::Io(io::ErrorKind::NotFound)) => Err(VaultError::AttachmentMissing),
        other => other,
    }
}

/// Contenuto di `allegati/`: id dei `.bpatt` e dei `.tmp` con nome valido.
pub(crate) struct DirListing {
    pub(crate) attachments: Vec<[u8; 16]>,
    pub(crate) temporaries: Vec<PathBuf>,
}

pub(crate) fn list(vault_dir: &Path) -> Result<DirListing, VaultError> {
    let mut listing = DirListing {
        attachments: Vec::new(),
        temporaries: Vec::new(),
    };
    if !dir_exists(vault_dir)? {
        return Ok(listing);
    }
    let entries = fs::read_dir(dir_of(vault_dir))?;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        // I file "._" (§4.9 del design della beta) non sono allegati, orfani né temporanei,
        // anche quando dopo "._" c'è il nome di un allegato: non si contano e non si cancellano.
        if name.starts_with(APPLE_DOUBLE_PREFIX) {
            continue;
        }
        if let Some(id) = id_from_file_name(name, EXTENSION) {
            listing.attachments.push(id);
        } else if id_from_file_name(name, TMP_EXTENSION).is_some() {
            listing.temporaries.push(entry.path());
        }
    }
    Ok(listing)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padme_proprieta() {
        let mut precedente = 0;
        for len in (0..200_000usize).chain([MAX_ATTACHMENT_LEN - 1, MAX_ATTACHMENT_LEN]) {
            let p = padded_body_len(len).unwrap();
            assert!(p >= len + 8 && p >= MIN_BODY_LEN);
            assert!(p >= precedente, "monotona");
            precedente = p;
            assert!(is_canonical_body_len(p), "{len} → {p}");
            assert_eq!(padme(padme((len + 8) as u64)), padme((len + 8) as u64));
            if len + 8 > MIN_BODY_LEN {
                // Spreco massimo circa 12 %.
                assert!((p - (len + 8)) as f64 / ((len + 8) as f64) < 0.12, "{len}");
            }
        }
        assert_eq!(padded_body_len(MAX_ATTACHMENT_LEN + 1), None);
        assert_eq!(padded_body_len(0), Some(4096));
        assert_eq!(padded_body_len(4088), Some(4096));
        assert_eq!(padded_body_len(4089), Some(4352));
    }

    #[test]
    fn corpo_andata_e_ritorno() {
        for len in [0usize, 1, 4088, 4089, 10_000] {
            let data = vec![0xAB; len];
            let body = encode_body(&data).unwrap();
            assert_eq!(body.len(), body.capacity());
            assert_eq!(parse_body(&body), Ok(len));
        }
    }

    #[test]
    fn corpo_non_canonico_rifiutato() {
        let body = encode_body(b"dati").unwrap().to_vec();
        let c = Err(VaultError::AttachmentCorrupted);
        let mut b = body.clone();
        *b.last_mut().unwrap() = 1;
        assert_eq!(parse_body(&b), c);
        let mut b = body.clone();
        b.extend_from_slice(&[0; 256]);
        assert_eq!(parse_body(&b), c);
        let mut b = body.clone();
        b[..8].copy_from_slice(&5000u64.to_le_bytes());
        assert_eq!(parse_body(&b), c);
        assert_eq!(parse_body(&body[..7]), c);
    }

    #[test]
    fn intestazione_andata_e_ritorno_e_layout() {
        let h = AttachmentHeader {
            vault_id: [1; 16],
            id: [2; 16],
            nonce: [3; 24],
            content_len: 4096 + 16,
        };
        let b = h.to_bytes();
        assert_eq!(&b[..8], b"BPATTACH");
        assert_eq!(&b[8..12], &[1, 0, 0, 0]);
        assert_eq!(&b[12..28], &[1; 16]);
        assert_eq!(&b[28..44], &[2; 16]);
        assert_eq!(&b[44..68], &[3; 24]);
        assert_eq!(&b[68..76], &4112u64.to_le_bytes());
        assert_eq!(AttachmentHeader::parse(&b), Ok(h));
    }

    #[test]
    fn intestazione_non_valida() {
        let h = AttachmentHeader {
            vault_id: [1; 16],
            id: [2; 16],
            nonce: [3; 24],
            content_len: 4112,
        };
        let b = h.to_bytes();
        let c = Err(VaultError::AttachmentCorrupted);
        for len in 0..HEADER_LEN {
            assert!(AttachmentHeader::parse(&b[..len]).is_err());
        }
        let mut x = b;
        x[0] = b'X';
        assert_eq!(AttachmentHeader::parse(&x), c);
        let mut x = b;
        x[8] = 2;
        assert_eq!(
            AttachmentHeader::parse(&x),
            Err(VaultError::UnsupportedVersion(2))
        );
        let mut x = b;
        x[11] = 1;
        assert_eq!(AttachmentHeader::parse(&x), c);
        for len in [0u64, 16, 4111, 4113, 4096 + 16 + 100, u64::MAX] {
            let mut x = b;
            x[68..76].copy_from_slice(&len.to_le_bytes());
            assert_eq!(AttachmentHeader::parse(&x), c, "len {len}");
        }
    }

    #[test]
    fn nomi_dei_file() {
        let id = [0xAB; 16];
        let name = format!("{}.bpatt", hex(&id));
        assert_eq!(name.len(), 38);
        assert_eq!(id_from_file_name(&name, EXTENSION), Some(id));
        assert_eq!(id_from_file_name(&name.to_uppercase(), EXTENSION), None);
        assert_eq!(id_from_file_name("abc.bpatt", EXTENSION), None);
        assert_eq!(
            id_from_file_name(&format!("{}.tmp", hex(&id)), EXTENSION),
            None
        );
        assert_eq!(
            id_from_file_name(&format!("{}.tmp", hex(&id)), TMP_EXTENSION),
            Some(id)
        );
    }
}
