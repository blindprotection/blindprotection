//! Configurazione dell'app (design fase 1, §3.4).
//!
//! Un piccolo file JSON nella cartella di configurazione dell'app, fuori dalla cassaforte e
//! non cifrato: il percorso dell'ultima cassaforte, il tempo di blocco e l'ultima generazione
//! vista per ogni cassaforte (§3.5). Nulla del contenuto. Si scrive in modo atomico (file
//! temporaneo, `fsync`, `rename`); se non si riesce a scriverlo, la cassaforte funziona lo
//! stesso e l'interfaccia lo segnala.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::autolock::{DEFAULT_LOCK_MINUTES, LOCK_MINUTES_CHOICES};

/// Nome del file nella cartella di configurazione dell'app.
pub const CONFIG_FILE: &str = "config.json";
/// Un file più grande non è una configurazione di questa app.
const MAX_CONFIG_LEN: u64 = 1024 * 1024;
/// Al massimo tante cassaforti ricordate: oltre, si dimenticano le generazioni più basse.
const MAX_REMEMBERED: usize = 1_000;

/// Il contenuto del file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppConfig {
    /// Versione del formato del file.
    pub version: u32,
    /// La cartella dell'ultima cassaforte creata, scelta o aperta.
    pub vault_path: Option<PathBuf>,
    /// Tempo di blocco in minuti: 1, 5, 15 o 30.
    pub lock_minutes: u32,
    /// Ultima generazione vista per ogni cassaforte, per `vault_id` in esadecimale.
    pub generations: BTreeMap<String, u64>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            version: 1,
            vault_path: None,
            lock_minutes: DEFAULT_LOCK_MINUTES,
            generations: BTreeMap::new(),
        }
    }
}

/// La configurazione in memoria e il file da cui viene.
pub struct ConfigStore {
    path: Option<PathBuf>,
    config: AppConfig,
}

impl ConfigStore {
    /// Legge la configurazione. Un file che manca, illeggibile o non valido vale la
    /// configurazione predefinita: l'app riparte come al primo avvio, e il file si riscrive
    /// al primo salvataggio. Senza cartella di configurazione non si salva nulla.
    pub fn load(path: Option<PathBuf>) -> Self {
        let mut config = path
            .as_deref()
            .and_then(|p| read_config(p).ok())
            .unwrap_or_default();
        if !LOCK_MINUTES_CHOICES.contains(&config.lock_minutes) {
            config.lock_minutes = DEFAULT_LOCK_MINUTES;
        }
        Self { path, config }
    }

    pub fn get(&self) -> &AppConfig {
        &self.config
    }

    pub fn set_vault_path(&mut self, path: PathBuf) {
        self.config.vault_path = Some(path);
    }

    /// L'ultima generazione vista per questa cassaforte.
    pub fn remembered_generation(&self, vault_id: &str) -> Option<u64> {
        self.config.generations.get(vault_id).copied()
    }

    /// Ricorda la generazione più alta vista. Vero se è cambiato qualcosa.
    pub fn remember_max(&mut self, vault_id: &str, generation: u64) -> bool {
        match self.config.generations.get_mut(vault_id) {
            Some(old) if *old >= generation => false,
            Some(old) => {
                *old = generation;
                true
            }
            None => {
                self.config
                    .generations
                    .insert(vault_id.to_owned(), generation);
                self.trim_generations(vault_id);
                true
            }
        }
    }

    /// Ricorda questa generazione anche se più bassa: l'utente ha confermato di aver rimesso
    /// lui una copia più vecchia (`vault_accept_older`).
    pub fn accept_generation(&mut self, vault_id: &str, generation: u64) {
        self.config
            .generations
            .insert(vault_id.to_owned(), generation);
        self.trim_generations(vault_id);
    }

    fn trim_generations(&mut self, keep: &str) {
        while self.config.generations.len() > MAX_REMEMBERED {
            let lowest = self
                .config
                .generations
                .iter()
                .filter(|(id, _)| id.as_str() != keep)
                .min_by_key(|(_, g)| **g)
                .map(|(id, _)| id.clone());
            match lowest {
                Some(id) => {
                    self.config.generations.remove(&id);
                }
                None => break,
            }
        }
    }

    /// Scrive il file in modo atomico. Falso se non è stato possibile.
    pub fn save(&self) -> bool {
        match &self.path {
            Some(path) => write_config(path, &self.config).is_ok(),
            None => false,
        }
    }
}

fn read_config(path: &Path) -> io::Result<AppConfig> {
    let file = File::open(path)?;
    let mut text = String::new();
    file.take(MAX_CONFIG_LEN + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_CONFIG_LEN {
        return Err(io::ErrorKind::InvalidData.into());
    }
    serde_json::from_str(&text).map_err(|_| io::ErrorKind::InvalidData.into())
}

fn write_config(path: &Path, config: &AppConfig) -> io::Result<()> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(dir)?;
    let mut bytes = serde_json::to_vec_pretty(config)
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    bytes.push(b'\n');

    let tmp = path.with_extension("json.tmp");
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Solo l'utente: il file rivela dove sta la cassaforte.
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
        return result;
    }
    // La cartella si sincronizza dove il sistema lo permette: il file è comunque al suo posto.
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn senza_file_vale_la_configurazione_predefinita() {
        let dir = TempDir::new("config-vuota");
        let store = ConfigStore::load(Some(dir.path().join(CONFIG_FILE)));
        assert_eq!(store.get(), &AppConfig::default());
        assert_eq!(store.get().lock_minutes, 5);
    }

    #[test]
    fn scrittura_e_rilettura() {
        let dir = TempDir::new("config-andata-ritorno");
        let path = dir.path().join("sotto").join(CONFIG_FILE);
        let mut store = ConfigStore::load(Some(path.clone()));
        store.set_vault_path(PathBuf::from("/percorso/Famiglia.bpvault"));
        assert!(store.remember_max("aa", 3));
        assert!(store.save());
        assert!(!path.with_extension("json.tmp").exists());
        let again = ConfigStore::load(Some(path.clone()));
        assert_eq!(again.get(), store.get());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path)
                .map(|m| m.permissions().mode() & 0o777)
                .ok();
            assert_eq!(mode, Some(0o600));
        }
    }

    #[test]
    fn file_non_valido_o_tempo_non_ammesso() {
        let dir = TempDir::new("config-non-valida");
        let path = dir.path().join(CONFIG_FILE);
        for text in ["{", "[]", "null", "\"testo\""] {
            assert!(fs::write(&path, text).is_ok());
            assert_eq!(
                ConfigStore::load(Some(path.clone())).get(),
                &AppConfig::default()
            );
        }
        assert!(fs::write(&path, r#"{"lockMinutes": 0, "futuro": 1}"#).is_ok());
        let store = ConfigStore::load(Some(path.clone()));
        assert_eq!(store.get().lock_minutes, 5, "niente \"mai\"");
        assert!(fs::write(&path, r#"{"lockMinutes": 15}"#).is_ok());
        assert_eq!(ConfigStore::load(Some(path.clone())).get().lock_minutes, 15);
        let big = format!("{{\"x\":\"{}\"}}", "a".repeat(2 * 1024 * 1024));
        assert!(fs::write(&path, big).is_ok());
        assert_eq!(ConfigStore::load(Some(path)).get(), &AppConfig::default());
    }

    #[test]
    fn la_generazione_ricordata_non_scende_salvo_conferma() {
        let mut store = ConfigStore::load(None);
        assert!(store.remember_max("aa", 5));
        assert!(!store.remember_max("aa", 4));
        assert!(!store.remember_max("aa", 5));
        assert_eq!(store.remembered_generation("aa"), Some(5));
        store.accept_generation("aa", 2);
        assert_eq!(store.remembered_generation("aa"), Some(2));
        assert_eq!(store.remembered_generation("bb"), None);
    }

    #[test]
    fn senza_cartella_non_si_salva() {
        assert!(!ConfigStore::load(None).save());
        let dir = TempDir::new("config-bloccata");
        // Al posto della cartella di configurazione c'è un file: la scrittura fallisce.
        let blocker = dir.path().join("occupato");
        assert!(fs::write(&blocker, b"x").is_ok());
        let store = ConfigStore::load(Some(blocker.join(CONFIG_FILE)));
        assert!(!store.save());
    }

    #[test]
    fn le_cassaforti_ricordate_hanno_un_limite() {
        let mut store = ConfigStore::load(None);
        for i in 0..(MAX_REMEMBERED + 10) {
            store.remember_max(&format!("{i:032x}"), i as u64 + 100);
        }
        assert_eq!(store.get().generations.len(), MAX_REMEMBERED);
        // Si dimenticano le generazioni più basse, mai quella appena vista.
        store.accept_generation("nuova", 0);
        assert_eq!(store.remembered_generation("nuova"), Some(0));
        assert_eq!(store.get().generations.len(), MAX_REMEMBERED);
    }
}
