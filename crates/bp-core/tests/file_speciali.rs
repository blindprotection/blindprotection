//! FIFO al posto dei file della cassaforte: rifiutate senza bloccare (design §2).
//!
//! È un binario di test separato, con un solo test, perché crea le FIFO lanciando `mkfifo`:
//! tra `fork` ed `exec` il processo figlio eredita i descrittori aperti, compreso un `.lock`
//! bloccato, e un altro test in parallelo vedrebbe un falso `AlreadyOpen`. Qui le FIFO si
//! creano solo quando nessuna cassaforte è aperta.

#![cfg(unix)]

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use bp_core::{KdfParams, Password, SaveOutcome, SecretBytes, VaultError, create, unlock};

    fn pw() -> Password {
        Password::new("password delle FIFO".to_owned())
    }

    fn mkfifo(path: &Path) {
        let ok = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap()
            .success();
        assert!(ok, "mkfifo non riuscito");
    }

    /// Esegue `f` in un altro thread: se non termina entro 10 secondi, la lettura si è
    /// bloccata sulla FIFO e il test fallisce invece di restare appeso.
    fn senza_bloccarsi<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(Duration::from_secs(10))
            .expect("bloccato su una FIFO")
    }

    #[test]
    fn fifo_al_posto_di_vault_lock_e_allegati() {
        // Parametri di produzione minimi: i limiti bassi dei test unitari qui non valgono.
        let params = KdfParams {
            m_cost_kib: 19_456,
            t_cost: 2,
            p_cost: 1,
        };
        let root = std::env::temp_dir().join(format!("bp-core-fifo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        let dir: PathBuf = root.join("fifo.bpvault");

        let (mut v, _) = create(&dir, &pw(), params).unwrap();
        let (_, esito) = v
            .add_attachment(SecretBytes::new(b"documento".to_vec()))
            .unwrap();
        assert_eq!(esito, SaveOutcome::Saved);
        v.lock();
        let allegato = fs::read_dir(dir.join("allegati"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();

        // `vault`.
        let vault = dir.join("vault");
        let salvato = root.join("vault-salvato");
        fs::rename(&vault, &salvato).unwrap();
        mkfifo(&vault);
        let d = dir.clone();
        let r = senza_bloccarsi(move || unlock(&d, &pw()).err());
        assert_eq!(r, Some(VaultError::NotAVault));
        fs::remove_file(&vault).unwrap();
        fs::rename(&salvato, &vault).unwrap();

        // `.lock`.
        let lock = dir.join(".lock");
        let _ = fs::remove_file(&lock);
        mkfifo(&lock);
        let d = dir.clone();
        let r = senza_bloccarsi(move || unlock(&d, &pw()).err());
        assert_eq!(r, Some(VaultError::NotAVault));
        fs::remove_file(&lock).unwrap();

        // Un `.bpatt`.
        let salvato = root.join("allegato-salvato");
        fs::rename(&allegato, &salvato).unwrap();
        mkfifo(&allegato);
        let d = dir.clone();
        let r = senza_bloccarsi(move || {
            let v = unlock(&d, &pw()).unwrap();
            let id = v.attachments()[0].id;
            v.read_attachment(id).err()
        });
        assert_eq!(r, Some(VaultError::AttachmentCorrupted));
        fs::remove_file(&allegato).unwrap();
        fs::rename(&salvato, &allegato).unwrap();

        let v = unlock(&dir, &pw()).unwrap();
        let id = v.attachments()[0].id;
        assert_eq!(v.read_attachment(id).unwrap().expose(), b"documento");
        drop(v);
        fs::remove_dir_all(&root).unwrap();
    }
}
