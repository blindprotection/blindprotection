//! Guscio Tauri di Blind Protection (design fase 1, §2–4, §8).
//!
//! Il guscio è l'unico a tenere la cassaforte aperta ed espone all'interfaccia solo i comandi
//! del design, ognuno con il suo permesso. La logica sta in moduli testabili senza Tauri
//! ([`session`], [`autolock`], [`clipboard`], [`config`]); qui c'è solo il collegamento:
//! comandi, eventi, il thread del blocco automatico e la chiusura della finestra.

mod autolock;
mod clipboard;
mod clock;
#[cfg(test)]
mod command_list;
mod commands;
mod config;
mod dto;
mod errors;
mod session;

#[cfg(test)]
mod permissions_tests;
#[cfg(test)]
mod test_support;

use std::sync::{Arc, OnceLock};
use std::thread::{self, ThreadId};
use std::time::Duration;

use bp_core::KdfParams;
use tauri::{AppHandle, Emitter, Manager, RunEvent, WindowEvent};

use crate::autolock::LockReason;
use crate::clipboard::ClipboardAccess;
use crate::clock::SystemClock;
use crate::config::{CONFIG_FILE, ConfigStore};
use crate::dto::VaultLocked;
use crate::session::{Notifier, Shell};

/// Ogni quanto gira il thread del guscio: gli appunti scaduti a ogni giro, il blocco ogni
/// 5 secondi.
const TICK: Duration = Duration::from_secs(1);

/// Il thread principale: su macOS gli appunti si usano solo da lì (design §4).
static MAIN_THREAD: OnceLock<ThreadId> = OnceLock::new();

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = MAIN_THREAD.set(thread::current().id());
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let handle = app.handle().clone();
            let config_path = app
                .path()
                .app_config_dir()
                .ok()
                .map(|dir| dir.join(CONFIG_FILE));
            let shell = Arc::new(Shell::new(
                ConfigStore::load(config_path),
                Box::new(SystemClock),
                KdfParams::default(),
                clipboard_access(&handle),
                Box::new(TauriNotifier(handle)),
            ));
            app.manage(Arc::clone(&shell));
            thread::Builder::new()
                .name("blocco-automatico".to_owned())
                .spawn(move || {
                    loop {
                        thread::sleep(TICK);
                        shell.tick();
                    }
                })?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { .. } = event {
                lock_on_close(window.app_handle());
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::app_status,
            commands::vault_choose_location,
            commands::vault_create,
            commands::vault_open_other,
            commands::vault_unlock,
            commands::vault_accept_older,
            commands::vault_lock,
            commands::vault_save_copy,
            commands::entry_list,
            commands::entry_get,
            commands::entry_add,
            commands::entry_update,
            commands::entry_delete,
            commands::field_reveal,
            commands::field_copy,
            commands::activity,
        ])
        .build(tauri::generate_context!());
    match app {
        Ok(app) => app.run(|handle, event| {
            if let RunEvent::Exit = event {
                lock_on_close(handle);
            }
        }),
        Err(err) => startup_failed(&err),
    }
}

/// Chiusura della finestra o uscita dall'app: la cassaforte si blocca e gli appunti si
/// svuotano (§3.1, §4).
fn lock_on_close(app: &AppHandle) {
    if let Some(shell) = app.try_state::<Arc<Shell>>() {
        shell.lock(LockReason::WindowClosed);
    }
}

// L'errore di Tauri riguarda l'avvio dell'app e non contiene dati dell'utente.
#[allow(clippy::print_stderr)]
fn startup_failed(err: &tauri::Error) -> ! {
    eprintln!("Blind Protection non è riuscita ad avviarsi: {err}");
    std::process::exit(1);
}

/// Gli eventi del §2.4 verso l'interfaccia.
struct TauriNotifier(AppHandle);

impl Notifier for TauriNotifier {
    fn vault_locked(&self, event: &VaultLocked) {
        let _ = self.0.emit("vault-locked", event.clone());
    }

    fn save_warning(&self) {
        let _ = self.0.emit("save-warning", ());
    }
}

#[cfg(not(target_os = "macos"))]
fn clipboard_access(_app: &AppHandle) -> Box<dyn ClipboardAccess> {
    Box::new(clipboard::DirectClipboard::new(clipboard::system_backend()))
}

#[cfg(target_os = "macos")]
fn clipboard_access(app: &AppHandle) -> Box<dyn ClipboardAccess> {
    Box::new(main_thread::MainThreadClipboard::new(app.clone()))
}

/// Su macOS le chiamate agli appunti passano dal thread principale, come quelle di AppKit per
/// l'interfaccia (§4).
#[cfg(target_os = "macos")]
mod main_thread {
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread;
    use std::time::Duration;

    use tauri::AppHandle;
    use zeroize::Zeroizing;

    use super::MAIN_THREAD;
    use crate::clipboard::{self, Clipboard, ClipboardAccess, ClipboardError};

    /// Quanto aspettare il thread principale prima di rinunciare.
    const TIMEOUT: Duration = Duration::from_secs(5);

    pub struct MainThreadClipboard {
        app: AppHandle,
        inner: Arc<Mutex<Clipboard>>,
    }

    impl MainThreadClipboard {
        pub fn new(app: AppHandle) -> Self {
            Self {
                app,
                inner: Arc::new(Mutex::new(Clipboard::new(clipboard::system_backend()))),
            }
        }

        /// Esegue `task` sul thread principale e ne aspetta il risultato. Se è già il thread
        /// principale, lo esegue subito.
        fn on_main<T: Send + 'static>(
            &self,
            task: impl FnOnce(&mut Clipboard) -> Result<T, ClipboardError> + Send + 'static,
        ) -> Result<T, ClipboardError> {
            let inner = Arc::clone(&self.inner);
            let run = move || task(&mut inner.lock().unwrap_or_else(|p| p.into_inner()));
            if MAIN_THREAD.get() == Some(&thread::current().id()) {
                return run();
            }
            let (sender, receiver) = mpsc::sync_channel(1);
            self.app
                .run_on_main_thread(move || {
                    let _ = sender.send(run());
                })
                .map_err(|_| ClipboardError::Unavailable)?;
            receiver
                .recv_timeout(TIMEOUT)
                .map_err(|_| ClipboardError::Unavailable)?
        }
    }

    impl ClipboardAccess for MainThreadClipboard {
        fn copy(&self, value: Zeroizing<String>) -> Result<u64, ClipboardError> {
            self.on_main(move |c| c.copy(&value))
        }

        fn clear_if_ours(&self, only: Option<u64>) -> Result<bool, ClipboardError> {
            self.on_main(move |c| c.clear_if_ours(only))
        }
    }
}
