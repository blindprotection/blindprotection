//! I comandi Tauri (design fase 1, §2.3): funzioni sottili sopra [`Shell`], dove sta la
//! logica. Le finestre di sistema le apre il Rust, e all'interfaccia arriva solo il nome
//! della cassaforte, mai il percorso (§2.5).
//!
//! I comandi senza `async` girano sul thread principale; quelli con Argon2id o con una
//! finestra di sistema girano in un thread a parte, così l'interfaccia non si blocca.

use std::path::PathBuf;
use std::sync::Arc;

use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::DialogExt;

use crate::autolock::LockReason;
use crate::dto::{
    AppStatus, ChosenVault, CopyResult, CreateResult, EntryDetail, EntryResult, EntryRow,
    FieldInput, SaveReport, SecretInput, Text, UnlockResult,
};
use crate::errors::CommandError;
use crate::session::{DEFAULT_VAULT_FILE_NAME, Shell, copy_file_name};

type ShellState<'a> = State<'a, Arc<Shell>>;
type CommandResult<T> = Result<T, CommandError>;

/// Esegue un lavoro lungo fuori dal thread dell'interfaccia.
async fn blocking<T: Send + 'static>(
    task: impl FnOnce() -> CommandResult<T> + Send + 'static,
) -> CommandResult<T> {
    tauri::async_runtime::spawn_blocking(task)
        .await
        .map_err(|_| CommandError::internal())?
}

#[tauri::command]
pub fn app_status(shell: ShellState<'_>) -> AppStatus {
    shell.app_status()
}

/// "Scegli dove salvarla" (§6.1): la finestra di sistema, con la cartella Documenti e il nome
/// `Blind Protection.bpvault` proposti. `None` se l'utente annulla.
#[tauri::command]
pub async fn vault_choose_location(
    app: AppHandle,
    shell: ShellState<'_>,
) -> CommandResult<Option<String>> {
    let shell = Arc::clone(&shell);
    blocking(move || match pick_create_location(&app) {
        Some(path) => shell.set_create_location(path).map(Some),
        None => Ok(None),
    })
    .await
}

#[tauri::command]
pub async fn vault_create(
    shell: ShellState<'_>,
    password: SecretInput,
    confirmation: SecretInput,
) -> CommandResult<CreateResult> {
    let shell = Arc::clone(&shell);
    blocking(move || shell.create(password, confirmation)).await
}

/// "Apri un'altra cassaforte": la sceglie e la ricorda, senza aprirla. `None` se l'utente
/// annulla.
#[tauri::command]
pub async fn vault_open_other(
    app: AppHandle,
    shell: ShellState<'_>,
) -> CommandResult<Option<ChosenVault>> {
    let shell = Arc::clone(&shell);
    blocking(move || match pick_existing_vault(&app) {
        Some(path) => shell.remember_vault(path).map(Some),
        None => Ok(None),
    })
    .await
}

#[tauri::command]
pub async fn vault_unlock(
    shell: ShellState<'_>,
    password: SecretInput,
) -> CommandResult<UnlockResult> {
    let shell = Arc::clone(&shell);
    blocking(move || shell.unlock(password)).await
}

/// "Ho rimesso io una copia" (§3.5). Restituisce se la configurazione è stata scritta.
#[tauri::command]
pub fn vault_accept_older(shell: ShellState<'_>) -> CommandResult<bool> {
    shell.accept_older()
}

#[tauri::command]
pub fn vault_lock(shell: ShellState<'_>) {
    shell.lock(LockReason::Manual);
}

/// "Salva una copia" (design della beta, §4.4): la finestra di sistema con il nome proposto
/// dall'interfaccia, poi la copia. La finestra si apre senza tenere la sessione: se nel
/// frattempo la cassaforte si blocca, `Locked`. `None` se l'utente annulla.
#[tauri::command]
pub async fn vault_save_copy(
    app: AppHandle,
    shell: ShellState<'_>,
    suggested_name: String,
) -> CommandResult<Option<CopyResult>> {
    let shell = Arc::clone(&shell);
    blocking(move || {
        shell.ensure_unlocked()?;
        match pick_copy_location(&app, &copy_file_name(&suggested_name)) {
            Some(path) => shell.save_copy(path).map(Some),
            None => Ok(None),
        }
    })
    .await
}

#[tauri::command]
pub fn entry_list(shell: ShellState<'_>) -> CommandResult<Vec<EntryRow>> {
    shell.entry_list()
}

#[tauri::command]
pub fn entry_get(shell: ShellState<'_>, id: String) -> CommandResult<EntryDetail> {
    shell.entry_get(&id)
}

#[tauri::command]
pub fn entry_add(
    shell: ShellState<'_>,
    kind: u8,
    fields: Vec<FieldInput>,
) -> CommandResult<EntryResult> {
    shell.entry_add(kind, fields)
}

#[tauri::command]
pub fn entry_update(
    shell: ShellState<'_>,
    id: String,
    fields: Vec<FieldInput>,
    clear: Vec<u16>,
) -> CommandResult<EntryResult> {
    shell.entry_update(&id, fields, clear)
}

#[tauri::command]
pub fn entry_delete(shell: ShellState<'_>, id: String) -> CommandResult<SaveReport> {
    shell.entry_delete(&id)
}

#[tauri::command]
pub fn field_reveal(shell: ShellState<'_>, id: String, key: u16) -> CommandResult<Option<Text>> {
    shell.field_reveal(&id, key)
}

#[tauri::command]
pub fn field_copy(shell: ShellState<'_>, id: String, key: u16) -> CommandResult<()> {
    shell.field_copy(&id, key)
}

#[tauri::command]
pub fn activity(shell: ShellState<'_>) -> CommandResult<()> {
    shell.activity()
}

fn pick_create_location(app: &AppHandle) -> Option<PathBuf> {
    let mut dialog = app
        .dialog()
        .file()
        .set_title("Dove salvare la cassaforte")
        .set_file_name(DEFAULT_VAULT_FILE_NAME)
        .set_can_create_directories(true);
    if let Ok(documents) = app.path().document_dir() {
        dialog = dialog.set_directory(documents);
    }
    if let Some(window) = app.get_webview_window("main") {
        dialog = dialog.set_parent(&window);
    }
    dialog.blocking_save_file()?.into_path().ok()
}

/// Senza una cartella di partenza: macOS propone l'ultima usata (design della beta, §4.2).
fn pick_copy_location(app: &AppHandle, file_name: &str) -> Option<PathBuf> {
    let mut dialog = app
        .dialog()
        .file()
        .set_title("Dove salvare la copia")
        .set_file_name(file_name)
        .set_can_create_directories(true);
    if let Some(window) = app.get_webview_window("main") {
        dialog = dialog.set_parent(&window);
    }
    dialog.blocking_save_file()?.into_path().ok()
}

fn pick_existing_vault(app: &AppHandle) -> Option<PathBuf> {
    let mut dialog = app
        .dialog()
        .file()
        .set_title("Scegli la cassaforte da aprire");
    if let Ok(documents) = app.path().document_dir() {
        dialog = dialog.set_directory(documents);
    }
    if let Some(window) = app.get_webview_window("main") {
        dialog = dialog.set_parent(&window);
    }
    dialog.blocking_pick_folder()?.into_path().ok()
}
