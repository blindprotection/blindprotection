//! Il confine dichiarato (design fase 1, §2.6 e §2.8): un comando nuovo non può passare
//! inosservato, e la finestra resta protetta.

use serde_json::Value;

use crate::command_list::COMMANDS;

/// Gli unici permessi di base: ricevere eventi e chiudere la finestra.
const CORE_PERMISSIONS: &[&str] = &[
    "core:event:allow-listen",
    "core:event:allow-unlisten",
    "core:window:allow-close",
];

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn ogni_comando_ha_il_suo_permesso_e_nient_altro() {
    let capability = json(include_str!("../capabilities/default.json"));
    let mut permissions = strings(&capability["permissions"]);
    permissions.sort();
    let mut expected: Vec<String> = CORE_PERMISSIONS
        .iter()
        .map(|p| (*p).to_owned())
        .chain(
            COMMANDS
                .iter()
                .map(|c| format!("allow-{}", c.replace('_', "-"))),
        )
        .collect();
    expected.sort();
    assert_eq!(permissions, expected);
    assert_eq!(strings(&capability["windows"]), vec!["main".to_owned()]);
    // Nessun altro file di capability.
    let others: Vec<String> =
        std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/capabilities"))
            .map(|d| {
                d.filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
    assert_eq!(others, vec!["default.json".to_owned()]);
}

#[test]
fn i_comandi_registrati_sono_quelli_dell_elenco() {
    let lib = include_str!("lib.rs");
    let marker = "generate_handler![";
    let start = lib.find(marker).map(|i| i + marker.len()).unwrap_or(0);
    let end = lib[start..].find(']').map(|i| i + start).unwrap_or(start);
    let registered: Vec<&str> = lib[start..end]
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.strip_prefix("commands::").unwrap_or(s))
        .collect();
    assert_eq!(registered, COMMANDS);
}

#[test]
fn i_comandi_definiti_sono_quelli_dell_elenco() {
    let source = include_str!("commands.rs");
    let mut defined = Vec::new();
    let mut after_attribute = false;
    for line in source.lines().map(str::trim) {
        if line == "#[tauri::command]" {
            after_attribute = true;
            continue;
        }
        if after_attribute {
            let rest = line
                .strip_prefix("pub async fn ")
                .or_else(|| line.strip_prefix("pub fn "));
            if let Some(name) = rest.and_then(|r| r.split('(').next()) {
                defined.push(name.to_owned());
            }
            after_attribute = false;
        }
    }
    assert_eq!(defined, COMMANDS);
}

#[test]
fn la_finestra_e_protetta_dalle_catture_e_senza_strumenti_per_sviluppatori() {
    let conf = json(include_str!("../tauri.conf.json"));
    let windows = conf["app"]["windows"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(windows.len(), 1);
    for window in &windows {
        assert_eq!(window["label"], "main");
        assert_eq!(window["contentProtected"], true);
        assert_ne!(window["devtools"], true);
    }
    assert_eq!(conf["app"]["withGlobalTauri"], false);
    assert_eq!(conf["app"]["security"]["freezePrototype"], true);
}

/// Design della beta, §1.2 e §1.3: firma ad hoc, macOS 15 o successivo, e la stessa versione
/// in Cargo, in Tauri e nell'interfaccia (quella che mostra "Informazioni").
#[test]
fn pacchetto_per_macos_firmato_ad_hoc_e_con_una_sola_versione() {
    let conf = json(include_str!("../tauri.conf.json"));
    assert_eq!(conf["bundle"]["macOS"]["signingIdentity"], "-");
    assert_eq!(conf["bundle"]["macOS"]["minimumSystemVersion"], "15.0");
    let ui = json(include_str!("../../ui/package.json"));
    assert_eq!(conf["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(ui["version"], env!("CARGO_PKG_VERSION"));
}
